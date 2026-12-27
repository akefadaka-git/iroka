//! AES-256-GCM-SIV envelope encryption for the G05 memory boundary.
//!
//! The injected key authority owns KEK custody, wrapped-DEK persistence and
//! durable revocation. This module never reads environment variables or files,
//! and never persists plaintext keys. Production composition remains fail-closed
//! until a durable host-backed key authority implements these ports.

use aes_gcm_siv::{
    aead::{Aead, Payload},
    Aes256GcmSiv, KeyInit, Nonce,
};
use zeroize::Zeroizing;

use crate::memory_boundary::{
    BoundaryError, EncryptedPayload, MemoryAssociatedData, MemoryContentCipher,
    MemoryKeyLifecycleAuthority,
};

pub const CIPHER_FORMAT_VERSION: u32 = 1;
pub const CIPHER_ALGORITHM: &str = "AES-256-GCM-SIV-RFC8452";
const KEY_BYTES: usize = 32;
const NONCE_BYTES: usize = 12;
const TAG_BYTES: usize = 16;
const MAX_PLAINTEXT_BYTES: usize = 32_768;

/// Server-side envelope-key authority. Each call to create must generate an
/// independent random 256-bit DEK and wrap it under the current versioned KEK.
/// Returned DEKs exist only transiently in the caller and are zeroized on drop.
pub trait EnvelopeKeyAuthority: Send + Sync {
    fn create_wrapped_data_key(
        &self,
        key_associated_data: &[u8],
    ) -> Result<(String, Vec<u8>, [u8; KEY_BYTES]), BoundaryError>;

    fn unwrap_data_key(
        &self,
        key_id: &str,
        wrapped_data_key: &[u8],
        key_associated_data: &[u8],
    ) -> Result<[u8; KEY_BYTES], BoundaryError>;
}

/// Key lifecycle extension. Destruction MUST persist a revocation/tombstone
/// outside ordinary content backups; rewrap MUST preserve the same DEK and
/// ciphertext and MUST NOT decrypt memory content.
pub trait EnvelopeKeyLifecycle: EnvelopeKeyAuthority {
    fn destroy_record_key(
        &self,
        key_id: &str,
        memory_id: &str,
        tenant_ref: &str,
        subject_ref: &str,
    ) -> Result<(), BoundaryError>;

    fn rewrap_data_key(
        &self,
        old_key_id: &str,
        wrapped_data_key: &[u8],
        new_key_id: &str,
        key_associated_data: &[u8],
    ) -> Result<Vec<u8>, BoundaryError>;
}

/// Concrete content cipher. The key authority is injected and remains the
/// exclusive owner of KEKs and durable record-key revocation state.
pub struct Aes256GcmSivMemoryCipher<K> {
    keys: K,
}

impl<K> Aes256GcmSivMemoryCipher<K> {
    pub fn new(keys: K) -> Self {
        Self { keys }
    }

    pub fn into_key_authority(self) -> K {
        self.keys
    }
}

impl<K: EnvelopeKeyAuthority> MemoryContentCipher for Aes256GcmSivMemoryCipher<K> {
    fn seal(
        &self,
        plaintext: &[u8],
        associated_data: &MemoryAssociatedData,
    ) -> Result<EncryptedPayload, BoundaryError> {
        if plaintext.len() > MAX_PLAINTEXT_BYTES {
            return Err(BoundaryError::InvalidRequest);
        }
        let aad = canonical_associated_data(associated_data)?;
        let (key_id, wrapped_data_key, data_key) =
            self.keys.create_wrapped_data_key(&aad)?;
        if key_id.trim().is_empty() || key_id.len() > 256 || wrapped_data_key.is_empty() {
            return Err(BoundaryError::CipherUnavailable);
        }

        let nonce = random_nonce()?;
        let key = Zeroizing::new(data_key);
        let cipher = Aes256GcmSiv::new_from_slice(key.as_ref())
            .map_err(|_| BoundaryError::CipherUnavailable)?;
        let ciphertext = cipher
            .encrypt(Nonce::from_slice(&nonce), Payload { msg: plaintext, aad: &aad })
            .map_err(|_| BoundaryError::CipherUnavailable)?;

        Ok(EncryptedPayload {
            format_version: CIPHER_FORMAT_VERSION,
            algorithm: CIPHER_ALGORITHM.to_owned(),
            key_id,
            nonce: nonce.to_vec(),
            wrapped_data_key,
            ciphertext,
        })
    }

    fn open(
        &self,
        payload: &EncryptedPayload,
        associated_data: &MemoryAssociatedData,
    ) -> Result<Vec<u8>, BoundaryError> {
        if payload.format_version != CIPHER_FORMAT_VERSION
            || payload.algorithm != CIPHER_ALGORITHM
            || payload.key_id.trim().is_empty()
            || payload.key_id.len() > 256
            || payload.nonce.len() != NONCE_BYTES
            || payload.wrapped_data_key.is_empty()
            || payload.ciphertext.len() < TAG_BYTES
            || payload.ciphertext.len() > MAX_PLAINTEXT_BYTES + TAG_BYTES
        {
            return Err(BoundaryError::IntegrityFailure);
        }

        let aad = canonical_associated_data(associated_data)?;
        let data_key = self.keys
            .unwrap_data_key(&payload.key_id, &payload.wrapped_data_key, &aad)
            .map_err(|_| BoundaryError::IntegrityFailure)?;
        let key = Zeroizing::new(data_key);
        let cipher = Aes256GcmSiv::new_from_slice(key.as_ref())
            .map_err(|_| BoundaryError::CipherUnavailable)?;
        cipher
            .decrypt(
                Nonce::from_slice(&payload.nonce),
                Payload { msg: &payload.ciphertext, aad: &aad },
            )
            .map_err(|_| BoundaryError::IntegrityFailure)
    }
}

impl<K: EnvelopeKeyLifecycle> MemoryKeyLifecycleAuthority for Aes256GcmSivMemoryCipher<K> {
    fn destroy_record_key(
        &self,
        key_id: &str,
        memory_id: &str,
        tenant_ref: &str,
        subject_ref: &str,
    ) -> Result<(), BoundaryError> {
        self.keys.destroy_record_key(key_id, memory_id, tenant_ref, subject_ref)
    }

    fn rewrap_record_key(
        &self,
        payload: &EncryptedPayload,
        associated_data: &MemoryAssociatedData,
        new_key_id: &str,
    ) -> Result<EncryptedPayload, BoundaryError> {
        if payload.format_version != CIPHER_FORMAT_VERSION
            || payload.algorithm != CIPHER_ALGORITHM
            || payload.nonce.len() != NONCE_BYTES
            || new_key_id.trim().is_empty()
            || new_key_id.len() > 256
        {
            return Err(BoundaryError::IntegrityFailure);
        }
        let aad = canonical_associated_data(associated_data)?;
        let wrapped_data_key = self.keys.rewrap_data_key(
            &payload.key_id,
            &payload.wrapped_data_key,
            new_key_id,
            &aad,
        )?;
        let mut updated = payload.clone();
        updated.key_id = new_key_id.to_owned();
        updated.wrapped_data_key = wrapped_data_key;
        Ok(updated)
    }
}

/// Deterministic, versioned, length-prefixed AAD. It binds ciphertext to every
/// security-relevant record coordinate and avoids ambiguous concatenation.
pub fn canonical_associated_data(
    value: &MemoryAssociatedData,
) -> Result<Vec<u8>, BoundaryError> {
    fn put_string(out: &mut Vec<u8>, value: &str) -> Result<(), BoundaryError> {
        if value.is_empty() || value.len() > 512 || value.chars().any(char::is_control) {
            return Err(BoundaryError::InvalidRequest);
        }
        let len = u32::try_from(value.len()).map_err(|_| BoundaryError::InvalidRequest)?;
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(value.as_bytes());
        Ok(())
    }

    let mut out = Vec::with_capacity(512);
    out.extend_from_slice(b"IROKA-G05-AAD\0");
    out.extend_from_slice(&CIPHER_FORMAT_VERSION.to_be_bytes());
    put_string(&mut out, &value.memory_id)?;
    put_string(&mut out, &value.tenant_ref)?;
    put_string(&mut out, &value.subject_ref)?;
    put_string(&mut out, &value.application_ref)?;
    out.push(match value.purpose {
        crate::memory_boundary::Purpose::TaskContinuity => 1,
        crate::memory_boundary::Purpose::UserPreference => 2,
        crate::memory_boundary::Purpose::ProjectContext => 3,
        crate::memory_boundary::Purpose::OrganizationalContext => 4,
        crate::memory_boundary::Purpose::OperationalHistory => 5,
        crate::memory_boundary::Purpose::AuthorizedSystemAssurance => 6,
    });
    out.push(match value.classification {
        crate::memory_boundary::Classification::Public => 1,
        crate::memory_boundary::Classification::Internal => 2,
        crate::memory_boundary::Classification::Confidential => 3,
        crate::memory_boundary::Classification::Restricted => 4,
    });
    out.extend_from_slice(&value.schema_version.to_be_bytes());
    out.extend_from_slice(&value.record_version.to_be_bytes());
    Ok(out)
}

fn random_nonce() -> Result<[u8; NONCE_BYTES], BoundaryError> {
    let mut nonce = [0_u8; NONCE_BYTES];
    getrandom::getrandom(&mut nonce).map_err(|_| BoundaryError::CipherUnavailable)?;
    Ok(nonce)
}
