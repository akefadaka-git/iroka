//! AES-256-GCM-SIV envelope encryption for the G05 memory boundary.
//!
//! The injected key authority owns KEK custody, wrapped-DEK persistence and
//! durable revocation. This module never reads environment variables or files,
//! and never persists plaintext keys. Production composition remains fail-closed
//! until a durable host-backed key authority implements these ports.

use aes_gcm_siv::{
    aead::{Aead, KeyInit, Payload},
    Aes256GcmSiv, Nonce,
};
use zeroize::Zeroizing;

use crate::memory_boundary::{
    BoundaryError, EncryptedPayload, MemoryAssociatedData, MemoryContentCipher,
    MemoryKeyLifecycleAuthority,
};

pub const CIPHER_FORMAT_VERSION: u32 = 1;
pub const CIPHER_ALGORITHM: &str = "AES-256-GCM-SIV-RFC8452";
pub(crate) const KEY_BYTES: usize = 32;
pub(crate) const NONCE_BYTES: usize = 12;
pub(crate) const TAG_BYTES: usize = 16;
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
        let (key_id, wrapped_data_key, data_key) = self.keys.create_wrapped_data_key(&aad)?;
        if key_id.trim().is_empty() || key_id.len() > 256 || wrapped_data_key.is_empty() {
            return Err(BoundaryError::CipherUnavailable);
        }

        let nonce = random_nonce()?;
        let key = Zeroizing::new(data_key);
        let cipher = Aes256GcmSiv::new_from_slice(key.as_ref())
            .map_err(|_| BoundaryError::CipherUnavailable)?;
        let ciphertext = cipher
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: plaintext,
                    aad: &aad,
                },
            )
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
        let data_key = self
            .keys
            .unwrap_data_key(&payload.key_id, &payload.wrapped_data_key, &aad)
            .map_err(|_| BoundaryError::IntegrityFailure)?;
        let key = Zeroizing::new(data_key);
        let cipher = Aes256GcmSiv::new_from_slice(key.as_ref())
            .map_err(|_| BoundaryError::CipherUnavailable)?;
        cipher
            .decrypt(
                Nonce::from_slice(&payload.nonce),
                Payload {
                    msg: &payload.ciphertext,
                    aad: &aad,
                },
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
        self.keys
            .destroy_record_key(key_id, memory_id, tenant_ref, subject_ref)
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
pub fn canonical_associated_data(value: &MemoryAssociatedData) -> Result<Vec<u8>, BoundaryError> {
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::memory_boundary::{Classification, Purpose};
    use std::collections::HashSet;
    use std::sync::Mutex;

    const TEST_KEK: [u8; KEY_BYTES] = [0x5a; KEY_BYTES];

    #[derive(Default)]
    struct TestKeyAuthority {
        revoked: Mutex<HashSet<String>>,
    }

    impl TestKeyAuthority {
        fn wrap(
            &self,
            key_id: &str,
            data_key: &[u8; KEY_BYTES],
            aad: &[u8],
        ) -> Result<Vec<u8>, BoundaryError> {
            let cipher = Aes256GcmSiv::new_from_slice(&TEST_KEK)
                .map_err(|_| BoundaryError::CipherUnavailable)?;
            let nonce = random_nonce()?;
            let mut wrap_aad = b"IROKA-G05-TEST-DEK-WRAP\0".to_vec();
            wrap_aad.extend_from_slice(&(key_id.len() as u32).to_be_bytes());
            wrap_aad.extend_from_slice(key_id.as_bytes());
            wrap_aad.extend_from_slice(aad);
            let ciphertext = cipher
                .encrypt(
                    Nonce::from_slice(&nonce),
                    Payload {
                        msg: data_key,
                        aad: &wrap_aad,
                    },
                )
                .map_err(|_| BoundaryError::CipherUnavailable)?;
            let mut wrapped = nonce.to_vec();
            wrapped.extend_from_slice(&ciphertext);
            Ok(wrapped)
        }
    }

    impl EnvelopeKeyAuthority for TestKeyAuthority {
        fn create_wrapped_data_key(
            &self,
            key_associated_data: &[u8],
        ) -> Result<(String, Vec<u8>, [u8; KEY_BYTES]), BoundaryError> {
            let mut id = [0_u8; 16];
            getrandom::getrandom(&mut id).map_err(|_| BoundaryError::CipherUnavailable)?;
            let key_id = id.iter().map(|b| format!("{b:02x}")).collect::<String>();
            let mut data_key = [0_u8; KEY_BYTES];
            getrandom::getrandom(&mut data_key).map_err(|_| BoundaryError::CipherUnavailable)?;
            let wrapped = self.wrap(&key_id, &data_key, key_associated_data)?;
            Ok((key_id, wrapped, data_key))
        }

        fn unwrap_data_key(
            &self,
            key_id: &str,
            wrapped_data_key: &[u8],
            key_associated_data: &[u8],
        ) -> Result<[u8; KEY_BYTES], BoundaryError> {
            if self
                .revoked
                .lock()
                .map_err(|_| BoundaryError::CipherUnavailable)?
                .contains(key_id)
                || wrapped_data_key.len() < NONCE_BYTES + TAG_BYTES
            {
                return Err(BoundaryError::IntegrityFailure);
            }
            let cipher = Aes256GcmSiv::new_from_slice(&TEST_KEK)
                .map_err(|_| BoundaryError::CipherUnavailable)?;
            let mut wrap_aad = b"IROKA-G05-TEST-DEK-WRAP\0".to_vec();
            wrap_aad.extend_from_slice(&(key_id.len() as u32).to_be_bytes());
            wrap_aad.extend_from_slice(key_id.as_bytes());
            wrap_aad.extend_from_slice(key_associated_data);
            let plaintext = cipher
                .decrypt(
                    Nonce::from_slice(&wrapped_data_key[..NONCE_BYTES]),
                    Payload {
                        msg: &wrapped_data_key[NONCE_BYTES..],
                        aad: &wrap_aad,
                    },
                )
                .map_err(|_| BoundaryError::IntegrityFailure)?;
            plaintext
                .try_into()
                .map_err(|_| BoundaryError::IntegrityFailure)
        }
    }

    impl EnvelopeKeyLifecycle for TestKeyAuthority {
        fn destroy_record_key(
            &self,
            key_id: &str,
            _memory_id: &str,
            _tenant_ref: &str,
            _subject_ref: &str,
        ) -> Result<(), BoundaryError> {
            self.revoked
                .lock()
                .map_err(|_| BoundaryError::CipherUnavailable)?
                .insert(key_id.to_owned());
            Ok(())
        }

        fn rewrap_data_key(
            &self,
            old_key_id: &str,
            wrapped_data_key: &[u8],
            new_key_id: &str,
            key_associated_data: &[u8],
        ) -> Result<Vec<u8>, BoundaryError> {
            let key = self.unwrap_data_key(old_key_id, wrapped_data_key, key_associated_data)?;
            self.wrap(new_key_id, &key, key_associated_data)
        }
    }

    fn test_aad() -> MemoryAssociatedData {
        MemoryAssociatedData {
            memory_id: "memory:one".into(),
            tenant_ref: "tenant:one".into(),
            subject_ref: "principal:one".into(),
            application_ref: "application:iroka".into(),
            purpose: Purpose::TaskContinuity,
            classification: Classification::Confidential,
            schema_version: 1,
            record_version: 7,
        }
    }

    #[test]
    fn matches_rfc_8452_aes_256_gcm_siv_known_answer_vector() {
        // RFC 8452, Appendix C.2: AES-256, 8-byte plaintext, no AAD.
        let mut key = [0_u8; KEY_BYTES];
        key[0] = 1;
        let nonce = [3_u8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        let plaintext = [1_u8, 0, 0, 0, 0, 0, 0, 0];
        let expected = [
            0xc2, 0xef, 0x32, 0x8e, 0x5c, 0x71, 0xc8, 0x3b, 0x84, 0x31, 0x22, 0x13, 0x0f, 0x73,
            0x64, 0xb7, 0x61, 0xe0, 0xb9, 0x74, 0x27, 0xe3, 0xdf, 0x28,
        ];
        let cipher = Aes256GcmSiv::new_from_slice(&key).unwrap();
        let actual = cipher
            .encrypt(Nonce::from_slice(&nonce), plaintext.as_ref())
            .unwrap();
        assert_eq!(actual.as_slice(), expected);
    }

    #[test]
    fn encrypts_and_decrypts_with_record_bound_aad_and_fresh_keys() {
        let cipher = Aes256GcmSivMemoryCipher::new(TestKeyAuthority::default());
        let aad = test_aad();
        let first = cipher.seal(b"private memory", &aad).unwrap();
        let second = cipher.seal(b"private memory", &aad).unwrap();

        assert_eq!(cipher.open(&first, &aad).unwrap(), b"private memory");
        assert_eq!(cipher.open(&second, &aad).unwrap(), b"private memory");
        assert_ne!(first.key_id, second.key_id);
        assert_ne!(first.nonce, second.nonce);
        assert_ne!(first.wrapped_data_key, second.wrapped_data_key);
        assert_eq!(first.format_version, CIPHER_FORMAT_VERSION);
        assert_eq!(first.algorithm, CIPHER_ALGORITHM);
    }

    #[test]
    fn rejects_ciphertext_tampering_and_scope_or_version_changes() {
        let cipher = Aes256GcmSivMemoryCipher::new(TestKeyAuthority::default());
        let aad = test_aad();
        let mut payload = cipher.seal(b"private memory", &aad).unwrap();

        payload.ciphertext[0] ^= 0x80;
        assert_eq!(
            cipher.open(&payload, &aad),
            Err(BoundaryError::IntegrityFailure)
        );

        let payload = cipher.seal(b"private memory", &aad).unwrap();
        let mut wrong_scope = aad.clone();
        wrong_scope.subject_ref = "principal:other".into();
        assert_eq!(
            cipher.open(&payload, &wrong_scope),
            Err(BoundaryError::IntegrityFailure)
        );

        let mut wrong_version = aad;
        wrong_version.record_version += 1;
        assert_eq!(
            cipher.open(&payload, &wrong_version),
            Err(BoundaryError::IntegrityFailure)
        );
    }

    #[test]
    fn rewrap_changes_only_the_wrapped_key_envelope_and_destroy_revokes_access() {
        let cipher = Aes256GcmSivMemoryCipher::new(TestKeyAuthority::default());
        let aad = test_aad();
        let payload = cipher.seal(b"private memory", &aad).unwrap();
        let rotated = cipher
            .rewrap_record_key(&payload, &aad, "test-kek-v2")
            .unwrap();

        assert_eq!(rotated.ciphertext, payload.ciphertext);
        assert_eq!(rotated.nonce, payload.nonce);
        assert_ne!(rotated.wrapped_data_key, payload.wrapped_data_key);
        assert_eq!(rotated.key_id, "test-kek-v2");
        assert_eq!(cipher.open(&rotated, &aad).unwrap(), b"private memory");

        cipher
            .destroy_record_key(
                &rotated.key_id,
                &aad.memory_id,
                &aad.tenant_ref,
                &aad.subject_ref,
            )
            .unwrap();
        assert_eq!(
            cipher.open(&rotated, &aad),
            Err(BoundaryError::IntegrityFailure)
        );
    }

    #[test]
    fn rejects_unsupported_format_and_oversized_plaintext() {
        let cipher = Aes256GcmSivMemoryCipher::new(TestKeyAuthority::default());
        let aad = test_aad();
        assert_eq!(
            cipher.seal(&vec![0_u8; MAX_PLAINTEXT_BYTES + 1], &aad),
            Err(BoundaryError::InvalidRequest)
        );
        let mut payload = cipher.seal(b"private memory", &aad).unwrap();
        payload.format_version += 1;
        assert_eq!(
            cipher.open(&payload, &aad),
            Err(BoundaryError::IntegrityFailure)
        );
    }

    #[test]
    fn canonical_aad_is_stable_and_unambiguous() {
        let aad = test_aad();
        assert_eq!(
            canonical_associated_data(&aad),
            canonical_associated_data(&aad)
        );
        let mut changed = aad;
        changed.tenant_ref = "tenant:oneprincipal:one".into();
        assert_ne!(
            canonical_associated_data(&changed).unwrap(),
            canonical_associated_data(&test_aad()).unwrap()
        );
    }
}
