//! Linux systemd-credential-backed G05 envelope-key authority.
//!
//! KEKs are loaded from systemd credential files and held in zeroizing process
//! memory. A separate restricted SQLite ledger stores only record-scope
//! revocation hashes. Neither KEKs nor plaintext DEKs are persisted.

use crate::memory_boundary::BoundaryError;
use crate::memory_crypto::{
    EnvelopeKeyAuthority, EnvelopeKeyLifecycle, KEY_BYTES, NONCE_BYTES, TAG_BYTES,
};
use aes_gcm_siv::{
    aead::{Aead, KeyInit, Payload},
    Aes256GcmSiv, Nonce,
};
use rusqlite::{params, Connection, OptionalExtension};
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, fs, path::Path, sync::Mutex};
use zeroize::Zeroizing;

const WRAP_DOMAIN: &[u8] = b"IROKA-G05-DEK-WRAP\0";
const AAD_DOMAIN: &[u8] = b"IROKA-G05-AAD\0";
const REVOCATION_DOMAIN: &[u8] = b"IROKA-G05-REVOKED-RECORD\0";

/// Immutable KEK IDs map to systemd credential filenames; current ID selects new wraps.
pub struct SystemdCredentialKeyAuthority {
    keys: BTreeMap<String, Zeroizing<[u8; KEY_BYTES]>>,
    current_key_id: String,
    revocations: Mutex<Connection>,
}

impl SystemdCredentialKeyAuthority {
    /// Load raw 32-byte KEKs from CREDENTIALS_DIRECTORY and open a separate tombstone ledger.
    pub fn from_systemd_credentials(
        current_key_id: &str,
        credential_names: &BTreeMap<String, String>,
        revocation_db_path: impl AsRef<Path>,
    ) -> Result<Self, BoundaryError> {
        #[cfg(not(unix))]
        {
            let _ = (current_key_id, credential_names, revocation_db_path);
            return Err(BoundaryError::CipherUnavailable);
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
            if current_key_id.trim().is_empty()
                || current_key_id.len() > 256
                || !credential_names.contains_key(current_key_id)
                || credential_names.is_empty()
            {
                return Err(BoundaryError::CipherUnavailable);
            }
            let directory = std::env::var_os("CREDENTIALS_DIRECTORY")
                .map(std::path::PathBuf::from)
                .filter(|p| p.is_absolute())
                .ok_or(BoundaryError::CipherUnavailable)?;
            let mut keys = BTreeMap::new();
            for (id, name) in credential_names {
                if id.trim().is_empty()
                    || id.len() > 256
                    || name.is_empty()
                    || name == "."
                    || name == ".."
                    || name.contains('/')
                    || name.contains('\\')
                {
                    return Err(BoundaryError::CipherUnavailable);
                }
                let path = directory.join(name);
                let meta =
                    fs::symlink_metadata(&path).map_err(|_| BoundaryError::CipherUnavailable)?;
                if !meta.file_type().is_file() || meta.permissions().mode() & 0o077 != 0 {
                    return Err(BoundaryError::CipherUnavailable);
                }
                let bytes = fs::read(path).map_err(|_| BoundaryError::CipherUnavailable)?;
                let key: [u8; KEY_BYTES] = bytes
                    .as_slice()
                    .try_into()
                    .map_err(|_| BoundaryError::CipherUnavailable)?;
                if key.iter().all(|byte| *byte == 0) {
                    return Err(BoundaryError::CipherUnavailable);
                }
                keys.insert(id.clone(), Zeroizing::new(key));
            }

            let path = revocation_db_path.as_ref();
            let parent = path.parent().ok_or(BoundaryError::CipherUnavailable)?;
            let parent_meta = fs::metadata(parent).map_err(|_| BoundaryError::CipherUnavailable)?;
            if !parent_meta.is_dir() || parent_meta.permissions().mode() & 0o077 != 0 {
                return Err(BoundaryError::CipherUnavailable);
            }
            if path.exists() {
                let meta =
                    fs::symlink_metadata(path).map_err(|_| BoundaryError::CipherUnavailable)?;
                if !meta.file_type().is_file() || meta.permissions().mode() & 0o077 != 0 {
                    return Err(BoundaryError::CipherUnavailable);
                }
            } else {
                std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(path)
                    .map_err(|_| BoundaryError::CipherUnavailable)?;
            }
            let connection =
                Connection::open(path).map_err(|_| BoundaryError::CipherUnavailable)?;
            connection
                .pragma_update(None, "journal_mode", "DELETE")
                .map_err(|_| BoundaryError::CipherUnavailable)?;
            connection
                .pragma_update(None, "synchronous", "FULL")
                .map_err(|_| BoundaryError::CipherUnavailable)?;
            connection
                .execute_batch(
                    "CREATE TABLE IF NOT EXISTS g05_record_key_revocations (
                    scope_hash BLOB PRIMARY KEY NOT NULL,
                    destroyed_at INTEGER NOT NULL
                ) WITHOUT ROWID;",
                )
                .map_err(|_| BoundaryError::CipherUnavailable)?;
            let meta = fs::metadata(path).map_err(|_| BoundaryError::CipherUnavailable)?;
            if meta.permissions().mode() & 0o077 != 0 {
                return Err(BoundaryError::CipherUnavailable);
            }
            Ok(Self {
                keys,
                current_key_id: current_key_id.to_owned(),
                revocations: Mutex::new(connection),
            })
        }
    }

    fn key(&self, id: &str) -> Result<&[u8; KEY_BYTES], BoundaryError> {
        self.keys
            .get(id)
            .map(|key| &**key)
            .ok_or(BoundaryError::CipherUnavailable)
    }

    fn wrap(&self, id: &str, key: &[u8; KEY_BYTES], aad: &[u8]) -> Result<Vec<u8>, BoundaryError> {
        let cipher = Aes256GcmSiv::new_from_slice(self.key(id)?)
            .map_err(|_| BoundaryError::CipherUnavailable)?;
        let nonce = random_nonce()?;
        let wrap_aad = wrapping_aad(id, aad)?;
        let encrypted = cipher
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: key,
                    aad: &wrap_aad,
                },
            )
            .map_err(|_| BoundaryError::CipherUnavailable)?;
        let mut result = nonce.to_vec();
        result.extend_from_slice(&encrypted);
        Ok(result)
    }

    fn unwrap(
        &self,
        id: &str,
        wrapped: &[u8],
        aad: &[u8],
    ) -> Result<[u8; KEY_BYTES], BoundaryError> {
        if wrapped.len() != NONCE_BYTES + KEY_BYTES + TAG_BYTES {
            return Err(BoundaryError::IntegrityFailure);
        }
        let (memory, tenant, subject) = parse_record_scope(aad)?;
        let hash = scope_hash(&memory, &tenant, &subject)?;
        let connection = self
            .revocations
            .lock()
            .map_err(|_| BoundaryError::CipherUnavailable)?;
        let revoked = connection
            .query_row(
                "SELECT 1 FROM g05_record_key_revocations WHERE scope_hash=?1",
                [hash.as_slice()],
                |_| Ok(()),
            )
            .optional()
            .map_err(|_| BoundaryError::CipherUnavailable)?
            .is_some();
        if revoked {
            return Err(BoundaryError::IntegrityFailure);
        }
        let cipher = Aes256GcmSiv::new_from_slice(self.key(id)?)
            .map_err(|_| BoundaryError::CipherUnavailable)?;
        let wrap_aad = wrapping_aad(id, aad)?;
        let plaintext = Zeroizing::new(
            cipher
                .decrypt(
                    Nonce::from_slice(&wrapped[..NONCE_BYTES]),
                    Payload {
                        msg: &wrapped[NONCE_BYTES..],
                        aad: &wrap_aad,
                    },
                )
                .map_err(|_| BoundaryError::IntegrityFailure)?,
        );
        if plaintext.len() != KEY_BYTES {
            return Err(BoundaryError::IntegrityFailure);
        }
        let mut result = [0_u8; KEY_BYTES];
        result.copy_from_slice(&plaintext);
        Ok(result)
    }

    #[cfg(test)]
    fn for_test_with_db(
        keys: BTreeMap<String, [u8; KEY_BYTES]>,
        current: &str,
        path: &Path,
    ) -> Self {
        let keys = keys
            .into_iter()
            .map(|(id, key)| (id, Zeroizing::new(key)))
            .collect();
        let db = Connection::open(path).unwrap();
        db.execute_batch(
            "CREATE TABLE IF NOT EXISTS g05_record_key_revocations (
            scope_hash BLOB PRIMARY KEY NOT NULL, destroyed_at INTEGER NOT NULL
        ) WITHOUT ROWID;",
        )
        .unwrap();
        Self {
            keys,
            current_key_id: current.to_owned(),
            revocations: Mutex::new(db),
        }
    }

    #[cfg(test)]
    pub(crate) fn for_test(keys: BTreeMap<String, [u8; KEY_BYTES]>, current: &str) -> Self {
        let keys = keys
            .into_iter()
            .map(|(id, key)| (id, Zeroizing::new(key)))
            .collect();
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch(
            "CREATE TABLE g05_record_key_revocations (
            scope_hash BLOB PRIMARY KEY NOT NULL, destroyed_at INTEGER NOT NULL
        ) WITHOUT ROWID;",
        )
        .unwrap();
        Self {
            keys,
            current_key_id: current.to_owned(),
            revocations: Mutex::new(db),
        }
    }
}

impl EnvelopeKeyAuthority for SystemdCredentialKeyAuthority {
    fn create_wrapped_data_key(
        &self,
        aad: &[u8],
    ) -> Result<(String, Vec<u8>, [u8; KEY_BYTES]), BoundaryError> {
        let (memory, tenant, subject) = parse_record_scope(aad)?;
        let hash = scope_hash(&memory, &tenant, &subject)?;
        let connection = self
            .revocations
            .lock()
            .map_err(|_| BoundaryError::CipherUnavailable)?;
        let revoked = connection
            .query_row(
                "SELECT 1 FROM g05_record_key_revocations WHERE scope_hash=?1",
                [hash.as_slice()],
                |_| Ok(()),
            )
            .optional()
            .map_err(|_| BoundaryError::CipherUnavailable)?
            .is_some();
        if revoked {
            return Err(BoundaryError::IntegrityFailure);
        }
        let mut key = Zeroizing::new([0_u8; KEY_BYTES]);
        getrandom::getrandom(key.as_mut()).map_err(|_| BoundaryError::CipherUnavailable)?;
        let wrapped = self.wrap(&self.current_key_id, &key, aad)?;
        let mut returned = [0_u8; KEY_BYTES];
        returned.copy_from_slice(key.as_ref());
        Ok((self.current_key_id.clone(), wrapped, returned))
    }

    fn unwrap_data_key(
        &self,
        id: &str,
        wrapped: &[u8],
        aad: &[u8],
    ) -> Result<[u8; KEY_BYTES], BoundaryError> {
        self.unwrap(id, wrapped, aad)
    }
}

impl EnvelopeKeyLifecycle for SystemdCredentialKeyAuthority {
    fn destroy_record_key(
        &self,
        key_id: &str,
        memory: &str,
        tenant: &str,
        subject: &str,
    ) -> Result<(), BoundaryError> {
        if !self.keys.contains_key(key_id) {
            return Err(BoundaryError::CipherUnavailable);
        }
        let hash = scope_hash(memory, tenant, subject)?;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|_| BoundaryError::CipherUnavailable)?
            .as_secs();
        let now = i64::try_from(now).map_err(|_| BoundaryError::CipherUnavailable)?;
        self.revocations
            .lock()
            .map_err(|_| BoundaryError::CipherUnavailable)?
            .execute(
                "INSERT INTO g05_record_key_revocations(scope_hash,destroyed_at)
                VALUES(?1,?2) ON CONFLICT(scope_hash) DO NOTHING",
                params![hash.as_slice(), now],
            )
            .map_err(|_| BoundaryError::CipherUnavailable)?;
        Ok(())
    }

    fn rewrap_data_key(
        &self,
        old_id: &str,
        wrapped: &[u8],
        new_id: &str,
        aad: &[u8],
    ) -> Result<Vec<u8>, BoundaryError> {
        let key = Zeroizing::new(self.unwrap(old_id, wrapped, aad)?);
        let new_wrapped = self.wrap(new_id, &key, aad)?;
        let (memory, tenant, subject) = parse_record_scope(aad)?;
        let hash = scope_hash(&memory, &tenant, &subject)?;
        let connection = self
            .revocations
            .lock()
            .map_err(|_| BoundaryError::CipherUnavailable)?;
        let revoked = connection
            .query_row(
                "SELECT 1 FROM g05_record_key_revocations WHERE scope_hash=?1",
                [hash.as_slice()],
                |_| Ok(()),
            )
            .optional()
            .map_err(|_| BoundaryError::CipherUnavailable)?
            .is_some();
        if revoked {
            return Err(BoundaryError::IntegrityFailure);
        }
        Ok(new_wrapped)
    }
}

fn random_nonce() -> Result<[u8; NONCE_BYTES], BoundaryError> {
    let mut nonce = [0_u8; NONCE_BYTES];
    getrandom::getrandom(&mut nonce).map_err(|_| BoundaryError::CipherUnavailable)?;
    Ok(nonce)
}

fn wrapping_aad(id: &str, aad: &[u8]) -> Result<Vec<u8>, BoundaryError> {
    if id.trim().is_empty() || id.len() > 256 {
        return Err(BoundaryError::InvalidRequest);
    }
    let len = u32::try_from(id.len()).map_err(|_| BoundaryError::InvalidRequest)?;
    let mut result = Vec::with_capacity(WRAP_DOMAIN.len() + 4 + id.len() + aad.len());
    result.extend_from_slice(WRAP_DOMAIN);
    result.extend_from_slice(&len.to_be_bytes());
    result.extend_from_slice(id.as_bytes());
    result.extend_from_slice(aad);
    Ok(result)
}

fn parse_record_scope(aad: &[u8]) -> Result<(String, String, String), BoundaryError> {
    if !aad.starts_with(AAD_DOMAIN) || aad.len() < AAD_DOMAIN.len() + 4 {
        return Err(BoundaryError::InvalidRequest);
    }
    let mut pos = AAD_DOMAIN.len() + 4;
    let mut read = || -> Result<String, BoundaryError> {
        if aad.len().saturating_sub(pos) < 4 {
            return Err(BoundaryError::InvalidRequest);
        }
        let n = u32::from_be_bytes(
            aad[pos..pos + 4]
                .try_into()
                .map_err(|_| BoundaryError::InvalidRequest)?,
        ) as usize;
        pos += 4;
        if n == 0 || n > 512 || aad.len().saturating_sub(pos) < n {
            return Err(BoundaryError::InvalidRequest);
        }
        let value = std::str::from_utf8(&aad[pos..pos + n])
            .map_err(|_| BoundaryError::InvalidRequest)?
            .to_owned();
        pos += n;
        if value.chars().any(char::is_control) {
            return Err(BoundaryError::InvalidRequest);
        }
        Ok(value)
    };
    Ok((read()?, read()?, read()?))
}

fn scope_hash(memory: &str, tenant: &str, subject: &str) -> Result<[u8; 32], BoundaryError> {
    let mut hash = Sha256::new();
    hash.update(REVOCATION_DOMAIN);
    for value in [memory, tenant, subject] {
        if value.is_empty() || value.len() > 512 || value.chars().any(char::is_control) {
            return Err(BoundaryError::InvalidRequest);
        }
        let len = u32::try_from(value.len()).map_err(|_| BoundaryError::InvalidRequest)?;
        hash.update(len.to_be_bytes());
        hash.update(value.as_bytes());
    }
    Ok(hash.finalize().into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::memory_boundary::{
        Classification, MemoryAssociatedData, MemoryContentCipher, MemoryKeyLifecycleAuthority,
        Purpose,
    };
    use crate::memory_crypto::Aes256GcmSivMemoryCipher;

    fn fixture() -> (SystemdCredentialKeyAuthority, MemoryAssociatedData) {
        let mut keys = BTreeMap::new();
        keys.insert("kek-v1".into(), [0x31; KEY_BYTES]);
        keys.insert("kek-v2".into(), [0x72; KEY_BYTES]);
        (
            SystemdCredentialKeyAuthority::for_test(keys, "kek-v1"),
            MemoryAssociatedData {
                memory_id: "memory:one".into(),
                tenant_ref: "tenant:one".into(),
                subject_ref: "subject:one".into(),
                application_ref: "application:iroka".into(),
                purpose: Purpose::TaskContinuity,
                classification: Classification::Confidential,
                schema_version: 1,
                record_version: 1,
            },
        )
    }

    #[test]
    fn wraps_per_record_keys_and_supports_rewrap_without_content_decryption() {
        let (authority, aad) = fixture();
        let cipher = Aes256GcmSivMemoryCipher::new(authority);
        let first = cipher.seal(b"private", &aad).unwrap();
        let second = cipher
            .seal(
                b"private",
                &MemoryAssociatedData {
                    memory_id: "memory:two".into(),
                    ..aad.clone()
                },
            )
            .unwrap();
        assert_ne!(first.wrapped_data_key, second.wrapped_data_key);
        let rotated = cipher.rewrap_record_key(&first, &aad, "kek-v2").unwrap();
        assert_eq!(rotated.ciphertext, first.ciphertext);
        assert_eq!(rotated.nonce, first.nonce);
        assert_eq!(cipher.open(&rotated, &aad).unwrap(), b"private");
    }

    #[test]
    fn durable_scope_tombstone_blocks_reads_and_recreation() {
        let (authority, aad) = fixture();
        let cipher = Aes256GcmSivMemoryCipher::new(authority);
        let payload = cipher.seal(b"private", &aad).unwrap();
        cipher
            .destroy_record_key(
                &payload.key_id,
                &aad.memory_id,
                &aad.tenant_ref,
                &aad.subject_ref,
            )
            .unwrap();
        assert_eq!(
            cipher.open(&payload, &aad),
            Err(BoundaryError::IntegrityFailure)
        );
        assert_eq!(
            cipher.seal(b"again", &aad),
            Err(BoundaryError::IntegrityFailure)
        );
    }

    #[test]
    fn record_revocation_is_linearizable_against_concurrent_unwraps() {
        use std::sync::{Arc, Barrier};

        let (authority, aad) = fixture();
        let aad_bytes = crate::memory_crypto::canonical_associated_data(&aad).unwrap();
        let (key_id, wrapped, _) = authority.create_wrapped_data_key(&aad_bytes).unwrap();
        let authority = Arc::new(authority);
        let barrier = Arc::new(Barrier::new(5));
        let mut readers = Vec::new();

        for _ in 0..4 {
            let authority = Arc::clone(&authority);
            let barrier = Arc::clone(&barrier);
            let key_id = key_id.clone();
            let wrapped = wrapped.clone();
            let aad_bytes = aad_bytes.clone();
            readers.push(std::thread::spawn(move || {
                barrier.wait();
                authority.unwrap_data_key(&key_id, &wrapped, &aad_bytes)
            }));
        }

        barrier.wait();
        authority
            .destroy_record_key(&key_id, &aad.memory_id, &aad.tenant_ref, &aad.subject_ref)
            .unwrap();

        for reader in readers {
            let result = reader.join().unwrap();
            assert!(result.is_ok() || result == Err(BoundaryError::IntegrityFailure));
        }
        assert_eq!(
            authority.unwrap_data_key(&key_id, &wrapped, &aad_bytes),
            Err(BoundaryError::IntegrityFailure)
        );
    }

    #[test]
    fn record_revocation_survives_key_authority_restart() {
        use std::sync::atomic::{AtomicU64, Ordering};
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let path = std::env::temp_dir().join(format!(
            "iroka-g05-key-revocation-{}-{}.sqlite",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let (_, aad) = fixture();
        let key_id = "kek-v1";
        let mut keys = BTreeMap::new();
        keys.insert("kek-v1".to_owned(), [0x31; KEY_BYTES]);
        keys.insert("kek-v2".to_owned(), [0x72; KEY_BYTES]);
        let authority =
            SystemdCredentialKeyAuthority::for_test_with_db(keys.clone(), key_id, &path);
        let aad_bytes = crate::memory_crypto::canonical_associated_data(&aad).unwrap();
        let (stored_key_id, wrapped, _) = authority.create_wrapped_data_key(&aad_bytes).unwrap();
        assert_eq!(stored_key_id, key_id);
        authority
            .destroy_record_key(key_id, &aad.memory_id, &aad.tenant_ref, &aad.subject_ref)
            .unwrap();
        drop(authority);

        let reopened = SystemdCredentialKeyAuthority::for_test_with_db(keys, key_id, &path);
        assert_eq!(
            reopened.unwrap_data_key(key_id, &wrapped, &aad_bytes),
            Err(BoundaryError::IntegrityFailure)
        );
        drop(reopened);
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn unknown_kek_and_malformed_wrapped_dek_fail_closed() {
        let (authority, aad) = fixture();
        let cipher = Aes256GcmSivMemoryCipher::new(authority);
        let mut payload = cipher.seal(b"private", &aad).unwrap();
        payload.key_id = "unknown".into();
        assert_eq!(
            cipher.open(&payload, &aad),
            Err(BoundaryError::IntegrityFailure)
        );
        payload.key_id = "kek-v1".into();
        payload.wrapped_data_key.pop();
        assert_eq!(
            cipher.open(&payload, &aad),
            Err(BoundaryError::IntegrityFailure)
        );
    }
}
