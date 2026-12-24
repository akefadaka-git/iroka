//! Ratified G11 Profile B: canonical Ed25519 attestations and single-use nonces.
//!
//! Trust snapshots are immutable values supplied by the governed key authority.
//! A fresh snapshot must be constructed after enrollment, rotation or revocation.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rusqlite::{params, Connection, TransactionBehavior};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, path::Path, sync::Mutex, time::Duration};

const DOMAIN: &[u8] = b"IROKA-G11-ATTESTATION-v1\0";
const NONCE_TTL_SECONDS: u64 = 300;
const PURPOSE: &str = "g11.attestation";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum G11AttestationError {
    InvalidInput,
    EntropyUnavailable,
    StoreUnavailable,
    NonceRejected,
    UnknownKey,
    KeyNotTrusted,
    StaleTrustSnapshot,
    InvalidSignature,
    ClockUnavailable,
}

pub trait G11AttestationClock {
    fn now_unix_seconds(&self) -> Result<u64, G11AttestationError>;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct G11NonceScope {
    pub attester_id: String,
    pub key_ref: String,
    pub validation_ref: String,
    pub subject_digest: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct G11NonceChallenge {
    pub nonce_id: String,
    pub nonce_value: String,
    pub issued_at: u64,
    pub expires_at: u64,
}

pub trait G11NonceStore {
    fn issue(
        &self,
        scope: &G11NonceScope,
        now: u64,
    ) -> Result<G11NonceChallenge, G11AttestationError>;
    fn consume_once(
        &self,
        challenge: &G11NonceChallenge,
        scope: &G11NonceScope,
        now: u64,
    ) -> Result<(), G11AttestationError>;
}

pub struct SqliteG11NonceStore {
    connection: Mutex<Connection>,
}

impl SqliteG11NonceStore {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, G11AttestationError> {
        let path = path.as_ref();
        #[cfg(unix)]
        {
            use std::{
                fs::{symlink_metadata, OpenOptions},
                os::unix::fs::{OpenOptionsExt, PermissionsExt},
            };
            match symlink_metadata(path) {
                Ok(metadata)
                    if metadata.file_type().is_symlink()
                        || metadata.permissions().mode() & 0o077 != 0 =>
                {
                    return Err(G11AttestationError::StoreUnavailable);
                }
                Ok(_) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .mode(0o600)
                        .open(path)
                        .map_err(|_| G11AttestationError::StoreUnavailable)?;
                }
                Err(_) => return Err(G11AttestationError::StoreUnavailable),
            }
        }
        let connection =
            Connection::open(path).map_err(|_| G11AttestationError::StoreUnavailable)?;
        Self::from_connection(connection)
    }

    pub fn open_in_memory() -> Result<Self, G11AttestationError> {
        let connection =
            Connection::open_in_memory().map_err(|_| G11AttestationError::StoreUnavailable)?;
        Self::from_connection(connection)
    }

    fn from_connection(connection: Connection) -> Result<Self, G11AttestationError> {
        connection
            .busy_timeout(Duration::from_secs(5))
            .map_err(|_| G11AttestationError::StoreUnavailable)?;
        connection
            .execute_batch(
                "PRAGMA foreign_keys=ON;\n                 PRAGMA journal_mode=WAL;\n                 PRAGMA synchronous=FULL;
             CREATE TABLE IF NOT EXISTS g11_nonces(
               nonce_id TEXT PRIMARY KEY,
               nonce_hash BLOB NOT NULL,
               attester_id TEXT NOT NULL,
               key_ref TEXT NOT NULL,
               validation_ref TEXT NOT NULL,
               subject_digest TEXT NOT NULL,
               purpose TEXT NOT NULL,
               issued_at INTEGER NOT NULL,
               expires_at INTEGER NOT NULL,
               consumed_at INTEGER
             );
             CREATE INDEX IF NOT EXISTS g11_nonces_expiry ON g11_nonces(expires_at);",
            )
            .map_err(|_| G11AttestationError::StoreUnavailable)?;
        Ok(Self {
            connection: Mutex::new(connection),
        })
    }
}

impl G11NonceStore for SqliteG11NonceStore {
    fn issue(
        &self,
        scope: &G11NonceScope,
        now: u64,
    ) -> Result<G11NonceChallenge, G11AttestationError> {
        if scope.attester_id.trim().is_empty()
            || scope.key_ref.trim().is_empty()
            || scope.validation_ref.trim().is_empty()
            || scope.subject_digest.trim().is_empty()
        {
            return Err(G11AttestationError::InvalidInput);
        }
        let expires_at = now
            .checked_add(NONCE_TTL_SECONDS)
            .ok_or(G11AttestationError::InvalidInput)?;
        let mut id_random = [0u8; 32];
        let mut nonce_random = [0u8; 32];
        getrandom::getrandom(&mut id_random)
            .map_err(|_| G11AttestationError::EntropyUnavailable)?;
        getrandom::getrandom(&mut nonce_random)
            .map_err(|_| G11AttestationError::EntropyUnavailable)?;
        let nonce_id = format!("nonce:{}", URL_SAFE_NO_PAD.encode(id_random));
        let nonce_value = URL_SAFE_NO_PAD.encode(nonce_random);
        let nonce_hash = Sha256::digest(nonce_value.as_bytes()).to_vec();
        let issued_i64 = i64::try_from(now).map_err(|_| G11AttestationError::InvalidInput)?;
        let expires_i64 =
            i64::try_from(expires_at).map_err(|_| G11AttestationError::InvalidInput)?;
        let connection = self
            .connection
            .lock()
            .map_err(|_| G11AttestationError::StoreUnavailable)?;
        connection.execute(
            "INSERT INTO g11_nonces(nonce_id,nonce_hash,attester_id,key_ref,validation_ref,subject_digest,purpose,issued_at,expires_at,consumed_at)
             VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,NULL)",
            params![nonce_id, nonce_hash, scope.attester_id, scope.key_ref, scope.validation_ref, scope.subject_digest, PURPOSE, issued_i64, expires_i64],
        ).map_err(|_| G11AttestationError::StoreUnavailable)?;
        Ok(G11NonceChallenge {
            nonce_id,
            nonce_value,
            issued_at: now,
            expires_at,
        })
    }

    fn consume_once(
        &self,
        challenge: &G11NonceChallenge,
        scope: &G11NonceScope,
        now: u64,
    ) -> Result<(), G11AttestationError> {
        let now = i64::try_from(now).map_err(|_| G11AttestationError::NonceRejected)?;
        let issued =
            i64::try_from(challenge.issued_at).map_err(|_| G11AttestationError::NonceRejected)?;
        let expires =
            i64::try_from(challenge.expires_at).map_err(|_| G11AttestationError::NonceRejected)?;
        let nonce_hash = Sha256::digest(challenge.nonce_value.as_bytes()).to_vec();
        let mut connection = self
            .connection
            .lock()
            .map_err(|_| G11AttestationError::StoreUnavailable)?;
        let transaction = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| G11AttestationError::StoreUnavailable)?;
        let changed = transaction
            .execute(
                "UPDATE g11_nonces SET consumed_at=?1
             WHERE nonce_id=?2 AND nonce_hash=?3 AND attester_id=?4 AND key_ref=?5
               AND validation_ref=?6 AND subject_digest=?7 AND purpose=?8
               AND issued_at=?9 AND expires_at=?10 AND consumed_at IS NULL
               AND issued_at<=?1 AND expires_at>=?1",
                params![
                    now,
                    challenge.nonce_id,
                    nonce_hash,
                    scope.attester_id,
                    scope.key_ref,
                    scope.validation_ref,
                    scope.subject_digest,
                    PURPOSE,
                    issued,
                    expires
                ],
            )
            .map_err(|_| G11AttestationError::StoreUnavailable)?;
        transaction
            .commit()
            .map_err(|_| G11AttestationError::StoreUnavailable)?;
        if changed == 1 {
            Ok(())
        } else {
            Err(G11AttestationError::NonceRejected)
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct G11TrustedAttesterKey {
    pub attester_id: String,
    pub key_ref: String,
    pub key_version: String,
    pub public_key: [u8; 32],
    pub not_before: u64,
    pub not_after: u64,
    pub revoked: bool,
}

#[derive(Debug, Clone)]
pub struct G11AttesterTrustSnapshot {
    pub snapshot_version: String,
    pub issued_at: u64,
    pub maximum_age_seconds: u64,
    keys: BTreeMap<(String, String, String), G11TrustedAttesterKey>,
}

impl G11AttesterTrustSnapshot {
    pub fn new(
        snapshot_version: impl Into<String>,
        issued_at: u64,
        maximum_age_seconds: u64,
        keys: Vec<G11TrustedAttesterKey>,
    ) -> Result<Self, G11AttestationError> {
        let snapshot_version = snapshot_version.into();
        if snapshot_version.trim().is_empty() || maximum_age_seconds == 0 {
            return Err(G11AttestationError::InvalidInput);
        }
        let mut indexed = BTreeMap::new();
        for key in keys {
            if key.attester_id.trim().is_empty()
                || key.key_ref.trim().is_empty()
                || key.key_version.trim().is_empty()
                || key.not_after <= key.not_before
                || indexed
                    .insert(
                        (
                            key.attester_id.clone(),
                            key.key_ref.clone(),
                            key.key_version.clone(),
                        ),
                        key,
                    )
                    .is_some()
            {
                return Err(G11AttestationError::InvalidInput);
            }
        }
        Ok(Self {
            snapshot_version,
            issued_at,
            maximum_age_seconds,
            keys: indexed,
        })
    }

    fn resolve(
        &self,
        attester_id: &str,
        key_ref: &str,
        key_version: &str,
        now: u64,
    ) -> Result<&G11TrustedAttesterKey, G11AttestationError> {
        if self.issued_at > now || now - self.issued_at > self.maximum_age_seconds {
            return Err(G11AttestationError::StaleTrustSnapshot);
        }
        let key = self
            .keys
            .get(&(attester_id.into(), key_ref.into(), key_version.into()))
            .ok_or(G11AttestationError::UnknownKey)?;
        if key.revoked || now < key.not_before || now > key.not_after {
            return Err(G11AttestationError::KeyNotTrusted);
        }
        Ok(key)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct G11AttestationEnvelope {
    pub profile_id: String,
    pub profile_version: String,
    pub attestation_id: String,
    pub attester_id: String,
    pub key_ref: String,
    pub key_version: String,
    pub validation_ref: String,
    pub subject_digest: String,
    pub nonce_id: String,
    pub nonce_value: String,
    pub issued_at: u64,
    pub expires_at: u64,
    pub algorithm: String,
    pub provenance_ref: String,
    pub version_bound_evidence_ref: String,
    pub signature: String,
}

#[derive(Debug, Clone, Serialize)]
struct UnsignedAttestationEnvelope<'a> {
    profile_id: &'a str,
    profile_version: &'a str,
    attestation_id: &'a str,
    attester_id: &'a str,
    key_ref: &'a str,
    key_version: &'a str,
    validation_ref: &'a str,
    subject_digest: &'a str,
    nonce_id: &'a str,
    nonce_value: &'a str,
    issued_at: u64,
    expires_at: u64,
    algorithm: &'a str,
    provenance_ref: &'a str,
    version_bound_evidence_ref: &'a str,
}

impl G11AttestationEnvelope {
    fn unsigned(&self) -> UnsignedAttestationEnvelope<'_> {
        UnsignedAttestationEnvelope {
            profile_id: &self.profile_id,
            profile_version: &self.profile_version,
            attestation_id: &self.attestation_id,
            attester_id: &self.attester_id,
            key_ref: &self.key_ref,
            key_version: &self.key_version,
            validation_ref: &self.validation_ref,
            subject_digest: &self.subject_digest,
            nonce_id: &self.nonce_id,
            nonce_value: &self.nonce_value,
            issued_at: self.issued_at,
            expires_at: self.expires_at,
            algorithm: &self.algorithm,
            provenance_ref: &self.provenance_ref,
            version_bound_evidence_ref: &self.version_bound_evidence_ref,
        }
    }

    pub fn signing_bytes(&self) -> Result<Vec<u8>, G11AttestationError> {
        let canonical =
            serde_jcs::to_vec(&self.unsigned()).map_err(|_| G11AttestationError::InvalidInput)?;
        let mut message = Vec::with_capacity(DOMAIN.len() + canonical.len());
        message.extend_from_slice(DOMAIN);
        message.extend_from_slice(&canonical);
        Ok(message)
    }

    pub fn sign(&mut self, key: &SigningKey) -> Result<(), G11AttestationError> {
        self.signature = URL_SAFE_NO_PAD.encode(key.sign(&self.signing_bytes()?).to_bytes());
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct G11ExpectedAttestation {
    pub attester_id: String,
    pub key_ref: String,
    pub key_version: String,
    pub validation_ref: String,
    pub subject_digest: String,
    pub provenance_ref: String,
    pub version_bound_evidence_ref: String,
}

pub fn issue_g11_nonce<S: G11NonceStore, C: G11AttestationClock>(
    store: &S,
    clock: &C,
    scope: &G11NonceScope,
) -> Result<G11NonceChallenge, G11AttestationError> {
    let now = clock.now_unix_seconds()?;
    store.issue(scope, now)
}

pub fn verify_g11_attestation<S: G11NonceStore, C: G11AttestationClock>(
    envelope: &G11AttestationEnvelope,
    expected: &G11ExpectedAttestation,
    trust: &G11AttesterTrustSnapshot,
    nonce_store: &S,
    clock: &C,
) -> Result<(), G11AttestationError> {
    if envelope.profile_id != "IROKA-G11-ATTESTATION-ED25519"
        || envelope.profile_version != "0.1.0"
        || envelope.algorithm != "Ed25519"
        || envelope.attestation_id.trim().is_empty()
        || envelope.attester_id != expected.attester_id
        || envelope.key_ref != expected.key_ref
        || envelope.key_version != expected.key_version
        || envelope.validation_ref != expected.validation_ref
        || envelope.subject_digest != expected.subject_digest
        || envelope.provenance_ref != expected.provenance_ref
        || envelope.version_bound_evidence_ref != expected.version_bound_evidence_ref
        || envelope.nonce_id.trim().is_empty()
        || envelope.nonce_value.trim().is_empty()
        || envelope.signature.trim().is_empty()
        || envelope.expires_at <= envelope.issued_at
        || envelope.expires_at - envelope.issued_at > NONCE_TTL_SECONDS
    {
        return Err(G11AttestationError::InvalidInput);
    }
    let now = clock.now_unix_seconds()?;
    if envelope.issued_at > now || envelope.expires_at < now {
        return Err(G11AttestationError::NonceRejected);
    }
    let key = trust.resolve(
        &envelope.attester_id,
        &envelope.key_ref,
        &envelope.key_version,
        now,
    )?;
    let verifying_key = VerifyingKey::from_bytes(&key.public_key)
        .map_err(|_| G11AttestationError::KeyNotTrusted)?;
    let signature_bytes = URL_SAFE_NO_PAD
        .decode(&envelope.signature)
        .map_err(|_| G11AttestationError::InvalidSignature)?;
    let signature = Signature::from_slice(&signature_bytes)
        .map_err(|_| G11AttestationError::InvalidSignature)?;
    verifying_key
        .verify(&envelope.signing_bytes()?, &signature)
        .map_err(|_| G11AttestationError::InvalidSignature)?;

    let scope = G11NonceScope {
        attester_id: envelope.attester_id.clone(),
        key_ref: envelope.key_ref.clone(),
        validation_ref: envelope.validation_ref.clone(),
        subject_digest: envelope.subject_digest.clone(),
    };
    let challenge = G11NonceChallenge {
        nonce_id: envelope.nonce_id.clone(),
        nonce_value: envelope.nonce_value.clone(),
        issued_at: envelope.issued_at,
        expires_at: envelope.expires_at,
    };
    nonce_store.consume_once(&challenge, &scope, now)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Clock(u64);
    impl G11AttestationClock for Clock {
        fn now_unix_seconds(&self) -> Result<u64, G11AttestationError> {
            Ok(self.0)
        }
    }

    fn scope() -> G11NonceScope {
        G11NonceScope {
            attester_id: "attester:1".into(),
            key_ref: "key:1".into(),
            validation_ref: "validation:1".into(),
            subject_digest: format!("sha256:{}", "a".repeat(64)),
        }
    }

    fn envelope(challenge: &G11NonceChallenge, key: &SigningKey) -> G11AttestationEnvelope {
        let mut envelope = G11AttestationEnvelope {
            profile_id: "IROKA-G11-ATTESTATION-ED25519".into(),
            profile_version: "0.1.0".into(),
            attestation_id: "attestation:1".into(),
            attester_id: "attester:1".into(),
            key_ref: "key:1".into(),
            key_version: "v1".into(),
            validation_ref: "validation:1".into(),
            subject_digest: format!("sha256:{}", "a".repeat(64)),
            nonce_id: challenge.nonce_id.clone(),
            nonce_value: challenge.nonce_value.clone(),
            issued_at: challenge.issued_at,
            expires_at: challenge.expires_at,
            algorithm: "Ed25519".into(),
            provenance_ref: "provenance:1".into(),
            version_bound_evidence_ref: "evidence:1".into(),
            signature: String::new(),
        };
        envelope.sign(key).unwrap();
        envelope
    }

    fn trust(key: &SigningKey, revoked: bool) -> G11AttesterTrustSnapshot {
        G11AttesterTrustSnapshot::new(
            "trust-snapshot:1",
            1_800_000_000,
            100,
            vec![G11TrustedAttesterKey {
                attester_id: "attester:1".into(),
                key_ref: "key:1".into(),
                key_version: "v1".into(),
                public_key: key.verifying_key().to_bytes(),
                not_before: 1_799_999_000,
                not_after: 1_800_001_000,
                revoked,
            }],
        )
        .unwrap()
    }

    fn expected() -> G11ExpectedAttestation {
        G11ExpectedAttestation {
            attester_id: "attester:1".into(),
            key_ref: "key:1".into(),
            key_version: "v1".into(),
            validation_ref: "validation:1".into(),
            subject_digest: format!("sha256:{}", "a".repeat(64)),
            provenance_ref: "provenance:1".into(),
            version_bound_evidence_ref: "evidence:1".into(),
        }
    }

    fn decode_hex(value: &str) -> Vec<u8> {
        value
            .as_bytes()
            .chunks_exact(2)
            .map(|pair| {
                let digit = |byte: u8| match byte {
                    b'0'..=b'9' => byte - b'0',
                    b'a'..=b'f' => byte - b'a' + 10,
                    _ => panic!("invalid test vector"),
                };
                (digit(pair[0]) << 4) | digit(pair[1])
            })
            .collect()
    }

    #[test]
    fn matches_rfc8032_ed25519_known_answer_vector() {
        let seed = decode_hex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
        let seed: [u8; 32] = seed.try_into().unwrap();
        let key = SigningKey::from_bytes(&seed);
        let signature = key.sign(b"");
        assert_eq!(
            key.verifying_key().to_bytes().as_slice(),
            decode_hex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
        );
        assert_eq!(
            signature.to_bytes().as_slice(),
            decode_hex(
                "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155\
                 5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
                    .replace(' ', "")
                    .as_str()
            )
        );
    }

    #[test]
    fn rejects_unknown_attestation_envelope_fields() {
        let key = SigningKey::from_bytes(&[41u8; 32]);
        let store = SqliteG11NonceStore::open_in_memory().unwrap();
        let challenge = issue_g11_nonce(&store, &Clock(1_800_000_000), &scope()).unwrap();
        let signed = envelope(&challenge, &key);
        let mut value = serde_json::to_value(signed).unwrap();
        value
            .as_object_mut()
            .unwrap()
            .insert("unrecognized".into(), serde_json::Value::Bool(true));
        assert!(serde_json::from_value::<G11AttestationEnvelope>(value).is_err());
    }

    #[test]
    fn issues_scoped_256_bit_nonce_with_approved_lifetime() {
        let store = SqliteG11NonceStore::open_in_memory().unwrap();
        let challenge = issue_g11_nonce(&store, &Clock(1_800_000_000), &scope()).unwrap();
        assert_eq!(challenge.expires_at - challenge.issued_at, 300);
        assert_eq!(
            URL_SAFE_NO_PAD.decode(challenge.nonce_value).unwrap().len(),
            32
        );
    }

    #[test]
    fn verifies_ed25519_envelope_and_consumes_nonce_once() {
        let key = SigningKey::from_bytes(&[42u8; 32]);
        let store = SqliteG11NonceStore::open_in_memory().unwrap();
        let challenge = issue_g11_nonce(&store, &Clock(1_800_000_000), &scope()).unwrap();
        let envelope = envelope(&challenge, &key);
        assert_eq!(
            verify_g11_attestation(
                &envelope,
                &expected(),
                &trust(&key, false),
                &store,
                &Clock(1_800_000_001)
            ),
            Ok(())
        );
        assert_eq!(
            verify_g11_attestation(
                &envelope,
                &expected(),
                &trust(&key, false),
                &store,
                &Clock(1_800_000_001)
            ),
            Err(G11AttestationError::NonceRejected)
        );
    }

    #[test]
    fn concurrent_nonce_replay_has_exactly_one_winner() {
        use std::sync::Arc;
        use std::thread;

        let store = Arc::new(SqliteG11NonceStore::open_in_memory().unwrap());
        let challenge = issue_g11_nonce(&*store, &Clock(1_800_000_000), &scope()).unwrap();
        let scope = scope();
        let workers = (0..2).map(|_| {
            let store = Arc::clone(&store);
            let challenge = challenge.clone();
            let scope = scope.clone();
            thread::spawn(move || store.consume_once(&challenge, &scope, 1_800_000_001))
        });
        let results: Vec<_> = workers.map(|worker| worker.join().unwrap()).collect();
        assert_eq!(results.iter().filter(|result| result.is_ok()).count(), 1);
        assert_eq!(
            results
                .iter()
                .filter(|result| **result == Err(G11AttestationError::NonceRejected))
                .count(),
            1
        );
    }

    #[test]
    fn rejects_tampering_revocation_and_stale_trust() {
        let key = SigningKey::from_bytes(&[43u8; 32]);
        let store = SqliteG11NonceStore::open_in_memory().unwrap();
        let challenge = issue_g11_nonce(&store, &Clock(1_800_000_000), &scope()).unwrap();
        let mut changed = envelope(&challenge, &key);
        changed.subject_digest = format!("sha256:{}", "b".repeat(64));
        assert_eq!(
            verify_g11_attestation(
                &changed,
                &expected(),
                &trust(&key, false),
                &store,
                &Clock(1_800_000_001)
            ),
            Err(G11AttestationError::InvalidInput)
        );

        let challenge = issue_g11_nonce(&store, &Clock(1_800_000_000), &scope()).unwrap();
        let signed = envelope(&challenge, &key);
        assert_eq!(
            verify_g11_attestation(
                &signed,
                &expected(),
                &trust(&key, true),
                &store,
                &Clock(1_800_000_001)
            ),
            Err(G11AttestationError::KeyNotTrusted)
        );
        assert_eq!(
            verify_g11_attestation(
                &signed,
                &expected(),
                &trust(&key, false),
                &store,
                &Clock(1_800_000_101)
            ),
            Err(G11AttestationError::StaleTrustSnapshot)
        );
    }

    #[test]
    fn rejects_nonce_scope_substitution_and_expiry() {
        let key = SigningKey::from_bytes(&[44u8; 32]);
        let store = SqliteG11NonceStore::open_in_memory().unwrap();
        let challenge = issue_g11_nonce(&store, &Clock(1_800_000_000), &scope()).unwrap();
        let signed = envelope(&challenge, &key);
        let mut wrong = expected();
        wrong.validation_ref = "validation:other".into();
        assert_eq!(
            verify_g11_attestation(
                &signed,
                &wrong,
                &trust(&key, false),
                &store,
                &Clock(1_800_000_001)
            ),
            Err(G11AttestationError::InvalidInput)
        );
        assert_eq!(
            verify_g11_attestation(
                &signed,
                &expected(),
                &trust(&key, false),
                &store,
                &Clock(1_800_000_301)
            ),
            Err(G11AttestationError::NonceRejected)
        );
    }
}
