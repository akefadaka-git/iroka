//! Root-verified G02 Owner-key registry and transactional signed-command processor.
//! Root public keys are pinned out-of-band. No private key material is accepted.
use crate::{
    G02PolicySnapshot, G02PolicySnapshotVerifier, G05Error, PostgresG09PolicyResolver, TrustedClock,
};
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use iroka_kernel::{Policy, RiskLevel, TrustRoot};
use native_tls::TlsConnector;
use postgres::Client;
use postgres_native_tls::MakeTlsConnector;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::sync::{Arc, Mutex};

const REGISTRY_DOMAIN: &[u8] = b"IROKA-G02-OWNER-REGISTRY-v1\0";
const COMMAND_DOMAIN: &[u8] = b"IROKA-G02-OWNER-COMMAND-v1\0";
const POLICY_DOMAIN: &[u8] = b"IROKA-G02-POLICY-SNAPSHOT-v1\0";
const MAX_REGISTRY_TTL: u64 = 31_536_000;
const MAX_COMMAND_TTL: u64 = 900;
const MAX_PAYLOAD_BYTES: usize = 1_048_576;
const REGISTRY_LOCK: i64 = 77305113;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct OwnerKeyBinding {
    pub owner_subject: String,
    pub issuer: String,
    pub key_id: String,
    pub public_key: [u8; 32],
    pub not_before: u64,
    pub not_after: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct OwnerKeyRegistryPayload {
    pub version: u64,
    pub issued_at: u64,
    pub expires_at: u64,
    pub keys: Vec<OwnerKeyBinding>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SignedOwnerKeyRegistry {
    pub root_key_id: String,
    pub payload: OwnerKeyRegistryPayload,
    pub signature: Vec<u8>,
}

impl SignedOwnerKeyRegistry {
    pub fn signing_bytes(&self) -> Result<Vec<u8>, G02AuthorityError> {
        let body = serde_jcs::to_vec(&(self.root_key_id.as_str(), &self.payload))
            .map_err(|_| G02AuthorityError::Malformed)?;
        let mut bytes = REGISTRY_DOMAIN.to_vec();
        bytes.extend(body);
        Ok(bytes)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum OwnerCommandAction {
    PublishPolicy {
        policy_id: String,
        epoch: u64,
        policy_version: String,
        issued_at: u64,
        expires_at: u64,
        canonical_payload: Vec<u8>,
        payload_sha256: String,
        policy_signature: Vec<u8>,
    },
    SetTenantMembership {
        subject_ref: String,
        tenant_ref: String,
        active: bool,
        version: u64,
    },
    SetEmergencyStop {
        active: bool,
        version: u64,
        reason_code: String,
    },
    RevokeOwnerKey {
        issuer: String,
        key_id: String,
        reason_code: String,
    },
    RevokePolicy {
        policy_id: String,
        epoch: u64,
        reason_code: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct OwnerCommandPayload {
    pub command_id: String,
    pub owner_subject: String,
    pub issuer: String,
    pub key_id: String,
    pub issued_at: u64,
    pub expires_at: u64,
    pub action: OwnerCommandAction,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SignedOwnerCommand {
    pub payload: OwnerCommandPayload,
    pub signature: Vec<u8>,
}

impl SignedOwnerCommand {
    pub fn signing_bytes(&self) -> Result<Vec<u8>, G02AuthorityError> {
        let body = serde_jcs::to_vec(&self.payload).map_err(|_| G02AuthorityError::Malformed)?;
        let mut bytes = COMMAND_DOMAIN.to_vec();
        bytes.extend(body);
        Ok(bytes)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum G02AuthorityError {
    Malformed,
    InvalidRoot,
    InvalidRootSignature,
    RegistryExpired,
    RegistryRollback,
    InvalidOwnerSignature,
    UnknownOwnerKey,
    OwnerKeyOutsideValidity,
    OwnerKeyRevoked,
    RevocationUnavailable,
    CommandExpired,
    Replay,
    VersionConflict,
    InvalidTransition,
    DatabaseUnavailable,
}

pub struct PostgresG02Authority {
    client: Client,
    roots: Vec<TrustRoot>,
    clock: Arc<dyn TrustedClock>,
}

impl PostgresG02Authority {
    /// Production connections require TLS chain and hostname validation.
    pub fn connect(
        connection_string: &str,
        roots: Vec<TrustRoot>,
        clock: Arc<dyn TrustedClock>,
    ) -> Result<Self, G02AuthorityError> {
        if !connection_string.contains("sslmode=verify-full") || roots.is_empty() {
            return Err(G02AuthorityError::InvalidRoot);
        }
        for root in &roots {
            if root.key_id.trim().is_empty()
                || root.provenance_ref.trim().is_empty()
                || root.not_before >= root.not_after
                || VerifyingKey::from_bytes(&root.public_key).is_err()
            {
                return Err(G02AuthorityError::InvalidRoot);
            }
        }
        let tls = TlsConnector::builder()
            .build()
            .map_err(|_| G02AuthorityError::DatabaseUnavailable)?;
        let mut client = Client::connect(connection_string, MakeTlsConnector::new(tls))
            .map_err(|_| G02AuthorityError::DatabaseUnavailable)?;
        client
            .batch_execute("SET ROLE iroka_g02_authority_writer")
            .map_err(|_| G02AuthorityError::DatabaseUnavailable)?;
        Ok(Self {
            client,
            roots,
            clock,
        })
    }

    /// Installs only a root-signed, bounded, sorted registry. The DB high-water
    /// mark and key rows commit together, preventing registry rollback.
    pub fn install_registry(
        &mut self,
        registry: &SignedOwnerKeyRegistry,
    ) -> Result<(), G02AuthorityError> {
        let now = self
            .clock
            .now_unix_seconds()
            .map_err(|_| G02AuthorityError::DatabaseUnavailable)?;
        let root = self
            .roots
            .iter()
            .find(|r| r.key_id == registry.root_key_id)
            .ok_or(G02AuthorityError::InvalidRoot)?;
        if now < root.not_before || now >= root.not_after {
            return Err(G02AuthorityError::InvalidRoot);
        }
        let p = &registry.payload;
        if p.version == 0
            || p.issued_at > now.saturating_add(30)
            || p.expires_at <= now
            || p.expires_at <= p.issued_at
            || p.expires_at - p.issued_at > MAX_REGISTRY_TTL
            || p.keys.is_empty()
            || p.keys.len() > 256
            || p.keys
                .windows(2)
                .any(|w| (&w[0].issuer, &w[0].key_id) >= (&w[1].issuer, &w[1].key_id))
        {
            return Err(G02AuthorityError::Malformed);
        }
        for k in &p.keys {
            if k.owner_subject.trim().is_empty()
                || k.issuer.trim().is_empty()
                || k.key_id.trim().is_empty()
                || k.not_before >= k.not_after
                || k.not_after > p.expires_at
                || VerifyingKey::from_bytes(&k.public_key).is_err()
            {
                return Err(G02AuthorityError::Malformed);
            }
        }
        let bytes = registry.signing_bytes()?;
        let sig = Signature::from_slice(&registry.signature)
            .map_err(|_| G02AuthorityError::InvalidRootSignature)?;
        VerifyingKey::from_bytes(&root.public_key)
            .map_err(|_| G02AuthorityError::InvalidRoot)?
            .verify(&bytes, &sig)
            .map_err(|_| G02AuthorityError::InvalidRootSignature)?;
        let digest = hex(&Sha256::digest(&bytes));
        let canonical_payload =
            serde_jcs::to_vec(&registry.payload).map_err(|_| G02AuthorityError::Malformed)?;
        let mut tx = self
            .client
            .transaction()
            .map_err(|_| G02AuthorityError::DatabaseUnavailable)?;
        tx.query_one("SELECT pg_advisory_xact_lock($1)", &[&REGISTRY_LOCK])
            .map_err(|_| G02AuthorityError::DatabaseUnavailable)?;
        let current: Option<i64> = tx
            .query_one(
                "SELECT max(version) FROM g02_owner_key_registry_versions",
                &[],
            )
            .map_err(|_| G02AuthorityError::DatabaseUnavailable)?
            .get(0);
        if current.is_some_and(|v| p.version <= v as u64) {
            return Err(G02AuthorityError::RegistryRollback);
        }
        tx.execute(
            "INSERT INTO g02_owner_key_registry_versions(version,root_key_id,issued_at,expires_at,payload_sha256,registry_payload,registry_signature) VALUES($1,$2,$3,$4,$5,$6,$7)",
            &[&to_i64(p.version)?, &registry.root_key_id, &to_i64(p.issued_at)?, &to_i64(p.expires_at)?, &digest, &canonical_payload, &registry.signature])
            .map_err(|_| G02AuthorityError::DatabaseUnavailable)?;
        for k in &p.keys {
            tx.execute(
                "INSERT INTO g02_owner_keys(registry_version,owner_subject,issuer,key_id,public_key,not_before,not_after) VALUES($1,$2,$3,$4,$5,$6,$7)",
                &[&to_i64(p.version)?, &k.owner_subject, &k.issuer, &k.key_id, &&k.public_key[..], &to_i64(k.not_before)?, &to_i64(k.not_after)?])
                .map_err(|_| G02AuthorityError::DatabaseUnavailable)?;
        }
        tx.commit()
            .map_err(|_| G02AuthorityError::DatabaseUnavailable)
    }

    /// Re-checks the current registry and revocation while holding the signer
    /// row lock, then writes signed evidence, projection and G11 outbox atomically.
    pub fn execute(&mut self, command: &SignedOwnerCommand) -> Result<String, G02AuthorityError> {
        let now = self
            .clock
            .now_unix_seconds()
            .map_err(|_| G02AuthorityError::DatabaseUnavailable)?;
        let p = &command.payload;
        if p.command_id.trim().is_empty()
            || p.command_id.len() > 128
            || p.owner_subject.trim().is_empty()
            || p.issuer.trim().is_empty()
            || p.key_id.trim().is_empty()
            || p.issued_at > now.saturating_add(30)
            || p.expires_at <= now
            || p.expires_at <= p.issued_at
            || p.expires_at - p.issued_at > MAX_COMMAND_TTL
        {
            return Err(G02AuthorityError::CommandExpired);
        }
        let bytes = command.signing_bytes()?;
        let digest = hex(&Sha256::digest(&bytes));
        let signature = Signature::from_slice(&command.signature)
            .map_err(|_| G02AuthorityError::InvalidOwnerSignature)?;
        let mut tx = self
            .client
            .transaction()
            .map_err(|_| G02AuthorityError::DatabaseUnavailable)?;
        tx.batch_execute("SELECT pg_advisory_xact_lock_shared(77305113)")
            .map_err(|_| G02AuthorityError::DatabaseUnavailable)?;
        let key = tx.query_opt(
            "SELECT k.public_key,k.not_before,k.not_after,v.expires_at
             FROM g02_owner_keys k JOIN g02_owner_key_registry_versions v ON v.version=k.registry_version
             WHERE k.registry_version=(SELECT max(version) FROM g02_owner_key_registry_versions)
               AND k.issuer=$1 AND k.key_id=$2 AND k.owner_subject=$3 FOR UPDATE OF k",
            &[&p.issuer,&p.key_id,&p.owner_subject])
            .map_err(|_| G02AuthorityError::DatabaseUnavailable)?.ok_or(G02AuthorityError::UnknownOwnerKey)?;
        let public_key: Vec<u8> = key.get(0);
        let not_before: i64 = key.get(1);
        let not_after: i64 = key.get(2);
        let registry_expiry: i64 = key.get(3);
        if now < not_before as u64 || now >= not_after as u64 || now >= registry_expiry as u64 {
            return Err(G02AuthorityError::OwnerKeyOutsideValidity);
        }
        let revoked: bool = tx.query_one(
            "SELECT EXISTS(SELECT 1 FROM g02_owner_key_revocations WHERE issuer=$1 AND key_id=$2)",
            &[&p.issuer,&p.key_id]).map_err(|_| G02AuthorityError::RevocationUnavailable)?.get(0);
        if revoked {
            return Err(G02AuthorityError::OwnerKeyRevoked);
        }
        if public_key.len() != 32 {
            return Err(G02AuthorityError::UnknownOwnerKey);
        }
        let mut pk = [0u8; 32];
        pk.copy_from_slice(&public_key);
        VerifyingKey::from_bytes(&pk)
            .map_err(|_| G02AuthorityError::UnknownOwnerKey)?
            .verify(&bytes, &signature)
            .map_err(|_| G02AuthorityError::InvalidOwnerSignature)?;

        let kind = match &p.action {
            OwnerCommandAction::PublishPolicy { .. } => "policy.published",
            OwnerCommandAction::SetTenantMembership { .. } => "membership.changed",
            OwnerCommandAction::SetEmergencyStop { active, .. } => {
                if *active {
                    "emergency_stop.activated"
                } else {
                    "emergency_stop.deactivated"
                }
            }
            OwnerCommandAction::RevokeOwnerKey { .. } => "owner_key.revoked",
            OwnerCommandAction::RevokePolicy { .. } => "policy.revoked",
        };
        tx.execute(
            "INSERT INTO g02_owner_commands(command_id,owner_subject,signer_issuer,signer_key_id,issued_at,expires_at,payload_canonical,payload_sha256,signature,command_kind) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)",
            &[&p.command_id,&p.owner_subject,&p.issuer,&p.key_id,&to_i64(p.issued_at)?,&to_i64(p.expires_at)?,&bytes,&digest,&command.signature,&kind])
            .map_err(|e| if e.as_db_error().is_some_and(|db| db.code().code()=="23505") { G02AuthorityError::Replay } else { G02AuthorityError::DatabaseUnavailable })?;

        match &p.action {
            OwnerCommandAction::PublishPolicy {
                policy_id,
                epoch,
                policy_version,
                issued_at,
                expires_at,
                canonical_payload,
                payload_sha256,
                policy_signature,
            } => {
                if policy_id.trim().is_empty()
                    || policy_version.trim().is_empty()
                    || *epoch == 0
                    || canonical_payload.is_empty()
                    || canonical_payload.len() > MAX_PAYLOAD_BYTES
                    || *expires_at <= *issued_at
                    || *expires_at <= now
                    || *issued_at > now.saturating_add(30)
                    || hex(&Sha256::digest(canonical_payload))
                        != payload_sha256.to_ascii_lowercase()
                {
                    return Err(G02AuthorityError::Malformed);
                }
                let mut signed = POLICY_DOMAIN.to_vec();
                signed.extend(canonical_payload);
                VerifyingKey::from_bytes(&pk)
                    .map_err(|_| G02AuthorityError::UnknownOwnerKey)?
                    .verify(
                        &signed,
                        &Signature::from_slice(policy_signature)
                            .map_err(|_| G02AuthorityError::InvalidOwnerSignature)?,
                    )
                    .map_err(|_| G02AuthorityError::InvalidOwnerSignature)?;
                tx.execute("INSERT INTO g02_policy_snapshots(policy_id,epoch,policy_version,owner_subject,signer_issuer,signer_key_id,issued_at,expires_at,canonical_payload,payload_sha256,signature) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)",
                    &[policy_id,&to_i64(*epoch)?,policy_version,&p.owner_subject,&p.issuer,&p.key_id,&to_i64(*issued_at)?,&to_i64(*expires_at)?,canonical_payload,payload_sha256,policy_signature])
                    .map_err(|_| G02AuthorityError::VersionConflict)?;
                let changed=tx.execute("INSERT INTO g02_policy_heads(policy_id,current_epoch,current_payload_sha256) VALUES($1,$2,$3) ON CONFLICT(policy_id) DO UPDATE SET current_epoch=EXCLUDED.current_epoch,current_payload_sha256=EXCLUDED.current_payload_sha256,updated_at=clock_timestamp() WHERE g02_policy_heads.current_epoch < EXCLUDED.current_epoch",
                    &[policy_id,&to_i64(*epoch)?,payload_sha256]).map_err(|_| G02AuthorityError::DatabaseUnavailable)?;
                if changed != 1 {
                    return Err(G02AuthorityError::VersionConflict);
                }
            }
            OwnerCommandAction::RevokePolicy {
                policy_id,
                epoch,
                reason_code,
            } => {
                if policy_id.trim().is_empty()
                    || epoch == &0
                    || reason_code.trim().is_empty()
                    || reason_code.len() > 128
                {
                    return Err(G02AuthorityError::Malformed);
                }
                let exists: bool = tx
                    .query_one(
                        "SELECT EXISTS(SELECT 1 FROM g02_policy_snapshots WHERE policy_id=$1 AND epoch=$2)",
                        &[policy_id, &to_i64(*epoch)?],
                    )
                    .map_err(|_| G02AuthorityError::DatabaseUnavailable)?
                    .get(0);
                if !exists {
                    return Err(G02AuthorityError::InvalidTransition);
                }
                let changed = tx
                    .execute(
                        "INSERT INTO g02_policy_revocations(policy_id,epoch,reason_code,revoked_by_command_id,revoked_at) VALUES($1,$2,$3,$4,$5)",
                        &[policy_id, &to_i64(*epoch)?, reason_code, &p.command_id, &to_i64(now)?],
                    )
                    .map_err(|_| G02AuthorityError::InvalidTransition)?;
                if changed != 1 {
                    return Err(G02AuthorityError::VersionConflict);
                }
            }
            OwnerCommandAction::SetTenantMembership {
                subject_ref,
                tenant_ref,
                active,
                version,
            } => {
                if subject_ref.trim().is_empty() || tenant_ref.trim().is_empty() || *version == 0 {
                    return Err(G02AuthorityError::Malformed);
                }
                let changed=tx.execute("INSERT INTO g02_tenant_memberships(subject_ref,tenant_ref,active,version,updated_at,command_id) VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT(subject_ref,tenant_ref) DO UPDATE SET active=EXCLUDED.active,version=EXCLUDED.version,updated_at=EXCLUDED.updated_at,command_id=EXCLUDED.command_id WHERE g02_tenant_memberships.version < EXCLUDED.version",
                    &[subject_ref,tenant_ref,active,&to_i64(*version)?,&to_i64(now)?,&p.command_id]).map_err(|_| G02AuthorityError::DatabaseUnavailable)?;
                if changed != 1 {
                    return Err(G02AuthorityError::VersionConflict);
                }
            }
            OwnerCommandAction::SetEmergencyStop {
                active,
                version,
                reason_code,
            } => {
                if *version == 0 || reason_code.trim().is_empty() {
                    return Err(G02AuthorityError::Malformed);
                }
                let current=tx.query_opt("SELECT active,version FROM g02_emergency_stop WHERE singleton=TRUE FOR UPDATE", &[])
                    .map_err(|_| G02AuthorityError::DatabaseUnavailable)?;
                match current {
                    None if *version != 1 => return Err(G02AuthorityError::VersionConflict),
                    None => {}
                    Some(row) => {
                        let old_active: bool = row.get(0);
                        let old_version: i64 = row.get(1);
                        if *active == old_active
                            || *version != (old_version as u64).saturating_add(1)
                        {
                            return Err(G02AuthorityError::InvalidTransition);
                        }
                    }
                }
                let changed=tx.execute("INSERT INTO g02_emergency_stop(singleton,active,version,reason_code,changed_by_command_id,changed_at) VALUES(TRUE,$1,$2,$3,$4,$5)",
                    &[active,&to_i64(*version)?,reason_code,&p.command_id,&to_i64(now)?]).map_err(|_| G02AuthorityError::DatabaseUnavailable)?;
                if changed != 1 {
                    return Err(G02AuthorityError::VersionConflict);
                }
            }
            OwnerCommandAction::RevokeOwnerKey {
                issuer,
                key_id,
                reason_code,
            } => {
                let target = tx.query_opt("SELECT key_id FROM g02_owner_keys WHERE registry_version=(SELECT max(version) FROM g02_owner_key_registry_versions) AND issuer=$1 AND key_id=$2 FOR UPDATE", &[issuer,key_id]).map_err(|_| G02AuthorityError::DatabaseUnavailable)?;
                if target.is_none() {
                    return Err(G02AuthorityError::UnknownOwnerKey);
                }
                if issuer.trim().is_empty()
                    || key_id.trim().is_empty()
                    || reason_code.trim().is_empty()
                    || (issuer == &p.issuer && key_id == &p.key_id)
                {
                    return Err(G02AuthorityError::InvalidTransition);
                }
                tx.execute("INSERT INTO g02_owner_key_revocations(issuer,key_id,revoked_at,reason_code,revoked_by_command_id) VALUES($1,$2,$3,$4,$5)",
                    &[issuer,key_id,&to_i64(now)?,reason_code,&p.command_id]).map_err(|_| G02AuthorityError::InvalidTransition)?;
            }
        }
        let outbox = json!({"command_id":p.command_id,"command_kind":kind,"payload_sha256":digest});
        tx.execute("INSERT INTO g02_authority_outbox(event_id,command_id,event_kind,payload_sha256,payload_json,occurred_at) VALUES($1,$2,$3,$4,$5,$6)",
            &[&format!("g02:{}",p.command_id),&p.command_id,&kind,&digest,&outbox,&to_i64(now)?])
            .map_err(|_| G02AuthorityError::DatabaseUnavailable)?;
        tx.commit()
            .map_err(|_| G02AuthorityError::DatabaseUnavailable)?;
        Ok(digest)
    }
}

#[derive(Debug, Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum CanonicalRiskLevel {
    Low,
    Moderate,
    High,
    Critical,
}

impl From<CanonicalRiskLevel> for RiskLevel {
    fn from(value: CanonicalRiskLevel) -> Self {
        match value {
            CanonicalRiskLevel::Low => Self::Low,
            CanonicalRiskLevel::Moderate => Self::Moderate,
            CanonicalRiskLevel::High => Self::High,
            CanonicalRiskLevel::Critical => Self::Critical,
        }
    }
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct CanonicalPolicyPayload {
    version: String,
    allowed_capabilities: Vec<String>,
    approval_required: Vec<String>,
    maximum_risk: CanonicalRiskLevel,
}

/// Canonical G02 policy verifier. It reads the current root-verified Owner-key
/// registry and revocation projection; G09 holds G02 table locks while invoking
/// this verifier so the key and policy remain stable through the protected effect.
pub struct PostgresG02PolicySnapshotVerifier {
    client: Mutex<Client>,
    roots: Vec<TrustRoot>,
}

impl PostgresG02PolicySnapshotVerifier {
    pub fn connect(
        connection_string: &str,
        roots: Vec<TrustRoot>,
    ) -> Result<Self, G02AuthorityError> {
        if !connection_string.contains("sslmode=verify-full") || roots.is_empty() {
            return Err(G02AuthorityError::InvalidRoot);
        }
        let tls = TlsConnector::builder()
            .build()
            .map_err(|_| G02AuthorityError::DatabaseUnavailable)?;
        let mut client = Client::connect(connection_string, MakeTlsConnector::new(tls))
            .map_err(|_| G02AuthorityError::DatabaseUnavailable)?;
        client
            .batch_execute("SET ROLE iroka_g05_runtime")
            .map_err(|_| G02AuthorityError::DatabaseUnavailable)?;
        if roots.iter().any(|root| {
            root.key_id.trim().is_empty()
                || root.provenance_ref.trim().is_empty()
                || root.not_before >= root.not_after
                || VerifyingKey::from_bytes(&root.public_key).is_err()
        }) {
            return Err(G02AuthorityError::InvalidRoot);
        }
        Ok(Self {
            client: Mutex::new(client),
            roots,
        })
    }
}

impl PostgresG09PolicyResolver<PostgresG02PolicySnapshotVerifier> {
    /// Production composition: both connections use verified TLS and the
    /// concrete G02 Owner-registry/policy-signature verifier.
    pub fn connect_authoritative(
        connection_string: &str,
        policy_id: impl Into<String>,
        roots: Vec<TrustRoot>,
    ) -> Result<Self, G05Error> {
        let verifier = PostgresG02PolicySnapshotVerifier::connect(connection_string, roots)
            .map_err(|_| G05Error::AuthorityUnavailable)?;
        Self::connect(connection_string, policy_id, Arc::new(verifier))
    }
}

impl G02PolicySnapshotVerifier for PostgresG02PolicySnapshotVerifier {
    fn verify_snapshot(&self, snapshot: &G02PolicySnapshot, now: u64) -> Result<Policy, G05Error> {
        if snapshot.policy_id.trim().is_empty()
            || snapshot.epoch == 0
            || snapshot.owner_subject.trim().is_empty()
            || snapshot.signer_issuer.trim().is_empty()
            || snapshot.signer_key_id.trim().is_empty()
            || snapshot.issued_at > now
            || snapshot.expires_at <= now
            || snapshot.canonical_payload.is_empty()
            || snapshot.canonical_payload.len() > MAX_PAYLOAD_BYTES
            || snapshot.signature.len() != 64
            || hex(&Sha256::digest(&snapshot.canonical_payload))
                != snapshot.payload_sha256.to_ascii_lowercase()
        {
            return Err(G05Error::AuthorizationDenied);
        }

        let payload: CanonicalPolicyPayload = serde_json::from_slice(&snapshot.canonical_payload)
            .map_err(|_| G05Error::AuthorizationDenied)?;
        let canonical = serde_jcs::to_vec(&payload).map_err(|_| G05Error::AuthorizationDenied)?;
        if canonical != snapshot.canonical_payload
            || payload.version != snapshot.policy_version
            || payload.version.trim().is_empty()
            || payload.version.len() > 128
            || payload
                .allowed_capabilities
                .iter()
                .any(|v| v.trim().is_empty() || v.len() > 128)
            || payload
                .approval_required
                .iter()
                .any(|v| v.trim().is_empty() || v.len() > 128)
            || payload
                .allowed_capabilities
                .windows(2)
                .any(|w| w[0] >= w[1])
            || payload.approval_required.windows(2).any(|w| w[0] >= w[1])
            || payload
                .approval_required
                .iter()
                .any(|capability| !payload.allowed_capabilities.contains(capability))
        {
            return Err(G05Error::AuthorizationDenied);
        }

        let now_i = i64::try_from(now).map_err(|_| G05Error::AuthorityUnavailable)?;
        let mut client = self
            .client
            .lock()
            .map_err(|_| G05Error::AuthorityUnavailable)?;
        let registry_row = client.query_opt(
            "SELECT version,root_key_id,issued_at,expires_at,payload_sha256,registry_payload,registry_signature
             FROM g02_owner_key_registry_versions ORDER BY version DESC LIMIT 1",
            &[],
        ).map_err(|_| G05Error::AuthorityUnavailable)?.ok_or(G05Error::AuthorizationDenied)?;
        let registry_version: i64 = registry_row.get(0);
        let root_key_id: String = registry_row.get(1);
        let registry_issued_at: i64 = registry_row.get(2);
        let registry_expires_at: i64 = registry_row.get(3);
        let registry_digest: String = registry_row.get(4);
        let registry_payload_bytes: Option<Vec<u8>> = registry_row.get(5);
        let registry_signature: Option<Vec<u8>> = registry_row.get(6);
        let registry_payload_bytes = registry_payload_bytes.ok_or(G05Error::AuthorizationDenied)?;
        let registry_signature = registry_signature.ok_or(G05Error::AuthorizationDenied)?;
        let root = self
            .roots
            .iter()
            .find(|root| root.key_id == root_key_id)
            .ok_or(G05Error::AuthorizationDenied)?;
        let root_not_before =
            i64::try_from(root.not_before).map_err(|_| G05Error::AuthorizationDenied)?;
        let root_not_after =
            i64::try_from(root.not_after).map_err(|_| G05Error::AuthorizationDenied)?;
        if registry_issued_at < 0
            || registry_issued_at < root_not_before
            || registry_expires_at > root_not_after
            || registry_expires_at <= now_i
            || registry_issued_at > now_i
            || now < root.not_before
            || now >= root.not_after
        {
            return Err(G05Error::AuthorizationDenied);
        }
        let registry_payload: OwnerKeyRegistryPayload =
            serde_json::from_slice(&registry_payload_bytes)
                .map_err(|_| G05Error::AuthorizationDenied)?;
        if serde_jcs::to_vec(&registry_payload).map_err(|_| G05Error::AuthorizationDenied)?
            != registry_payload_bytes
            || registry_payload.version
                != u64::try_from(registry_version).map_err(|_| G05Error::AuthorizationDenied)?
            || registry_payload.issued_at
                != u64::try_from(registry_issued_at).map_err(|_| G05Error::AuthorizationDenied)?
            || registry_payload.expires_at
                != u64::try_from(registry_expires_at).map_err(|_| G05Error::AuthorizationDenied)?
        {
            return Err(G05Error::AuthorizationDenied);
        }
        if registry_payload.version == 0
            || registry_payload.keys.is_empty()
            || registry_payload.keys.len() > 256
            || registry_payload.expires_at <= now
            || registry_payload.expires_at <= registry_payload.issued_at
            || registry_payload.expires_at - registry_payload.issued_at > MAX_REGISTRY_TTL
            || registry_payload
                .keys
                .windows(2)
                .any(|w| (&w[0].issuer, &w[0].key_id) >= (&w[1].issuer, &w[1].key_id))
            || registry_payload.keys.iter().any(|k| {
                k.owner_subject.trim().is_empty()
                    || k.issuer.trim().is_empty()
                    || k.key_id.trim().is_empty()
                    || k.not_before >= k.not_after
                    || k.not_after > registry_payload.expires_at
                    || VerifyingKey::from_bytes(&k.public_key).is_err()
            })
        {
            return Err(G05Error::AuthorizationDenied);
        }
        let signed_registry = SignedOwnerKeyRegistry {
            root_key_id,
            payload: registry_payload,
            signature: registry_signature.clone(),
        };
        let registry_signing_bytes = signed_registry
            .signing_bytes()
            .map_err(|_| G05Error::AuthorizationDenied)?;
        if hex(&Sha256::digest(&registry_signing_bytes)) != registry_digest {
            return Err(G05Error::AuthorizationDenied);
        }
        let root_signature = Signature::from_slice(&registry_signature)
            .map_err(|_| G05Error::AuthorizationDenied)?;
        VerifyingKey::from_bytes(&root.public_key)
            .map_err(|_| G05Error::AuthorizationDenied)?
            .verify(&registry_signing_bytes, &root_signature)
            .map_err(|_| G05Error::AuthorizationDenied)?;
        let binding = signed_registry
            .payload
            .keys
            .iter()
            .find(|binding| {
                binding.owner_subject == snapshot.owner_subject
                    && binding.issuer == snapshot.signer_issuer
                    && binding.key_id == snapshot.signer_key_id
            })
            .ok_or(G05Error::AuthorizationDenied)?;
        let key = client
            .query_opt(
                "SELECT public_key,not_before,not_after FROM g02_owner_keys
             WHERE registry_version=$1 AND owner_subject=$2 AND issuer=$3 AND key_id=$4",
                &[
                    &registry_version,
                    &snapshot.owner_subject,
                    &snapshot.signer_issuer,
                    &snapshot.signer_key_id,
                ],
            )
            .map_err(|_| G05Error::AuthorityUnavailable)?
            .ok_or(G05Error::AuthorizationDenied)?;
        let public_key: Vec<u8> = key.get(0);
        let not_before: i64 = key.get(1);
        let not_after: i64 = key.get(2);
        if public_key.as_slice() != binding.public_key.as_slice() || not_before < 0 || not_after < 0
            || u64::try_from(not_before).ok() != Some(binding.not_before)
            || u64::try_from(not_after).ok() != Some(binding.not_after)
            || binding.not_before > now || binding.not_after <= now
            || client.query_one(
                "SELECT EXISTS(SELECT 1 FROM g02_owner_key_revocations WHERE issuer=$1 AND key_id=$2)",
                &[&snapshot.signer_issuer,&snapshot.signer_key_id],
            ).map_err(|_| G05Error::AuthorityUnavailable)?.get::<_,bool>(0) {
            return Err(G05Error::AuthorizationDenied);
        }
        let mut public_key_bytes = [0u8; 32];
        public_key_bytes.copy_from_slice(&public_key);
        let verifying_key = VerifyingKey::from_bytes(&public_key_bytes)
            .map_err(|_| G05Error::AuthorizationDenied)?;
        let signature = Signature::from_slice(&snapshot.signature)
            .map_err(|_| G05Error::AuthorizationDenied)?;
        let mut signed = POLICY_DOMAIN.to_vec();
        signed.extend_from_slice(&snapshot.canonical_payload);
        verifying_key
            .verify(&signed, &signature)
            .map_err(|_| G05Error::AuthorizationDenied)?;

        Ok(Policy::new(
            payload.version,
            payload.allowed_capabilities,
            payload.approval_required,
            payload.maximum_risk.into(),
        ))
    }
}

fn to_i64(v: u64) -> Result<i64, G02AuthorityError> {
    i64::try_from(v).map_err(|_| G02AuthorityError::Malformed)
}
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use postgres::NoTls;

    struct FixedG02Clock;
    impl TrustedClock for FixedG02Clock {
        fn now_unix_seconds(&self) -> Result<u64, G05Error> {
            Ok(1_121)
        }
    }

    fn test_authority(url: &str, roots: Vec<TrustRoot>) -> PostgresG02Authority {
        let mut client = Client::connect(url, NoTls).expect("test PostgreSQL connection");
        client
            .batch_execute(include_str!(
                "../migrations/postgres/0002_g02_authority.sql"
            ))
            .expect("G02 base migration");
        client
            .batch_execute(include_str!(
                "../migrations/postgres/0003_g02_owner_key_registry.sql"
            ))
            .expect("G02 Owner registry migration");
        drop(client);
        PostgresG02Authority {
            client: Client::connect(url, NoTls).expect("authority PostgreSQL connection"),
            roots,
            clock: Arc::new(FixedG02Clock),
        }
    }

    fn signed_command(payload: OwnerCommandPayload, key: &SigningKey) -> SignedOwnerCommand {
        let mut command = SignedOwnerCommand {
            payload,
            signature: Vec::new(),
        };
        command.signature = key
            .sign(&command.signing_bytes().expect("canonical command"))
            .to_bytes()
            .to_vec();
        command
    }

    #[test]
    fn postgres_owner_registry_revocation_and_atomic_command_path() {
        let Ok(url) = std::env::var("IROKA_TEST_DATABASE_URL") else {
            return;
        };
        let root_signer = SigningKey::from_bytes(&[71u8; 32]);
        let owner_a = SigningKey::from_bytes(&[72u8; 32]);
        let owner_b = SigningKey::from_bytes(&[73u8; 32]);
        let root = TrustRoot {
            key_id: "test-root".into(),
            public_key: root_signer.verifying_key().to_bytes(),
            not_before: 900,
            not_after: 10_000,
            provenance_ref: "test-only-root-provenance".into(),
        };
        let mut authority = test_authority(&url, vec![root.clone()]);
        let current: Option<i64> = authority
            .client
            .query_one(
                "SELECT max(version) FROM g02_owner_key_registry_versions",
                &[],
            )
            .expect("registry high-water mark")
            .get(0);
        let version = current.unwrap_or(0) as u64 + 1;
        let suffix = unique_test_suffix();
        let subject_ref = format!("subject:test:{suffix}");
        let tenant_ref = format!("tenant:test:{suffix}");
        let payload = OwnerKeyRegistryPayload {
            version,
            issued_at: 1_000,
            expires_at: 5_000,
            keys: vec![
                OwnerKeyBinding {
                    owner_subject: "owner:iroka-test".into(),
                    issuer: "iroka:owner-authority".into(),
                    key_id: "owner-a".into(),
                    public_key: owner_a.verifying_key().to_bytes(),
                    not_before: 1_000,
                    not_after: 5_000,
                },
                OwnerKeyBinding {
                    owner_subject: "owner:iroka-test".into(),
                    issuer: "iroka:owner-authority".into(),
                    key_id: "owner-b".into(),
                    public_key: owner_b.verifying_key().to_bytes(),
                    not_before: 1_000,
                    not_after: 5_000,
                },
            ],
        };
        let mut registry = SignedOwnerKeyRegistry {
            root_key_id: root.key_id.clone(),
            payload,
            signature: Vec::new(),
        };
        registry.signature = root_signer
            .sign(&registry.signing_bytes().expect("registry bytes"))
            .to_bytes()
            .to_vec();
        authority
            .install_registry(&registry)
            .expect("root-verified registry");

        let membership = signed_command(
            OwnerCommandPayload {
                command_id: format!("g02-membership-{}", unique_test_suffix()),
                owner_subject: "owner:iroka-test".into(),
                issuer: "iroka:owner-authority".into(),
                key_id: "owner-a".into(),
                issued_at: 1_100,
                expires_at: 1_200,
                action: OwnerCommandAction::SetTenantMembership {
                    subject_ref: subject_ref.clone(),
                    tenant_ref: tenant_ref.clone(),
                    active: true,
                    version: 1,
                },
            },
            &owner_a,
        );
        let membership_id = membership.payload.command_id.clone();
        let digest = authority
            .execute(&membership)
            .expect("signed membership command");
        let row = authority.client.query_one(
            "SELECT active,version FROM g02_tenant_memberships WHERE subject_ref=$1 AND tenant_ref=$2",
            &[&subject_ref, &tenant_ref]).expect("membership projection");
        assert!(row.get::<_, bool>(0));
        assert_eq!(row.get::<_, i64>(1), 1);
        let outbox: i64 = authority.client.query_one(
            "SELECT count(*) FROM g02_authority_outbox WHERE command_id=$1 AND payload_sha256=$2",
            &[&membership_id,&digest]).expect("atomic G11 outbox").get(0);
        assert_eq!(outbox, 1);

        // G09 independently verifies the retained root-signed registry evidence.
        let policy_payload = CanonicalPolicyPayload {
            version: "test-policy-v1".into(),
            allowed_capabilities: vec!["g05.memory.retrieve".into()],
            approval_required: vec![],
            maximum_risk: CanonicalRiskLevel::Low,
        };
        let canonical_policy = serde_jcs::to_vec(&policy_payload).expect("canonical policy");
        let mut signed_policy = POLICY_DOMAIN.to_vec();
        signed_policy.extend_from_slice(&canonical_policy);
        let policy_signature = owner_a.sign(&signed_policy).to_bytes().to_vec();
        let publish = signed_command(
            OwnerCommandPayload {
                command_id: format!("g02-policy-{}", unique_test_suffix()),
                owner_subject: "owner:iroka-test".into(),
                issuer: "iroka:owner-authority".into(),
                key_id: "owner-a".into(),
                issued_at: 1_110,
                expires_at: 1_190,
                action: OwnerCommandAction::PublishPolicy {
                    policy_id: "g02-root-verification-test".into(),
                    epoch: 1,
                    policy_version: "test-policy-v1".into(),
                    issued_at: 1_110,
                    expires_at: 1_190,
                    canonical_payload: canonical_policy.clone(),
                    payload_sha256: hex(&Sha256::digest(&canonical_policy)),
                    policy_signature: policy_signature.clone(),
                },
            },
            &owner_a,
        );
        authority.execute(&publish).expect("publish signed policy");
        let snapshot = G02PolicySnapshot {
            policy_id: "g02-root-verification-test".into(),
            epoch: 1,
            policy_version: "test-policy-v1".into(),
            owner_subject: "owner:iroka-test".into(),
            signer_issuer: "iroka:owner-authority".into(),
            signer_key_id: "owner-a".into(),
            issued_at: 1_110,
            expires_at: 1_190,
            canonical_payload: canonical_policy,
            payload_sha256: hex(&Sha256::digest(serde_jcs::to_vec(&policy_payload).unwrap())),
            signature: policy_signature,
        };
        let verifier = PostgresG02PolicySnapshotVerifier {
            client: Mutex::new(Client::connect(&url, NoTls).expect("G09 verifier connection")),
            roots: vec![root.clone()],
        };
        verifier
            .verify_snapshot(&snapshot, 1_121)
            .expect("pinned-root registry verification");
        let stored_registry_payload: Vec<u8> = authority
            .client
            .query_one(
                "SELECT registry_payload FROM g02_owner_key_registry_versions WHERE version=$1",
                &[&to_i64(version).unwrap()],
            )
            .expect("stored signed registry evidence")
            .get(0);
        authority.client.batch_execute(
            "ALTER TABLE g02_owner_key_registry_versions DISABLE TRIGGER g02_owner_registry_versions_no_mutation;
             UPDATE g02_owner_key_registry_versions SET registry_payload=decode('00','hex') WHERE version=(SELECT max(version) FROM g02_owner_key_registry_versions);
             ALTER TABLE g02_owner_key_registry_versions ENABLE TRIGGER g02_owner_registry_versions_no_mutation;"
        ).expect("inject registry evidence tampering");
        assert_eq!(
            verifier.verify_snapshot(&snapshot, 1_121),
            Err(G05Error::AuthorizationDenied),
            "G09 must reject a registry payload that no longer matches its pinned-root signature"
        );
        authority.client.execute(
            "ALTER TABLE g02_owner_key_registry_versions DISABLE TRIGGER g02_owner_registry_versions_no_mutation",
            &[],
        ).expect("temporarily disable append-only trigger for test restoration");
        authority
            .client
            .execute(
                "UPDATE g02_owner_key_registry_versions SET registry_payload=$1 WHERE version=$2",
                &[&stored_registry_payload, &to_i64(version).unwrap()],
            )
            .expect("restore signed registry evidence");
        authority.client.batch_execute(
            "ALTER TABLE g02_owner_key_registry_versions ENABLE TRIGGER g02_owner_registry_versions_no_mutation"
        ).expect("restore append-only trigger");

        // Inject an outbox failure after the command and projection writes.
        // All three writes must roll back as one transaction.
        let rollback_command_id = format!("g02-rollback-{}", unique_test_suffix());
        let rollback_subject = format!("subject:rollback:{suffix}");
        let trigger_sql = format!(
            "CREATE OR REPLACE FUNCTION g02_test_fail_authority_outbox() RETURNS trigger
             LANGUAGE plpgsql AS $g02test$
             BEGIN
               IF NEW.command_id = '{rollback_command_id}' THEN
                 RAISE EXCEPTION 'injected G11 outbox failure';
               END IF;
               RETURN NEW;
             END;
             $g02test$;
             CREATE TRIGGER g02_test_fail_authority_outbox
             BEFORE INSERT ON g02_authority_outbox
             FOR EACH ROW EXECUTE FUNCTION g02_test_fail_authority_outbox();"
        );
        authority
            .client
            .batch_execute(&trigger_sql)
            .expect("install rollback fault");
        let rollback_command = signed_command(
            OwnerCommandPayload {
                command_id: rollback_command_id.clone(),
                owner_subject: "owner:iroka-test".into(),
                issuer: "iroka:owner-authority".into(),
                key_id: "owner-a".into(),
                issued_at: 1_105,
                expires_at: 1_200,
                action: OwnerCommandAction::SetTenantMembership {
                    subject_ref: rollback_subject.clone(),
                    tenant_ref: tenant_ref.clone(),
                    active: true,
                    version: 1,
                },
            },
            &owner_a,
        );
        assert_eq!(
            authority.execute(&rollback_command),
            Err(G02AuthorityError::DatabaseUnavailable)
        );
        let rolled_back: i64 = authority
            .client
            .query_one(
                "SELECT count(*) FROM g02_owner_commands WHERE command_id=$1",
                &[&rollback_command_id],
            )
            .expect("rolled-back command history")
            .get(0);
        let rolled_back_projection: i64 = authority.client.query_one(
            "SELECT count(*) FROM g02_tenant_memberships WHERE subject_ref=$1 AND tenant_ref=$2",
            &[&rollback_subject, &tenant_ref],
        ).expect("rolled-back membership projection").get(0);
        assert_eq!(rolled_back, 0);
        assert_eq!(rolled_back_projection, 0);
        authority
            .client
            .batch_execute(
                "DROP TRIGGER g02_test_fail_authority_outbox ON g02_authority_outbox;
             DROP FUNCTION g02_test_fail_authority_outbox();",
            )
            .expect("remove rollback fault");

        assert_eq!(
            authority.execute(&membership),
            Err(G02AuthorityError::Replay)
        );

        let revoke = signed_command(
            OwnerCommandPayload {
                command_id: format!("g02-revoke-{}", unique_test_suffix()),
                owner_subject: "owner:iroka-test".into(),
                issuer: "iroka:owner-authority".into(),
                key_id: "owner-b".into(),
                issued_at: 1_110,
                expires_at: 1_200,
                action: OwnerCommandAction::RevokeOwnerKey {
                    issuer: "iroka:owner-authority".into(),
                    key_id: "owner-a".into(),
                    reason_code: "test-compromise".into(),
                },
            },
            &owner_b,
        );
        authority
            .execute(&revoke)
            .expect("second Owner key revokes first");
        let after_revocation = signed_command(
            OwnerCommandPayload {
                command_id: format!("g02-after-revoke-{}", unique_test_suffix()),
                owner_subject: "owner:iroka-test".into(),
                issuer: "iroka:owner-authority".into(),
                key_id: "owner-a".into(),
                issued_at: 1_120,
                expires_at: 1_200,
                action: OwnerCommandAction::SetTenantMembership {
                    subject_ref: format!("subject:test-revoked:{suffix}"),
                    tenant_ref: tenant_ref.clone(),
                    active: true,
                    version: 1,
                },
            },
            &owner_a,
        );
        assert_eq!(
            authority.execute(&after_revocation),
            Err(G02AuthorityError::OwnerKeyRevoked)
        );
    }

    fn unique_test_suffix() -> u128 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("system clock")
            .as_nanos()
    }
}
