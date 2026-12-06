//! G02 signed, versioned policy lifecycle.
//!
//! Policies are accepted only after Ed25519 verification against an explicitly
//! trusted policy-signing key. The SQLite store maintains a monotonic active
//! version per (tenant, policy) and fails closed on rollback or conflicting replay.
//! This is a single-node adapter; clustered deployments require a shared
//! transactional store with equivalent guarantees.

use std::collections::BTreeSet;
use std::path::Path;
use std::sync::Mutex;
use std::time::Duration;

use ed25519_dalek::{Signature, VerifyingKey};
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

const POLICY_DOMAIN: &[u8] = b"IROKA-G02-SIGNED-POLICY-V1\\0";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum PolicyRiskLevel {
    Low,
    Moderate,
    High,
    Critical,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedPolicyPayload {
    pub schema_version: String,
    pub tenant_id: String,
    pub policy_id: String,
    /// Strictly increasing positive sequence, independent of display version text.
    pub sequence: u64,
    pub version: String,
    pub issued_at: u64,
    pub expires_at: u64,
    pub allowed_capabilities: Vec<String>,
    pub approval_required: Vec<String>,
    pub maximum_risk: PolicyRiskLevel,
}

impl SignedPolicyPayload {
    pub fn signing_bytes(&self) -> Result<Vec<u8>, PolicyLifecycleError> {
        let canonical =
            serde_jcs::to_vec(self).map_err(|_| PolicyLifecycleError::Canonicalization)?;
        let mut bytes = Vec::with_capacity(POLICY_DOMAIN.len() + canonical.len());
        bytes.extend_from_slice(POLICY_DOMAIN);
        bytes.extend_from_slice(&canonical);
        Ok(bytes)
    }

    fn validate(&self, now: u64) -> Result<(), PolicyLifecycleError> {
        if self.schema_version != "1.0.0"
            || self.tenant_id.trim().is_empty()
            || self.policy_id.trim().is_empty()
            || self.sequence == 0
            || self.version.trim().is_empty()
            || self.issued_at > now
            || self.expires_at <= now
            || self.expires_at <= self.issued_at
            || self.allowed_capabilities.is_empty()
            || self
                .allowed_capabilities
                .iter()
                .any(|v| v.trim().is_empty())
            || self.approval_required.iter().any(|v| v.trim().is_empty())
        {
            return Err(PolicyLifecycleError::InvalidPayload);
        }
        let allowed: BTreeSet<&str> = self
            .allowed_capabilities
            .iter()
            .map(String::as_str)
            .collect();
        let approvals: BTreeSet<&str> = self.approval_required.iter().map(String::as_str).collect();
        if allowed.len() != self.allowed_capabilities.len()
            || approvals.len() != self.approval_required.len()
            || !approvals.is_subset(&allowed)
        {
            return Err(PolicyLifecycleError::InvalidPayload);
        }
        Ok(())
    }

    fn digest(&self) -> Result<Vec<u8>, PolicyLifecycleError> {
        let canonical =
            serde_jcs::to_vec(self).map_err(|_| PolicyLifecycleError::Canonicalization)?;
        Ok(Sha256::digest(canonical).to_vec())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedPolicy {
    pub payload: SignedPolicyPayload,
    pub signer_key_id: String,
    pub signature: Vec<u8>,
}

impl SignedPolicy {
    pub fn from_signature(
        payload: SignedPolicyPayload,
        signer_key_id: impl Into<String>,
        signature: Vec<u8>,
    ) -> Self {
        Self {
            payload,
            signer_key_id: signer_key_id.into(),
            signature,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustedPolicyKey {
    pub key_id: String,
    pub public_key: [u8; 32],
    pub not_before: u64,
    pub not_after: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyLifecycleError {
    InvalidPayload,
    UnknownSigningKey,
    SigningKeyNotValid,
    InvalidSignature,
    Canonicalization,
    Expired,
    Rollback,
    ConflictingVersion,
    NotFound,
    StoreUnavailable,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstalledPolicy {
    pub payload: SignedPolicyPayload,
    pub digest_hex: String,
}

pub struct SignedPolicyStore {
    connection: Mutex<Connection>,
    trusted_keys: Vec<TrustedPolicyKey>,
}

impl SignedPolicyStore {
    pub fn open(
        path: impl AsRef<Path>,
        trusted_keys: Vec<TrustedPolicyKey>,
    ) -> Result<Self, PolicyLifecycleError> {
        let path = path.as_ref();
        #[cfg(unix)]
        {
            use std::fs::{symlink_metadata, OpenOptions};
            use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
            match symlink_metadata(path) {
                Ok(metadata) => {
                    if metadata.file_type().is_symlink()
                        || metadata.permissions().mode() & 0o077 != 0
                    {
                        return Err(PolicyLifecycleError::StoreUnavailable);
                    }
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .mode(0o600)
                        .open(path)
                        .map_err(|_| PolicyLifecycleError::StoreUnavailable)?;
                }
                Err(_) => return Err(PolicyLifecycleError::StoreUnavailable),
            }
        }
        let connection =
            Connection::open(path).map_err(|_| PolicyLifecycleError::StoreUnavailable)?;
        Self::from_connection(connection, trusted_keys)
    }

    pub fn open_in_memory(
        trusted_keys: Vec<TrustedPolicyKey>,
    ) -> Result<Self, PolicyLifecycleError> {
        let connection =
            Connection::open_in_memory().map_err(|_| PolicyLifecycleError::StoreUnavailable)?;
        Self::from_connection(connection, trusted_keys)
    }

    fn from_connection(
        connection: Connection,
        trusted_keys: Vec<TrustedPolicyKey>,
    ) -> Result<Self, PolicyLifecycleError> {
        if trusted_keys.is_empty()
            || trusted_keys
                .iter()
                .any(|k| k.key_id.trim().is_empty() || k.not_after <= k.not_before)
            || trusted_keys
                .iter()
                .map(|k| k.key_id.as_str())
                .collect::<BTreeSet<_>>()
                .len()
                != trusted_keys.len()
        {
            return Err(PolicyLifecycleError::UnknownSigningKey);
        }
        connection
            .busy_timeout(Duration::from_secs(5))
            .map_err(|_| PolicyLifecycleError::StoreUnavailable)?;
        connection
            .execute_batch(
                "PRAGMA foreign_keys = ON;
             PRAGMA journal_mode = WAL;
             PRAGMA synchronous = FULL;
             CREATE TABLE IF NOT EXISTS g02_policy_versions (
               tenant_id TEXT NOT NULL,
               policy_id TEXT NOT NULL,
               sequence INTEGER NOT NULL CHECK(sequence > 0),
               version TEXT NOT NULL,
               digest BLOB NOT NULL,
               payload BLOB NOT NULL,
               signer_key_id TEXT NOT NULL,
               installed_at INTEGER NOT NULL,
               PRIMARY KEY(tenant_id, policy_id, sequence),
               UNIQUE(tenant_id, policy_id, version)
             );
             CREATE TABLE IF NOT EXISTS g02_policy_active (
               tenant_id TEXT NOT NULL,
               policy_id TEXT NOT NULL,
               sequence INTEGER NOT NULL,
               PRIMARY KEY(tenant_id, policy_id),
               FOREIGN KEY(tenant_id, policy_id, sequence)
                 REFERENCES g02_policy_versions(tenant_id, policy_id, sequence)
             );",
            )
            .map_err(|_| PolicyLifecycleError::StoreUnavailable)?;
        Ok(Self {
            connection: Mutex::new(connection),
            trusted_keys,
        })
    }

    fn verify(&self, signed: &SignedPolicy, now: u64) -> Result<Vec<u8>, PolicyLifecycleError> {
        signed.payload.validate(now)?;
        let key = self
            .trusted_keys
            .iter()
            .find(|key| key.key_id == signed.signer_key_id)
            .ok_or(PolicyLifecycleError::UnknownSigningKey)?;
        if now < key.not_before
            || now >= key.not_after
            || signed.payload.issued_at < key.not_before
            || signed.payload.issued_at >= key.not_after
        {
            return Err(PolicyLifecycleError::SigningKeyNotValid);
        }
        let verifying_key = VerifyingKey::from_bytes(&key.public_key)
            .map_err(|_| PolicyLifecycleError::UnknownSigningKey)?;
        let signature = Signature::from_slice(&signed.signature)
            .map_err(|_| PolicyLifecycleError::InvalidSignature)?;
        verifying_key
            .verify_strict(&signed.payload.signing_bytes()?, &signature)
            .map_err(|_| PolicyLifecycleError::InvalidSignature)?;
        signed.payload.digest()
    }

    /// Verify signature and payload before a transaction; atomically reject
    /// rollback/conflicting replay and advance the active version.
    pub fn install(
        &self,
        signed: &SignedPolicy,
        now: u64,
    ) -> Result<InstalledPolicy, PolicyLifecycleError> {
        let digest = self.verify(signed, now)?;
        let payload = &signed.payload;
        let sequence =
            i64::try_from(payload.sequence).map_err(|_| PolicyLifecycleError::InvalidPayload)?;
        let installed_at = i64::try_from(now).map_err(|_| PolicyLifecycleError::InvalidPayload)?;
        let encoded =
            serde_jcs::to_vec(payload).map_err(|_| PolicyLifecycleError::Canonicalization)?;
        let mut connection = self
            .connection
            .lock()
            .map_err(|_| PolicyLifecycleError::StoreUnavailable)?;
        let tx = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| PolicyLifecycleError::StoreUnavailable)?;
        let active: Option<i64> = tx
            .query_row(
                "SELECT sequence FROM g02_policy_active WHERE tenant_id=?1 AND policy_id=?2",
                params![payload.tenant_id, payload.policy_id],
                |row| row.get(0),
            )
            .optional()
            .map_err(|_| PolicyLifecycleError::StoreUnavailable)?;
        if let Some(current) = active {
            if sequence < current {
                return Err(PolicyLifecycleError::Rollback);
            }
            if sequence == current {
                let existing: Vec<u8> = tx.query_row(
                    "SELECT digest FROM g02_policy_versions WHERE tenant_id=?1 AND policy_id=?2 AND sequence=?3",
                    params![payload.tenant_id, payload.policy_id, sequence],
                    |row| row.get(0)
                ).map_err(|_| PolicyLifecycleError::StoreUnavailable)?;
                if existing != digest {
                    return Err(PolicyLifecycleError::ConflictingVersion);
                }
                tx.commit()
                    .map_err(|_| PolicyLifecycleError::StoreUnavailable)?;
                return Ok(InstalledPolicy {
                    payload: payload.clone(),
                    digest_hex: digest.iter().map(|b| format!("{b:02x}")).collect(),
                });
            }
        }
        let version_conflict: Option<i64> = tx.query_row(
            "SELECT sequence FROM g02_policy_versions WHERE tenant_id=?1 AND policy_id=?2 AND version=?3",
            params![payload.tenant_id, payload.policy_id, payload.version],
            |row| row.get(0)
        ).optional().map_err(|_| PolicyLifecycleError::StoreUnavailable)?;
        if version_conflict.is_some() {
            return Err(PolicyLifecycleError::ConflictingVersion);
        }
        tx.execute(
            "INSERT INTO g02_policy_versions
             (tenant_id, policy_id, sequence, version, digest, payload, signer_key_id, installed_at)
             VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                payload.tenant_id,
                payload.policy_id,
                sequence,
                payload.version,
                digest,
                encoded,
                signed.signer_key_id,
                installed_at
            ],
        )
        .map_err(|_| PolicyLifecycleError::StoreUnavailable)?;
        tx.execute(
            "INSERT INTO g02_policy_active(tenant_id, policy_id, sequence)
             VALUES(?1, ?2, ?3)
             ON CONFLICT(tenant_id, policy_id) DO UPDATE SET sequence=excluded.sequence",
            params![payload.tenant_id, payload.policy_id, sequence],
        )
        .map_err(|_| PolicyLifecycleError::StoreUnavailable)?;
        tx.commit()
            .map_err(|_| PolicyLifecycleError::StoreUnavailable)?;
        Ok(InstalledPolicy {
            payload: payload.clone(),
            digest_hex: digest.iter().map(|b| format!("{b:02x}")).collect(),
        })
    }

    pub fn active(
        &self,
        tenant_id: &str,
        policy_id: &str,
        now: u64,
    ) -> Result<InstalledPolicy, PolicyLifecycleError> {
        let connection = self
            .connection
            .lock()
            .map_err(|_| PolicyLifecycleError::StoreUnavailable)?;
        let (payload_bytes, digest): (Vec<u8>, Vec<u8>) = connection
            .query_row(
                "SELECT v.payload, v.digest FROM g02_policy_active a
             JOIN g02_policy_versions v
               ON v.tenant_id=a.tenant_id AND v.policy_id=a.policy_id AND v.sequence=a.sequence
             WHERE a.tenant_id=?1 AND a.policy_id=?2",
                params![tenant_id, policy_id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .map_err(|_| PolicyLifecycleError::StoreUnavailable)?
            .ok_or(PolicyLifecycleError::NotFound)?;
        let payload: SignedPolicyPayload = serde_json::from_slice(&payload_bytes)
            .map_err(|_| PolicyLifecycleError::StoreUnavailable)?;
        payload
            .validate(now)
            .map_err(|_| PolicyLifecycleError::Expired)?;
        Ok(InstalledPolicy {
            payload,
            digest_hex: digest.iter().map(|b| format!("{b:02x}")).collect(),
        })
    }
}

/// Context resolved from trusted identity/tenant membership state. The
/// resolver must not trust tenant identifiers from RuntimeCell manifests.
pub struct CellPolicyContext {
    pub tenant_id: String,
    pub policy_id: String,
    pub risk: PolicyRiskLevel,
}

pub trait G02CellContextResolver {
    fn resolve_context(
        &self,
        principal: &crate::VerifiedPrincipal,
        manifest: &crate::RuntimeCellManifest,
    ) -> Result<CellPolicyContext, ()>;
}

/// Production G02 adapter for RuntimeCell admission. It obtains tenant/policy
/// scope from a trusted resolver, loads the currently active signed policy, and
/// never treats manifest capability declarations as grants.
pub struct SignedPolicyCellAuthority<'a, R> {
    store: &'a SignedPolicyStore,
    resolver: &'a R,
}

impl<'a, R> SignedPolicyCellAuthority<'a, R> {
    pub fn new(store: &'a SignedPolicyStore, resolver: &'a R) -> Self {
        Self { store, resolver }
    }
}

impl<R: G02CellContextResolver> crate::G02CellPolicyAuthority for SignedPolicyCellAuthority<'_, R> {
    fn authorize_cell_admission(
        &self,
        principal: &crate::VerifiedPrincipal,
        manifest: &crate::RuntimeCellManifest,
        _manifest_digest: &str,
        now: u64,
    ) -> crate::CellPolicyDecision {
        use crate::{CellPolicyDecision, CellPolicyOutcome};

        let context = match self.resolver.resolve_context(principal, manifest) {
            Ok(context)
                if !context.tenant_id.trim().is_empty() && !context.policy_id.trim().is_empty() =>
            {
                context
            }
            _ => {
                return CellPolicyDecision::new(
                    CellPolicyOutcome::Escalate,
                    "g02-context-unavailable",
                )
            }
        };
        let installed = match self
            .store
            .active(&context.tenant_id, &context.policy_id, now)
        {
            Ok(policy) => policy,
            Err(_) => {
                return CellPolicyDecision::new(
                    CellPolicyOutcome::Escalate,
                    "g02-policy-unavailable",
                )
            }
        };
        let policy = &installed.payload;
        if manifest.declared_capabilities.iter().any(|capability| {
            !policy
                .allowed_capabilities
                .iter()
                .any(|allowed| allowed == capability)
        }) {
            return CellPolicyDecision::new(CellPolicyOutcome::Deny, policy.version.clone());
        }
        if context.risk > policy.maximum_risk {
            return CellPolicyDecision::new(CellPolicyOutcome::Escalate, policy.version.clone());
        }
        if manifest.declared_capabilities.iter().any(|capability| {
            policy
                .approval_required
                .iter()
                .any(|required| required == capability)
        }) {
            return CellPolicyDecision::new(
                CellPolicyOutcome::RequireApproval,
                policy.version.clone(),
            );
        }
        CellPolicyDecision::new(CellPolicyOutcome::Allow, policy.version.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    const NOW: u64 = 1_800_000_000;

    fn fixture() -> (SignedPolicyStore, SigningKey) {
        let signer = SigningKey::from_bytes(&[91u8; 32]);
        let key = TrustedPolicyKey {
            key_id: "g02-test-key".into(),
            public_key: signer.verifying_key().to_bytes(),
            not_before: NOW - 100,
            not_after: NOW + 10_000,
        };
        (
            SignedPolicyStore::open_in_memory(vec![key]).unwrap(),
            signer,
        )
    }

    fn signed(signer: &SigningKey, sequence: u64, version: &str) -> SignedPolicy {
        let payload = SignedPolicyPayload {
            schema_version: "1.0.0".into(),
            tenant_id: "tenant:test".into(),
            policy_id: "runtime-cell-admission".into(),
            sequence,
            version: version.into(),
            issued_at: NOW - 10,
            expires_at: NOW + 1_000,
            allowed_capabilities: vec!["cell.execute".into(), "cell.inspect".into()],
            approval_required: vec!["cell.execute".into()],
            maximum_risk: PolicyRiskLevel::Moderate,
        };
        let signature = signer
            .sign(&payload.signing_bytes().unwrap())
            .to_bytes()
            .to_vec();
        SignedPolicy::from_signature(payload, "g02-test-key", signature)
    }

    #[test]
    fn accepts_valid_signed_policy_and_reads_active_tenant_scoped_version() {
        let (store, signer) = fixture();
        let installed = store.install(&signed(&signer, 1, "1.0.0"), NOW).unwrap();
        assert_eq!(installed.payload.sequence, 1);
        assert_eq!(
            store
                .active("tenant:test", "runtime-cell-admission", NOW)
                .unwrap(),
            installed
        );
        assert_eq!(
            store.active("tenant:other", "runtime-cell-admission", NOW),
            Err(PolicyLifecycleError::NotFound)
        );
    }

    #[test]
    fn rejects_tampered_payload_and_unknown_signer() {
        let (store, signer) = fixture();
        let mut tampered = signed(&signer, 1, "1.0.0");
        tampered
            .payload
            .allowed_capabilities
            .push("admin.root".into());
        assert_eq!(
            store.install(&tampered, NOW),
            Err(PolicyLifecycleError::InvalidSignature)
        );
        let mut unknown = signed(&signer, 1, "1.0.0");
        unknown.signer_key_id = "untrusted-key".into();
        assert_eq!(
            store.install(&unknown, NOW),
            Err(PolicyLifecycleError::UnknownSigningKey)
        );
    }

    #[test]
    fn rejects_expired_policy_and_out_of_window_signing_key() {
        let (store, signer) = fixture();
        let mut expired = signed(&signer, 1, "1.0.0");
        expired.payload.expires_at = NOW - 1;
        assert_eq!(
            store.install(&expired, NOW),
            Err(PolicyLifecycleError::InvalidPayload)
        );
        let later = NOW + 20_000;
        let mut future_valid = signed(&signer, 2, "2.0.0");
        future_valid.payload.issued_at = NOW;
        future_valid.payload.expires_at = later + 1_000;
        future_valid.signature = signer
            .sign(&future_valid.payload.signing_bytes().unwrap())
            .to_bytes()
            .to_vec();
        assert_eq!(
            store.install(&future_valid, later),
            Err(PolicyLifecycleError::SigningKeyNotValid)
        );
    }

    #[test]
    fn enforces_monotonic_versions_and_idempotent_exact_replay() {
        let (store, signer) = fixture();
        let v1 = signed(&signer, 1, "1.0.0");
        store.install(&v1, NOW).unwrap();
        assert!(store.install(&v1, NOW).is_ok());
        assert_eq!(
            store.install(&signed(&signer, 0, "0.9.0"), NOW),
            Err(PolicyLifecycleError::InvalidPayload)
        );
        let mut conflict = signed(&signer, 1, "1.0.0");
        conflict
            .payload
            .allowed_capabilities
            .push("different".into());
        conflict.signature = signer
            .sign(&conflict.payload.signing_bytes().unwrap())
            .to_bytes()
            .to_vec();
        assert_eq!(
            store.install(&conflict, NOW),
            Err(PolicyLifecycleError::ConflictingVersion)
        );
        store.install(&signed(&signer, 2, "2.0.0"), NOW).unwrap();
        assert_eq!(store.install(&v1, NOW), Err(PolicyLifecycleError::Rollback));
    }

    struct TestCellContextResolver {
        risk: PolicyRiskLevel,
    }

    impl G02CellContextResolver for TestCellContextResolver {
        fn resolve_context(
            &self,
            _principal: &crate::VerifiedPrincipal,
            _manifest: &crate::RuntimeCellManifest,
        ) -> Result<CellPolicyContext, ()> {
            Ok(CellPolicyContext {
                tenant_id: "tenant:test".into(),
                policy_id: "runtime-cell-admission".into(),
                risk: self.risk,
            })
        }
    }

    fn test_manifest(capability: &str) -> crate::RuntimeCellManifest {
        use crate::{
            DataClassification, ExecutionMode, GenomeDomain, IntelligenceProfile, ResourceBudget,
        };
        crate::RuntimeCellManifest {
            manifest_version: "1.0.0".into(),
            cell_id: "cell.test.g02".into(),
            cell_version: "1.0.0".into(),
            owner_domain: GenomeDomain::G03,
            parent_composition_ref: "composition.test.v1".into(),
            responsibility: "G02 policy adapter test".into(),
            supported_task_classes: vec!["test.run".into()],
            input_schema_ref: "schema:test-input:v1".into(),
            output_schema_ref: "schema:test-output:v1".into(),
            declared_capabilities: vec![capability.into()],
            allowed_data_classifications: vec![DataClassification::Public],
            intelligence_profile: IntelligenceProfile::Deterministic,
            execution_modes: vec![ExecutionMode::InProcess],
            resource_budget: ResourceBudget {
                cpu_millis: 100,
                memory_bytes: 1024,
                max_concurrency: 1,
                timeout_ms: 1000,
                max_iterations: 1,
                max_cost_microunits: 0,
            },
        }
    }

    #[test]
    fn signed_policy_adapter_enforces_capability_approval_risk_and_tenant_context() {
        let (store, signer) = fixture();
        store.install(&signed(&signer, 1, "1.0.0"), NOW).unwrap();
        let principal = crate::VerifiedPrincipal::from_verified_credential(
            "workload:cell".into(),
            "issuer:test".into(),
            "credential:test".into(),
        );
        let normal = TestCellContextResolver {
            risk: PolicyRiskLevel::Low,
        };
        let authority = SignedPolicyCellAuthority::new(&store, &normal);

        let allowed = crate::G02CellPolicyAuthority::authorize_cell_admission(
            &authority,
            &principal,
            &test_manifest("cell.inspect"),
            "digest",
            NOW,
        );
        assert_eq!(allowed.outcome, crate::CellPolicyOutcome::Allow);
        assert_eq!(allowed.policy_version, "1.0.0");

        let approval = crate::G02CellPolicyAuthority::authorize_cell_admission(
            &authority,
            &principal,
            &test_manifest("cell.execute"),
            "digest",
            NOW,
        );
        assert_eq!(approval.outcome, crate::CellPolicyOutcome::RequireApproval);

        let denied = crate::G02CellPolicyAuthority::authorize_cell_admission(
            &authority,
            &principal,
            &test_manifest("admin.root"),
            "digest",
            NOW,
        );
        assert_eq!(denied.outcome, crate::CellPolicyOutcome::Deny);

        let elevated = TestCellContextResolver {
            risk: PolicyRiskLevel::Critical,
        };
        let elevated_authority = SignedPolicyCellAuthority::new(&store, &elevated);
        let escalated = crate::G02CellPolicyAuthority::authorize_cell_admission(
            &elevated_authority,
            &principal,
            &test_manifest("cell.inspect"),
            "digest",
            NOW,
        );
        assert_eq!(escalated.outcome, crate::CellPolicyOutcome::Escalate);
    }

    #[test]
    fn rejects_duplicate_capabilities_and_approval_outside_allowlist() {
        let (store, signer) = fixture();
        let mut duplicate = signed(&signer, 1, "1.0.0");
        duplicate
            .payload
            .allowed_capabilities
            .push("cell.execute".into());
        duplicate.signature = signer
            .sign(&duplicate.payload.signing_bytes().unwrap())
            .to_bytes()
            .to_vec();
        assert_eq!(
            store.install(&duplicate, NOW),
            Err(PolicyLifecycleError::InvalidPayload)
        );
        let mut invalid_approval = signed(&signer, 1, "1.0.0");
        invalid_approval.payload.approval_required = vec!["admin.root".into()];
        invalid_approval.signature = signer
            .sign(&invalid_approval.payload.signing_bytes().unwrap())
            .to_bytes()
            .to_vec();
        assert_eq!(
            store.install(&invalid_approval, NOW),
            Err(PolicyLifecycleError::InvalidPayload)
        );
    }
}
