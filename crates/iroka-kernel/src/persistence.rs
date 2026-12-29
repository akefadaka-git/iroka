//! Persistence contract for security-critical trust and approval state.
//!
//! Every implementation must provide durable, fail-closed semantics. Mutations
//! that consume authority or apply signed security commands must serialize the
//! final revocation checks, replay checks and state changes in one transaction.

use crate::identity_crypto::{RevocationChecker, RevocationError};
use crate::security_store::{
    ApprovalConsumptionError, ApprovalReceipt, AuthorityCheckpointStore, RevocationTarget,
    SecurityCommandReceipt, SecurityStoreError, SqliteSecurityStore,
};

/// Complete persistence port for the Kernel's security-critical state.
/// PostgreSQL implements this for shared multi-node authority; SQLite is
/// retained for explicitly single-node and test profiles.
pub trait SecurityStore: RevocationChecker + AuthorityCheckpointStore + Send + Sync {
    fn install_trust_bundle(
        &self,
        version: u64,
        digest: &[u8],
        issued_at: u64,
        expires_at: u64,
        installed_at: u64,
    ) -> Result<(), SecurityStoreError>;
    fn highest_trust_bundle_version(&self) -> Result<Option<u64>, SecurityStoreError>;
    fn approval_is_revoked(&self, approval_id: &str) -> Result<bool, SecurityStoreError>;
    fn consume_approval(
        &self,
        receipt: ApprovalReceipt<'_>,
    ) -> Result<bool, ApprovalConsumptionError>;
    fn consume_reviewer_proof(
        &self,
        issuer: &str,
        credential_id: &str,
        proof_id: &str,
        digest: &[u8],
        now: u64,
    ) -> Result<(), SecurityStoreError>;
    fn consume_reviewer_proof_for_operation(
        &self,
        issuer: &str,
        credential_id: &str,
        proof_id: &str,
        digest: &[u8],
        operation_id: &str,
        now: u64,
    ) -> Result<(), SecurityStoreError>;
    fn tenant_membership(
        &self,
        subject: &str,
        tenant_id: &str,
    ) -> Result<Option<(bool, u64, u64)>, SecurityStoreError>;
    fn apply_signed_revocation(
        &self,
        command_id: &str,
        owner_subject: &str,
        signer_key_id: &str,
        digest: &[u8],
        at: u64,
        target: RevocationTarget,
    ) -> Result<bool, SecurityStoreError>;
}

impl SecurityStore for SqliteSecurityStore {
    fn install_trust_bundle(
        &self,
        version: u64,
        digest: &[u8],
        issued_at: u64,
        expires_at: u64,
        installed_at: u64,
    ) -> Result<(), SecurityStoreError> {
        SqliteSecurityStore::install_trust_bundle(
            self,
            version,
            digest,
            issued_at,
            expires_at,
            installed_at,
        )
    }

    fn highest_trust_bundle_version(&self) -> Result<Option<u64>, SecurityStoreError> {
        SqliteSecurityStore::highest_trust_bundle_version(self)
    }

    fn approval_is_revoked(&self, approval_id: &str) -> Result<bool, SecurityStoreError> {
        SqliteSecurityStore::approval_is_revoked(self, approval_id)
    }

    fn consume_approval(
        &self,
        receipt: ApprovalReceipt<'_>,
    ) -> Result<bool, ApprovalConsumptionError> {
        SqliteSecurityStore::consume_approval(self, receipt)
    }

    fn consume_reviewer_proof(
        &self,
        issuer: &str,
        credential_id: &str,
        proof_id: &str,
        digest: &[u8],
        now: u64,
    ) -> Result<(), SecurityStoreError> {
        SqliteSecurityStore::consume_reviewer_proof(
            self,
            issuer,
            credential_id,
            proof_id,
            digest,
            now,
        )
    }

    fn consume_reviewer_proof_for_operation(
        &self,
        issuer: &str,
        credential_id: &str,
        proof_id: &str,
        digest: &[u8],
        operation_id: &str,
        now: u64,
    ) -> Result<(), SecurityStoreError> {
        SqliteSecurityStore::consume_reviewer_proof_for_operation(
            self,
            issuer,
            credential_id,
            proof_id,
            digest,
            operation_id,
            now,
        )
    }

    fn tenant_membership(
        &self,
        subject: &str,
        tenant_id: &str,
    ) -> Result<Option<(bool, u64, u64)>, SecurityStoreError> {
        SqliteSecurityStore::tenant_membership(self, subject, tenant_id)
    }

    fn apply_signed_revocation(
        &self,
        command_id: &str,
        owner_subject: &str,
        signer_key_id: &str,
        digest: &[u8],
        at: u64,
        target: RevocationTarget,
    ) -> Result<bool, SecurityStoreError> {
        SqliteSecurityStore::apply_signed_revocation(
            self,
            SecurityCommandReceipt {
                command_id,
                owner_subject,
                signer_issuer: "iroka:owner-authority",
                signer_key_id,
                digest,
                at,
            },
            target,
        )
    }
}

#[allow(dead_code)]
fn assert_sqlite_revocation_contract(store: &dyn SecurityStore) {
    let _credential_check: Result<bool, RevocationError> =
        store.credential_revoked("issuer", "credential");
    let _key_check: Result<bool, RevocationError> = store.key_revoked("issuer", "key");
}
