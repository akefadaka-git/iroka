//! Persistence contract for security-critical trust and approval state.
//!
//! Implementations must provide durable, fail-closed semantics. Approval
//! consumption and signed revocation application must serialize final
//! revocation checks, replay checks, and writes in one transaction.

use crate::identity_crypto::{RevocationChecker, RevocationError};
use crate::security_store::{
    ApprovalConsumptionError, ApprovalReceipt, RevocationTarget, SecurityStoreError,
    SqliteSecurityStore,
};
use crate::security_store::AuthorityCheckpointStore;

/// Contract for single-node and shared-database security adapters.
/// Revocation lookups are inherited from `RevocationChecker` so every adapter
/// must implement credential and key revocation checks as part of this boundary.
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
    fn tenant_membership(
        &self,
        subject: &str,
        tenant_id: &str,
    ) -> Result<Option<(bool, u64, u64)>, SecurityStoreError>;
    fn consume_reviewer_proof(
        &self, issuer: &str, credential_id: &str, proof_id: &str, digest: &[u8], now: u64,
    ) -> Result<(), SecurityStoreError> {
        SqliteSecurityStore::consume_reviewer_proof(self, issuer, credential_id, proof_id, digest, now)
    }

    fn tenant_membership(&self, subject: &str, tenant_id: &str) -> Result<Option<(bool, u64, u64)>, SecurityStoreError> {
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
            command_id,
            owner_subject,
            signer_key_id,
            digest,
            at,
            target,
        )
    }
}

// Explicit compile-time proof that the SQLite adapter exposes both revocation
// lookups through the contract's RevocationChecker supertrait.
#[allow(dead_code)]
fn assert_sqlite_revocation_contract(store: &dyn SecurityStore) {
    let _credential_check: Result<bool, RevocationError> =
        store.credential_revoked("issuer", "credential");
    let _key_check: Result<bool, RevocationError> = store.key_revoked("issuer", "key");
}
