//! Persistence contract for security-critical trust and approval state.
//!
//! Implementations must provide durable, fail-closed semantics. Methods that
//! consume approvals or apply signed revocations MUST perform their final
//! revocation checks, replay/uniqueness checks, and writes in one transaction.

use crate::identity_crypto::RevocationChecker;
use crate::security_store::{
    ApprovalConsumptionError, ApprovalReceipt, RevocationTarget, SecurityStoreError,
};

/// Shared contract implemented by single-node and shared-database adapters.
pub trait SecurityStore: RevocationChecker + Send + Sync {
    /// Persist a verified trust bundle while enforcing monotonic versions.
    /// Same-version retries are valid only when the digest is identical.
    fn install_trust_bundle(
        &self,
        version: u64,
        digest: &[u8],
        issued_at: u64,
        expires_at: u64,
        installed_at: u64,
    ) -> Result<(), SecurityStoreError>;

    /// Return the durable anti-rollback high-water mark.
    fn highest_trust_bundle_version(&self) -> Result<Option<u64>, SecurityStoreError>;

    /// Check whether an approval has been revoked.
    fn approval_is_revoked(&self, approval_id: &str) -> Result<bool, SecurityStoreError>;

    /// Atomically check final signer/approval revocation state and consume the
    /// approval identifier exactly once, persisting its immutable receipt.
    fn consume_approval(
        &self,
        receipt: ApprovalReceipt<'_>,
    ) -> Result<bool, ApprovalConsumptionError>;

    /// Atomically deduplicate a signed security command, apply its revocation
    /// effect, and persist the command record. Returns false for a replay.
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
