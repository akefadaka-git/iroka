//! Production G05 composition root.
// Exact-SHA validation trigger; implementation remains at the referenced parent commit.
//!
//! Requires every governance authority explicitly, provisions no local
//! identity/policy/consent/reviewer authority, loads KEKs only from systemd
//! credentials, reconciles deletion tombstones before serving, and exposes
//! authorization-first reads plus durable outbox workers.
//!
//! The caller supplies server-side adapters backed by canonical G01, tenant,
//! G02, G05 consent/reviewer and G11 authorities. No in-memory authority is
//! accepted by this production constructor.

use std::{collections::BTreeMap, path::Path, sync::Arc};

use sha2::{Digest, Sha256};

use iroka_kernel::{
    MemoryLifecycleAuditSink, MemoryLifecycleEvent, SignedReviewerProof, VerifiedPrincipal,
};

use crate::{
    host_key_authority::SystemdCredentialKeyAuthority,
    memory_boundary::{
        BoundaryError, EncryptedMemoryRepository, G02MemoryAuthorization,
        G05DesignatedReviewerAuthority, G05EpisodicConsentAuthority, MemoryAssociatedData,
        MemoryContentCipher, MemoryLifecycleState, MemoryRecordMetadata, Operation,
        ResolvedTenantContext, TenantAuthority,
    },
    memory_crypto::{Aes256GcmSivMemoryCipher, EnvelopeKeyLifecycle},
    memory_workers::{drain_derivative_deletion_outbox, drain_g11_audit_outbox},
    sqlite_memory_repository::SqliteEncryptedMemoryRepository,
};

/// Fully wired, fail-closed G05 runtime. The runtime owns the repository and
/// cipher so the worker path cannot accidentally use a different key authority.
/// Production G05 runtime. The concrete persistence adapter is deliberately
/// private to this crate; callers must use the authorization-enforcing methods
/// on this runtime rather than reaching the SQLite repository directly.
///
/// External API regression checks:
///
/// The concrete SQLite adapter cannot be imported:
///
/// ```compile_fail
/// use iroka_cognitive::sqlite_memory_repository::SqliteEncryptedMemoryRepository;
/// ```
///
/// The runtime does not expose its repository:
///
/// ```compile_fail
/// use iroka_cognitive::production_g05_runtime::ProductionG05Runtime;
///
/// fn bypass(runtime: &ProductionG05Runtime<(), (), (), (), (), ()>) {
///     let _ = runtime.repository();
/// }
/// ```
pub struct ProductionG05Runtime<T, G, C, R, A, D> {
    tenant_authority: T,
    g02: G,
    episodic_consent: C,
    reviewers: R,
    repository: SqliteEncryptedMemoryRepository,
    cipher: Aes256GcmSivMemoryCipher<SystemdCredentialKeyAuthority>,
    audit_sink: A,
    derivative_deletion: D,
    clock: Arc<dyn crate::canonical_g05_adapters::TrustedG05Clock>,
}

impl<T, G, C, R, A, D> ProductionG05Runtime<T, G, C, R, A, D>
where
    T: TenantAuthority,
    G: G02MemoryAuthorization,
    C: G05EpisodicConsentAuthority,
    R: G05DesignatedReviewerAuthority,
    A: MemoryLifecycleAuditSink,
    D: crate::memory_boundary::MemoryDerivativeDeletionAuthority,
{
    /// Open the production encrypted repository and key authority.
    ///
    /// credential_names maps immutable KEK IDs to filenames within systemd's
    /// CREDENTIALS_DIRECTORY. The revocation ledger and tombstone database
    /// must be included in protected backup/restore procedures. Startup fails
    /// if credentials, permissions, databases or recovery are unavailable.
    #[allow(clippy::too_many_arguments)]
    pub fn from_systemd_credentials(
        tenant_authority: T,
        g02: G,
        episodic_consent: C,
        reviewers: R,
        audit_sink: A,
        derivative_deletion: D,
        clock: Arc<dyn crate::canonical_g05_adapters::TrustedG05Clock>,
        current_key_id: &str,
        credential_names: &BTreeMap<String, String>,
        revocation_db_path: impl AsRef<Path>,
        content_db_path: impl AsRef<Path>,
        tombstone_db_path: impl AsRef<Path>,
    ) -> Result<Self, BoundaryError> {
        let keys = SystemdCredentialKeyAuthority::from_systemd_credentials(
            current_key_id,
            credential_names,
            revocation_db_path,
        )?;
        let repository = SqliteEncryptedMemoryRepository::open(content_db_path, tombstone_db_path)?;
        // Reconcile persistent tombstones before any read path can be called.
        repository.recover_and_reconcile()?;

        Ok(Self {
            tenant_authority,
            g02,
            episodic_consent,
            reviewers,
            repository,
            cipher: Aes256GcmSivMemoryCipher::new(keys),
            audit_sink,
            derivative_deletion,
            clock,
        })
    }

    /// Resolve current tenant membership and obtain a fresh canonical G02
    /// decision. The verified principal, not a request field, supplies subject
    /// identity. Resolved tenant/application coordinates are checked before
    /// any repository method is called.
    fn authorize_and_resolve(
        &self,
        principal: &VerifiedPrincipal,
        request: &crate::memory_boundary::AuthorizationRequest,
        now: u64,
    ) -> Result<T::Context, BoundaryError> {
        if request.subject_ref != principal.subject()
            || request.tenant_ref.trim().is_empty()
            || request.application_ref.trim().is_empty()
            || request.correlation_ref.trim().is_empty()
        {
            return Err(BoundaryError::TenantScopeMismatch);
        }

        let tenant = self.tenant_authority.resolve(
            principal,
            Some(&request.tenant_ref),
            &request.application_ref,
        )?;

        if tenant.tenant_ref() != request.tenant_ref
            || tenant.application_ref() != request.application_ref
        {
            return Err(BoundaryError::TenantScopeMismatch);
        }

        self.g02.authorize(principal, &tenant, request, now)?;
        Ok(tenant)
    }

    /// Encrypt and persist a new memory only after fresh tenant/G02 checks.
    /// Episodic capture additionally requires current, purpose-bound G05 opt-in.
    /// The ciphertext and content-free G11 event enter the repository in one
    /// transaction; plaintext is never passed to persistence or audit.
    pub fn insert_authorized(
        &self,
        principal: &VerifiedPrincipal,
        request: &crate::memory_boundary::AuthorizationRequest,
        metadata: &MemoryRecordMetadata,
        plaintext: &[u8],
    ) -> Result<(), BoundaryError> {
        let now = self.clock.unix_seconds()?;
        use crate::memory_boundary::MemoryClass;

        let expected_operation = match metadata.memory_class {
            MemoryClass::Working => Operation::CreateWorking,
            MemoryClass::Episodic => Operation::CreateEpisodic,
            MemoryClass::Durable => Operation::Propose,
        };
        if request.operation != expected_operation
            || metadata.tenant_ref != request.tenant_ref
            || metadata.subject_ref != request.subject_ref
            || metadata.application_ref != request.application_ref
            || metadata.memory_id != request.memory_id.as_deref().unwrap_or_default()
            || metadata.purpose != request.purpose
            || metadata.classification != request.classification
            || metadata.record_version != 1
            || metadata.lifecycle_state
                != match metadata.memory_class {
                    MemoryClass::Durable => MemoryLifecycleState::PendingReview,
                    MemoryClass::Working | MemoryClass::Episodic => MemoryLifecycleState::Active,
                }
            || metadata.expires_at.is_some_and(|expires| now >= expires)
            || (metadata.memory_class != MemoryClass::Durable && metadata.expires_at.is_none())
            || (metadata.memory_class == MemoryClass::Working
                && metadata.classification == crate::memory_boundary::Classification::Restricted)
            || (metadata.memory_class == MemoryClass::Episodic
                && metadata.episodic_consent_ref.is_none())
        {
            return Err(BoundaryError::InvalidRequest);
        }

        self.authorize_and_resolve(principal, request, now)?;
        if metadata.memory_class == MemoryClass::Episodic {
            let consent = metadata
                .episodic_consent_ref
                .as_deref()
                .ok_or(BoundaryError::ConsentRequired)?;
            self.episodic_consent.verify_active_opt_in(
                &crate::memory_boundary::EpisodicConsentRef(consent.to_owned()),
                &metadata.tenant_ref,
                &metadata.subject_ref,
                metadata.purpose,
                now,
            )?;
        }

        let digest_hex = encode_hex(&Sha256::digest(plaintext));
        if digest_hex != metadata.content_sha256 {
            return Err(BoundaryError::IntegrityFailure);
        }
        let payload = self.cipher.seal(plaintext, &associated_data(metadata))?;
        let purpose = purpose_key(metadata.purpose);
        let event = MemoryLifecycleEvent::new(
            memory_created_event_id(
                &metadata.tenant_ref,
                &metadata.memory_id,
                metadata.record_version,
            ),
            "memory.created",
            metadata.memory_id.clone(),
            metadata.tenant_ref.clone(),
            principal.subject().to_owned(),
            purpose,
            metadata.record_version,
            "accepted",
            request.correlation_ref.clone(),
            now,
        );
        self.repository
            .insert_with_audit_outbox(metadata, &payload, &event)
    }

    /// Read metadata only after tenant resolution and G02 authorization.
    pub fn read_metadata_authorized(
        &self,
        principal: &VerifiedPrincipal,
        request: &crate::memory_boundary::AuthorizationRequest,
    ) -> Result<MemoryRecordMetadata, BoundaryError> {
        let now = self.clock.unix_seconds()?;
        if request.operation != Operation::InspectMetadata {
            return Err(BoundaryError::UnsupportedOperation);
        }
        self.authorize_and_resolve(principal, request, now)?;
        let memory_id = request
            .memory_id
            .as_deref()
            .ok_or(BoundaryError::InvalidRequest)?;
        let metadata = self
            .repository
            .read_metadata(&request.tenant_ref, &request.subject_ref, memory_id)?
            .ok_or(BoundaryError::RecordNotFound)?;
        validate_metadata_scope(&metadata, request)?;
        Ok(metadata)
    }

    /// Retrieve ciphertext only after G02 authorization, stored-scope checks,
    /// lifecycle/expiry checks and fresh G05 episodic opt-in verification.
    /// The returned value remains ciphertext.
    pub fn read_payload_authorized(
        &self,
        principal: &VerifiedPrincipal,
        request: &crate::memory_boundary::AuthorizationRequest,
    ) -> Result<
        (
            MemoryRecordMetadata,
            crate::memory_boundary::EncryptedPayload,
        ),
        BoundaryError,
    > {
        let now = self.clock.unix_seconds()?;
        if request.operation != Operation::Retrieve {
            return Err(BoundaryError::UnsupportedOperation);
        }
        self.authorize_and_resolve(principal, request, now)?;
        let memory_id = request
            .memory_id
            .as_deref()
            .ok_or(BoundaryError::InvalidRequest)?;
        let metadata = self
            .repository
            .read_metadata(&request.tenant_ref, &request.subject_ref, memory_id)?
            .ok_or(BoundaryError::RecordNotFound)?;
        validate_metadata_scope(&metadata, request)?;
        if metadata.lifecycle_state != MemoryLifecycleState::Active
            || metadata.expires_at.is_some_and(|expires| now >= expires)
        {
            return Err(BoundaryError::RecordNotFound);
        }
        if metadata.memory_class == crate::memory_boundary::MemoryClass::Episodic {
            let consent = metadata
                .episodic_consent_ref
                .as_deref()
                .ok_or(BoundaryError::ConsentRequired)?;
            self.episodic_consent.verify_active_opt_in(
                &crate::memory_boundary::EpisodicConsentRef(consent.to_owned()),
                &metadata.tenant_ref,
                &metadata.subject_ref,
                metadata.purpose,
                now,
            )?;
        }
        let payload = self.repository.read_payload(
            &metadata.tenant_ref,
            &metadata.subject_ref,
            &metadata.memory_id,
            metadata.record_version,
        )?;
        Ok((metadata, payload))
    }

    /// Reconstruct the complete canonical G05 record only after the existing
    /// authorization-first retrieval path has checked current tenant membership,
    /// G02 scope, lifecycle, expiry, and episodic consent. AEAD authentication and
    /// canonical-envelope validation complete before the record is returned.
    pub fn read_canonical_record_authorized(
        &self,
        principal: &VerifiedPrincipal,
        request: &crate::memory_boundary::AuthorizationRequest,
    ) -> Result<iroka_g05_memory::MemoryRecord, BoundaryError> {
        let (metadata, payload) = self.read_payload_authorized(principal, request)?;
        crate::canonical_g05_record::open_canonical_record(&self.cipher, &metadata, &payload)
    }

    /// Authorized plaintext retrieval. Callers must not log, cache, audit, or
    /// forward plaintext without a separate authorization/effect-boundary grant.
    pub fn open_payload_authorized(
        &self,
        principal: &VerifiedPrincipal,
        request: &crate::memory_boundary::AuthorizationRequest,
    ) -> Result<Vec<u8>, BoundaryError> {
        let (metadata, payload) = self.read_payload_authorized(principal, request)?;
        self.cipher.open(&payload, &associated_data(&metadata))
    }

    /// Authorize the reviewer, durably journal the exact operation, consume
    /// G01/G05 authority idempotently, then atomically activate the encrypted
    /// canonical record and enqueue its content-free G11 event. An exact retry
    /// resumes the same operation; a different receipt cannot reuse it.
    pub fn verify_durable_approval(
        &self,
        request: &crate::memory_boundary::AuthorizationRequest,
        receipt: &crate::memory_boundary::DurableApprovalReceipt,
        reviewer: &VerifiedPrincipal,
    ) -> Result<(), BoundaryError> {
        let now = self.clock.unix_seconds()?;
        if request.operation != Operation::ActivateDurable {
            return Err(BoundaryError::UnsupportedOperation);
        }
        if request.subject_ref.trim().is_empty()
            || request.tenant_ref.trim().is_empty()
            || request.application_ref.trim().is_empty()
            || request.correlation_ref.trim().is_empty()
        {
            return Err(BoundaryError::TenantScopeMismatch);
        }
        let tenant = self.tenant_authority.resolve(
            reviewer,
            Some(&request.tenant_ref),
            &request.application_ref,
        )?;
        if tenant.tenant_ref() != request.tenant_ref
            || tenant.application_ref() != request.application_ref
        {
            return Err(BoundaryError::TenantScopeMismatch);
        }
        self.g02.authorize(reviewer, &tenant, request, now)?;
        self.g02.authorize_organization_scope(
            reviewer,
            &tenant,
            &request.subject_ref,
            request,
            now,
        )?;
        if receipt.tenant_ref != tenant.tenant_ref()
            || receipt.reviewer_ref != reviewer.subject()
            || receipt.organization_ref != request.subject_ref
            || receipt.subject_ref != request.subject_ref
            || receipt.policy_version != iroka_g05_memory::CONTRACT_VERSION
            || receipt.record_version == 0
            || receipt.designation_ref.trim().is_empty()
            || receipt.designation_version == 0
        {
            return Err(BoundaryError::ReviewerNotAuthorized);
        }

        // Decode only the signed envelope; G01 still performs signature,
        // principal, key-binding, revocation, expiry and replay validation.
        let signed: SignedReviewerProof = serde_json::from_slice(&receipt.proof)
            .map_err(|_| BoundaryError::ReviewerNotAuthorized)?;
        if signed.payload.designation_id != receipt.designation_ref
            || signed.payload.designation_version != receipt.designation_version
            || signed.payload.issued_at != receipt.issued_at
            || signed.payload.expires_at != receipt.expires_at
        {
            return Err(BoundaryError::ReviewerNotAuthorized);
        }
        let canonical_receipt = iroka_g05_memory::DurableApprovalReceipt {
            approval_ref: receipt.approval_ref.clone(),
            memory_id: receipt.memory_id.clone(),
            tenant_ref: receipt.tenant_ref.clone(),
            subject_ref: receipt.organization_ref.clone(),
            content_sha256: receipt.content_sha256.clone(),
            reviewer_ref: receipt.reviewer_ref.clone(),
            issued_at: receipt.issued_at,
            expires_at: receipt.expires_at,
            proof_ref: signed.payload.proof_id.clone(),
        };
        let receipt_digest = durable_activation_receipt_digest(receipt)?;
        let memory_id = request
            .memory_id
            .as_deref()
            .ok_or(BoundaryError::InvalidRequest)?;

        // If the atomic repository transaction already committed before a
        // process interruption, the exact receipt is sufficient to recover
        // success after fresh G02 authorization; no authority is re-consumed.
        if self.repository.durable_activation_committed(
            &receipt_digest,
            &request.tenant_ref,
            &request.subject_ref,
            memory_id,
        )? {
            return Ok(());
        }

        let metadata = self
            .repository
            .read_metadata(&request.tenant_ref, &request.subject_ref, memory_id)?
            .ok_or(BoundaryError::RecordNotFound)?;
        validate_metadata_scope(&metadata, request)?;
        if metadata.memory_class != crate::memory_boundary::MemoryClass::Durable
            || metadata.lifecycle_state != MemoryLifecycleState::PendingReview
            || metadata.record_version != receipt.record_version
            || metadata.content_sha256 != receipt.content_sha256
        {
            return Err(BoundaryError::IntegrityFailure);
        }
        let payload = self.repository.read_payload(
            &metadata.tenant_ref,
            &metadata.subject_ref,
            &metadata.memory_id,
            metadata.record_version,
        )?;
        let record =
            crate::canonical_g05_record::open_canonical_record(&self.cipher, &metadata, &payload)?;
        if record.candidate.memory_class != iroka_g05_memory::MemoryClass::Durable
            || record.lifecycle_state != iroka_g05_memory::LifecycleState::PendingReview
            || record.candidate.record_version != receipt.record_version
            || record.candidate.content_sha256 != receipt.content_sha256
            || record.candidate.purpose != canonical_purpose(request.purpose)
            || record.candidate.classification != canonical_classification(request.classification)
        {
            return Err(BoundaryError::IntegrityFailure);
        }

        // This is the same trusted, domain-separated operation ID used inside
        // G01 and G05. It is never accepted from the caller.
        let operation_id = iroka_g05_memory::durable_activation_operation_id(
            &canonical_receipt,
            &record,
            &signed.payload.proof_id,
            &signed.payload.designation_id,
            signed.payload.designation_version,
        );
        let event_id = format!("g05:durable-activated:{operation_id}");
        self.repository.begin_durable_activation(
            &operation_id,
            &receipt_digest,
            &metadata,
            &event_id,
        )?;

        // If a crash happened after G01 consumption, its operation-bound retry
        // revalidates the signed proof and returns a fresh opaque verification
        // token. G05 independently resumes its exact receipt/operation consume.
        self.reviewers
            .verify_and_consume(receipt, reviewer, &tenant, &record, now)?;

        let mut activated = record;
        activated.candidate.record_version = activated
            .candidate
            .record_version
            .checked_add(1)
            .ok_or(BoundaryError::VersionConflict)?;
        activated.lifecycle_state = iroka_g05_memory::LifecycleState::Active;
        activated.approval_ref = Some(receipt.approval_ref.clone());
        activated.approved_by_ref = Some(reviewer.subject().to_owned());
        activated.approved_at = Some(now);
        activated.updated_at = now;

        let mut activated_metadata = metadata;
        activated_metadata.lifecycle_state = MemoryLifecycleState::Active;
        activated_metadata.record_version = activated.candidate.record_version;
        activated_metadata.approval_ref = Some(receipt.approval_ref.clone());
        let activated_payload = crate::canonical_g05_record::seal_canonical_record(
            &self.cipher,
            &activated_metadata,
            &activated,
        )?;
        let event = MemoryLifecycleEvent::new(
            event_id,
            "memory.durable.activated",
            activated.candidate.memory_id.clone(),
            activated.candidate.tenant_ref.clone(),
            reviewer.subject().to_owned(),
            purpose_key(request.purpose),
            activated.candidate.record_version,
            "accepted",
            request.correlation_ref.clone(),
            now,
        );
        self.repository.commit_durable_activation(
            &operation_id,
            &receipt_digest,
            &activated_metadata,
            &activated_payload,
            receipt.record_version,
            &event,
        )
    }

    /// G11 items are acknowledged only after canonical sink acceptance.
    pub fn drain_audit_outbox(&self, limit: u32) -> Result<usize, BoundaryError> {
        drain_g11_audit_outbox(&self.repository, &self.audit_sink, limit)
    }

    /// Derivative and key jobs use the same cipher-owned host key authority
    /// that seals and opens records.
    pub fn drain_deletion_outbox(&self, limit: u32) -> Result<usize, BoundaryError>
    where
        SystemdCredentialKeyAuthority: EnvelopeKeyLifecycle,
    {
        drain_derivative_deletion_outbox(
            &self.repository,
            &self.derivative_deletion,
            &self.cipher,
            limit,
        )
    }

    /// Must complete successfully before request traffic is admitted.
    pub fn recover_and_reconcile(&self) -> Result<(), BoundaryError> {
        self.repository.recover_and_reconcile()
    }

    pub fn tenant_authority(&self) -> &T {
        &self.tenant_authority
    }

    pub fn episodic_consent_authority(&self) -> &C {
        &self.episodic_consent
    }

    pub fn reviewer_authority(&self) -> &R {
        &self.reviewers
    }
}

fn canonical_purpose(value: crate::memory_boundary::Purpose) -> iroka_g05_memory::Purpose {
    match value {
        crate::memory_boundary::Purpose::TaskContinuity => {
            iroka_g05_memory::Purpose::TaskContinuity
        }
        crate::memory_boundary::Purpose::UserPreference => {
            iroka_g05_memory::Purpose::UserPreference
        }
        crate::memory_boundary::Purpose::ProjectContext => {
            iroka_g05_memory::Purpose::ProjectContext
        }
        crate::memory_boundary::Purpose::OrganizationalContext => {
            iroka_g05_memory::Purpose::OrganizationalContext
        }
        crate::memory_boundary::Purpose::OperationalHistory => {
            iroka_g05_memory::Purpose::OperationalHistory
        }
        crate::memory_boundary::Purpose::AuthorizedSystemAssurance => {
            iroka_g05_memory::Purpose::AuthorizedSystemAssurance
        }
    }
}

fn canonical_classification(
    value: crate::memory_boundary::Classification,
) -> iroka_g05_memory::Classification {
    match value {
        crate::memory_boundary::Classification::Public => iroka_g05_memory::Classification::Public,
        crate::memory_boundary::Classification::Internal => {
            iroka_g05_memory::Classification::Internal
        }
        crate::memory_boundary::Classification::Confidential => {
            iroka_g05_memory::Classification::Confidential
        }
        crate::memory_boundary::Classification::Restricted => {
            iroka_g05_memory::Classification::Restricted
        }
    }
}

fn validate_metadata_scope(
    metadata: &MemoryRecordMetadata,
    request: &crate::memory_boundary::AuthorizationRequest,
) -> Result<(), BoundaryError> {
    if metadata.tenant_ref != request.tenant_ref
        || metadata.subject_ref != request.subject_ref
        || metadata.application_ref != request.application_ref
        || metadata.purpose != request.purpose
        || metadata.classification != request.classification
        || request.memory_id.as_deref() != Some(metadata.memory_id.as_str())
    {
        return Err(BoundaryError::TenantScopeMismatch);
    }
    Ok(())
}

fn associated_data(metadata: &MemoryRecordMetadata) -> MemoryAssociatedData {
    MemoryAssociatedData {
        memory_id: metadata.memory_id.clone(),
        tenant_ref: metadata.tenant_ref.clone(),
        subject_ref: metadata.subject_ref.clone(),
        application_ref: metadata.application_ref.clone(),
        purpose: metadata.purpose,
        classification: metadata.classification,
        schema_version: 1,
        record_version: metadata.record_version,
    }
}

fn purpose_key(purpose: crate::memory_boundary::Purpose) -> &'static str {
    use crate::memory_boundary::Purpose;
    match purpose {
        Purpose::TaskContinuity => "TASK_CONTINUITY",
        Purpose::UserPreference => "USER_PREFERENCE",
        Purpose::ProjectContext => "PROJECT_CONTEXT",
        Purpose::OrganizationalContext => "ORGANIZATIONAL_CONTEXT",
        Purpose::OperationalHistory => "OPERATIONAL_HISTORY",
        Purpose::AuthorizedSystemAssurance => "AUTHORIZED_SYSTEM_ASSURANCE",
    }
}

fn durable_activation_receipt_digest(
    receipt: &crate::memory_boundary::DurableApprovalReceipt,
) -> Result<String, BoundaryError> {
    // Bind every runtime receipt coordinate, not only the narrower G05
    // canonical receipt, and then bind the exact signed proof envelope bytes.
    let binding = serde_json::to_vec(&(
        &receipt.approval_ref,
        &receipt.designation_ref,
        receipt.designation_version,
        &receipt.memory_id,
        &receipt.tenant_ref,
        &receipt.organization_ref,
        &receipt.subject_ref,
        receipt.record_version,
        &receipt.content_sha256,
        &receipt.purpose,
        &receipt.classification,
        &receipt.reviewer_ref,
        &receipt.policy_version,
        receipt.issued_at,
        receipt.expires_at,
    ))
    .map_err(|_| BoundaryError::IntegrityFailure)?;

    let mut digest = Sha256::new();
    digest.update(b"IROKA:G05:DURABLE_ACTIVATION:RECEIPT_DIGEST:V1\0");
    digest.update((binding.len() as u64).to_be_bytes());
    digest.update(binding);
    digest.update((receipt.proof.len() as u64).to_be_bytes());
    digest.update(&receipt.proof);
    Ok(encode_hex(&digest.finalize()))
}

fn encode_hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut encoded = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        write!(&mut encoded, "{byte:02x}").expect("writing to String is infallible");
    }
    encoded
}

fn memory_created_event_id(tenant_ref: &str, memory_id: &str, version: u64) -> String {
    let mut hasher = Sha256::new();
    for value in [tenant_ref, memory_id] {
        hasher.update((value.len() as u64).to_be_bytes());
        hasher.update(value.as_bytes());
    }
    hasher.update(version.to_be_bytes());
    format!("g05:memory-created:{}", encode_hex(&hasher.finalize()))
}

#[cfg(test)]
mod durable_receipt_digest_tests {
    use super::durable_activation_receipt_digest;
    use crate::memory_boundary::{Classification, DurableApprovalReceipt, Purpose};

    fn receipt() -> DurableApprovalReceipt {
        DurableApprovalReceipt {
            approval_ref: "approval:one".into(),
            designation_ref: "designation:one".into(),
            designation_version: 3,
            memory_id: "memory:one".into(),
            tenant_ref: "tenant:one".into(),
            organization_ref: "organization:one".into(),
            subject_ref: "subject:one".into(),
            record_version: 4,
            content_sha256: "a".repeat(64),
            purpose: Purpose::OrganizationalContext,
            classification: Classification::Confidential,
            reviewer_ref: "reviewer:one".into(),
            policy_version: iroka_g05_memory::CONTRACT_VERSION.into(),
            issued_at: 120,
            expires_at: 200,
            proof: b"{\"payload\":{\"proof_id\":\"proof:one\"},\"signature\":[1,2,3]}".to_vec(),
        }
    }

    #[test]
    fn committed_receipt_digest_binds_exact_proof_and_every_runtime_receipt_field() {
        let original = receipt();
        let digest = durable_activation_receipt_digest(&original).unwrap();

        let mut changed_proof = original.clone();
        let last = changed_proof.proof.len() - 2;
        changed_proof.proof[last] ^= 1;
        assert_ne!(
            digest,
            durable_activation_receipt_digest(&changed_proof).unwrap()
        );

        let mut changed_version = original.clone();
        changed_version.record_version += 1;
        assert_ne!(
            digest,
            durable_activation_receipt_digest(&changed_version).unwrap()
        );

        let mut changed_purpose = original.clone();
        changed_purpose.purpose = Purpose::ProjectContext;
        assert_ne!(
            digest,
            durable_activation_receipt_digest(&changed_purpose).unwrap()
        );

        let mut changed_designation = original.clone();
        changed_designation.designation_version += 1;
        assert_ne!(
            digest,
            durable_activation_receipt_digest(&changed_designation).unwrap()
        );
    }
}

#[cfg(all(test, feature = "test-support"))]
mod production_runtime_orchestration_tests {
    use super::*;
    use crate::host_key_authority::SystemdCredentialKeyAuthority;
    use crate::memory_boundary::{
        AuthorizationRequest, BoundaryError, Classification, DurableApprovalReceipt,
        EncryptedMemoryRepository, EpisodicConsentRef, G02MemoryAuthorization,
        G05DesignatedReviewerAuthority, G05EpisodicConsentAuthority, MemoryClass,
        MemoryLifecycleState, MemoryRecordMetadata, Operation, Purpose, ResolvedTenantContext,
        TenantAuthority,
    };
    use ed25519_dalek::Signer;
    use iroka_kernel::{
        MemoryAuditError, MemoryLifecycleAuditSink, MemoryLifecycleEvent, ReviewerProofPayload,
        SignedReviewerProof, VerifiedPrincipal,
    };
    use std::{
        collections::BTreeMap,
        sync::{
            atomic::{AtomicUsize, Ordering},
            Mutex,
        },
    };

    const TENANT: &str = "tenant:orchestration";
    const ORGANIZATION: &str = "organization:orchestration";
    const APPLICATION: &str = "application:iroka";
    const MEMORY: &str = "memory:orchestration";
    const REVIEWER: &str = "principal:reviewer";
    const NOW: u64 = 120;

    struct TestTenantContext;
    impl ResolvedTenantContext for TestTenantContext {
        fn tenant_ref(&self) -> &str {
            TENANT
        }
        fn application_ref(&self) -> &str {
            APPLICATION
        }
        fn organization_ref(&self) -> Option<&str> {
            Some(ORGANIZATION)
        }
    }

    struct TestTenantAuthority;
    impl TenantAuthority for TestTenantAuthority {
        type Context = TestTenantContext;
        fn resolve(
            &self,
            _principal: &VerifiedPrincipal,
            tenant_selector: Option<&str>,
            application_ref: &str,
        ) -> Result<Self::Context, BoundaryError> {
            if tenant_selector != Some(TENANT) || application_ref != APPLICATION {
                return Err(BoundaryError::TenantScopeMismatch);
            }
            Ok(TestTenantContext)
        }
    }

    #[derive(Default)]
    struct TestG02 {
        authorizations: AtomicUsize,
        organization_checks: AtomicUsize,
    }
    impl G02MemoryAuthorization for TestG02 {
        fn authorize(
            &self,
            principal: &VerifiedPrincipal,
            tenant: &dyn ResolvedTenantContext,
            request: &AuthorizationRequest,
            _now: u64,
        ) -> Result<(), BoundaryError> {
            if principal.subject() != REVIEWER
                || tenant.tenant_ref() != TENANT
                || !matches!(
                    request.operation,
                    Operation::ActivateDurable | Operation::Retrieve
                )
            {
                return Err(BoundaryError::AuthorizationDenied);
            }
            self.authorizations.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
        fn authorize_organization_scope(
            &self,
            principal: &VerifiedPrincipal,
            _tenant: &dyn ResolvedTenantContext,
            organization_ref: &str,
            _request: &AuthorizationRequest,
            _now: u64,
        ) -> Result<(), BoundaryError> {
            if principal.subject() != REVIEWER || organization_ref != ORGANIZATION {
                return Err(BoundaryError::ReviewerNotAuthorized);
            }
            self.organization_checks.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
    }

    struct TestConsent;
    impl G05EpisodicConsentAuthority for TestConsent {
        fn verify_active_opt_in(
            &self,
            _consent: &EpisodicConsentRef,
            _tenant_ref: &str,
            _subject_ref: &str,
            _purpose: Purpose,
            _now: u64,
        ) -> Result<(), BoundaryError> {
            Err(BoundaryError::ConsentRequired)
        }
        fn grant_opt_in(
            &self,
            _principal: &VerifiedPrincipal,
            _tenant: &dyn ResolvedTenantContext,
            _purpose: Purpose,
            _expires_at: u64,
            _now: u64,
        ) -> Result<EpisodicConsentRef, BoundaryError> {
            Err(BoundaryError::UnsupportedOperation)
        }
        fn withdraw_opt_in(
            &self,
            _principal: &VerifiedPrincipal,
            _tenant: &dyn ResolvedTenantContext,
            _consent: &EpisodicConsentRef,
            _now: u64,
        ) -> Result<(), BoundaryError> {
            Err(BoundaryError::UnsupportedOperation)
        }
    }

    #[derive(Default)]
    struct TestReviewerAuthority {
        consumes: AtomicUsize,
    }
    impl G05DesignatedReviewerAuthority for TestReviewerAuthority {
        fn verify_and_consume(
            &self,
            receipt: &DurableApprovalReceipt,
            reviewer: &VerifiedPrincipal,
            tenant: &dyn ResolvedTenantContext,
            record: &iroka_g05_memory::MemoryRecord,
            now: u64,
        ) -> Result<(), BoundaryError> {
            if receipt.expires_at <= now {
                return Err(BoundaryError::ReviewerNotAuthorized);
            }
            let signed: SignedReviewerProof = serde_json::from_slice(&receipt.proof)
                .map_err(|_| BoundaryError::ReviewerNotAuthorized)?;
            if reviewer.subject() != REVIEWER
                || tenant.tenant_ref() != TENANT
                || receipt.reviewer_ref != REVIEWER
                || receipt.memory_id != MEMORY
                || record.candidate.memory_id != MEMORY
                || record.candidate.record_version != receipt.record_version
                || record.lifecycle_state != iroka_g05_memory::LifecycleState::PendingReview
                || signed.payload.proof_id != "proof:orchestration"
            {
                return Err(BoundaryError::ReviewerNotAuthorized);
            }
            self.consumes.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
    }

    #[derive(Default)]
    struct TestAuditSink {
        events: Mutex<Vec<MemoryLifecycleEvent>>,
        fail: std::sync::atomic::AtomicBool,
    }
    impl MemoryLifecycleAuditSink for TestAuditSink {
        fn append_memory_event(
            &self,
            event: &MemoryLifecycleEvent,
        ) -> Result<(), MemoryAuditError> {
            if self.fail.load(Ordering::SeqCst) {
                return Err(MemoryAuditError::Unavailable);
            }
            self.events
                .lock()
                .map_err(|_| MemoryAuditError::Unavailable)?
                .push(event.clone());
            Ok(())
        }
    }

    struct TestDerivativeDeletion;
    impl crate::memory_boundary::MemoryDerivativeDeletionAuthority for TestDerivativeDeletion {
        fn delete_derivative(
            &self,
            _target: &str,
            _artifact_ref: &str,
            _idempotency_key: &str,
        ) -> Result<(), BoundaryError> {
            Ok(())
        }
    }

    type TestRuntime = ProductionG05Runtime<
        TestTenantAuthority,
        TestG02,
        TestConsent,
        TestReviewerAuthority,
        TestAuditSink,
        TestDerivativeDeletion,
    >;

    struct TestClock(u64);
    impl crate::canonical_g05_adapters::TrustedG05Clock for TestClock {
        fn unix_seconds(&self) -> Result<u64, BoundaryError> {
            Ok(self.0)
        }
    }

    fn runtime_at(now: u64) -> TestRuntime {
        let keys = BTreeMap::from([("test-kek".to_owned(), [0x5a; 32])]);
        let key_authority = SystemdCredentialKeyAuthority::for_test(keys, "test-kek");
        ProductionG05Runtime {
            tenant_authority: TestTenantAuthority,
            g02: TestG02::default(),
            episodic_consent: TestConsent,
            reviewers: TestReviewerAuthority::default(),
            repository: SqliteEncryptedMemoryRepository::open_in_memory().unwrap(),
            cipher: Aes256GcmSivMemoryCipher::new(key_authority),
            audit_sink: TestAuditSink::default(),
            derivative_deletion: TestDerivativeDeletion,
            clock: Arc::new(TestClock(now)),
        }
    }

    fn runtime() -> TestRuntime {
        runtime_at(NOW)
    }

    #[test]
    fn expired_record_read_uses_runtime_clock() {
        let runtime = runtime_at(NOW);
        let principal = VerifiedPrincipal::test_support_from_verified_credential(
            REVIEWER,
            "issuer:orchestration",
            "credential:reviewer",
        );
        let metadata = MemoryRecordMetadata {
            memory_id: MEMORY.into(),
            tenant_ref: TENANT.into(),
            subject_ref: REVIEWER.into(),
            application_ref: APPLICATION.into(),
            memory_class: MemoryClass::Working,
            purpose: Purpose::TaskContinuity,
            classification: Classification::Internal,
            lifecycle_state: MemoryLifecycleState::Active,
            content_sha256: encode_hex(&Sha256::digest(b"expired working memory")),
            provenance_sha256: "provenance-digest".into(),
            record_version: 1,
            expires_at: Some(NOW - 1),
            retention_policy_ref: "retention:working-v1".into(),
            approval_ref: None,
            episodic_consent_ref: None,
        };
        let payload = runtime
            .cipher
            .seal(b"expired working memory", &associated_data(&metadata))
            .unwrap();
        let event = MemoryLifecycleEvent::new(
            "g05:expired-record-created",
            "memory.created",
            MEMORY,
            TENANT,
            REVIEWER,
            "TASK_CONTINUITY",
            1,
            "accepted",
            "trace:expired-record",
            NOW - 10,
        );
        runtime
            .repository
            .insert_with_audit_outbox(&metadata, &payload, &event)
            .unwrap();
        let request = AuthorizationRequest {
            operation: Operation::Retrieve,
            subject_ref: REVIEWER.into(),
            tenant_ref: TENANT.into(),
            application_ref: APPLICATION.into(),
            purpose: Purpose::TaskContinuity,
            classification: Classification::Internal,
            memory_id: Some(MEMORY.into()),
            recipient_refs: Vec::new(),
            correlation_ref: "trace:expired-record-read".into(),
        };

        assert!(matches!(
            runtime.read_payload_authorized(&principal, &request),
            Err(BoundaryError::RecordNotFound),
        ));
    }

    #[test]
    fn expired_reviewer_approval_uses_runtime_clock() {
        let runtime = runtime_at(181);
        let content_sha256 = insert_pending_record(&runtime);
        let reviewer = principal();
        let request = request();
        let receipt = receipt(&content_sha256, &reviewer);

        assert_eq!(
            runtime.verify_durable_approval(&request, &receipt, &reviewer),
            Err(BoundaryError::ReviewerNotAuthorized),
        );
        assert_eq!(runtime.reviewers.consumes.load(Ordering::SeqCst), 0);
        assert!(!runtime
            .repository
            .durable_activation_committed(
                &durable_activation_receipt_digest(&receipt).unwrap(),
                TENANT,
                ORGANIZATION,
                MEMORY,
            )
            .unwrap());
    }

    fn principal() -> VerifiedPrincipal {
        VerifiedPrincipal::test_support_from_verified_credential(
            REVIEWER,
            "issuer:orchestration",
            "credential:reviewer",
        )
    }

    fn request() -> AuthorizationRequest {
        AuthorizationRequest {
            operation: Operation::ActivateDurable,
            subject_ref: ORGANIZATION.to_owned(),
            tenant_ref: TENANT.to_owned(),
            application_ref: APPLICATION.to_owned(),
            purpose: Purpose::OrganizationalContext,
            classification: Classification::Confidential,
            memory_id: Some(MEMORY.to_owned()),
            recipient_refs: Vec::new(),
            correlation_ref: "trace:orchestration".to_owned(),
        }
    }

    fn insert_pending_record(runtime: &TestRuntime) -> String {
        use iroka_g05_memory::{
            LifecycleState, MemoryCandidate, MemoryRecord, Provenance, ProvenanceKind,
            CONTRACT_VERSION, RECORD_SCHEMA_ID,
        };
        let content = "orchestration fixture: reviewed durable memory";
        let content_sha256 = iroka_g05_memory::sha256_hex(content.as_bytes());
        let provenance = Provenance {
            kind: ProvenanceKind::UserExplicit,
            source_refs: vec!["source:orchestration".into()],
            source_revision_refs: vec!["revision:1".into()],
            derived_from: Vec::new(),
            recorded_by_ref: "principal:author".into(),
            recorded_at: 100,
        };
        let provenance_bytes = serde_jcs::to_vec(&provenance).unwrap();
        let candidate = MemoryCandidate {
            schema_id: RECORD_SCHEMA_ID.into(),
            contract_version: CONTRACT_VERSION.into(),
            memory_id: MEMORY.into(),
            tenant_ref: TENANT.into(),
            subject_ref: ORGANIZATION.into(),
            actor_ref: "principal:author".into(),
            memory_class: iroka_g05_memory::MemoryClass::Durable,
            content: content.into(),
            content_sha256: content_sha256.clone(),
            purpose: iroka_g05_memory::Purpose::OrganizationalContext,
            classification: iroka_g05_memory::Classification::Confidential,
            provenance,
            confidence_milli: Some(950),
            created_at: 100,
            expires_at: None,
            retention_policy_ref: "retention:durable-v1".into(),
            episodic_opt_in_ref: None,
            record_version: 1,
        };
        let record = MemoryRecord {
            candidate,
            lifecycle_state: LifecycleState::PendingReview,
            approval_ref: None,
            approved_by_ref: None,
            approved_at: None,
            updated_at: 100,
        };
        let metadata = MemoryRecordMetadata {
            memory_id: MEMORY.into(),
            tenant_ref: TENANT.into(),
            subject_ref: ORGANIZATION.into(),
            application_ref: APPLICATION.into(),
            memory_class: MemoryClass::Durable,
            purpose: Purpose::OrganizationalContext,
            classification: Classification::Confidential,
            lifecycle_state: MemoryLifecycleState::PendingReview,
            content_sha256: content_sha256.clone(),
            provenance_sha256: encode_hex(&Sha256::digest(&provenance_bytes)),
            record_version: 1,
            expires_at: None,
            retention_policy_ref: "retention:durable-v1".into(),
            approval_ref: None,
            episodic_consent_ref: None,
        };
        let payload =
            crate::canonical_g05_record::seal_canonical_record(&runtime.cipher, &metadata, &record)
                .unwrap();
        let created = MemoryLifecycleEvent::new(
            "g05:created:orchestration",
            "memory.created",
            MEMORY,
            TENANT,
            "principal:author",
            "ORGANIZATIONAL_CONTEXT",
            1,
            "accepted",
            "trace:orchestration",
            100,
        );
        runtime
            .repository
            .insert_with_audit_outbox(&metadata, &payload, &created)
            .unwrap();
        content_sha256
    }

    fn receipt(content_sha256: &str, reviewer: &VerifiedPrincipal) -> DurableApprovalReceipt {
        let payload = ReviewerProofPayload {
            proof_id: "proof:orchestration".into(),
            issuer: reviewer.issuer().into(),
            subject: reviewer.subject().into(),
            credential_id: reviewer.credential_id().into(),
            reviewer_id: REVIEWER.into(),
            designation_id: "designation:orchestration".into(),
            designation_version: 7,
            key_id: "reviewer-key:orchestration".into(),
            approval_id: "approval:orchestration".into(),
            tenant_id: TENANT.into(),
            organization_id: ORGANIZATION.into(),
            memory_id: MEMORY.into(),
            record_version: 1,
            content_sha256: content_sha256.into(),
            purpose: "ORGANIZATIONAL_CONTEXT".into(),
            classification: "CONFIDENTIAL".into(),
            capability: "g05.memory.activate_durable".into(),
            resource: MEMORY.into(),
            policy_version: iroka_g05_memory::CONTRACT_VERSION.into(),
            issued_at: 110,
            expires_at: 180,
        };
        let signed = SignedReviewerProof::from_signature(payload, vec![0; 64]);
        DurableApprovalReceipt {
            approval_ref: "approval:orchestration".into(),
            designation_ref: "designation:orchestration".into(),
            designation_version: 7,
            memory_id: MEMORY.into(),
            tenant_ref: TENANT.into(),
            organization_ref: ORGANIZATION.into(),
            subject_ref: ORGANIZATION.into(),
            record_version: 1,
            content_sha256: content_sha256.into(),
            purpose: Purpose::OrganizationalContext,
            classification: Classification::Confidential,
            reviewer_ref: REVIEWER.into(),
            policy_version: iroka_g05_memory::CONTRACT_VERSION.into(),
            issued_at: 110,
            expires_at: 180,
            proof: serde_json::to_vec(&signed).unwrap(),
        }
    }

    #[test]
    fn production_runtime_composes_authorization_record_reconstruction_authority_and_atomic_activation(
    ) {
        let runtime = runtime();
        let content_sha256 = insert_pending_record(&runtime);
        let reviewer = principal();
        let request = request();
        let receipt = receipt(&content_sha256, &reviewer);

        runtime
            .verify_durable_approval(&request, &receipt, &reviewer)
            .unwrap();

        let metadata = runtime
            .repository
            .read_metadata(TENANT, ORGANIZATION, MEMORY)
            .unwrap()
            .unwrap();
        assert_eq!(metadata.lifecycle_state, MemoryLifecycleState::Active);
        assert_eq!(metadata.record_version, 2);
        assert_eq!(
            metadata.approval_ref.as_deref(),
            Some("approval:orchestration")
        );
        let payload = runtime
            .repository
            .read_payload(TENANT, ORGANIZATION, MEMORY, 2)
            .unwrap();
        let activated = crate::canonical_g05_record::open_canonical_record(
            &runtime.cipher,
            &metadata,
            &payload,
        )
        .unwrap();
        assert_eq!(
            activated.lifecycle_state,
            iroka_g05_memory::LifecycleState::Active
        );
        assert_eq!(activated.approved_by_ref.as_deref(), Some(REVIEWER));
        assert_eq!(activated.approved_at, Some(NOW));
        assert_eq!(activated.candidate.record_version, 2);

        assert_eq!(runtime.reviewers.consumes.load(Ordering::SeqCst), 1);
        assert_eq!(runtime.g02.authorizations.load(Ordering::SeqCst), 1);
        assert_eq!(runtime.g02.organization_checks.load(Ordering::SeqCst), 1);
        assert_eq!(runtime.drain_audit_outbox(10).unwrap(), 2);
        let events = runtime.audit_sink.events.lock().unwrap();
        assert_eq!(
            events
                .iter()
                .filter(|event| event.event_type == "memory.durable.activated")
                .count(),
            1
        );
        assert_eq!(
            events
                .iter()
                .find(|event| event.event_type == "memory.durable.activated")
                .unwrap()
                .record_version,
            2
        );
        drop(events);

        runtime
            .verify_durable_approval(&request, &receipt, &reviewer)
            .unwrap();
        assert_eq!(runtime.reviewers.consumes.load(Ordering::SeqCst), 1);
        assert_eq!(runtime.g02.authorizations.load(Ordering::SeqCst), 2);
        assert_eq!(runtime.drain_audit_outbox(10).unwrap(), 0);

        let mut replay = receipt.clone();
        replay.proof.push(b' ');
        assert_eq!(
            runtime.verify_durable_approval(&request, &replay, &reviewer),
            Err(BoundaryError::IntegrityFailure),
        );
        assert_eq!(runtime.reviewers.consumes.load(Ordering::SeqCst), 1);
    }

    // Real-authority composition fixture. G01 signature verification and its
    // operation-bound SQLite consumption share the same store as the real G05
    // designation/approval registry. The only test doubles are deployment-owned
    // tenant/G02 ports and the controlled interruption wrapper.
    struct ReviewerBindings([u8; 32]);
    impl iroka_kernel::ReviewerKeyBindingResolver for ReviewerBindings {
        fn resolve_current_binding(
            &self,
            _issuer: &str,
            _subject: &str,
            _credential_id: &str,
            _key_id: &str,
            now: u64,
        ) -> Result<Option<iroka_kernel::ReviewerKeyBinding>, iroka_kernel::ReviewerProofError>
        {
            Ok(Some(iroka_kernel::ReviewerKeyBinding {
                public_key: self.0,
                not_before: 100,
                not_after: 200,
                revoked: false,
                credential_revoked: false,
                resolved_at: now,
            }))
        }
    }

    struct AllowDesignationKey;
    impl iroka_g05_memory::ReviewerDesignationKeyResolver for AllowDesignationKey {
        fn validate_reviewer_key_binding(
            &self,
            reviewer: &str,
            key_ref: &str,
            _now: u64,
        ) -> Result<(), iroka_g05_memory::G05Error> {
            if reviewer == REVIEWER && key_ref == "reviewer-key:orchestration" {
                Ok(())
            } else {
                Err(iroka_g05_memory::G05Error::ReviewerNotAuthorized)
            }
        }
    }

    struct AllowRegistryG02;
    impl iroka_g05_memory::G02AuthorizationAuthority for AllowRegistryG02 {
        fn authorize_g05(
            &self,
            _request: &iroka_g05_memory::AuthorizationRequest,
        ) -> Result<(), iroka_g05_memory::G05Error> {
            Ok(())
        }
        fn authorize_organization_scope(
            &self,
            _request: &iroka_g05_memory::AuthorizationRequest,
            _organization_ref: &str,
        ) -> Result<(), iroka_g05_memory::G05Error> {
            Ok(())
        }
    }

    #[derive(Clone, Copy)]
    enum InterruptAfter {
        G01,
        G05,
    }

    struct RealReviewerAuthority {
        canonical: crate::canonical_g05_adapters::CanonicalG05ReviewerAuthority<
            ReviewerBindings,
            AllowDesignationKey,
        >,
        g01: iroka_g05_memory::KernelG01ReviewerProofAdapter<ReviewerBindings, AllowDesignationKey>,
        interrupt_once: std::sync::atomic::AtomicUsize,
    }

    impl G05DesignatedReviewerAuthority for RealReviewerAuthority {
        fn verify_and_consume(
            &self,
            receipt: &DurableApprovalReceipt,
            reviewer: &VerifiedPrincipal,
            tenant: &dyn ResolvedTenantContext,
            record: &iroka_g05_memory::MemoryRecord,
            now: u64,
        ) -> Result<(), BoundaryError> {
            let stage = self.interrupt_once.swap(0, Ordering::SeqCst);
            if stage == 1 {
                let signed: SignedReviewerProof = serde_json::from_slice(&receipt.proof)
                    .map_err(|_| BoundaryError::ReviewerNotAuthorized)?;
                let canonical_receipt = iroka_g05_memory::DurableApprovalReceipt {
                    approval_ref: receipt.approval_ref.clone(),
                    memory_id: receipt.memory_id.clone(),
                    tenant_ref: receipt.tenant_ref.clone(),
                    subject_ref: receipt.organization_ref.clone(),
                    content_sha256: receipt.content_sha256.clone(),
                    reviewer_ref: receipt.reviewer_ref.clone(),
                    issued_at: receipt.issued_at,
                    expires_at: receipt.expires_at,
                    proof_ref: signed.payload.proof_id.clone(),
                };
                // Exercise the actual G01 signature/binding/scope verifier and
                // durable proof-consumption store, then simulate process loss
                // before the G05 registry is entered.
                self.g01
                    .verify_signed_approval(&signed, reviewer, &canonical_receipt, record, now)
                    .map_err(|_| BoundaryError::ReviewerNotAuthorized)?;
                return Err(BoundaryError::ApprovalUnavailable);
            }
            self.canonical
                .verify_and_consume(receipt, reviewer, tenant, record, now)?;
            if stage == 2 {
                // Both real authorities have consumed their operation-bound
                // evidence; simulate loss before the encrypted record CAS.
                return Err(BoundaryError::ApprovalUnavailable);
            }
            Ok(())
        }
    }

    type RealRuntime = ProductionG05Runtime<
        TestTenantAuthority,
        TestG02,
        TestConsent,
        RealReviewerAuthority,
        TestAuditSink,
        TestDerivativeDeletion,
    >;

    struct RealFixture {
        runtime: RealRuntime,
        reviewer: VerifiedPrincipal,
        reviewer_signer: ed25519_dalek::SigningKey,
        receipt: DurableApprovalReceipt,
    }

    const REAL_AUTHORITY_CONTENT: &str = "real authority orchestration content";

    struct PersistentAuthorityPaths {
        root: std::path::PathBuf,
        security: std::path::PathBuf,
        registry: std::path::PathBuf,
        content: std::path::PathBuf,
        tombstone: std::path::PathBuf,
    }

    impl PersistentAuthorityPaths {
        fn new() -> Self {
            static NEXT: AtomicUsize = AtomicUsize::new(1);
            let root = std::env::temp_dir().join(format!(
                "iroka-g05-restart-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::SeqCst),
            ));
            std::fs::create_dir(&root).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
            }
            Self {
                security: root.join("g01-security.sqlite"),
                registry: root.join("g05-authority.sqlite"),
                content: root.join("g05-content.sqlite"),
                tombstone: root.join("g05-tombstones.sqlite"),
                root,
            }
        }
    }

    impl Drop for PersistentAuthorityPaths {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }

    fn real_fixture(interrupt: Option<InterruptAfter>) -> RealFixture {
        real_fixture_with_paths(interrupt, None, true)
    }

    fn real_fixture_with_paths(
        interrupt: Option<InterruptAfter>,
        paths: Option<&PersistentAuthorityPaths>,
        initialize_authorities: bool,
    ) -> RealFixture {
        use ed25519_dalek::{Signer, SigningKey};
        use iroka_kernel::{
            OwnerApprovalVerifier, OwnerSecurityAction, OwnerSecurityCommandPayload,
            ReviewerProofPayload, ReviewerProofVerifier, SignedOwnerSecurityCommand,
            SignedReviewerProof, SqliteSecurityStore, TenantMembershipResolver, TrustedOwnerKey,
        };
        use std::sync::Arc;

        let owner_signer = SigningKey::from_bytes(&[73u8; 32]);
        let reviewer_signer = SigningKey::from_bytes(&[91u8; 32]);
        let security_store = Arc::new(match paths {
            Some(paths) => SqliteSecurityStore::open(&paths.security).unwrap(),
            None => SqliteSecurityStore::open_in_memory().unwrap(),
        });
        let owner_verifier = OwnerApprovalVerifier::new(
            vec![TrustedOwnerKey {
                owner_subject: "owner:orchestration".into(),
                key_id: "owner-key:orchestration".into(),
                public_key: owner_signer.verifying_key().to_bytes(),
                not_before: 100,
                not_after: 300,
            }],
            security_store.clone(),
        )
        .unwrap();
        let owner = VerifiedPrincipal::test_support_from_verified_credential(
            "owner:orchestration",
            "issuer:owner",
            "credential:owner",
        );
        let membership_payload = OwnerSecurityCommandPayload {
            command_id: "membership:orchestration".into(),
            owner_subject: "owner:orchestration".into(),
            key_id: "owner-key:orchestration".into(),
            issued_at: 100,
            expires_at: 250,
            action: OwnerSecurityAction::SetTenantMembership {
                subject: "owner:orchestration".into(),
                tenant_id: TENANT.into(),
                active: true,
                version: 1,
                reason: "real G05 orchestration fixture".into(),
            },
        };
        let membership_signature = owner_signer
            .sign(&membership_payload.signing_bytes().unwrap())
            .to_bytes()
            .to_vec();
        if initialize_authorities {
            owner_verifier
                .apply_security_command(
                    &SignedOwnerSecurityCommand::from_signature(
                        membership_payload,
                        membership_signature,
                    ),
                    110,
                )
                .unwrap();
        }
        let tenant_resolver = TenantMembershipResolver::new(security_store.clone());
        let owner_tenant = tenant_resolver.resolve(&owner, TENANT, 110, 60).unwrap();

        let reviewer = VerifiedPrincipal::test_support_from_verified_credential(
            REVIEWER,
            "issuer:orchestration",
            "credential:reviewer",
        );
        let g01 = iroka_g05_memory::KernelG01ReviewerProofAdapter::new(
            ReviewerProofVerifier::new(
                ReviewerBindings(reviewer_signer.verifying_key().to_bytes()),
                security_store.clone(),
            ),
            AllowDesignationKey,
        );
        let registry = match paths {
            Some(paths) => {
                iroka_g05_memory::SqliteG05AuthorityRegistry::open(&paths.registry).unwrap()
            }
            None => iroka_g05_memory::SqliteG05AuthorityRegistry::open_in_memory().unwrap(),
        };
        if initialize_authorities {
            registry
                .designate_reviewer(
                    &owner,
                    &owner_tenant,
                    ORGANIZATION,
                    REVIEWER,
                    "reviewer-key:orchestration",
                    "designation:orchestration",
                    7,
                    100,
                    200,
                    110,
                    &AllowRegistryG02,
                    &g01,
                )
                .unwrap();
        }

        let content_sha256 = encode_hex(&Sha256::digest(REAL_AUTHORITY_CONTENT.as_bytes()));
        let proof_payload = ReviewerProofPayload {
            proof_id: "proof:real-orchestration".into(),
            issuer: reviewer.issuer().into(),
            subject: reviewer.subject().into(),
            credential_id: reviewer.credential_id().into(),
            reviewer_id: REVIEWER.into(),
            designation_id: "designation:orchestration".into(),
            designation_version: 7,
            key_id: "reviewer-key:orchestration".into(),
            approval_id: "approval:real-orchestration".into(),
            tenant_id: TENANT.into(),
            organization_id: ORGANIZATION.into(),
            memory_id: MEMORY.into(),
            record_version: 1,
            content_sha256: content_sha256.clone(),
            purpose: "ORGANIZATIONAL_CONTEXT".into(),
            classification: "CONFIDENTIAL".into(),
            capability: "g05.memory.durable.approve".into(),
            resource: format!(
                "g05:durable-approval:{TENANT}:{ORGANIZATION}:{MEMORY}:v1:{content_sha256}"
            ),
            policy_version: iroka_g05_memory::CONTRACT_VERSION.into(),
            issued_at: 110,
            expires_at: 180,
        };
        let proof_signature = reviewer_signer
            .sign(&proof_payload.signing_bytes().unwrap())
            .to_bytes()
            .to_vec();
        let signed = SignedReviewerProof::from_signature(proof_payload, proof_signature);
        let receipt = DurableApprovalReceipt {
            approval_ref: "approval:real-orchestration".into(),
            designation_ref: "designation:orchestration".into(),
            designation_version: 7,
            memory_id: MEMORY.into(),
            tenant_ref: TENANT.into(),
            organization_ref: ORGANIZATION.into(),
            subject_ref: ORGANIZATION.into(),
            record_version: 1,
            content_sha256,
            purpose: Purpose::OrganizationalContext,
            classification: Classification::Confidential,
            reviewer_ref: REVIEWER.into(),
            policy_version: iroka_g05_memory::CONTRACT_VERSION.into(),
            issued_at: 110,
            expires_at: 180,
            proof: serde_json::to_vec(&signed).unwrap(),
        };

        let canonical_g01 = iroka_g05_memory::KernelG01ReviewerProofAdapter::new(
            ReviewerProofVerifier::new(
                ReviewerBindings(reviewer_signer.verifying_key().to_bytes()),
                security_store,
            ),
            AllowDesignationKey,
        );
        let canonical = crate::canonical_g05_adapters::CanonicalG05ReviewerAuthority::new(
            registry,
            canonical_g01,
        );
        let fail_stage = match interrupt {
            Some(InterruptAfter::G01) => 1,
            Some(InterruptAfter::G05) => 2,
            None => 0,
        };
        let reviewers = RealReviewerAuthority {
            canonical,
            g01,
            interrupt_once: std::sync::atomic::AtomicUsize::new(fail_stage),
        };
        let keys = BTreeMap::from([("test-kek".to_owned(), [0x5a; 32])]);
        let key_authority = SystemdCredentialKeyAuthority::for_test(keys, "test-kek");
        let repository = match paths {
            Some(paths) => {
                SqliteEncryptedMemoryRepository::open(&paths.content, &paths.tombstone).unwrap()
            }
            None => SqliteEncryptedMemoryRepository::open_in_memory().unwrap(),
        };
        repository.recover_and_reconcile().unwrap();
        let runtime = ProductionG05Runtime {
            tenant_authority: TestTenantAuthority,
            g02: TestG02::default(),
            episodic_consent: TestConsent,
            reviewers,
            repository,
            cipher: Aes256GcmSivMemoryCipher::new(key_authority),
            audit_sink: TestAuditSink::default(),
            derivative_deletion: TestDerivativeDeletion,
            clock: Arc::new(TestClock(150)),
        };
        RealFixture {
            runtime,
            reviewer,
            reviewer_signer,
            receipt,
        }
    }

    fn insert_real_pending_record(runtime: &RealRuntime, digest: &str) {
        use iroka_g05_memory::{
            LifecycleState, MemoryCandidate, MemoryRecord, Provenance, ProvenanceKind,
            CONTRACT_VERSION, RECORD_SCHEMA_ID,
        };
        let provenance = Provenance {
            kind: ProvenanceKind::OwnerApproved,
            source_refs: vec!["source:real-orchestration".into()],
            source_revision_refs: vec!["revision:1".into()],
            derived_from: Vec::new(),
            recorded_by_ref: "principal:author".into(),
            recorded_at: 100,
        };
        let provenance_bytes = serde_jcs::to_vec(&provenance).unwrap();
        let record = MemoryRecord {
            candidate: MemoryCandidate {
                schema_id: RECORD_SCHEMA_ID.into(),
                contract_version: CONTRACT_VERSION.into(),
                memory_id: MEMORY.into(),
                tenant_ref: TENANT.into(),
                subject_ref: ORGANIZATION.into(),
                actor_ref: "principal:author".into(),
                memory_class: iroka_g05_memory::MemoryClass::Durable,
                content: REAL_AUTHORITY_CONTENT.into(),
                content_sha256: digest.into(),
                purpose: iroka_g05_memory::Purpose::OrganizationalContext,
                classification: iroka_g05_memory::Classification::Confidential,
                provenance,
                confidence_milli: Some(950),
                created_at: 100,
                expires_at: None,
                retention_policy_ref: "retention:durable-v1".into(),
                episodic_opt_in_ref: None,
                record_version: 1,
            },
            lifecycle_state: LifecycleState::PendingReview,
            approval_ref: None,
            approved_by_ref: None,
            approved_at: None,
            updated_at: 100,
        };
        let metadata = MemoryRecordMetadata {
            memory_id: MEMORY.into(),
            tenant_ref: TENANT.into(),
            subject_ref: ORGANIZATION.into(),
            application_ref: APPLICATION.into(),
            memory_class: MemoryClass::Durable,
            purpose: Purpose::OrganizationalContext,
            classification: Classification::Confidential,
            lifecycle_state: MemoryLifecycleState::PendingReview,
            content_sha256: digest.into(),
            provenance_sha256: encode_hex(&Sha256::digest(&provenance_bytes)),
            record_version: 1,
            expires_at: None,
            retention_policy_ref: "retention:durable-v1".into(),
            approval_ref: None,
            episodic_consent_ref: None,
        };
        let payload =
            crate::canonical_g05_record::seal_canonical_record(&runtime.cipher, &metadata, &record)
                .unwrap();
        let created = MemoryLifecycleEvent::new(
            "g05:created:real-orchestration",
            "memory.created",
            MEMORY,
            TENANT,
            "principal:author",
            "ORGANIZATIONAL_CONTEXT",
            1,
            "accepted",
            "trace:real-orchestration",
            100,
        );
        runtime
            .repository
            .insert_with_audit_outbox(&metadata, &payload, &created)
            .unwrap();
    }

    #[test]
    fn real_g01_and_g05_authorities_recover_after_g01_consumption_interruption() {
        let fixture = real_fixture(Some(InterruptAfter::G01));
        insert_real_pending_record(&fixture.runtime, &fixture.receipt.content_sha256);
        let req = request();
        assert_eq!(
            fixture
                .runtime
                .verify_durable_approval(&req, &fixture.receipt, &fixture.reviewer),
            Err(BoundaryError::ApprovalUnavailable),
        );
        let still_pending = fixture
            .runtime
            .repository
            .read_metadata(TENANT, ORGANIZATION, MEMORY)
            .unwrap()
            .unwrap();
        assert_eq!(still_pending.record_version, 1);
        assert_eq!(
            still_pending.lifecycle_state,
            MemoryLifecycleState::PendingReview
        );

        fixture
            .runtime
            .verify_durable_approval(&req, &fixture.receipt, &fixture.reviewer)
            .unwrap();
        let active = fixture
            .runtime
            .repository
            .read_metadata(TENANT, ORGANIZATION, MEMORY)
            .unwrap()
            .unwrap();
        assert_eq!(active.record_version, 2);
        assert_eq!(active.lifecycle_state, MemoryLifecycleState::Active);
    }

    #[test]
    fn real_g01_and_g05_authorities_recover_after_g05_consumption_interruption() {
        let fixture = real_fixture(Some(InterruptAfter::G05));
        insert_real_pending_record(&fixture.runtime, &fixture.receipt.content_sha256);
        let req = request();
        assert_eq!(
            fixture
                .runtime
                .verify_durable_approval(&req, &fixture.receipt, &fixture.reviewer),
            Err(BoundaryError::ApprovalUnavailable),
        );
        // A fresh G01 proof ID cannot reuse the already-consumed G05 approval
        // reference. Re-sign the changed payload so this reaches G05 replay
        // detection rather than failing G01 signature verification.
        let mut replay = fixture.receipt.clone();
        let mut signed: iroka_kernel::SignedReviewerProof =
            serde_json::from_slice(&replay.proof).unwrap();
        signed.payload.proof_id = "proof:real-orchestration-replay".into();
        let signature = fixture
            .reviewer_signer
            .sign(&signed.payload.signing_bytes().unwrap())
            .to_bytes()
            .to_vec();
        let replay_signed =
            iroka_kernel::SignedReviewerProof::from_signature(signed.payload, signature);
        replay.proof = serde_json::to_vec(&replay_signed).unwrap();
        assert_eq!(
            fixture
                .runtime
                .verify_durable_approval(&req, &replay, &fixture.reviewer),
            Err(BoundaryError::ApprovalReplay),
        );

        // The original exact proof/operation remains recoverable after the
        // rejected fresh-proof attempt.
        fixture
            .runtime
            .verify_durable_approval(&req, &fixture.receipt, &fixture.reviewer)
            .unwrap();
        let active = fixture
            .runtime
            .repository
            .read_metadata(TENANT, ORGANIZATION, MEMORY)
            .unwrap()
            .unwrap();
        assert_eq!(active.record_version, 2);
    }

    #[test]
    fn real_authority_activation_keeps_one_g11_event_when_delivery_fails_and_retries() {
        let fixture = real_fixture(None);
        insert_real_pending_record(&fixture.runtime, &fixture.receipt.content_sha256);
        fixture
            .runtime
            .verify_durable_approval(&request(), &fixture.receipt, &fixture.reviewer)
            .unwrap();
        fixture
            .runtime
            .audit_sink
            .fail
            .store(true, Ordering::SeqCst);
        assert!(fixture.runtime.drain_audit_outbox(10).is_err());
        fixture
            .runtime
            .audit_sink
            .fail
            .store(false, Ordering::SeqCst);
        assert_eq!(fixture.runtime.drain_audit_outbox(10).unwrap(), 2);
        assert_eq!(fixture.runtime.drain_audit_outbox(10).unwrap(), 0);
        let events = fixture.runtime.audit_sink.events.lock().unwrap();
        assert_eq!(
            events
                .iter()
                .filter(|e| e.event_type == "memory.durable.activated")
                .count(),
            1
        );
    }

    #[test]
    fn real_authority_exact_receipt_retry_is_idempotent_and_altered_proof_is_rejected() {
        let fixture = real_fixture(None);
        insert_real_pending_record(&fixture.runtime, &fixture.receipt.content_sha256);
        let req = request();
        fixture
            .runtime
            .verify_durable_approval(&req, &fixture.receipt, &fixture.reviewer)
            .unwrap();
        fixture
            .runtime
            .verify_durable_approval(&req, &fixture.receipt, &fixture.reviewer)
            .unwrap();
        let mut altered = fixture.receipt.clone();
        altered.proof.push(b' ');
        assert_eq!(
            fixture
                .runtime
                .verify_durable_approval(&req, &altered, &fixture.reviewer),
            Err(BoundaryError::IntegrityFailure),
        );
        let active = fixture
            .runtime
            .repository
            .read_metadata(TENANT, ORGANIZATION, MEMORY)
            .unwrap()
            .unwrap();
        assert_eq!(active.record_version, 2);
    }

    #[test]
    fn real_g01_g05_and_encrypted_repository_recover_after_process_restart() {
        let paths = PersistentAuthorityPaths::new();

        // First process: bootstrap authorities and persist the pending record.
        // Interrupt after both G01 and G05 durably consume the signed approval.
        let first = real_fixture_with_paths(Some(InterruptAfter::G05), Some(&paths), true);
        insert_real_pending_record(&first.runtime, &first.receipt.content_sha256);
        let req = request();
        assert_eq!(
            first
                .runtime
                .verify_durable_approval(&req, &first.receipt, &first.reviewer),
            Err(BoundaryError::ApprovalUnavailable),
        );
        let pending = first
            .runtime
            .repository
            .read_metadata(TENANT, ORGANIZATION, MEMORY)
            .unwrap()
            .unwrap();
        assert_eq!(pending.lifecycle_state, MemoryLifecycleState::PendingReview);
        assert_eq!(pending.record_version, 1);
        drop(first);

        // Reconstruct every adapter and repository from the same durable files.
        // No bootstrap command or reviewer designation is replayed.
        let recovered = real_fixture_with_paths(None, Some(&paths), false);
        let recovered_request = request();
        recovered
            .runtime
            .verify_durable_approval(&recovered_request, &recovered.receipt, &recovered.reviewer)
            .unwrap();
        recovered
            .runtime
            .verify_durable_approval(&recovered_request, &recovered.receipt, &recovered.reviewer)
            .unwrap();

        let active = recovered
            .runtime
            .repository
            .read_metadata(TENANT, ORGANIZATION, MEMORY)
            .unwrap()
            .unwrap();
        assert_eq!(active.lifecycle_state, MemoryLifecycleState::Active);
        assert_eq!(active.record_version, 2);
        let payload = recovered
            .runtime
            .repository
            .read_payload(TENANT, ORGANIZATION, MEMORY, 2)
            .unwrap();
        let canonical = crate::canonical_g05_record::open_canonical_record(
            &recovered.runtime.cipher,
            &active,
            &payload,
        )
        .unwrap();
        assert_eq!(
            canonical.lifecycle_state,
            iroka_g05_memory::LifecycleState::Active
        );
        assert_eq!(canonical.candidate.record_version, 2);
        assert_eq!(canonical.approved_by_ref.as_deref(), Some(REVIEWER));

        // A conflicting record-version binding is not an exact retry.
        let mut conflict = recovered.receipt.clone();
        conflict.record_version = 2;
        assert_eq!(
            recovered.runtime.verify_durable_approval(
                &recovered_request,
                &conflict,
                &recovered.reviewer
            ),
            Err(BoundaryError::IntegrityFailure),
        );
        let still_active = recovered
            .runtime
            .repository
            .read_metadata(TENANT, ORGANIZATION, MEMORY)
            .unwrap()
            .unwrap();
        assert_eq!(still_active.record_version, 2);
        assert_eq!(still_active.lifecycle_state, MemoryLifecycleState::Active);

        // Confirm that G01 and G05 consumption survived reopen and was not
        // duplicated by the recovery retry.
        let security = rusqlite::Connection::open(&paths.security).unwrap();
        let g01_count: i64 = security
            .query_row(
                "SELECT COUNT(*) FROM reviewer_proof_consumptions WHERE proof_id=?1",
                ["proof:real-orchestration"],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(g01_count, 1);

        let g05 = rusqlite::Connection::open(&paths.registry).unwrap();
        let g05_count: i64 = g05
            .query_row(
                "SELECT COUNT(*) FROM g05_consumed_reviewer_approvals WHERE approval_ref=?1",
                ["approval:real-orchestration"],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(g05_count, 1);
        let g05_event_count: i64 = g05
            .query_row(
                "SELECT COUNT(*) FROM g05_authority_outbox
             WHERE event_type='memory.reviewer.approval_consumed'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(g05_event_count, 1);

        let content = rusqlite::Connection::open(&paths.content).unwrap();
        let (state, result_version): (String, Option<i64>) = content
            .query_row(
                "SELECT state,result_version FROM g05_durable_activation_journal",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!(state, "committed");
        assert_eq!(result_version, Some(2));
        let activation_count: i64 = content
            .query_row(
                "SELECT COUNT(*) FROM g05_memory_audit_outbox
             WHERE event_json LIKE '%memory.durable.activated%'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(activation_count, 1);

        assert_eq!(recovered.runtime.drain_audit_outbox(10).unwrap(), 2);
        let delivered = recovered.runtime.audit_sink.events.lock().unwrap();
        assert_eq!(
            delivered
                .iter()
                .filter(|event| event.event_type == "memory.durable.activated")
                .count(),
            1,
        );
    }
}
