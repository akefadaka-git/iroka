//! Production G05 composition root.
//!
//! Requires every governance authority explicitly, provisions no local
//! identity/policy/consent/reviewer authority, loads KEKs only from systemd
//! credentials, reconciles deletion tombstones before serving, and exposes
//! authorization-first reads plus durable outbox workers.
//!
//! The caller supplies server-side adapters backed by canonical G01, tenant,
//! G02, G05 consent/reviewer and G11 authorities. No in-memory authority is
//! accepted by this production constructor.

use std::{collections::BTreeMap, path::Path};

use sha2::{Digest, Sha256};

use iroka_kernel::{MemoryLifecycleAuditSink, MemoryLifecycleEvent, SignedReviewerProof, VerifiedPrincipal};

use crate::{
    host_key_authority::SystemdCredentialKeyAuthority,
    memory_boundary::{
        BoundaryError, EncryptedMemoryRepository, G02MemoryAuthorization,
        G05DesignatedReviewerAuthority, G05EpisodicConsentAuthority,
        MemoryAssociatedData, MemoryContentCipher, MemoryLifecycleState, MemoryRecordMetadata,
        Operation, ResolvedTenantContext, TenantAuthority,
    },
    memory_crypto::{Aes256GcmSivMemoryCipher, EnvelopeKeyLifecycle},
    memory_workers::{drain_derivative_deletion_outbox, drain_g11_audit_outbox},
    sqlite_memory_repository::SqliteEncryptedMemoryRepository,
};

/// Fully wired, fail-closed G05 runtime. The runtime owns the repository and
/// cipher so the worker path cannot accidentally use a different key authority.
pub struct ProductionG05Runtime<T, G, C, R, A, D> {
    tenant_authority: T,
    g02: G,
    episodic_consent: C,
    reviewers: R,
    repository: SqliteEncryptedMemoryRepository,
    cipher: Aes256GcmSivMemoryCipher<SystemdCredentialKeyAuthority>,
    audit_sink: A,
    derivative_deletion: D,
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
        let repository = SqliteEncryptedMemoryRepository::open(
            content_db_path,
            tombstone_db_path,
        )?;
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
        now: u64,
    ) -> Result<(), BoundaryError> {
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
            || metadata.lifecycle_state != match metadata.memory_class {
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
            let consent = metadata.episodic_consent_ref.as_deref()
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
            memory_created_event_id(&metadata.tenant_ref, &metadata.memory_id, metadata.record_version),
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
        self.repository.insert_with_audit_outbox(metadata, &payload, &event)
    }

    /// Read metadata only after tenant resolution and G02 authorization.
    pub fn read_metadata_authorized(
        &self,
        principal: &VerifiedPrincipal,
        request: &crate::memory_boundary::AuthorizationRequest,
        now: u64,
    ) -> Result<MemoryRecordMetadata, BoundaryError> {
        if request.operation != Operation::InspectMetadata {
            return Err(BoundaryError::UnsupportedOperation);
        }
        self.authorize_and_resolve(principal, request, now)?;
        let memory_id = request.memory_id.as_deref().ok_or(BoundaryError::InvalidRequest)?;
        let metadata = self.repository.read_metadata(
            &request.tenant_ref,
            &request.subject_ref,
            memory_id,
        )?.ok_or(BoundaryError::RecordNotFound)?;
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
        now: u64,
    ) -> Result<(MemoryRecordMetadata, crate::memory_boundary::EncryptedPayload), BoundaryError> {
        if request.operation != Operation::Retrieve {
            return Err(BoundaryError::UnsupportedOperation);
        }
        self.authorize_and_resolve(principal, request, now)?;
        let memory_id = request.memory_id.as_deref().ok_or(BoundaryError::InvalidRequest)?;
        let metadata = self.repository.read_metadata(
            &request.tenant_ref,
            &request.subject_ref,
            memory_id,
        )?.ok_or(BoundaryError::RecordNotFound)?;
        validate_metadata_scope(&metadata, request)?;
        if metadata.lifecycle_state != MemoryLifecycleState::Active
            || metadata.expires_at.is_some_and(|expires| now >= expires)
        {
            return Err(BoundaryError::RecordNotFound);
        }
        if metadata.memory_class == crate::memory_boundary::MemoryClass::Episodic {
            let consent = metadata.episodic_consent_ref.as_deref()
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
        now: u64,
    ) -> Result<iroka_g05_memory::MemoryRecord, BoundaryError> {
        let (metadata, payload) = self.read_payload_authorized(principal, request, now)?;
        crate::canonical_g05_record::open_canonical_record(
            &self.cipher,
            &metadata,
            &payload,
        )
    }

    /// Authorized plaintext retrieval. Callers must not log, cache, audit, or
    /// forward plaintext without a separate authorization/effect-boundary grant.
    pub fn open_payload_authorized(
        &self,
        principal: &VerifiedPrincipal,
        request: &crate::memory_boundary::AuthorizationRequest,
        now: u64,
    ) -> Result<Vec<u8>, BoundaryError> {
        let (metadata, payload) = self.read_payload_authorized(principal, request, now)?;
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
        now: u64,
    ) -> Result<(), BoundaryError> {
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
            reviewer, Some(&request.tenant_ref), &request.application_ref,
        )?;
        if tenant.tenant_ref() != request.tenant_ref
            || tenant.application_ref() != request.application_ref
        {
            return Err(BoundaryError::TenantScopeMismatch);
        }
        self.g02.authorize(reviewer, &tenant, request, now)?;
        self.g02.authorize_organization_scope(
            reviewer, &tenant, &request.subject_ref, request, now,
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
        let memory_id = request.memory_id.as_deref().ok_or(BoundaryError::InvalidRequest)?;

        // If the atomic repository transaction already committed before a
        // process interruption, the exact receipt is sufficient to recover
        // success after fresh G02 authorization; no authority is re-consumed.
        if self.repository.durable_activation_committed(
            &receipt_digest, &request.tenant_ref, &request.subject_ref, memory_id,
        )? {
            return Ok(());
        }

        let metadata = self.repository.read_metadata(
            &request.tenant_ref, &request.subject_ref, memory_id,
        )?.ok_or(BoundaryError::RecordNotFound)?;
        validate_metadata_scope(&metadata, request)?;
        if metadata.memory_class != crate::memory_boundary::MemoryClass::Durable
            || metadata.lifecycle_state != MemoryLifecycleState::PendingReview
            || metadata.record_version != receipt.record_version
            || metadata.content_sha256 != receipt.content_sha256
        {
            return Err(BoundaryError::IntegrityFailure);
        }
        let payload = self.repository.read_payload(
            &metadata.tenant_ref, &metadata.subject_ref, &metadata.memory_id,
            metadata.record_version,
        )?;
        let record = crate::canonical_g05_record::open_canonical_record(
            &self.cipher, &metadata, &payload,
        )?;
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
            &canonical_receipt, &record, &signed.payload.proof_id,
            &signed.payload.designation_id, signed.payload.designation_version,
        );
        let event_id = format!("g05:durable-activated:{operation_id}");
        self.repository.begin_durable_activation(
            &operation_id, &receipt_digest, &metadata, &event_id,
        )?;

        // If a crash happened after G01 consumption, its operation-bound retry
        // revalidates the signed proof and returns a fresh opaque verification
        // token. G05 independently resumes its exact receipt/operation consume.
        self.reviewers.verify_and_consume(receipt, reviewer, &tenant, &record, now)?;

        let mut activated = record;
        activated.candidate.record_version = activated.candidate.record_version
            .checked_add(1).ok_or(BoundaryError::VersionConflict)?;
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
            &self.cipher, &activated_metadata, &activated,
        )?;
        let event = MemoryLifecycleEvent::new(
            event_id, "memory.durable.activated", activated.candidate.memory_id.clone(),
            activated.candidate.tenant_ref.clone(), reviewer.subject().to_owned(),
            purpose_key(request.purpose), activated.candidate.record_version,
            "accepted", request.correlation_ref.clone(), now,
        );
        self.repository.commit_durable_activation(
            &operation_id, &receipt_digest, &activated_metadata, &activated_payload,
            receipt.record_version, &event,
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

    pub fn repository(&self) -> &SqliteEncryptedMemoryRepository {
        &self.repository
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
        crate::memory_boundary::Purpose::TaskContinuity => iroka_g05_memory::Purpose::TaskContinuity,
        crate::memory_boundary::Purpose::UserPreference => iroka_g05_memory::Purpose::UserPreference,
        crate::memory_boundary::Purpose::ProjectContext => iroka_g05_memory::Purpose::ProjectContext,
        crate::memory_boundary::Purpose::OrganizationalContext => iroka_g05_memory::Purpose::OrganizationalContext,
        crate::memory_boundary::Purpose::OperationalHistory => iroka_g05_memory::Purpose::OperationalHistory,
        crate::memory_boundary::Purpose::AuthorizedSystemAssurance => iroka_g05_memory::Purpose::AuthorizedSystemAssurance,
    }
}

fn canonical_classification(value: crate::memory_boundary::Classification) -> iroka_g05_memory::Classification {
    match value {
        crate::memory_boundary::Classification::Public => iroka_g05_memory::Classification::Public,
        crate::memory_boundary::Classification::Internal => iroka_g05_memory::Classification::Internal,
        crate::memory_boundary::Classification::Confidential => iroka_g05_memory::Classification::Confidential,
        crate::memory_boundary::Classification::Restricted => iroka_g05_memory::Classification::Restricted,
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
    )).map_err(|_| BoundaryError::IntegrityFailure)?;

    let mut digest = Sha256::new();
    digest.update(b"IROKA:G05:DURABLE_ACTIVATION:RECEIPT_DIGEST:V1\\0");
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
        assert_ne!(digest, durable_activation_receipt_digest(&changed_proof).unwrap());

        let mut changed_version = original.clone();
        changed_version.record_version += 1;
        assert_ne!(digest, durable_activation_receipt_digest(&changed_version).unwrap());

        let mut changed_purpose = original.clone();
        changed_purpose.purpose = Purpose::ProjectContext;
        assert_ne!(digest, durable_activation_receipt_digest(&changed_purpose).unwrap());

        let mut changed_designation = original.clone();
        changed_designation.designation_version += 1;
        assert_ne!(digest, durable_activation_receipt_digest(&changed_designation).unwrap());
    }
}
