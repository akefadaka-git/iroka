//! Concrete G01/G02 adapters for the G05 authority registry.
//!
//! The G02 adapter is request-scoped and binds an already G01-verified
//! principal to a freshly re-resolved Kernel tenant context. Global capability
//! authorization and organization delegation are independent checks.
//! Reviewer proof signatures and key revocation are verified by G01; G05 then
//! rechecks the current designation and consumes its own approval receipt.

use iroka_kernel::{
    authorize_authenticated_with_owner_approval, AuditSink,
    AuthorizationRequest as KernelAuthorizationRequest, DecisionCode, OrganizationAuthorityResolver,
    OwnerApprovalVerifier, Policy, ReviewerKeyBindingResolver, ReviewerProofVerifier, RiskLevel,
    SignedReviewerProof, TenantContext, TenantMembershipResolver,
    VerifiedGenesis, VerifiedPrincipal, VerifiedReviewerProof,
};

use crate::{
    Classification, DurableApprovalReceipt, G01ReviewerProofAuthority, G05Error, MemoryRecord,
    Operation, Purpose, ReviewerDesignation, KernelG01ReviewerProofAuthority,
};

/// Authoritative identity-side lookup for reviewer designation-time key binding.
/// A missing, stale or unavailable implementation must return an error.
pub trait ReviewerDesignationKeyResolver: Send + Sync {
    fn validate_reviewer_key_binding(
        &self,
        reviewer: &str,
        key_ref: &str,
        now: u64,
    ) -> Result<(), G05Error>;
}

/// G01 proof adapter. It verifies signatures/current key bindings and consumes
/// the G01 proof ID, while G05 independently validates designation scope and
/// consumes the durable approval ID in its own transaction.
pub struct KernelG01ReviewerProofAdapter<R, D> {
    verifier: ReviewerProofVerifier<R>,
    designation_keys: D,
}

impl<R, D> KernelG01ReviewerProofAdapter<R, D> {
    pub fn new(verifier: ReviewerProofVerifier<R>, designation_keys: D) -> Self {
        Self { verifier, designation_keys }
    }
}

impl<R, D> KernelG01ReviewerProofAdapter<R, D>
where
    R: ReviewerKeyBindingResolver,
    D: ReviewerDesignationKeyResolver,
{
    /// Verify signed proof against the current reviewer principal and exact
    /// memory/receipt scope. The G05 registry must subsequently re-resolve the
    /// designation and atomically consume the approval.
    pub fn verify_signed_approval(
        &self,
        proof: &SignedReviewerProof,
        principal: &VerifiedPrincipal,
        receipt: &DurableApprovalReceipt,
        record: &MemoryRecord,
        now: u64,
    ) -> Result<VerifiedReviewerProof, G05Error> {
        let payload = &proof.payload;
        if principal.subject() != receipt.reviewer_ref
            || receipt.proof_ref != payload.proof_id
            || receipt.approval_ref != payload.approval_id
            || receipt.memory_id != record.candidate.memory_id
            || receipt.tenant_ref != record.candidate.tenant_ref
            || receipt.subject_ref != record.candidate.subject_ref
            || receipt.content_sha256 != record.candidate.content_sha256
            || receipt.issued_at != payload.issued_at
            || receipt.expires_at != payload.expires_at
        {
            return Err(G05Error::ApprovalBindingMismatch);
        }
        let operation_id = crate::durable_activation_operation_id(
            receipt, record, &payload.proof_id, &payload.designation_id, payload.designation_version,
        );
        let resource = format!(
            "g05:durable-approval:{}:{}:{}:v{}:{}",
            record.candidate.tenant_ref,
            record.candidate.subject_ref,
            record.candidate.memory_id,
            record.candidate.record_version,
            record.candidate.content_sha256
        );
        self.verifier.verify_and_consume(
            proof,
            principal,
            &receipt.reviewer_ref,
            &receipt.approval_ref,
            &record.candidate.tenant_ref,
            &record.candidate.subject_ref,
            &payload.designation_id,
            payload.designation_version,
            &payload.key_id,
            &record.candidate.memory_id,
            record.candidate.record_version,
            &record.candidate.content_sha256,
            purpose_key(record.candidate.purpose),
            classification_key(record.candidate.classification),
            "g05.memory.durable.approve",
            &resource,
            crate::CONTRACT_VERSION,
            &operation_id,
            now,
        ).map_err(|_| G05Error::ReviewerNotAuthorized)
    }
}

impl<R, D> G01ReviewerProofAuthority for KernelG01ReviewerProofAdapter<R, D>
where
    R: ReviewerKeyBindingResolver,
    D: ReviewerDesignationKeyResolver,
{
    fn validate_reviewer_key_binding(
        &self,
        reviewer: &str,
        key_ref: &str,
        now: u64,
    ) -> Result<(), G05Error> {
        self.designation_keys.validate_reviewer_key_binding(reviewer, key_ref, now)
    }

    fn verify_approval_proof(
        &self,
        proof: &VerifiedReviewerProof,
        receipt: &DurableApprovalReceipt,
        designation: &ReviewerDesignation,
        record: &MemoryRecord,
        now: u64,
    ) -> Result<(), G05Error> {
        KernelG01ReviewerProofAuthority.verify_approval_proof(
            proof, receipt, designation, record, now
        )
    }
}

/// Request-scoped G02 adapter. The timestamp must come from the trusted server
/// clock, never from a G05 request field. A policy-required Owner approval is
/// denied because this adapter intentionally supplies no Owner approval.
pub struct KernelG02AuthorizationAdapter<'a, S: AuditSink + Sync> {
    principal: &'a VerifiedPrincipal,
    tenant: &'a TenantContext,
    tenant_resolver: &'a TenantMembershipResolver,
    organization_resolver: &'a OrganizationAuthorityResolver,
    genesis: &'a VerifiedGenesis,
    owner_verifier: &'a OwnerApprovalVerifier,
    audit_sink: &'a S,
    policy: &'a Policy,
    now: u64,
    max_membership_age_secs: u64,
}

impl<'a, S: AuditSink + Sync> KernelG02AuthorizationAdapter<'a, S> {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        principal: &'a VerifiedPrincipal,
        tenant: &'a TenantContext,
        tenant_resolver: &'a TenantMembershipResolver,
        organization_resolver: &'a OrganizationAuthorityResolver,
        genesis: &'a VerifiedGenesis,
        owner_verifier: &'a OwnerApprovalVerifier,
        audit_sink: &'a S,
        policy: &'a Policy,
        now: u64,
        max_membership_age_secs: u64,
    ) -> Self {
        Self {
            principal, tenant, tenant_resolver, organization_resolver, genesis,
            owner_verifier, audit_sink, policy, now, max_membership_age_secs,
        }
    }

    fn validate_session(&self, request: &crate::AuthorizationRequest) -> Result<TenantContext, G05Error> {
        if request.principal_ref != self.principal.subject()
            || request.tenant_ref != self.tenant.tenant_id()
            || request.correlation_ref.trim().is_empty()
            || request.correlation_ref.len() > crate::MAX_REF_BYTES
        {
            return Err(G05Error::TenantScopeMismatch);
        }
        self.tenant_resolver.resolve(
            self.principal, self.tenant.tenant_id(), self.now, self.max_membership_age_secs
        ).map_err(|_| G05Error::TenantScopeMismatch)
    }
}

impl<S: AuditSink + Sync> crate::G02AuthorizationAuthority for KernelG02AuthorizationAdapter<'_, S> {
    fn authorize_g05(&self, request: &crate::AuthorizationRequest) -> Result<(), G05Error> {
        self.validate_session(request)?;
        if request.subject_ref.trim().is_empty()
            || request.subject_ref.len() > crate::MAX_REF_BYTES
            || request.recipient_refs.len() > crate::MAX_SOURCE_REFS
            || request.recipient_refs.iter().any(|r| r.trim().is_empty() || r.len() > crate::MAX_REF_BYTES)
        {
            return Err(G05Error::MalformedRecord);
        }
        let capability = g05_capability(request.operation);
        let recipient_digest = crate::sha256_hex(request.recipient_refs.join("\0").as_bytes());
        let resource = format!(
            "g05:{}:{}:{}:{}:{}:{}:{}",
            operation_key(request.operation),
            request.tenant_ref,
            request.subject_ref,
            purpose_key(request.purpose),
            classification_key(request.classification),
            request.memory_id.as_deref().unwrap_or("registry"),
            recipient_digest
        );
        let risk = match request.operation {
            Operation::DesignateReviewer | Operation::RevokeReviewerDesignation => RiskLevel::High,
            Operation::GrantEpisodicConsent | Operation::WithdrawEpisodicConsent => RiskLevel::Moderate,
            _ => RiskLevel::Moderate,
        };
        let kernel_request = KernelAuthorizationRequest::new(
            self.principal.subject(), capability, resource, risk
        );
        let correlation_digest = crate::sha256_hex(request.correlation_ref.as_bytes());
        let event_id = format!("g05-authz:{}:{}", operation_key(request.operation), correlation_digest);
        let decision = authorize_authenticated_with_owner_approval(
            &kernel_request, self.principal, self.genesis, None, self.owner_verifier,
            self.audit_sink, self.policy, self.now, false, &event_id, &request.correlation_ref,
        );
        if decision.code() == DecisionCode::Allow { Ok(()) } else { Err(G05Error::AuthorizationDenied) }
    }

    fn authorize_organization_scope(
        &self,
        request: &crate::AuthorizationRequest,
        organization_ref: &str,
    ) -> Result<(), G05Error> {
        if !matches!(
            request.operation,
            Operation::DesignateReviewer | Operation::RevokeReviewerDesignation | Operation::ActivateDurable
        ) || request.subject_ref != organization_ref
        {
            return Err(G05Error::ReviewerNotAuthorized);
        }
        let fresh_tenant = self.validate_session(request)?;
        self.organization_resolver.resolve_current_delegation(
            self.principal, &fresh_tenant, organization_ref,
            g05_capability(request.operation), self.now, self.max_membership_age_secs,
        ).map(|_| ()).map_err(|_| G05Error::ReviewerNotAuthorized)
    }
}

fn operation_key(operation: Operation) -> &'static str {
    match operation {
        Operation::Propose => "propose",
        Operation::CreateWorking => "working.create",
        Operation::CreateEpisodic => "episodic.create",
        Operation::ActivateDurable => "durable.activate",
        Operation::Retrieve => "retrieve",
        Operation::InspectMetadata => "metadata.inspect",
        Operation::Correct => "correct",
        Operation::Restrict => "restrict",
        Operation::RequestDeletion => "deletion.request",
        Operation::VerifyDeletion => "deletion.verify",
        Operation::Share => "share",
        Operation::GrantEpisodicConsent => "consent.grant",
        Operation::WithdrawEpisodicConsent => "consent.withdraw",
        Operation::DesignateReviewer => "reviewer.designate",
        Operation::RevokeReviewerDesignation => "reviewer.revoke",
    }
}

fn g05_capability(operation: Operation) -> &'static str {
    match operation {
        Operation::Propose => "g05.memory.propose",
        Operation::CreateWorking => "g05.memory.working.create",
        Operation::CreateEpisodic => "g05.memory.episodic.create",
        Operation::ActivateDurable => "g05.memory.durable.activate",
        Operation::Retrieve => "g05.memory.retrieve",
        Operation::InspectMetadata => "g05.memory.metadata.inspect",
        Operation::Correct => "g05.memory.correct",
        Operation::Restrict => "g05.memory.restrict",
        Operation::RequestDeletion => "g05.memory.deletion.request",
        Operation::VerifyDeletion => "g05.memory.deletion.verify",
        Operation::Share => "g05.memory.share",
        Operation::GrantEpisodicConsent => "g05.memory.consent.grant",
        Operation::WithdrawEpisodicConsent => "g05.memory.consent.withdraw",
        Operation::DesignateReviewer => "g05.memory.reviewer.designate",
        Operation::RevokeReviewerDesignation => "g05.memory.reviewer.revoke",
    }
}

fn purpose_key(purpose: Purpose) -> &'static str {
    match purpose {
        Purpose::TaskContinuity => "TASK_CONTINUITY",
        Purpose::UserPreference => "USER_PREFERENCE",
        Purpose::ProjectContext => "PROJECT_CONTEXT",
        Purpose::OrganizationalContext => "ORGANIZATIONAL_CONTEXT",
        Purpose::OperationalHistory => "OPERATIONAL_HISTORY",
        Purpose::AuthorizedSystemAssurance => "AUTHORIZED_SYSTEM_ASSURANCE",
    }
}

fn classification_key(classification: Classification) -> &'static str {
    match classification {
        Classification::Public => "PUBLIC",
        Classification::Internal => "INTERNAL",
        Classification::Confidential => "CONFIDENTIAL",
        Classification::Restricted => "RESTRICTED",
    }
}

/// Compose the authoritative G05 consent and reviewer registries with G02 and
/// G11. The registry owns episodic consent/revocation and one-time reviewer
/// approval consumption; G01 owns proof/key verification; G02 owns capability
/// and organization-delegation decisions; G11 receives the content-free outbox.
pub fn compose_trusted_governance_adapter<G, R, D, A>(
    registry: crate::SqliteG05AuthorityRegistry,
    g02: G,
    g01: KernelG01ReviewerProofAdapter<R, D>,
    g11: A,
) -> crate::TrustedGovernanceAdapter<
    G,
    crate::SqliteG05AuthorityRegistry,
    crate::RegistryDesignatedReviewerAuthority<KernelG01ReviewerProofAdapter<R, D>>,
    A,
>
where
    G: crate::G02AuthorizationAuthority,
    R: ReviewerKeyBindingResolver,
    D: ReviewerDesignationKeyResolver,
    A: crate::G11MemoryAuditAuthority,
{
    let reviewers = crate::RegistryDesignatedReviewerAuthority::new(registry.clone(), g01);
    crate::TrustedGovernanceAdapter::new(g02, registry, reviewers, g11)
}
