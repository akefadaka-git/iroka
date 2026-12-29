//! Concrete adapters from the production G05 boundary to canonical Kernel/G05 authorities.
//!
//! These adapters do not mint identity, membership, policy, consent or reviewer authority.
//! The application binding and clock are deployment-owned inputs; all authority decisions
//! are delegated to the Kernel/G05 owners. Durable reviewer proofs are decoded and verified
//! by G01 only after the encrypted canonical G05 record has been authenticated and reconstructed.

use iroka_g05_memory::DesignatedReviewerAuthority;
use iroka_g05_memory::{
    AuthorizationRequest as CanonicalAuthorizationRequest,
    Classification as CanonicalClassification,
    EpisodicConsentAuthority as CanonicalConsentAuthority,
    G02AuthorizationAuthority as CanonicalG02Authority, Operation as CanonicalOperation,
    Purpose as CanonicalPurpose,
};
use iroka_kernel::{
    AuditSink, OrganizationAuthorityResolver, OwnerApprovalVerifier, Policy,
    ReviewerKeyBindingResolver, SignedReviewerProof, TenantContext, TenantMembershipResolver,
    VerifiedGenesis, VerifiedPrincipal,
};

use crate::memory_boundary::{
    AuthorizationRequest, BoundaryError, Classification,
    DurableApprovalReceipt as RuntimeDurableApprovalReceipt, EpisodicConsentRef,
    G02MemoryAuthorization, G05DesignatedReviewerAuthority, G05EpisodicConsentAuthority, Operation,
    Purpose, ResolvedTenantContext, TenantAuthority,
};

/// Server clock contract. Implementations must use a trusted clock source and
/// must not accept time values from a memory request.
pub trait TrustedG05Clock: Send + Sync {
    fn unix_seconds(&self) -> Result<u64, BoundaryError>;
}

/// Kernel tenant membership binding plus a server-configured application identity.
/// Kernel TenantContext intentionally does not imply organization membership.
pub struct KernelResolvedG05Tenant {
    tenant: TenantContext,
    application_ref: String,
}

impl ResolvedTenantContext for KernelResolvedG05Tenant {
    fn tenant_ref(&self) -> &str {
        self.tenant.tenant_id()
    }

    fn application_ref(&self) -> &str {
        &self.application_ref
    }

    fn organization_ref(&self) -> Option<&str> {
        None
    }

    fn kernel_tenant_context(&self) -> Option<&TenantContext> {
        Some(&self.tenant)
    }
}

/// Resolves request tenant selectors against the Kernel's current G01-verified
/// membership ledger. The application ID is pinned by deployment configuration.
pub struct KernelG05TenantAuthority<C> {
    resolver: TenantMembershipResolver,
    clock: C,
    application_ref: String,
    max_membership_age_secs: u64,
}

impl<C: TrustedG05Clock> KernelG05TenantAuthority<C> {
    pub fn new(
        resolver: TenantMembershipResolver,
        clock: C,
        application_ref: impl Into<String>,
        max_membership_age_secs: u64,
    ) -> Result<Self, BoundaryError> {
        let application_ref = application_ref.into();
        if application_ref.trim().is_empty()
            || application_ref.len() > iroka_g05_memory::MAX_REF_BYTES
            || max_membership_age_secs == 0
        {
            return Err(BoundaryError::InvalidRequest);
        }
        Ok(Self {
            resolver,
            clock,
            application_ref,
            max_membership_age_secs,
        })
    }
}

impl<C: TrustedG05Clock> TenantAuthority for KernelG05TenantAuthority<C> {
    type Context = KernelResolvedG05Tenant;

    fn resolve(
        &self,
        principal: &VerifiedPrincipal,
        tenant_selector: Option<&str>,
        application_ref: &str,
    ) -> Result<Self::Context, BoundaryError> {
        if application_ref != self.application_ref {
            return Err(BoundaryError::TenantScopeMismatch);
        }
        let tenant_selector = tenant_selector.ok_or(BoundaryError::TenantScopeMismatch)?;
        let now = self.clock.unix_seconds()?;
        let tenant = self
            .resolver
            .resolve(
                principal,
                tenant_selector,
                now,
                self.max_membership_age_secs,
            )
            .map_err(|_| BoundaryError::TenantAuthorityUnavailable)?;
        Ok(KernelResolvedG05Tenant {
            tenant,
            application_ref: self.application_ref.clone(),
        })
    }
}

/// Concrete G02 adapter. It creates the request-scoped Kernel G02 adapter only
/// after receiving a Kernel-resolved tenant binding, and delegates every decision
/// to the canonical authenticated authorization pipeline.
pub struct KernelG05AuthorizationAdapter<'a, S: AuditSink + Sync> {
    tenant_resolver: &'a TenantMembershipResolver,
    organization_resolver: &'a OrganizationAuthorityResolver,
    genesis: &'a VerifiedGenesis,
    owner_verifier: &'a OwnerApprovalVerifier,
    audit_sink: &'a S,
    policy: &'a Policy,
    max_membership_age_secs: u64,
    clock: &'a dyn TrustedG05Clock,
}

impl<'a, S: AuditSink + Sync> KernelG05AuthorizationAdapter<'a, S> {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        tenant_resolver: &'a TenantMembershipResolver,
        organization_resolver: &'a OrganizationAuthorityResolver,
        genesis: &'a VerifiedGenesis,
        owner_verifier: &'a OwnerApprovalVerifier,
        audit_sink: &'a S,
        policy: &'a Policy,
        max_membership_age_secs: u64,
        clock: &'a dyn TrustedG05Clock,
    ) -> Result<Self, BoundaryError> {
        if max_membership_age_secs == 0 {
            return Err(BoundaryError::InvalidRequest);
        }
        Ok(Self {
            tenant_resolver,
            organization_resolver,
            genesis,
            owner_verifier,
            audit_sink,
            policy,
            max_membership_age_secs,
            clock,
        })
    }

    fn canonical_request(
        principal: &VerifiedPrincipal,
        tenant: &dyn ResolvedTenantContext,
        request: &AuthorizationRequest,
    ) -> Result<CanonicalAuthorizationRequest, BoundaryError> {
        canonical_request_for_subject(principal.subject(), tenant, request)
    }

    fn kernel_tenant(tenant: &dyn ResolvedTenantContext) -> Result<&TenantContext, BoundaryError> {
        tenant
            .kernel_tenant_context()
            .ok_or(BoundaryError::TenantAuthorityUnavailable)
    }
}

impl<S: AuditSink + Sync> G02MemoryAuthorization for KernelG05AuthorizationAdapter<'_, S> {
    fn authorize(
        &self,
        principal: &VerifiedPrincipal,
        tenant: &dyn ResolvedTenantContext,
        request: &AuthorizationRequest,
        _now: u64,
    ) -> Result<(), BoundaryError> {
        let now = self.clock.unix_seconds()?;
        let canonical = Self::canonical_request(principal, tenant, request)?;
        let kernel_tenant = Self::kernel_tenant(tenant)?;
        let adapter = iroka_g05_memory::KernelG02AuthorizationAdapter::new(
            principal,
            kernel_tenant,
            self.tenant_resolver,
            self.organization_resolver,
            self.genesis,
            self.owner_verifier,
            self.audit_sink,
            self.policy,
            now,
            self.max_membership_age_secs,
        );
        adapter
            .authorize_g05(&canonical)
            .map_err(|_| BoundaryError::AuthorizationDenied)
    }

    fn authorize_organization_scope(
        &self,
        principal: &VerifiedPrincipal,
        tenant: &dyn ResolvedTenantContext,
        organization_ref: &str,
        request: &AuthorizationRequest,
        _now: u64,
    ) -> Result<(), BoundaryError> {
        let now = self.clock.unix_seconds()?;
        let canonical = Self::canonical_request(principal, tenant, request)?;
        let kernel_tenant = Self::kernel_tenant(tenant)?;
        let adapter = iroka_g05_memory::KernelG02AuthorizationAdapter::new(
            principal,
            kernel_tenant,
            self.tenant_resolver,
            self.organization_resolver,
            self.genesis,
            self.owner_verifier,
            self.audit_sink,
            self.policy,
            now,
            self.max_membership_age_secs,
        );
        adapter
            .authorize_g05(&canonical)
            .map_err(|_| BoundaryError::AuthorizationDenied)?;
        adapter
            .authorize_organization_scope(&canonical, organization_ref)
            .map_err(|_| BoundaryError::ReviewerNotAuthorized)
    }
}

/// Adapter for the canonical G05 consent registry. Consent grant and withdrawal
/// are explicit operations authorized by canonical G02; references are generated
/// with OS randomness and the timestamp is taken from the trusted server clock.
pub struct CanonicalG05ConsentAdapter<G, C> {
    registry: iroka_g05_memory::SqliteG05AuthorityRegistry,
    g02: G,
    clock: C,
    max_ttl_secs: u64,
}

impl<G, C> CanonicalG05ConsentAdapter<G, C> {
    pub fn new(
        registry: iroka_g05_memory::SqliteG05AuthorityRegistry,
        g02: G,
        clock: C,
        max_ttl_secs: u64,
    ) -> Result<Self, BoundaryError> {
        if max_ttl_secs == 0 {
            return Err(BoundaryError::InvalidRequest);
        }
        Ok(Self {
            registry,
            g02,
            clock,
            max_ttl_secs,
        })
    }

    fn new_action_ref(prefix: &str) -> Result<String, BoundaryError> {
        let mut nonce = [0u8; 32];
        getrandom::getrandom(&mut nonce).map_err(|_| BoundaryError::ConsentUnavailable)?;
        Ok(format!("{prefix}:{}", encode_hex(&nonce)))
    }
}

impl<G, C> G05EpisodicConsentAuthority for CanonicalG05ConsentAdapter<G, C>
where
    G: CanonicalG02Authority,
    C: TrustedG05Clock,
{
    fn verify_active_opt_in(
        &self,
        consent: &EpisodicConsentRef,
        tenant_ref: &str,
        subject_ref: &str,
        purpose: Purpose,
        _now: u64,
    ) -> Result<(), BoundaryError> {
        let now = self.clock.unix_seconds()?;
        self.registry
            .verify_active_opt_in(
                &consent.0,
                tenant_ref,
                subject_ref,
                map_purpose(purpose),
                now,
            )
            .map_err(map_consent_error)
    }

    fn grant_opt_in(
        &self,
        principal: &VerifiedPrincipal,
        tenant: &dyn ResolvedTenantContext,
        purpose: Purpose,
        expires_at: u64,
        _now: u64,
    ) -> Result<EpisodicConsentRef, BoundaryError> {
        let kernel_tenant = tenant
            .kernel_tenant_context()
            .ok_or(BoundaryError::TenantAuthorityUnavailable)?;
        if tenant.tenant_ref() != kernel_tenant.tenant_id()
            || principal.subject() != kernel_tenant.subject()
        {
            return Err(BoundaryError::TenantScopeMismatch);
        }
        let now = self.clock.unix_seconds()?;
        let consent_ref =
            Self::new_action_ref("consent").map_err(|_| BoundaryError::ConsentUnavailable)?;
        let action_ref =
            Self::new_action_ref("consent-grant").map_err(|_| BoundaryError::ConsentUnavailable)?;
        self.registry
            .grant_episodic_consent(
                principal,
                kernel_tenant,
                map_purpose(purpose),
                &consent_ref,
                &action_ref,
                expires_at,
                now,
                self.max_ttl_secs,
                &self.g02,
            )
            .map_err(map_consent_error)?;
        Ok(EpisodicConsentRef(consent_ref))
    }

    fn withdraw_opt_in(
        &self,
        principal: &VerifiedPrincipal,
        tenant: &dyn ResolvedTenantContext,
        consent: &EpisodicConsentRef,
        _now: u64,
    ) -> Result<(), BoundaryError> {
        let kernel_tenant = tenant
            .kernel_tenant_context()
            .ok_or(BoundaryError::TenantAuthorityUnavailable)?;
        if tenant.tenant_ref() != kernel_tenant.tenant_id()
            || principal.subject() != kernel_tenant.subject()
        {
            return Err(BoundaryError::TenantScopeMismatch);
        }
        let now = self.clock.unix_seconds()?;
        let action_ref = Self::new_action_ref("consent-withdraw")
            .map_err(|_| BoundaryError::ConsentUnavailable)?;
        self.registry
            .withdraw_episodic_consent(
                principal,
                kernel_tenant,
                &consent.0,
                &action_ref,
                now,
                &self.g02,
            )
            .map_err(map_consent_error)
    }
}

/// Canonical reviewer authority bridge for the production runtime. The signed
/// proof is decoded from the receipt, cryptographically verified and consumed by
/// G01, then only the opaque VerifiedReviewerProof plus authenticated canonical
/// MemoryRecord are passed to the G05 designation/approval registry.
pub struct CanonicalG05ReviewerAuthority<R, D> {
    registry: iroka_g05_memory::SqliteG05AuthorityRegistry,
    g01: iroka_g05_memory::KernelG01ReviewerProofAdapter<R, D>,
}

impl<R, D> CanonicalG05ReviewerAuthority<R, D> {
    pub fn new(
        registry: iroka_g05_memory::SqliteG05AuthorityRegistry,
        g01: iroka_g05_memory::KernelG01ReviewerProofAdapter<R, D>,
    ) -> Self {
        Self { registry, g01 }
    }
}

impl<R, D> G05DesignatedReviewerAuthority for CanonicalG05ReviewerAuthority<R, D>
where
    R: ReviewerKeyBindingResolver,
    D: iroka_g05_memory::ReviewerDesignationKeyResolver,
{
    fn verify_and_consume(
        &self,
        receipt: &RuntimeDurableApprovalReceipt,
        reviewer: &VerifiedPrincipal,
        tenant: &dyn ResolvedTenantContext,
        record: &iroka_g05_memory::MemoryRecord,
        now: u64,
    ) -> Result<(), BoundaryError> {
        if tenant.tenant_ref() != receipt.tenant_ref
            || reviewer.subject() != receipt.reviewer_ref
            || record.candidate.memory_class != iroka_g05_memory::MemoryClass::Durable
            || record.lifecycle_state != iroka_g05_memory::LifecycleState::PendingReview
            || receipt.organization_ref != record.candidate.subject_ref
            || receipt.subject_ref != record.candidate.subject_ref
            || receipt.tenant_ref != record.candidate.tenant_ref
            || receipt.memory_id != record.candidate.memory_id
            || receipt.record_version != record.candidate.record_version
            || receipt.content_sha256 != record.candidate.content_sha256
            || receipt.purpose != runtime_purpose(record.candidate.purpose)
            || receipt.classification != runtime_classification(record.candidate.classification)
            || receipt.policy_version != iroka_g05_memory::CONTRACT_VERSION
            || receipt.issued_at >= receipt.expires_at
            || receipt.expires_at <= now
            || receipt.designation_ref.trim().is_empty()
            || receipt.designation_version == 0
        {
            return Err(BoundaryError::ReviewerNotAuthorized);
        }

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
        let verified = self
            .g01
            .verify_signed_approval(&signed, reviewer, &canonical_receipt, record, now)
            .map_err(|_| BoundaryError::ReviewerNotAuthorized)?;

        let g05 = iroka_g05_memory::RegistryDesignatedReviewerAuthority::new(
            self.registry.clone(),
            iroka_g05_memory::KernelG01ReviewerProofAuthority,
        );
        g05.verify_designated_reviewer(
            &canonical_receipt,
            &verified,
            record,
            &receipt.organization_ref,
            now,
        )
        .map_err(map_reviewer_error)
    }
}

fn runtime_purpose(value: iroka_g05_memory::Purpose) -> Purpose {
    match value {
        iroka_g05_memory::Purpose::TaskContinuity => Purpose::TaskContinuity,
        iroka_g05_memory::Purpose::UserPreference => Purpose::UserPreference,
        iroka_g05_memory::Purpose::ProjectContext => Purpose::ProjectContext,
        iroka_g05_memory::Purpose::OrganizationalContext => Purpose::OrganizationalContext,
        iroka_g05_memory::Purpose::OperationalHistory => Purpose::OperationalHistory,
        iroka_g05_memory::Purpose::AuthorizedSystemAssurance => Purpose::AuthorizedSystemAssurance,
    }
}
fn runtime_classification(value: iroka_g05_memory::Classification) -> Classification {
    match value {
        iroka_g05_memory::Classification::Public => Classification::Public,
        iroka_g05_memory::Classification::Internal => Classification::Internal,
        iroka_g05_memory::Classification::Confidential => Classification::Confidential,
        iroka_g05_memory::Classification::Restricted => Classification::Restricted,
    }
}
fn map_reviewer_error(error: iroka_g05_memory::G05Error) -> BoundaryError {
    match error {
        iroka_g05_memory::G05Error::ApprovalReplay => BoundaryError::ApprovalReplay,
        iroka_g05_memory::G05Error::AuthorityUnavailable => BoundaryError::ApprovalUnavailable,
        iroka_g05_memory::G05Error::ReviewerNotAuthorized
        | iroka_g05_memory::G05Error::ApprovalBindingMismatch
        | iroka_g05_memory::G05Error::ApprovalExpired => BoundaryError::ReviewerNotAuthorized,
        _ => BoundaryError::ApprovalUnavailable,
    }
}

fn map_consent_error(error: iroka_g05_memory::G05Error) -> BoundaryError {
    match error {
        iroka_g05_memory::G05Error::AuthorityUnavailable => BoundaryError::ConsentUnavailable,
        iroka_g05_memory::G05Error::ConsentScopeMismatch
        | iroka_g05_memory::G05Error::EpisodicOptInRequired => BoundaryError::ConsentRequired,
        iroka_g05_memory::G05Error::AuthorizationDenied => BoundaryError::AuthorizationDenied,
        iroka_g05_memory::G05Error::TenantScopeMismatch => BoundaryError::TenantScopeMismatch,
        iroka_g05_memory::G05Error::UnsupportedOperation => BoundaryError::UnsupportedOperation,
        _ => BoundaryError::ConsentUnavailable,
    }
}

fn canonical_request_for_subject(
    principal_ref: &str,
    tenant: &dyn ResolvedTenantContext,
    request: &AuthorizationRequest,
) -> Result<CanonicalAuthorizationRequest, BoundaryError> {
    if principal_ref.trim().is_empty()
        || tenant.tenant_ref() != request.tenant_ref
        || tenant.application_ref() != request.application_ref
        || request.subject_ref.trim().is_empty()
        || request.correlation_ref.trim().is_empty()
    {
        return Err(BoundaryError::TenantScopeMismatch);
    }
    Ok(CanonicalAuthorizationRequest {
        operation: map_operation(request.operation),
        principal_ref: principal_ref.to_owned(),
        tenant_ref: tenant.tenant_ref().to_owned(),
        subject_ref: request.subject_ref.clone(),
        purpose: map_purpose(request.purpose),
        classification: map_classification(request.classification),
        memory_id: request.memory_id.clone(),
        recipient_refs: request.recipient_refs.clone(),
        correlation_ref: request.correlation_ref.clone(),
    })
}

fn encode_hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut encoded = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        write!(&mut encoded, "{byte:02x}").expect("writing to String is infallible");
    }
    encoded
}

fn map_operation(value: Operation) -> CanonicalOperation {
    match value {
        Operation::Propose => CanonicalOperation::Propose,
        Operation::CreateWorking => CanonicalOperation::CreateWorking,
        Operation::CreateEpisodic => CanonicalOperation::CreateEpisodic,
        Operation::ActivateDurable => CanonicalOperation::ActivateDurable,
        Operation::Retrieve => CanonicalOperation::Retrieve,
        Operation::InspectMetadata => CanonicalOperation::InspectMetadata,
        Operation::Correct => CanonicalOperation::Correct,
        Operation::Restrict => CanonicalOperation::Restrict,
        Operation::RequestDeletion => CanonicalOperation::RequestDeletion,
        Operation::VerifyDeletion => CanonicalOperation::VerifyDeletion,
        Operation::Share => CanonicalOperation::Share,
        Operation::GrantEpisodicConsent => CanonicalOperation::GrantEpisodicConsent,
        Operation::WithdrawEpisodicConsent => CanonicalOperation::WithdrawEpisodicConsent,
        Operation::DesignateReviewer => CanonicalOperation::DesignateReviewer,
        Operation::RevokeReviewerDesignation => CanonicalOperation::RevokeReviewerDesignation,
    }
}

fn map_purpose(value: Purpose) -> CanonicalPurpose {
    match value {
        Purpose::TaskContinuity => CanonicalPurpose::TaskContinuity,
        Purpose::UserPreference => CanonicalPurpose::UserPreference,
        Purpose::ProjectContext => CanonicalPurpose::ProjectContext,
        Purpose::OrganizationalContext => CanonicalPurpose::OrganizationalContext,
        Purpose::OperationalHistory => CanonicalPurpose::OperationalHistory,
        Purpose::AuthorizedSystemAssurance => CanonicalPurpose::AuthorizedSystemAssurance,
    }
}

fn map_classification(value: Classification) -> CanonicalClassification {
    match value {
        Classification::Public => CanonicalClassification::Public,
        Classification::Internal => CanonicalClassification::Internal,
        Classification::Confidential => CanonicalClassification::Confidential,
        Classification::Restricted => CanonicalClassification::Restricted,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn operation_and_scope_vocabulary_maps_without_loss() {
        for (source, expected) in [
            (Operation::Propose, CanonicalOperation::Propose),
            (Operation::CreateWorking, CanonicalOperation::CreateWorking),
            (
                Operation::CreateEpisodic,
                CanonicalOperation::CreateEpisodic,
            ),
            (
                Operation::ActivateDurable,
                CanonicalOperation::ActivateDurable,
            ),
            (Operation::Retrieve, CanonicalOperation::Retrieve),
            (
                Operation::InspectMetadata,
                CanonicalOperation::InspectMetadata,
            ),
            (Operation::Correct, CanonicalOperation::Correct),
            (Operation::Restrict, CanonicalOperation::Restrict),
            (
                Operation::RequestDeletion,
                CanonicalOperation::RequestDeletion,
            ),
            (
                Operation::VerifyDeletion,
                CanonicalOperation::VerifyDeletion,
            ),
            (Operation::Share, CanonicalOperation::Share),
            (
                Operation::GrantEpisodicConsent,
                CanonicalOperation::GrantEpisodicConsent,
            ),
            (
                Operation::WithdrawEpisodicConsent,
                CanonicalOperation::WithdrawEpisodicConsent,
            ),
            (
                Operation::DesignateReviewer,
                CanonicalOperation::DesignateReviewer,
            ),
            (
                Operation::RevokeReviewerDesignation,
                CanonicalOperation::RevokeReviewerDesignation,
            ),
        ] {
            assert_eq!(map_operation(source), expected);
        }
        assert_eq!(
            map_purpose(Purpose::OrganizationalContext),
            CanonicalPurpose::OrganizationalContext
        );
        assert_eq!(
            map_classification(Classification::Restricted),
            CanonicalClassification::Restricted
        );
    }

    struct FixedClock(u64);
    impl TrustedG05Clock for FixedClock {
        fn unix_seconds(&self) -> Result<u64, BoundaryError> {
            Ok(self.0)
        }
    }
    struct DenyG02;
    impl CanonicalG02Authority for DenyG02 {
        fn authorize_g05(
            &self,
            _: &CanonicalAuthorizationRequest,
        ) -> Result<(), iroka_g05_memory::G05Error> {
            Err(iroka_g05_memory::G05Error::AuthorizationDenied)
        }
    }

    #[test]
    fn canonical_sqlite_registry_is_used_and_authority_outage_is_not_reported_as_user_consent_denial(
    ) {
        let registry = iroka_g05_memory::SqliteG05AuthorityRegistry::open_in_memory()
            .expect("canonical G05 registry");
        let adapter =
            CanonicalG05ConsentAdapter::new(registry, DenyG02, FixedClock(100), 3600).unwrap();
        assert_eq!(
            adapter.verify_active_opt_in(
                &EpisodicConsentRef("consent:absent".into()),
                "tenant:1",
                "principal:1",
                Purpose::TaskContinuity,
                100,
            ),
            Err(BoundaryError::ConsentRequired)
        );
        assert_eq!(
            map_consent_error(iroka_g05_memory::G05Error::AuthorityUnavailable),
            BoundaryError::ConsentUnavailable
        );
        assert_eq!(
            map_consent_error(iroka_g05_memory::G05Error::ConsentScopeMismatch),
            BoundaryError::ConsentRequired
        );
    }

    struct TestTenant;
    impl ResolvedTenantContext for TestTenant {
        fn tenant_ref(&self) -> &str {
            "tenant:1"
        }
        fn application_ref(&self) -> &str {
            "application:1"
        }
        fn organization_ref(&self) -> Option<&str> {
            None
        }
    }

    #[test]
    fn organization_subject_is_preserved_for_canonical_g02_delegation() {
        let request = AuthorizationRequest {
            operation: Operation::ActivateDurable,
            subject_ref: "organization:1".into(),
            tenant_ref: "tenant:1".into(),
            application_ref: "application:1".into(),
            purpose: Purpose::OrganizationalContext,
            classification: Classification::Confidential,
            memory_id: Some("memory:1".into()),
            recipient_refs: Vec::new(),
            correlation_ref: "trace:approval:1".into(),
        };
        let canonical = canonical_request_for_subject("reviewer:1", &TestTenant, &request)
            .expect("organization subject is a G02-governed target, not the reviewer identity");
        assert_eq!(canonical.principal_ref, "reviewer:1");
        assert_eq!(canonical.subject_ref, "organization:1");
        assert_eq!(canonical.operation, CanonicalOperation::ActivateDurable);
    }

    #[test]
    fn consent_administration_is_not_implicitly_granted_by_runtime_adapter() {
        let registry = iroka_g05_memory::SqliteG05AuthorityRegistry::open_in_memory().unwrap();
        let adapter =
            CanonicalG05ConsentAdapter::new(registry, DenyG02, FixedClock(100), 3600).unwrap();
        assert_eq!(
            adapter.verify_active_opt_in(
                &EpisodicConsentRef("consent:missing".into()),
                "tenant:1",
                "principal:1",
                Purpose::TaskContinuity,
                100,
            ),
            Err(BoundaryError::ConsentRequired)
        );
    }
}

/// Security matrix: valid approval; altered canonical record; wrong tenant;
/// wrong organization; expired designation; revoked designation; G01 proof replay;
/// and independent G05 approval replay. The altered-record case is exercised by
/// the canonical-envelope validation tests in canonical_g05_record.rs.
#[cfg(all(test, feature = "test-support"))]
mod canonical_reviewer_authority_tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use std::sync::Arc;

    use iroka_kernel::{
        OwnerSecurityAction, OwnerSecurityCommandPayload, ReviewerKeyBinding, ReviewerProofError,
        ReviewerProofPayload, ReviewerProofVerifier, SignedOwnerSecurityCommand,
        SqliteSecurityStore, TrustedOwnerKey,
    };

    struct AllowG02;
    impl iroka_g05_memory::G02AuthorizationAuthority for AllowG02 {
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

    struct AllowDesignationKey;
    impl iroka_g05_memory::ReviewerDesignationKeyResolver for AllowDesignationKey {
        fn validate_reviewer_key_binding(
            &self,
            reviewer: &str,
            key_ref: &str,
            _now: u64,
        ) -> Result<(), iroka_g05_memory::G05Error> {
            if reviewer == "reviewer:alice" && key_ref == "reviewer-key-01" {
                Ok(())
            } else {
                Err(iroka_g05_memory::G05Error::ReviewerNotAuthorized)
            }
        }
    }

    struct Bindings {
        public_key: [u8; 32],
    }
    impl ReviewerKeyBindingResolver for Bindings {
        fn resolve_current_binding(
            &self,
            _issuer: &str,
            _subject: &str,
            _credential_id: &str,
            _key_id: &str,
            _now: u64,
        ) -> Result<Option<ReviewerKeyBinding>, ReviewerProofError> {
            Ok(Some(ReviewerKeyBinding {
                public_key: self.public_key,
                not_before: 900,
                not_after: 2_000,
                revoked: false,
                credential_revoked: false,
                resolved_at: 1_200,
            }))
        }
    }

    struct TestTenantContext;
    impl ResolvedTenantContext for TestTenantContext {
        fn tenant_ref(&self) -> &str {
            "tenant:alpha"
        }
        fn application_ref(&self) -> &str {
            "application:iroka"
        }
        fn organization_ref(&self) -> Option<&str> {
            None
        }
    }

    struct Fixture {
        authority: CanonicalG05ReviewerAuthority<Bindings, AllowDesignationKey>,
        reviewer: VerifiedPrincipal,
        tenant: TestTenantContext,
        reviewer_signer: SigningKey,
        record: iroka_g05_memory::MemoryRecord,
    }

    fn record_fixture() -> iroka_g05_memory::MemoryRecord {
        let content = "authenticated durable record";
        let actor = "actor:owner";
        let provenance = iroka_g05_memory::Provenance {
            kind: iroka_g05_memory::ProvenanceKind::OwnerApproved,
            source_refs: vec!["source:approved".into()],
            source_revision_refs: vec!["revision:1".into()],
            derived_from: vec![],
            recorded_by_ref: actor.into(),
            recorded_at: 1_000,
        };
        iroka_g05_memory::MemoryRecord {
            candidate: iroka_g05_memory::MemoryCandidate {
                schema_id: iroka_g05_memory::RECORD_SCHEMA_ID.into(),
                contract_version: iroka_g05_memory::CONTRACT_VERSION.into(),
                memory_id: "memory:1".into(),
                tenant_ref: "tenant:alpha".into(),
                subject_ref: "org:alpha".into(),
                actor_ref: actor.into(),
                memory_class: iroka_g05_memory::MemoryClass::Durable,
                content: content.into(),
                content_sha256: iroka_g05_memory::sha256_hex(content.as_bytes()),
                purpose: iroka_g05_memory::Purpose::OrganizationalContext,
                classification: iroka_g05_memory::Classification::Confidential,
                provenance,
                confidence_milli: Some(950),
                created_at: 1_000,
                expires_at: None,
                retention_policy_ref: "retention:durable-v1".into(),
                episodic_opt_in_ref: None,
                record_version: 1,
            },
            lifecycle_state: iroka_g05_memory::LifecycleState::PendingReview,
            approval_ref: None,
            approved_by_ref: None,
            approved_at: None,
            updated_at: 1_000,
        }
    }

    fn fixture(designation_valid_until: u64, revoke: bool) -> Fixture {
        let store = Arc::new(SqliteSecurityStore::open_in_memory().unwrap());
        let owner_signer = SigningKey::from_bytes(&[73u8; 32]);
        let owner_verifier = OwnerApprovalVerifier::new(
            vec![TrustedOwnerKey {
                owner_subject: "owner:test".into(),
                key_id: "owner-key".into(),
                public_key: owner_signer.verifying_key().to_bytes(),
                not_before: 900,
                not_after: 3_000,
            }],
            store.clone(),
        )
        .unwrap();
        let owner = VerifiedPrincipal::test_support_from_verified_credential(
            "owner:test",
            "issuer:owner",
            "credential:owner",
        );
        let membership_payload = OwnerSecurityCommandPayload {
            command_id: "membership:owner".into(),
            owner_subject: "owner:test".into(),
            key_id: "owner-key".into(),
            issued_at: 1_000,
            expires_at: 1_300,
            action: OwnerSecurityAction::SetTenantMembership {
                subject: "owner:test".into(),
                tenant_id: "tenant:alpha".into(),
                active: true,
                version: 1,
                reason: "canonical reviewer authority test fixture".into(),
            },
        };
        let membership_signature = owner_signer
            .sign(&membership_payload.signing_bytes().unwrap())
            .to_bytes()
            .to_vec();
        let membership =
            SignedOwnerSecurityCommand::from_signature(membership_payload, membership_signature);
        owner_verifier
            .apply_security_command(&membership, 1_100)
            .unwrap();
        let tenant_resolver = TenantMembershipResolver::new(store.clone());
        let owner_tenant = tenant_resolver
            .resolve(&owner, "tenant:alpha", 1_100, 600)
            .unwrap();

        let reviewer_signer = SigningKey::from_bytes(&[91u8; 32]);
        let reviewer = VerifiedPrincipal::test_support_from_verified_credential(
            "reviewer:alice",
            "issuer:community",
            "credential:42",
        );
        let proof_verifier = ReviewerProofVerifier::new(
            Bindings {
                public_key: reviewer_signer.verifying_key().to_bytes(),
            },
            store,
        );
        let g01 = iroka_g05_memory::KernelG01ReviewerProofAdapter::new(
            proof_verifier,
            AllowDesignationKey,
        );
        let registry = iroka_g05_memory::SqliteG05AuthorityRegistry::open_in_memory().unwrap();
        registry
            .designate_reviewer(
                &owner,
                &owner_tenant,
                "org:alpha",
                "reviewer:alice",
                "reviewer-key-01",
                "designation:1",
                1,
                1_000,
                designation_valid_until,
                1_100,
                &AllowG02,
                &g01,
            )
            .unwrap();
        if revoke {
            registry
                .revoke_reviewer_designation(
                    &owner,
                    &owner_tenant,
                    "org:alpha",
                    "designation:1",
                    "action:revoke",
                    1_150,
                    &AllowG02,
                )
                .unwrap();
        }
        let authority = CanonicalG05ReviewerAuthority::new(registry, g01);
        Fixture {
            authority,
            reviewer,
            tenant: TestTenantContext,
            reviewer_signer,
            record: record_fixture(),
        }
    }

    fn signed_receipt(
        fixture: &Fixture,
        proof_id: &str,
        approval_ref: &str,
    ) -> RuntimeDurableApprovalReceipt {
        let record = &fixture.record;
        let resource = format!(
            "g05:durable-approval:{}:{}:{}:v{}:{}",
            record.candidate.tenant_ref,
            record.candidate.subject_ref,
            record.candidate.memory_id,
            record.candidate.record_version,
            record.candidate.content_sha256,
        );
        let payload = ReviewerProofPayload {
            proof_id: proof_id.into(),
            issuer: "issuer:community".into(),
            subject: "reviewer:alice".into(),
            credential_id: "credential:42".into(),
            reviewer_id: "reviewer:alice".into(),
            designation_id: "designation:1".into(),
            designation_version: 1,
            key_id: "reviewer-key-01".into(),
            approval_id: approval_ref.into(),
            tenant_id: record.candidate.tenant_ref.clone(),
            organization_id: record.candidate.subject_ref.clone(),
            memory_id: record.candidate.memory_id.clone(),
            record_version: record.candidate.record_version,
            content_sha256: record.candidate.content_sha256.clone(),
            purpose: "ORGANIZATIONAL_CONTEXT".into(),
            classification: "CONFIDENTIAL".into(),
            capability: "g05.memory.durable.approve".into(),
            resource,
            policy_version: iroka_g05_memory::CONTRACT_VERSION.into(),
            issued_at: 1_100,
            expires_at: 1_300,
        };
        let signature = fixture
            .reviewer_signer
            .sign(&payload.signing_bytes().unwrap())
            .to_bytes()
            .to_vec();
        let signed = SignedReviewerProof::from_signature(payload, signature);
        RuntimeDurableApprovalReceipt {
            approval_ref: approval_ref.into(),
            designation_ref: "designation:1".into(),
            designation_version: 1,
            memory_id: record.candidate.memory_id.clone(),
            tenant_ref: record.candidate.tenant_ref.clone(),
            organization_ref: record.candidate.subject_ref.clone(),
            subject_ref: record.candidate.subject_ref.clone(),
            record_version: record.candidate.record_version,
            content_sha256: record.candidate.content_sha256.clone(),
            purpose: Purpose::OrganizationalContext,
            classification: Classification::Confidential,
            reviewer_ref: "reviewer:alice".into(),
            policy_version: iroka_g05_memory::CONTRACT_VERSION.into(),
            issued_at: 1_100,
            expires_at: 1_300,
            proof: serde_json::to_vec(&signed).unwrap(),
        }
    }

    fn verify(
        fixture: &Fixture,
        receipt: &RuntimeDurableApprovalReceipt,
    ) -> Result<(), BoundaryError> {
        fixture.authority.verify_and_consume(
            receipt,
            &fixture.reviewer,
            &fixture.tenant,
            &fixture.record,
            1_200,
        )
    }

    #[test]
    fn accepts_valid_record_bound_approval() {
        let fixture = fixture(2_000, false);
        let receipt = signed_receipt(&fixture, "proof:valid", "approval:valid");
        assert_eq!(verify(&fixture, &receipt), Ok(()));
    }

    #[test]
    fn rejects_wrong_tenant() {
        let fixture = fixture(2_000, false);
        let mut receipt = signed_receipt(&fixture, "proof:wrong-tenant", "approval:wrong-tenant");
        receipt.tenant_ref = "tenant:other".into();
        assert_eq!(
            verify(&fixture, &receipt),
            Err(BoundaryError::ReviewerNotAuthorized)
        );
    }

    #[test]
    fn rejects_wrong_organization() {
        let fixture = fixture(2_000, false);
        let mut receipt = signed_receipt(&fixture, "proof:wrong-org", "approval:wrong-org");
        receipt.organization_ref = "org:other".into();
        receipt.subject_ref = "org:other".into();
        assert_eq!(
            verify(&fixture, &receipt),
            Err(BoundaryError::ReviewerNotAuthorized)
        );
    }

    #[test]
    fn rejects_expired_reviewer_designation() {
        let fixture = fixture(1_150, false);
        let receipt = signed_receipt(
            &fixture,
            "proof:expired-designation",
            "approval:expired-designation",
        );
        assert_eq!(
            verify(&fixture, &receipt),
            Err(BoundaryError::ReviewerNotAuthorized)
        );
    }

    #[test]
    fn rejects_revoked_reviewer_designation() {
        let fixture = fixture(2_000, true);
        let receipt = signed_receipt(
            &fixture,
            "proof:revoked-designation",
            "approval:revoked-designation",
        );
        assert_eq!(
            verify(&fixture, &receipt),
            Err(BoundaryError::ReviewerNotAuthorized)
        );
    }

    #[test]
    fn g01_allows_exact_receipt_retry_for_operation_recovery() {
        let fixture = fixture(2_000, false);
        let receipt = signed_receipt(&fixture, "proof:recovery", "approval:recovery");
        assert_eq!(verify(&fixture, &receipt), Ok(()));
        // G01 revalidates the signature/current key binding and returns the
        // same operation-bound result so the durable journal can resume.
        assert_eq!(verify(&fixture, &receipt), Ok(()));
    }

    #[test]
    fn g05_rejects_replayed_approval_even_with_a_fresh_g01_proof() {
        let fixture = fixture(2_000, false);
        let first = signed_receipt(&fixture, "proof:approval-first", "approval:single-use");
        let second = signed_receipt(&fixture, "proof:approval-second", "approval:single-use");
        assert_eq!(verify(&fixture, &first), Ok(()));
        assert_eq!(
            verify(&fixture, &second),
            Err(BoundaryError::ApprovalReplay)
        );
    }
}
