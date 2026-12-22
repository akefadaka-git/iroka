//! Production runtime composition with PostgreSQL as a mandatory stop authority.
use std::sync::Arc;

use crate::{
    http_adapter::{RuntimeHttpBackend, UnixClock},
    EmergencyStopCoordinator, EmergencyStopError, GovernanceOutcome, GovernancePort, ModelProvider,
    PrincipalAuthenticator, PrincipalContext, ProviderDispatchPermit, RuntimeAudit,
};
use iroka_kernel::{AuthorizationRequest, SignedOwnerApproval};

use crate::postgres_emergency_stop::PostgresEmergencyStop;

/// Governance decorator that makes the PostgreSQL coordinator authoritative for
/// every stop read and dispatch permit, regardless of the wrapped governance
/// adapter's own stop implementation.
pub struct PostgresGovernance<G> {
    inner: G,
    emergency_stop: Arc<PostgresEmergencyStop>,
}

impl<G> PostgresGovernance<G> {
    pub fn new(inner: G, emergency_stop: PostgresEmergencyStop) -> Self {
        Self {
            inner,
            emergency_stop: Arc::new(emergency_stop),
        }
    }

    pub fn coordinator(&self) -> &PostgresEmergencyStop {
        &self.emergency_stop
    }
}

impl<P, G> GovernancePort<P> for PostgresGovernance<G>
where
    P: PrincipalContext,
    G: GovernancePort<P>,
{
    fn emergency_stop_active(&self) -> Result<bool, EmergencyStopError> {
        self.emergency_stop.is_active()
    }

    fn acquire_provider_dispatch_permit(
        &self,
    ) -> Result<Box<dyn ProviderDispatchPermit + '_>, EmergencyStopError> {
        self.emergency_stop.acquire_dispatch_permit()
    }

    fn authorize(
        &self,
        principal: &P,
        request: &AuthorizationRequest,
        approval: Option<&SignedOwnerApproval>,
        request_id: &str,
        correlation_id: &str,
        now: u64,
    ) -> GovernanceOutcome {
        self.inner.authorize(
            principal,
            request,
            approval,
            request_id,
            correlation_id,
            now,
        )
    }
}

/// The only supported production HTTP composition. Construction requires a
/// concrete PostgreSQL coordinator; there is no in-memory or optional fallback.
pub struct ProductionRuntimeComposition<G> {
    governance: Arc<PostgresGovernance<G>>,
}


impl<A, G, L, P, C> crate::http::production_sealed::Sealed
    for RuntimeHttpBackend<A, PostgresGovernance<G>, L, P, C>
where
    A: PrincipalAuthenticator + Send + Sync + 'static,
    A::Principal: Send + Sync,
    G: GovernancePort<A::Principal> + Send + Sync + 'static,
    L: RuntimeAudit + Send + Sync + 'static,
    P: ModelProvider + Send + Sync + 'static,
    C: UnixClock + 'static,
{
}

impl<A, G, L, P, C> crate::http::ProductionCognitiveHttpBackend
    for RuntimeHttpBackend<A, PostgresGovernance<G>, L, P, C>
where
    A: PrincipalAuthenticator + Send + Sync + 'static,
    A::Principal: Send + Sync,
    G: GovernancePort<A::Principal> + Send + Sync + 'static,
    L: RuntimeAudit + Send + Sync + 'static,
    P: ModelProvider + Send + Sync + 'static,
    C: UnixClock + 'static,
{
}

impl<G> ProductionRuntimeComposition<G> {
    pub fn new(inner_governance: G, emergency_stop: PostgresEmergencyStop) -> Self {
        Self {
            governance: Arc::new(PostgresGovernance::new(inner_governance, emergency_stop)),
        }
    }

    pub fn governance(&self) -> Arc<PostgresGovernance<G>> {
        Arc::clone(&self.governance)
    }

    pub fn http_backend<A, L, P, C>(
        &self,
        authenticator: Arc<A>,
        audit: Arc<L>,
        expected_audience: impl Into<String>,
        provider: Arc<P>,
        clock: Arc<C>,
    ) -> RuntimeHttpBackend<A, PostgresGovernance<G>, L, P, C>
    where
        A: PrincipalAuthenticator + Send + Sync + 'static,
        A::Principal: Send + Sync,
        G: GovernancePort<A::Principal> + Send + Sync + 'static,
        L: RuntimeAudit + Send + Sync + 'static,
        P: ModelProvider + Send + Sync + 'static,
        C: UnixClock + 'static,
    {
        RuntimeHttpBackend::new(
            authenticator,
            self.governance(),
            audit,
            expected_audience,
            provider,
            clock,
        )
    }
}
