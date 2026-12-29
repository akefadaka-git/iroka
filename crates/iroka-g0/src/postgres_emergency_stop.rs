//! PostgreSQL-backed, multi-instance emergency-stop coordinator.
//!
//! Admission is protected by a shared row lock and a durable permit record.
//! The permit record survives a lost coordinator connection; activation remains
//! blocked until it is explicitly reconciled rather than assuming the provider
//! stopped when its database session disappeared.

use std::{
    ops::{Deref, DerefMut},
    str::FromStr,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Condvar, Mutex,
    },
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use native_tls::TlsConnector;
use postgres::{config::SslMode, Client, Config};
use postgres_native_tls::MakeTlsConnector;
use sha2::{Digest, Sha256};

use crate::{EmergencyStopCoordinator, EmergencyStopError, ProviderDispatchPermit};
#[cfg(test)]
use iroka_kernel::SqliteAuditSink;
use iroka_kernel::{
    authorize_authenticated_with_owner_approval, AuditError, AuditEvent, AuditSink,
    AuthorizationRequest, DecisionCode, DecisionReason, OwnerApprovalVerifier, Policy, RiskLevel,
    SignedOwnerApproval, VerifiedGenesis, VerifiedPrincipal,
};

const SCHEMA_VERSION: i32 = 1;
const STATEMENT_TIMEOUT: &str = "SET statement_timeout = '5000ms'";
static NEXT_PERMIT: AtomicU64 = AtomicU64::new(1);

/// Versioned SQL migration. Applying it repeatedly is safe; it never resets an
/// existing stop state or deletes outstanding dispatch permits.
pub const POSTGRES_EMERGENCY_STOP_MIGRATION: &str = concat!(
    include_str!("../migrations/0001_g0_emergency_stop.sql"),
    "\n",
    include_str!("../migrations/0002_g11_postgres_audit.sql"),
    "\n",
    include_str!("../migrations/0003_g0_orphan_reconciliation.sql"),
    "\n",
    include_str!("../migrations/0004_g0_backend_liveness_function.sql"),
    "\n",
    include_str!("../migrations/0005_g0_reconciliation_denials.sql")
);

/// Authorization boundary for destructive orphan-permit reconciliation.
/// Production implementations must evaluate the dedicated G0 reconciliation
/// capability through the trusted Kernel and require the configured approval
/// policy. Authentication alone is not authorization.
pub trait OrphanReconciliationAuthorizer: Send + Sync {
    fn authorize(
        &self,
        actor: &VerifiedPrincipal,
        permit_id: &str,
        approval: Option<&SignedOwnerApproval>,
        now: u64,
    ) -> bool;
}

/// Kernel-backed authorization adapter. The supplied policy must allow
/// `g0.orphan.reconcile` and require approval for it. The authorization
/// pipeline verifies and consumes a signed Owner approval scoped to this exact
/// actor, permit resource, policy version, and validity interval.
struct SharedAuditSink(Arc<dyn AuditSink + Send + Sync>);

impl AuditSink for SharedAuditSink {
    fn append(&self, event: &AuditEvent) -> Result<(), AuditError> {
        self.0.append(event)
    }
}

pub struct KernelOrphanReconciliationAuthorizer {
    genesis: VerifiedGenesis,
    owner_approval_verifier: Arc<OwnerApprovalVerifier>,
    audit_sink: SharedAuditSink,
    policy: Policy,
}

impl KernelOrphanReconciliationAuthorizer {
    pub fn new(
        genesis: VerifiedGenesis,
        owner_approval_verifier: Arc<OwnerApprovalVerifier>,
        audit_sink: Arc<dyn AuditSink + Send + Sync>,
        policy: Policy,
    ) -> Self {
        Self {
            genesis,
            owner_approval_verifier,
            audit_sink: SharedAuditSink(audit_sink),
            policy,
        }
    }
}

impl OrphanReconciliationAuthorizer for KernelOrphanReconciliationAuthorizer {
    fn authorize(
        &self,
        actor: &VerifiedPrincipal,
        permit_id: &str,
        approval: Option<&SignedOwnerApproval>,
        now: u64,
    ) -> bool {
        if !valid_audit_field(permit_id) || permit_id.len() > 256 {
            return false;
        }
        let resource = format!("g0:dispatch-permit:{permit_id}");
        let request = AuthorizationRequest::new(
            actor.subject(),
            "g0.orphan.reconcile",
            resource,
            RiskLevel::Critical,
        );
        let event_id = new_permit_id();
        let decision = authorize_authenticated_with_owner_approval(
            &request,
            actor,
            &self.genesis,
            approval,
            &self.owner_approval_verifier,
            &self.audit_sink,
            &self.policy,
            now,
            false,
            &event_id,
            &event_id,
        );
        decision.code() == DecisionCode::Allow
            && decision.reason() == DecisionReason::ApprovalVerified
    }
}

struct DenyOrphanReconciliation;

impl OrphanReconciliationAuthorizer for DenyOrphanReconciliation {
    fn authorize(
        &self,
        _actor: &VerifiedPrincipal,
        _permit_id: &str,
        _approval: Option<&SignedOwnerApproval>,
        _now: u64,
    ) -> bool {
        false
    }
}

#[derive(Clone)]
pub struct PostgresEmergencyStop {
    pool: Arc<PostgresConnectionPool>,
    drain_timeout: Duration,
    audit_sink: Arc<dyn AuditSink + Send + Sync>,
    reconciliation_authorizer: Arc<dyn OrphanReconciliationAuthorizer>,
}

struct PoolState {
    idle: Vec<Client>,
    total: usize,
    dispatch_in_use: usize,
}

/// A small bounded pool with a strict checkout deadline. Connections are
/// discarded rather than returned when transaction cleanup fails.
struct PostgresConnectionPool {
    config: Config,
    tls: TlsConnector,
    connect_timeout: Duration,
    max_size: usize,
    checkout_timeout: Duration,
    state: Mutex<PoolState>,
    available: Condvar,
}

struct PooledClient {
    client: Option<Client>,
    pool: Arc<PostgresConnectionPool>,
    dispatch: bool,
}

impl Deref for PooledClient {
    type Target = Client;

    fn deref(&self) -> &Self::Target {
        self.client.as_ref().expect("pooled client is present")
    }
}

impl DerefMut for PooledClient {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.client.as_mut().expect("pooled client is present")
    }
}

impl Drop for PooledClient {
    fn drop(&mut self) {
        let Some(mut client) = self.client.take() else {
            return;
        };
        let reusable = client.batch_execute("ROLLBACK").is_ok();
        let Ok(mut state) = self.pool.state.lock() else {
            return;
        };
        if self.dispatch {
            state.dispatch_in_use = state.dispatch_in_use.saturating_sub(1);
        }
        if reusable {
            state.idle.push(client);
        } else {
            state.total = state.total.saturating_sub(1);
        }
        self.pool.available.notify_one();
    }
}

impl PostgresConnectionPool {
    fn new(
        config: Config,
        tls: TlsConnector,
        connect_timeout: Duration,
        max_size: usize,
        checkout_timeout: Duration,
    ) -> Result<Arc<Self>, EmergencyStopError> {
        // One slot is reserved for stop/control operations; dispatch work must
        // never consume the entire pool.
        if connect_timeout.is_zero() || checkout_timeout.is_zero() || max_size < 2 {
            return Err(EmergencyStopError::Unavailable);
        }
        Ok(Arc::new(Self {
            config,
            tls,
            connect_timeout,
            max_size,
            checkout_timeout,
            state: Mutex::new(PoolState {
                idle: Vec::new(),
                total: 0,
                dispatch_in_use: 0,
            }),
            available: Condvar::new(),
        }))
    }

    fn create_connection(&self) -> Result<Client, EmergencyStopError> {
        let mut config = self.config.clone();
        config.connect_timeout(self.connect_timeout);
        let connector = MakeTlsConnector::new(self.tls.clone());
        let mut client = config
            .connect(connector)
            .map_err(|_| EmergencyStopError::Unavailable)?;
        client
            .batch_execute(STATEMENT_TIMEOUT)
            .map_err(|_| EmergencyStopError::Unavailable)?;
        Ok(client)
    }

    fn checkout(self: &Arc<Self>, dispatch: bool) -> Result<PooledClient, EmergencyStopError> {
        let deadline = Instant::now() + self.checkout_timeout;
        loop {
            let mut state = self
                .state
                .lock()
                .map_err(|_| EmergencyStopError::Unavailable)?;
            if dispatch && state.dispatch_in_use >= self.max_size.saturating_sub(1) {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    return Err(EmergencyStopError::Unavailable);
                }
                let (next_state, timeout) = self
                    .available
                    .wait_timeout(state, remaining)
                    .map_err(|_| EmergencyStopError::Unavailable)?;
                state = next_state;
                if timeout.timed_out() && state.dispatch_in_use >= self.max_size.saturating_sub(1) {
                    return Err(EmergencyStopError::Unavailable);
                }
                continue;
            }
            if let Some(client) = state.idle.pop() {
                if dispatch {
                    state.dispatch_in_use += 1;
                }
                return Ok(PooledClient {
                    client: Some(client),
                    pool: Arc::clone(self),
                    dispatch,
                });
            }
            if state.total < self.max_size {
                state.total += 1;
                if dispatch {
                    state.dispatch_in_use += 1;
                }
                drop(state);
                return match self.create_connection() {
                    Ok(client) if Instant::now() < deadline => Ok(PooledClient {
                        client: Some(client),
                        pool: Arc::clone(self),
                        dispatch,
                    }),
                    result => {
                        // A connection attempt that consumed the checkout budget
                        // is not handed to a caller after its deadline.
                        drop(result);
                        if let Ok(mut state) = self.state.lock() {
                            state.total = state.total.saturating_sub(1);
                            if dispatch {
                                state.dispatch_in_use = state.dispatch_in_use.saturating_sub(1);
                            }
                            self.available.notify_all();
                        }
                        Err(EmergencyStopError::Unavailable)
                    }
                };
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(EmergencyStopError::Unavailable);
            }
            let (next_state, timeout) = self
                .available
                .wait_timeout(state, remaining)
                .map_err(|_| EmergencyStopError::Unavailable)?;
            state = next_state;
            if timeout.timed_out() && state.idle.is_empty() && state.total >= self.max_size {
                return Err(EmergencyStopError::Unavailable);
            }
        }
    }
}

impl PostgresEmergencyStop {
    /// Construct the production coordinator from a PostgreSQL URL.
    ///
    /// TLS certificate-chain and hostname verification are mandatory. The
    /// database role should have only the coordinator table privileges needed
    /// by the runtime and the separately controlled migration role.
    pub fn from_database_url(
        database_url: &str,
        audit_sink: Arc<dyn AuditSink + Send + Sync>,
        connect_timeout: Duration,
        drain_timeout: Duration,
    ) -> Result<Self, EmergencyStopError> {
        if connect_timeout.is_zero() || drain_timeout.is_zero() {
            return Err(EmergencyStopError::Unavailable);
        }
        let mut config =
            Config::from_str(database_url).map_err(|_| EmergencyStopError::Unavailable)?;
        config.ssl_mode(SslMode::Require);
        config.connect_timeout(connect_timeout);
        Self::with_audit_sink(config, connect_timeout, drain_timeout, audit_sink)
    }

    /// Construct the coordinator with an explicit trusted Kernel-backed
    /// authorization adapter for orphan reconciliation. The ordinary
    /// constructor remains deny-by-default.
    pub fn from_database_url_with_reconciliation_authorizer(
        database_url: &str,
        audit_sink: Arc<dyn AuditSink + Send + Sync>,
        reconciliation_authorizer: Arc<dyn OrphanReconciliationAuthorizer>,
        connect_timeout: Duration,
        drain_timeout: Duration,
    ) -> Result<Self, EmergencyStopError> {
        if connect_timeout.is_zero() || drain_timeout.is_zero() {
            return Err(EmergencyStopError::Unavailable);
        }
        let mut config =
            Config::from_str(database_url).map_err(|_| EmergencyStopError::Unavailable)?;
        config.ssl_mode(SslMode::Require);
        config.connect_timeout(connect_timeout);
        Self::with_audit_sink_and_authorizer(
            config,
            connect_timeout,
            drain_timeout,
            audit_sink,
            reconciliation_authorizer,
        )
    }

    #[cfg(test)]
    fn with_config(
        config: Config,
        connect_timeout: Duration,
        drain_timeout: Duration,
    ) -> Result<Self, EmergencyStopError> {
        let audit_sink = Arc::new(
            SqliteAuditSink::open_in_memory().map_err(|_| EmergencyStopError::Unavailable)?,
        );
        Self::with_audit_sink(config, connect_timeout, drain_timeout, audit_sink)
    }

    fn with_audit_sink(
        config: Config,
        connect_timeout: Duration,
        drain_timeout: Duration,
        audit_sink: Arc<dyn AuditSink + Send + Sync>,
    ) -> Result<Self, EmergencyStopError> {
        Self::with_audit_sink_and_authorizer(
            config,
            connect_timeout,
            drain_timeout,
            audit_sink,
            Arc::new(DenyOrphanReconciliation),
        )
    }

    fn with_audit_sink_and_authorizer(
        config: Config,
        connect_timeout: Duration,
        drain_timeout: Duration,
        audit_sink: Arc<dyn AuditSink + Send + Sync>,
        reconciliation_authorizer: Arc<dyn OrphanReconciliationAuthorizer>,
    ) -> Result<Self, EmergencyStopError> {
        if connect_timeout.is_zero() || drain_timeout.is_zero() {
            return Err(EmergencyStopError::Unavailable);
        }
        let tls = TlsConnector::builder()
            .build()
            .map_err(|_| EmergencyStopError::Unavailable)?;
        let pool = PostgresConnectionPool::new(config, tls, connect_timeout, 8, connect_timeout)?;
        Ok(Self {
            pool,
            drain_timeout,
            audit_sink,
            reconciliation_authorizer,
        })
    }

    fn append_g11_event(
        &self,
        event_type: &str,
        actor_subject: &str,
        reason: &str,
        fencing_generation: i64,
    ) -> Result<(), EmergencyStopError> {
        if !valid_audit_field(event_type)
            || !valid_audit_field(actor_subject)
            || !valid_audit_field(reason)
            || fencing_generation < 0
        {
            return Err(EmergencyStopError::Unavailable);
        }
        let event_id = new_permit_id();
        let capability = format!("g0.stop.{event_type}");
        let resource = format!("generation:{fencing_generation};reason:{reason}");
        let occurred_at = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| EmergencyStopError::Unavailable)?
            .as_secs();
        let decision = match event_type {
            "activation_committed" | "activation_already_active" | "drain_completed" => {
                DecisionCode::Allow
            }
            _ => DecisionCode::Escalate,
        };
        let event = AuditEvent::new(
            event_id.clone(),
            event_id,
            actor_subject,
            capability,
            resource,
            "g0-schema-v1",
            decision,
            occurred_at,
        );
        let mut client = self.connect()?;
        client
            .batch_execute("BEGIN")
            .map_err(|_| EmergencyStopError::Unavailable)?;
        persist_g11_event(&mut client, &event)?;
        client
            .batch_execute("COMMIT")
            .map_err(|_| EmergencyStopError::Unavailable)?;
        self.audit_sink
            .append(&event)
            .map_err(|_| EmergencyStopError::Unavailable)
    }

    fn record_coordinator_unavailable(
        &self,
        actor_subject: &str,
        reason: &str,
        fencing_generation: i64,
    ) {
        let _ = self.append_g11_event(
            "coordinator_unavailable",
            actor_subject,
            reason,
            fencing_generation.max(0),
        );
    }

    fn connect(&self) -> Result<PooledClient, EmergencyStopError> {
        self.pool.checkout(false)
    }

    fn connect_dispatch(&self) -> Result<PooledClient, EmergencyStopError> {
        self.pool.checkout(true)
    }

    /// Activate the durable stop using an authenticated Kernel principal.
    /// Actor attribution is derived from the verified principal, never caller text.
    pub fn activate(
        &self,
        actor: &VerifiedPrincipal,
        reason: &str,
    ) -> Result<u64, EmergencyStopError> {
        self.activate_as(actor.subject(), reason)
    }

    #[cfg(test)]
    fn activate_for_test(&self, actor: &str, reason: &str) -> Result<u64, EmergencyStopError> {
        self.activate_as(actor, reason)
    }

    /// The state transition and its immutable audit event commit atomically.
    /// A timeout leaves the stop active and records that draining did not finish.
    fn activate_as(&self, actor: &str, reason: &str) -> Result<u64, EmergencyStopError> {
        if !valid_audit_field(actor) || !valid_audit_field(reason) {
            return Err(EmergencyStopError::Unavailable);
        }

        // The G11 request record is durable before any state transition.
        self.append_g11_event("activation_requested", actor, reason, 0)?;
        let mut client = match self.connect() {
            Ok(client) => client,
            Err(_) => {
                let _ = self.append_g11_event(
                    "coordinator_unavailable",
                    actor,
                    "database connection unavailable during stop activation",
                    0,
                );
                return Err(EmergencyStopError::Unavailable);
            }
        };
        if client.batch_execute("BEGIN").is_err() {
            self.record_coordinator_unavailable(
                actor,
                "could not begin stop activation transaction",
                0,
            );
            return Err(EmergencyStopError::Unavailable);
        }
        let state = client.query_one(
            "SELECT active, schema_version, fencing_generation
             FROM iroka_g0_emergency_stop
             WHERE singleton_key = TRUE
             FOR UPDATE",
            &[],
        );
        let (active, schema_version, generation): (bool, i32, i64) = match state {
            Ok(row) => (row.get(0), row.get(1), row.get(2)),
            Err(_) => {
                let _ = client.batch_execute("ROLLBACK");
                self.record_coordinator_unavailable(
                    actor,
                    "could not read stop state during activation",
                    0,
                );
                return Err(EmergencyStopError::Unavailable);
            }
        };
        if schema_version != SCHEMA_VERSION || generation < 0 {
            let _ = client.batch_execute("ROLLBACK");
            self.record_coordinator_unavailable(
                actor,
                "incompatible stop state during activation",
                generation,
            );
            return Err(EmergencyStopError::Unavailable);
        }

        let next_generation = if active {
            generation
        } else {
            let updated = client.execute(
                "UPDATE iroka_g0_emergency_stop
                 SET active = TRUE,
                     fencing_generation = fencing_generation + 1,
                     activated_by = $1,
                     activation_reason = $2,
                     activated_at = clock_timestamp(),
                     updated_at = clock_timestamp()
                 WHERE singleton_key = TRUE",
                &[&actor, &reason],
            );
            if !matches!(updated, Ok(1)) {
                let _ = client.batch_execute("ROLLBACK");
                self.record_coordinator_unavailable(
                    actor,
                    "could not commit stop activation state update",
                    generation,
                );
                return Err(EmergencyStopError::Unavailable);
            }
            generation
                .checked_add(1)
                .ok_or(EmergencyStopError::Unavailable)?
        };
        append_lifecycle_event(
            &mut client,
            if active {
                "activation_already_active"
            } else {
                "activation_committed"
            },
            actor,
            reason,
            next_generation,
        )?;
        if client.batch_execute("COMMIT").is_err() {
            self.record_coordinator_unavailable(
                actor,
                "stop activation transaction commit outcome unavailable",
                next_generation,
            );
            return Err(EmergencyStopError::Unavailable);
        }

        let deadline = Instant::now() + self.drain_timeout;
        loop {
            let has_orphaned = match self.has_orphaned_permits(&mut client) {
                Ok(value) => value,
                Err(_) => {
                    let _ = self.append_g11_event(
                        "coordinator_unavailable",
                        actor,
                        "backend liveness query failed during stop drain",
                        next_generation,
                    );
                    return Err(EmergencyStopError::Unavailable);
                }
            };
            if has_orphaned {
                let reason = "orphaned dispatch permit detected during stop drain";
                append_lifecycle_event_atomic(
                    &mut client,
                    "orphan_detected",
                    actor,
                    reason,
                    next_generation,
                )?;
                return Err(EmergencyStopError::Unavailable);
            }
            let outstanding: i64 =
                match client.query_one("SELECT COUNT(*) FROM iroka_g0_dispatch_permits", &[]) {
                    Ok(row) => row.get(0),
                    Err(_) => {
                        let _ = self.append_g11_event(
                            "coordinator_unavailable",
                            actor,
                            "dispatch permit count query failed during stop drain",
                            next_generation,
                        );
                        return Err(EmergencyStopError::Unavailable);
                    }
                };
            if outstanding == 0 {
                let reason = "all admitted provider dispatch permits drained";
                append_lifecycle_event_atomic(
                    &mut client,
                    "drain_completed",
                    actor,
                    reason,
                    next_generation,
                )?;
                return Ok(next_generation as u64);
            }
            if Instant::now() >= deadline {
                let reason = "stop remains committed; outstanding permits require reconciliation";
                append_lifecycle_event_atomic(
                    &mut client,
                    "drain_timed_out",
                    actor,
                    reason,
                    next_generation,
                )?;
                return Err(EmergencyStopError::Unavailable);
            }
            thread::sleep(Duration::from_millis(20));
        }
    }

    fn has_orphaned_permits(&self, client: &mut Client) -> Result<bool, EmergencyStopError> {
        let row = client
            .query_one(
                "SELECT EXISTS (
                    SELECT 1
                    FROM iroka_g0_dispatch_permits p
                    WHERE NOT iroka_g0_backend_identity_alive(p.backend_pid, p.backend_start)
                 )",
                &[],
            )
            .map_err(|_| EmergencyStopError::Unavailable)?;
        Ok(row.get(0))
    }

    /// Reconcile one orphaned permit after proving that its recorded backend
    /// identity is no longer present. The actor is taken from the verified
    /// Kernel principal, and deletion plus G0/G11 audit commit atomically.
    pub fn reconcile_orphaned_permit(
        &self,
        actor: &VerifiedPrincipal,
        permit_id: &str,
        approval: Option<&SignedOwnerApproval>,
    ) -> Result<(), EmergencyStopError> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| EmergencyStopError::Unavailable)?
            .as_secs();
        if !self
            .reconciliation_authorizer
            .authorize(actor, permit_id, approval, now)
        {
            let mut client = self.connect()?;
            append_lifecycle_event_atomic(
                &mut client,
                "orphan_reconciliation_denied",
                actor.subject(),
                &format!("authorization denied for orphan permit: {permit_id}"),
                0,
            )?;
            return Err(EmergencyStopError::Unavailable);
        }
        self.reconcile_orphaned_permit_as(actor.subject(), permit_id)
    }

    #[cfg(test)]
    fn reconcile_orphaned_permit_for_test(
        &self,
        actor_subject: &str,
        permit_id: &str,
    ) -> Result<(), EmergencyStopError> {
        self.reconcile_orphaned_permit_as(actor_subject, permit_id)
    }

    fn reconcile_orphaned_permit_as(
        &self,
        actor_subject: &str,
        permit_id: &str,
    ) -> Result<(), EmergencyStopError> {
        if !valid_audit_field(actor_subject)
            || !valid_audit_field(permit_id)
            || permit_id.len() > 256
        {
            return Err(EmergencyStopError::Unavailable);
        }
        let mut client = self.connect()?;
        client
            .batch_execute("BEGIN")
            .map_err(|_| EmergencyStopError::Unavailable)?;
        let permit = client
            .query_opt(
                "SELECT backend_pid, backend_start
             FROM iroka_g0_dispatch_permits
             WHERE permit_id = $1
             FOR UPDATE",
                &[&permit_id],
            )
            .map_err(|_| EmergencyStopError::Unavailable)?;
        let Some(permit) = permit else {
            let _ = client.batch_execute("ROLLBACK");
            return Err(EmergencyStopError::Unavailable);
        };
        let backend_pid: i32 = permit.get(0);
        let backend_start: String = permit.get(1);

        // Recheck backend identity under the permit row lock. A PID reused by
        // another PostgreSQL session is not considered the original backend.
        let backend_alive: bool = client
            .query_one(
                "SELECT iroka_g0_backend_identity_alive($1, $2)",
                &[&backend_pid, &backend_start],
            )
            .map_err(|_| EmergencyStopError::Unavailable)?
            .get(0);
        if backend_alive {
            let _ = client.batch_execute("ROLLBACK");
            return Err(EmergencyStopError::Unavailable);
        }

        let deleted = client
            .execute(
                "DELETE FROM iroka_g0_dispatch_permits p
             WHERE p.permit_id = $1
               AND NOT iroka_g0_backend_identity_alive(p.backend_pid, p.backend_start)",
                &[&permit_id],
            )
            .map_err(|_| EmergencyStopError::Unavailable)?;
        if deleted != 1 {
            let _ = client.batch_execute("ROLLBACK");
            return Err(EmergencyStopError::Unavailable);
        }

        append_lifecycle_event(
            &mut client,
            "orphan_reconciled",
            actor_subject,
            &format!("verified orphan permit reconciled: {permit_id}"),
            0,
        )?;
        client
            .batch_execute("COMMIT")
            .map_err(|_| EmergencyStopError::Unavailable)
    }

    fn cleanup_permit(&self, permit_id: &str) -> Result<(), EmergencyStopError> {
        let mut client = self.connect()?;
        client
            .execute(
                "DELETE FROM iroka_g0_dispatch_permits WHERE permit_id = $1",
                &[&permit_id],
            )
            .map_err(|_| EmergencyStopError::Unavailable)?;
        Ok(())
    }
}

struct PostgresDispatchPermit {
    client: Option<PooledClient>,
    permit_id: String,
}

impl ProviderDispatchPermit for PostgresDispatchPermit {}

impl Drop for PostgresDispatchPermit {
    fn drop(&mut self) {
        let Some(client) = self.client.as_mut() else {
            return;
        };
        // Delete and release the shared state-row lock in one transaction.
        // If the session was lost or the delete fails, rollback preserves the
        // separately committed permit record and activation remains fail-closed.
        if client
            .execute(
                "DELETE FROM iroka_g0_dispatch_permits WHERE permit_id = $1",
                &[&self.permit_id],
            )
            .is_ok()
        {
            let _ = client.batch_execute("COMMIT");
        } else {
            let _ = client.batch_execute("ROLLBACK");
        }
    }
}

impl EmergencyStopCoordinator for PostgresEmergencyStop {
    fn is_active(&self) -> Result<bool, EmergencyStopError> {
        let mut client = match self.connect() {
            Ok(client) => client,
            Err(_) => {
                let _ = self.append_g11_event(
                    "coordinator_unavailable",
                    "runtime",
                    "database connection unavailable during stop-state read",
                    0,
                );
                return Err(EmergencyStopError::Unavailable);
            }
        };
        let row = match client.query_one(
            "SELECT active, schema_version, fencing_generation
             FROM iroka_g0_emergency_stop
             WHERE singleton_key = TRUE",
            &[],
        ) {
            Ok(row) => row,
            Err(_) => {
                let _ = self.append_g11_event(
                    "coordinator_unavailable",
                    "runtime",
                    "stop-state row unavailable or unreadable",
                    0,
                );
                return Err(EmergencyStopError::Unavailable);
            }
        };
        let active: bool = row.get(0);
        let schema_version: i32 = row.get(1);
        let generation: i64 = row.get(2);
        if schema_version != SCHEMA_VERSION {
            let _ = self.append_g11_event(
                "coordinator_unavailable",
                "runtime",
                "incompatible emergency-stop schema version",
                generation.max(0),
            );
            return Err(EmergencyStopError::Unavailable);
        }
        if !active {
            let has_orphaned = match self.has_orphaned_permits(&mut client) {
                Ok(value) => value,
                Err(_) => {
                    let _ = self.append_g11_event(
                        "coordinator_unavailable",
                        "runtime",
                        "backend liveness query failed during stop-state read",
                        generation.max(0),
                    );
                    return Err(EmergencyStopError::Unavailable);
                }
            };
            if has_orphaned {
                let reason = "orphaned dispatch permit detected during stop-state read";
                append_lifecycle_event_atomic(
                    &mut client,
                    "orphan_detected",
                    "runtime",
                    reason,
                    generation,
                )?;
                return Err(EmergencyStopError::Unavailable);
            }
        }
        Ok(active)
    }

    fn acquire_dispatch_permit(
        &self,
    ) -> Result<Box<dyn ProviderDispatchPermit + '_>, EmergencyStopError> {
        let mut client = match self.connect_dispatch() {
            Ok(client) => client,
            Err(_) => {
                let _ = self.append_g11_event(
                    "coordinator_unavailable",
                    "runtime",
                    "database connection unavailable during dispatch admission",
                    0,
                );
                return Err(EmergencyStopError::Unavailable);
            }
        };
        if client.batch_execute("BEGIN").is_err() {
            self.record_coordinator_unavailable(
                "runtime",
                "could not begin dispatch admission transaction",
                0,
            );
            return Err(EmergencyStopError::Unavailable);
        }
        let state = client.query_one(
            "SELECT active, schema_version, fencing_generation
             FROM iroka_g0_emergency_stop
             WHERE singleton_key = TRUE
             FOR SHARE",
            &[],
        );
        let (active, schema_version, generation): (bool, i32, i64) = match state {
            Ok(row) => (row.get(0), row.get(1), row.get(2)),
            Err(_) => {
                let _ = client.batch_execute("ROLLBACK");
                self.record_coordinator_unavailable(
                    "runtime",
                    "could not read stop state during dispatch admission",
                    0,
                );
                return Err(EmergencyStopError::Unavailable);
            }
        };
        if schema_version != SCHEMA_VERSION || generation < 0 {
            let _ = client.batch_execute("ROLLBACK");
            self.record_coordinator_unavailable(
                "runtime",
                "incompatible stop state during dispatch admission",
                generation,
            );
            return Err(EmergencyStopError::Unavailable);
        }
        if active {
            let _ = client.batch_execute("ROLLBACK");
            return Err(EmergencyStopError::Active);
        }
        let has_orphaned = match self.has_orphaned_permits(&mut client) {
            Ok(value) => value,
            Err(_) => {
                let _ = client.batch_execute("ROLLBACK");
                let _ = self.append_g11_event(
                    "coordinator_unavailable",
                    "runtime",
                    "backend liveness query failed during dispatch admission",
                    generation.max(0),
                );
                return Err(EmergencyStopError::Unavailable);
            }
        };
        if has_orphaned {
            let reason = "orphaned dispatch permit detected during admission";
            append_lifecycle_event(
                &mut client,
                "orphan_detected",
                "runtime",
                reason,
                generation,
            )?;
            client
                .batch_execute("COMMIT")
                .map_err(|_| EmergencyStopError::Unavailable)?;
            return Err(EmergencyStopError::Unavailable);
        }

        let backend = match client.query_one(
            "SELECT pid, backend_start::text
             FROM pg_stat_activity
             WHERE pid = pg_backend_pid()",
            &[],
        ) {
            Ok(row) => row,
            Err(_) => {
                let _ = client.batch_execute("ROLLBACK");
                self.record_coordinator_unavailable(
                    "runtime",
                    "runtime database role cannot inspect its own backend identity",
                    generation,
                );
                return Err(EmergencyStopError::Unavailable);
            }
        };
        let backend_pid: i32 = backend.get(0);
        let backend_start: String = backend.get(1);
        let permit_id = new_permit_id();
        if client
            .execute(
                "INSERT INTO iroka_g0_dispatch_permits
                    (permit_id, fencing_generation, admitted_at, backend_pid, backend_start)
                 VALUES ($1, $2, clock_timestamp(), $3, $4)",
                &[&permit_id, &generation, &backend_pid, &backend_start],
            )
            .is_err()
        {
            let _ = client.batch_execute("ROLLBACK");
            self.record_coordinator_unavailable(
                "runtime",
                "could not persist dispatch permit",
                generation,
            );
            return Err(EmergencyStopError::Unavailable);
        }
        if client.batch_execute("COMMIT").is_err() {
            self.record_coordinator_unavailable(
                "runtime",
                "dispatch permit commit outcome unavailable",
                generation,
            );
            return Err(EmergencyStopError::Unavailable);
        }

        // Reacquire and retain the shared state lock for the provider's full
        // invocation. The durable permit row was committed first so a lost
        // session cannot make an in-flight call disappear from the drain count.
        client
            .batch_execute("BEGIN")
            .map_err(|_| EmergencyStopError::Unavailable)?;
        let recheck = client.query_one(
            "SELECT active, schema_version, fencing_generation
             FROM iroka_g0_emergency_stop
             WHERE singleton_key = TRUE
             FOR SHARE",
            &[],
        );
        let (active_after, schema_after, generation_after): (bool, i32, i64) = match recheck {
            Ok(row) => (row.get(0), row.get(1), row.get(2)),
            Err(_) => {
                let _ = client.batch_execute("ROLLBACK");
                let _ = self.cleanup_permit(&permit_id);
                return Err(EmergencyStopError::Unavailable);
            }
        };
        if schema_after != SCHEMA_VERSION || active_after || generation_after != generation {
            let _ = client.batch_execute("ROLLBACK");
            self.cleanup_permit(&permit_id)?;
            return Err(if active_after {
                EmergencyStopError::Active
            } else {
                EmergencyStopError::Unavailable
            });
        }

        Ok(Box::new(PostgresDispatchPermit {
            client: Some(client),
            permit_id,
        }))
    }
}

fn append_lifecycle_event_atomic(
    client: &mut Client,
    event_type: &str,
    actor_subject: &str,
    reason: &str,
    fencing_generation: i64,
) -> Result<(), EmergencyStopError> {
    client
        .batch_execute("BEGIN")
        .map_err(|_| EmergencyStopError::Unavailable)?;
    append_lifecycle_event(
        client,
        event_type,
        actor_subject,
        reason,
        fencing_generation,
    )?;
    client
        .batch_execute("COMMIT")
        .map_err(|_| EmergencyStopError::Unavailable)
}

fn append_lifecycle_event(
    client: &mut Client,
    event_type: &str,
    actor_subject: &str,
    reason: &str,
    fencing_generation: i64,
) -> Result<(), EmergencyStopError> {
    if !valid_audit_field(event_type)
        || !valid_audit_field(actor_subject)
        || !valid_audit_field(reason)
        || fencing_generation < 0
    {
        return Err(EmergencyStopError::Unavailable);
    }
    let event_id = new_permit_id();
    client
        .execute(
            "INSERT INTO iroka_g0_lifecycle_audit
                (event_id, event_type, actor_subject, reason, fencing_generation)
             VALUES ($1, $2, $3, $4, $5)",
            &[
                &event_id,
                &event_type,
                &actor_subject,
                &reason,
                &fencing_generation,
            ],
        )
        .map_err(|_| EmergencyStopError::Unavailable)?;
    let capability = format!("g0.stop.{event_type}");
    let resource = format!("generation:{fencing_generation};reason:{reason}");
    let occurred_at = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| EmergencyStopError::Unavailable)?
        .as_secs();
    let decision = match event_type {
        "activation_committed" | "activation_already_active" | "drain_completed" => {
            DecisionCode::Allow
        }
        _ => DecisionCode::Escalate,
    };
    let event = AuditEvent::new(
        event_id.clone(),
        event_id,
        actor_subject,
        capability,
        resource,
        "g0-schema-v1",
        decision,
        occurred_at,
    );
    persist_g11_event(client, &event)?;
    Ok(())
}

fn decision_name(decision: DecisionCode) -> &'static str {
    match decision {
        DecisionCode::Allow => "ALLOW",
        DecisionCode::Deny => "DENY",
        DecisionCode::RequireApproval => "REQUIRE_APPROVAL",
        DecisionCode::Escalate => "ESCALATE",
    }
}

#[allow(clippy::too_many_arguments)]
fn g11_hash(
    previous: &[u8],
    event_id: &str,
    correlation_id: &str,
    subject: &str,
    capability: &str,
    resource: &str,
    policy_version: &str,
    decision: &str,
    occurred_at: i64,
) -> [u8; 32] {
    fn field(hash: &mut Sha256, bytes: &[u8]) {
        hash.update((bytes.len() as u64).to_be_bytes());
        hash.update(bytes);
    }

    let mut hash = Sha256::new();
    hash.update(b"IROKA:G11:AUDIT-EVENT:V1\0");
    for value in [
        previous,
        event_id.as_bytes(),
        correlation_id.as_bytes(),
        subject.as_bytes(),
        capability.as_bytes(),
        resource.as_bytes(),
        policy_version.as_bytes(),
        decision.as_bytes(),
        occurred_at.to_be_bytes().as_slice(),
    ] {
        field(&mut hash, value);
    }
    hash.finalize().into()
}

fn persist_g11_event(client: &mut Client, event: &AuditEvent) -> Result<(), EmergencyStopError> {
    let occurred_at =
        i64::try_from(event.occurred_at()).map_err(|_| EmergencyStopError::Unavailable)?;
    let decision = decision_name(event.decision());

    client
        .query_one("SELECT pg_advisory_xact_lock(1196573746, 11)", &[])
        .map_err(|_| EmergencyStopError::Unavailable)?;
    let previous: Option<Vec<u8>> = client
        .query_opt(
            "SELECT event_hash FROM iroka_g11_audit_events ORDER BY sequence DESC LIMIT 1",
            &[],
        )
        .map_err(|_| EmergencyStopError::Unavailable)?
        .map(|row| row.get(0));
    let previous = previous.unwrap_or_else(|| vec![0; 32]);
    if previous.len() != 32 {
        return Err(EmergencyStopError::Unavailable);
    }

    let digest = g11_hash(
        &previous,
        event.event_id(),
        event.correlation_id(),
        event.subject(),
        event.capability(),
        event.resource(),
        event.policy_version(),
        decision,
        occurred_at,
    );
    client
        .execute(
            "INSERT INTO iroka_g11_audit_events
             (event_id, correlation_id, subject, capability, resource, policy_version,
              decision, occurred_at, previous_hash, event_hash)
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)",
            &[
                &event.event_id(),
                &event.correlation_id(),
                &event.subject(),
                &event.capability(),
                &event.resource(),
                &event.policy_version(),
                &decision,
                &occurred_at,
                &previous,
                &&digest[..],
            ],
        )
        .map_err(|_| EmergencyStopError::Unavailable)?;
    Ok(())
}

fn valid_audit_field(value: &str) -> bool {
    !value.trim().is_empty() && value.len() <= 2_048 && !value.chars().any(char::is_control)
}

fn new_permit_id() -> String {
    let sequence = NEXT_PERMIT.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    format!("{}-{nanos}-{sequence}", std::process::id())
}

#[cfg(test)]
mod tests {
    use super::*;
    use postgres::NoTls;
    use std::{
        env,
        io::{Read, Write},
        net::TcpListener,
        process::Command,
        sync::mpsc,
        thread,
        time::Duration,
    };

    use ed25519_dalek::{Signer, SigningKey};
    use iroka_kernel::{
        sign_genesis, validate_embedded_baseline, verify_genesis_with_trust_roots, Attestation,
        Genesis, OwnerApprovalPayload, SignedOwnerApproval, SqliteSecurityStore, TrustRoot,
        TrustRootSet, TrustedOwnerKey,
    };
    use native_tls::{Certificate, Identity, TlsAcceptor};

    static NEXT_SCHEMA: AtomicU64 = AtomicU64::new(1);

    // Test-only CA/server certificate. It is deliberately valid for
    // wrong.test, never localhost, so the two TLS rejection cases are distinct.
    const TLS_TEST_CERTIFICATE: &str = "-----BEGIN CERTIFICATE-----\nMIIDMjCCAhqgAwIBAgIUEk8Pc4x90i4+wySgkOhIxdD6pwowDQYJKoZIhvcNAQEL\nBQAwFTETMBEGA1UEAwwKd3JvbmcudGVzdDAeFw0yNjEyMjIwNjUyMTBaFw0zNjEy\nMTkwNjUyMTBaMBUxEzARBgNVBAMMCndyb25nLnRlc3QwggEiMA0GCSqGSIb3DQEB\nAQUAA4IBDwAwggEKAoIBAQCsCIpTSYlP7qbhFBeZSTwA1BjJ7t/IaIq+NC06FIuw\nUkp7o7JIf1X14Tmo3nrkdZ/DFZ8oKLg4hhaGy9Np3uq5pubrPfo9BySgOMPy2+WM\n4NK2IxT3rznCiVYGuqUnuEFxf7Fn2qW/9sPm3ntJ6/odHCsI/qYlJEkpLe4xndC0\nKP+cTW9/bJuaxdL5KRjViMG44TqLT4nNlvEacvzuqvwL4NyzIAA0zCekbErTQrRx\n3lrYENrlK7qeVikr00eNVy7JJ5odAayoYOlMQI76YCMi3v+f9EFLigCaKyGYpYgD\nRgCa878ChKkxxMDwwnK4N3VQMeegZsshmTVcSdrbqP25AgMBAAGjejB4MB0GA1Ud\nDgQWBBTWLXB//A3z15AOZY4Gl3QYClceZjAfBgNVHSMEGDAWgBTWLXB//A3z15AO\nZY4Gl3QYClceZjAPBgNVHRMBAf8EBTADAQH/MA4GA1UdDwEB/wQEAwIBhjAVBgNV\nHREEDjAMggp3cm9uZy50ZXN0MA0GCSqGSIb3DQEBCwUAA4IBAQCTHRluUVSvNimh\nZZZS3sXLOxBnHEYHwLXWmXpBjHjpDUNbQiYzafSJeHaMhVlc28NEomwp0OHp4ucj\nIrcl+4Bb9qZ3iQTJpp0Vz1wMrW0XdJWZnWybk24J62+VPXYi6PIsjUOttHDhj1hJ\nB9AqzgsYfdS3Ap5VDPfGW6jpE/Mw6TDLY/9BFN63OHPTRFRIFU8xseoWAKUigDU/\nlBGfnuJemVmE7GO1kKs8NHZYOwG/6TPL3s1NMwy0cjGBxJDlL6hOi55d6n6CCk80\nD57J/HXeseoIGefKMw3nVKV8mUlTBixrys6FMALfED3FPsoEExGttP4kiZjO23mU\nN9ndw5mO\n-----END CERTIFICATE-----";
    const TLS_TRUSTED_TEST_CA: &str = "-----BEGIN CERTIFICATE-----\nMIIDKzCCAhOgAwIBAgIUeLao8dNZPRHBzfjwfLUpmjmo3TcwDQYJKoZIhvcNAQEL\nBQAwHTEbMBkGA1UEAwwSSVJPS0EgVGVzdCBSb290IENBMB4XDTI2MTIyMjEzMjcw\nOVoXDTM2MTIxOTEzMjcwOVowHTEbMBkGA1UEAwwSSVJPS0EgVGVzdCBSb290IENB\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA+xd9A2vbMOA2E+zUz8Pp\n6uxt/Cvq8nc65H4A8DKXZUawuL5lRfnQIT8Yff/diJuIMtaabvdfVKb7UErIHqAg\n5WkIEpsQ5JdjyNkVEuThSjOresMPYdkPwInO3qcLdkpgB2nn8kHuDXXo3KvtAUVF\n9AbfiVoYBXPB19JYJzUDUXMaDAFpSPGuPQ7RLcfRcuIBKdlXkKqXTSQD3/yVKuqA\nwS85y7MTvaGCTKe3VLZdFxSiChLZxUCitPM54o2G838TOZRmnkRZomLBsh1kaW33\nUpMWhYBLrRI6Zf+dyPzga9LuOccJemFT2qux1FvwP/383KNS/mcFNRw57CX8NcDC\nBQIDAQABo2MwYTAdBgNVHQ4EFgQUWoheqOZ9WMwMiH7p06yzS8OlDeMwHwYDVR0j\nBBgwFoAUWoheqOZ9WMwMiH7p06yzS8OlDeMwDwYDVR0TAQH/BAUwAwEB/zAOBgNV\nHQ8BAf8EBAMCAQYwDQYJKoZIhvcNAQELBQADggEBAHNnBKFvOXCh47PnV3096Yqy\nEDCfB5Y/D2Oe/QIJa0po/8zoUo08lfsmH7SktkHgXJZXexQJtktWtJ0ngCH6nhO7\nBvnP0Ap3xTaXPsTNzvKS3wfGFljpQ3uqhMTQIzHUw11pHe6QOKs6nJBFcz3a/t6N\n0sYUq90LXlaTH98tgvAUeA/C7JvLJ9ySRF43No4BzHKyPgaiW1jWwFQ7geoakaOP\nQ8mlvMHdwO2NVHbjiNhoJ/QaQsbCTPbjbRvD6S3wTwjvjYFmqFrlnNc3fDuR9gDD\nd2u6JDg/EyLq4vT05uTLTk5sFspqi3L8ptWJzvz0cVNHmOEHOvY+/7lMi6zFCR8=\n-----END CERTIFICATE-----";
    const TLS_LOCALHOST_TEST_CERTIFICATE: &str = "-----BEGIN CERTIFICATE-----\nMIIDTDCCAjSgAwIBAgIUZ+YxezDVS6txyaPM96/YYtlAASkwDQYJKoZIhvcNAQEL\nBQAwHTEbMBkGA1UEAwwSSVJPS0EgVGVzdCBSb290IENBMB4XDTI2MTIyMjEzMjcx\nMFoXDTM2MTIxOTEzMjcxMFowFDESMBAGA1UEAwwJbG9jYWxob3N0MIIBIjANBgkq\nhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA4cALYXZl5DJCE3QKCVAedrb0koIll//l\nXEl9wItIkewUVUuyvkIOnOlIBsIXmyyw6nKDSpAYgGetf7oNhGsQeW8sWP7EAB1f\nJq5AS3rHp9lRIewNR7t4xe8ec1QhHNuChOiAlF4mCtDEq0OY02nXKiYWvRbB8/QX\nuRjmfrZ6rdl6gvZLGOWoqXEK3UqlSctvRT+71nXqXtAM+S6sGKeEhBcE20oNnVcC\nW2fVZ05kBgrdOmy0l8tyC4EzmwlF+tgEpdlsyGxcovzV9PH9FNLSP9pyeKe2LSSp\nXQAvEHZPr1uInK8jK4rksKZwRWjvGQ19oInBoe9KXYtE8Ab+FOA20QIDAQABo4GM\nMIGJMBoGA1UdEQQTMBGCCWxvY2FsaG9zdIcEfwAAATATBgNVHSUEDDAKBggrBgEF\nBQcDATAJBgNVHRMEAjAAMAsGA1UdDwQEAwIFoDAdBgNVHQ4EFgQUATexLkXXdKzq\nd9EUpATMF3oc1XcwHwYDVR0jBBgwFoAUWoheqOZ9WMwMiH7p06yzS8OlDeMwDQYJ\nKoZIhvcNAQELBQADggEBAM/cwt11omSxxw07cayn1Bv7G5v8mtAkHpJ+y1Pvr3vl\nPT9ZaHeuG02C+tv/slgOA6iJRFUjiGW8zxfn3APChhuGNcKwhz5ku+Eawln7H28W\nVog//sv3+Q0B1Cfr2OsZtUtL2AOvo49Wp1K3SDrwZRqDiZqgLJRSw7msslhH1RVh\nyjTkpE2stxNK06cBFfHjKy91SH/m0t5lYG3wPN/QJrEX1QNfY0n9fLV7yCOmmTK+\nWDZ1N5hCCDMnOmWHvn4zIcXfwVapg2SQNhnffy2QlV+cD8EJRrU1pC+3t0NZmi1o\ndhVQ5VC9dyz6167VR2hLV3glcpbIul6lzBzT6Py8KoU=\n-----END CERTIFICATE-----";
    const TLS_LOCALHOST_TEST_PRIVATE_KEY: &str = "-----BEGIN PRIVATE KEY-----\nMIIEvwIBADANBgkqhkiG9w0BAQEFAASCBKkwggSlAgEAAoIBAQDhwAthdmXkMkIT\ndAoJUB52tvSSgiWX/+VcSX3Ai0iR7BRVS7K+Qg6c6UgGwhebLLDqcoNKkBiAZ61/\nug2EaxB5byxY/sQAHV8mrkBLesen2VEh7A1Hu3jF7x5zVCEc24KE6ICUXiYK0MSr\nQ5jTadcqJha9FsHz9Be5GOZ+tnqt2XqC9ksY5aipcQrdSqVJy29FP7vWdepe0Az5\nLqwYp4SEFwTbSg2dVwJbZ9VnTmQGCt06bLSXy3ILgTObCUX62ASl2WzIbFyi/NX0\n8f0U0tI/2nJ4p7YtJKldAC8Qdk+vW4icryMriuSwpnBFaO8ZDX2gicGh70pdi0Tw\nBv4U4DbRAgMBAAECggEAAeZvihZYqPUt1nNUdsvad8oWMKoBBkCghfh14yIg/h5w\nNOAWXPDaJeK2SR1G3NbhVdXZKk5gcGs++/tdTAMpMDZ593VMgco9f+o5TxFVXyGu\ng8Q0f+kxbOwUc+jOPwuPc44v79/DfvWPJDhlT8k9JwULTbPkdcjVDskpfoFLcs1k\n42sOf0JNulfdQN4/xra663yP1/5ubzWxqec7ol45ZPLUT26jQl9l6iiYdYzk4hWz\nVDNiZkQxaEwoGzyrZKI2gO69WOa/K8q7nuSFE7islHMOCIulOIEvs0wubUTjiKEk\nRDsd7ypUdNAbTuCfgO74O+ytAP2lj8/cImdRWuUwyQKBgQD+6Eui7jRd+Hzsu7w5\n+K+pCCa1dhPjsZxHzERIhjoxnFWEtki9AHSX7V6S7CvPy6dz86pTPWk8OLZEVooX\n9D6b83xFpTzPgzc0pe9Bq4OVxA0J7kw+F63AcwvY9NtdTp8Mt0Opi+pk1ooJDEMX\nkE9Cxb4k2jeNPgrVrsPrFWck+QKBgQDit8Fg12yONIlVbFShv3D814er6ZDfr6MX\ny5BlusCBSp4rCbTTiZwl1c/kB8MuxxUx+vTrO1z3d3Reo5BZOAhvapusnKyHthBF\npuOnDcS92PZuAUDzZwMkUvM+/BM8ZAT8vQpnru9lKK+T1zM9UPMOwgI7xHUPdYJu\njXOu1MGOmQKBgQDwbjzBTjq4k+OJCz5r06QkJBsWt2vlLSaCFiol2e1T0+hZx/Ft\ny9stXegBXp+oXKfyV1dFMjxrX/aTGKkiFO9k+1ExA70K4fIVR5oXb+YqQgQmZM0n\nGAB78EexeKrcJIciYE2CwwTv3efOxvEVbblE+uzxJ56UK3vetvv2ZXanSQKBgQCe\no/n6a4MYVoaqcW0e6TiEk8PpdTvcaafzpItbw7ukPLREZTxUsPvENcKMSyo2dzPL\nj1EFsLoypzGUb1s4Ms8kNzLLK65GIA1uz4KIiEfcmA6HlvT93F0Ec86lifljzpD2\n0MiRGIWHAVsqVfESvKv27aZmb+eBc7Za6TvDYDg4MQKBgQDL6a8Z7RwH91QMOL/+\nyXeOhXXDwbXjf3RMaI0g3MhVZNiYu1dTxHBn9gkv3uFItsKuI5WVmwUScc2M8T9N\nlxUzb+UDgYQx5z64jMpKr505tDKk0Ks7NO5NS4M9rldFzisYhFXPfI61cIhLz0vu\n5OxbE8DM0MHWe5ZmMFNCW7AQ5g==\n-----END PRIVATE KEY-----";
    const TLS_TEST_PRIVATE_KEY: &str = "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQCsCIpTSYlP7qbh\nFBeZSTwA1BjJ7t/IaIq+NC06FIuwUkp7o7JIf1X14Tmo3nrkdZ/DFZ8oKLg4hhaG\ny9Np3uq5pubrPfo9BySgOMPy2+WM4NK2IxT3rznCiVYGuqUnuEFxf7Fn2qW/9sPm\n3ntJ6/odHCsI/qYlJEkpLe4xndC0KP+cTW9/bJuaxdL5KRjViMG44TqLT4nNlvEa\ncvzuqvwL4NyzIAA0zCekbErTQrRx3lrYENrlK7qeVikr00eNVy7JJ5odAayoYOlM\nQI76YCMi3v+f9EFLigCaKyGYpYgDRgCa878ChKkxxMDwwnK4N3VQMeegZsshmTVc\nSdrbqP25AgMBAAECggEAAyJcssvCLqygabVeALLu3uz+Tp+FgDc3X+O/dzFsohe9\nt6bx1pRLUqF51XPINWVXNcytC6RCRvVab7ZC8cjX6e36gwqsBnSc3DZsi34qHnjy\nHdNhzGlq2fp6kMDRxXl757910fiP0IGEbC5dfKlJ80HSHuXUzRRuKMvnbQv9A2s8\nIpPcDVT6hO+tO7DsuvPFX/ZyCvOdxjbsrrkDvXN9utAYoxbB42RcWiOrubZlXJyo\n/gKvGn0Pp13g2d57UYUdoWaWktRQoAvIR/jtGt1ceTetj+DyCXgs9JdxWiKzmZMN\nebsVFZs8w5k5/2ld7t/ExtInoxYqsKIor21r69TV6QKBgQDhDg8kBYyRm/IZaCjt\nKcOWDbLVhU3Sh0uZI6dqYf8wKxhnvGL+axhHEjHB8CcuUslYAgzqTIFF1oTCYaOR\nwSpxNzllkFtV4rogZyy0RlkGqSKK8dLrvlUuDfHMf+jQTLQqyYKxNsKd0gGBIlUP\n0aesOyGZG+wkSmNmihrrjXJZ8wKBgQDDsB7bTQ7PsgclVVy0DyWVNpVO2sUZFGcG\nIwcT81JZv81Kr6+BHNaqbw+uwTSX6lVq5KoUXXRlQGoC7ll6nw56ItJWjONY1rdw\nLwDBcr+kSNG6q+CaEoVZB6LU+P5h5FAAh/7QwdOL1ouXJZyyLc7lQeOcuUPP1b3j\nEFaGaDVoowKBgGgvPP0dAIUL31i5qnCYK+4UK1zDWFKExY+APOl3sk4XNTYYtO84\nnsWP+67fQRQlyQXP9TCl+BZfh5gA4VsBRGei/BQzbsTkr+t+N+jAxEfcFpyh9FWk\nCATI+c4EzL9ZMvK31KO7SP8MkBu6zAwFr4yA1z3s+jWWpkt61ZmEIpLXAoGBAJ97\n1mocr0mOakx++YK2JYcqaR1PJvt9qUlTGt2jnSYQL5wC+yJbAoj84ucmB1sYXG01\n13epgsdSbBPfdYV+RCo+Xvay9EbfF7mSVSdUAeQ+hM+CbRakqZEZrBeupoPZs2n7\nbC1vCp4ZSMLyoHaG5uvpezurshycsplwI1R/cafJAoGAB2hZU65JAAbC6q+cWh10\nYj4ReuGL5Ib8iR1F38baTr3J95JpYhSHYZ75zwq5+0NmvvI8S1w88VwM2mUH28xj\nSpLQLIgA+dnFmJSNoWejXbiszBGOwBp+5FSlDsOf1/khbRAfib9lXH/gciz+sOH7\ncIy3c+zZb3pTDsdQmPfGb+w=\n-----END PRIVATE KEY-----";

    fn tls_probe_server() -> (u16, mpsc::Receiver<bool>) {
        tls_probe_server_with_identity(TLS_TEST_CERTIFICATE, TLS_TEST_PRIVATE_KEY)
    }

    fn tls_probe_server_with_identity(
        certificate: &'static str,
        private_key: &'static str,
    ) -> (u16, mpsc::Receiver<bool>) {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let (handshake_tx, handshake_rx) = mpsc::channel();
        thread::spawn(move || {
            let Ok((mut stream, _)) = listener.accept() else {
                let _ = handshake_tx.send(false);
                return;
            };
            let mut ssl_request = [0_u8; 8];
            if stream.read_exact(&mut ssl_request).is_err()
                || ssl_request != [0, 0, 0, 8, 4, 210, 22, 47]
                || stream.write_all(b"S").is_err()
            {
                let _ = handshake_tx.send(false);
                return;
            }
            let identity =
                Identity::from_pkcs8(certificate.as_bytes(), private_key.as_bytes()).unwrap();
            let acceptor = TlsAcceptor::new(identity).unwrap();
            let handshake_succeeded = acceptor.accept(stream).is_ok();
            let _ = handshake_tx.send(handshake_succeeded);
        });
        (port, handshake_rx)
    }

    fn tls_probe_coordinator(port: u16, tls: TlsConnector) -> PostgresEmergencyStop {
        let mut config = Config::new();
        config
            .host("localhost")
            .port(port)
            .user("tls-probe")
            .dbname("tls-probe")
            .ssl_mode(SslMode::Require);
        PostgresEmergencyStop {
            pool: PostgresConnectionPool::new(
                config,
                tls,
                Duration::from_secs(2),
                2,
                Duration::from_secs(2),
            )
            .unwrap(),
            drain_timeout: Duration::from_secs(1),
            audit_sink: Arc::new(SqliteAuditSink::open_in_memory().unwrap()),
            reconciliation_authorizer: Arc::new(DenyOrphanReconciliation),
        }
    }

    fn test_coordinator() -> Option<(PostgresEmergencyStop, Config)> {
        let url = env::var("IROKA_TEST_POSTGRES_URL").ok()?;
        let mut admin_config = Config::from_str(&url).ok()?;
        admin_config.ssl_mode(SslMode::Disable);
        let mut admin = admin_config.connect(NoTls).ok()?;
        let schema = format!(
            "iroka_g0_test_{}_{}",
            std::process::id(),
            NEXT_SCHEMA.fetch_add(1, Ordering::Relaxed)
        );
        admin
            .batch_execute(&format!("CREATE SCHEMA {schema}"))
            .ok()?;

        let mut config = Config::from_str(&url).ok()?;
        config.ssl_mode(SslMode::Disable);
        config.options(&format!("-c search_path={schema}"));
        let coordinator = PostgresEmergencyStop::with_config(
            config.clone(),
            Duration::from_secs(2),
            Duration::from_millis(500),
        )
        .ok()?;
        let mut client = coordinator.connect().ok()?;
        client
            .batch_execute(POSTGRES_EMERGENCY_STOP_MIGRATION)
            .ok()?;
        Some((coordinator, config))
    }

    fn deactivate_for_test(config: &Config) {
        let mut client = config.connect(NoTls).expect("test database connection");
        client
            .execute(
                "UPDATE iroka_g0_emergency_stop SET active = FALSE WHERE singleton_key = TRUE",
                &[],
            )
            .expect("test stop deactivation");
    }

    #[cfg(feature = "test-support")]
    #[test]
    fn kernel_reconciliation_authorizer_requires_scoped_single_use_owner_approval() {
        let actor = VerifiedPrincipal::test_support_from_verified_credential(
            "operator:reconcile",
            "issuer:test",
            "credential:operator-reconcile",
        );

        let owner_signer = SigningKey::from_bytes(&[71_u8; 32]);
        let owner_verifier = Arc::new(
            OwnerApprovalVerifier::new(
                vec![TrustedOwnerKey {
                    owner_subject: "owner:iroka".into(),
                    key_id: "owner-reconciliation-key".into(),
                    public_key: owner_signer.verifying_key().to_bytes(),
                    not_before: 900,
                    not_after: 5_000,
                }],
                Arc::new(SqliteSecurityStore::open_in_memory().unwrap()),
            )
            .unwrap(),
        );

        let fingerprint = validate_embedded_baseline().unwrap();
        let genesis_signer = SigningKey::from_bytes(&[72_u8; 32]);
        let genesis_root = TrustRoot {
            key_id: "genesis-reconciliation-key".into(),
            public_key: genesis_signer.verifying_key().to_bytes(),
            not_before: 900,
            not_after: 5_000,
            provenance_ref: "test-reconciliation-genesis-root".into(),
        };
        let mut genesis = Genesis {
            dna_id: "iroka.dna".into(),
            dna_version: "1.0.0".into(),
            genome_id: "IROKA_ZERO_GENOME".into(),
            genome_version: "1.0.0".into(),
            digest: fingerprint.digest_hex.clone(),
            canonicalization: "RFC8785-JCS".into(),
            hash_algorithm: "SHA-256".into(),
            epoch: 0,
            parent: None,
            owner_approval_ref: "owner-approval:reconciliation-genesis".into(),
            trust_root_key_ids: vec!["genesis-reconciliation-key".into()],
            trust_root_provenance_refs: vec!["test-reconciliation-genesis-root".into()],
            attestation: Attestation {
                envelope_type: "iroka.igacms.attestation".into(),
                version: "1.0.0".into(),
                digest: String::new(),
                epoch: 0,
                key_id: "genesis-reconciliation-key".into(),
                signature: Vec::new(),
            },
            audit_refs: vec!["audit:reconciliation-genesis".into()],
        };
        genesis.attestation =
            sign_genesis(&genesis, "genesis-reconciliation-key", &genesis_signer).unwrap();
        let roots = TrustRootSet::new(vec![genesis_root]).unwrap();
        let verified_genesis =
            verify_genesis_with_trust_roots(&genesis, &fingerprint, &roots, 1_200).unwrap();

        let audit_sink = Arc::new(SqliteAuditSink::open_in_memory().unwrap());
        let policy = Policy::new(
            "policy-orphan-reconcile-v1",
            vec!["g0.orphan.reconcile".into()],
            vec!["g0.orphan.reconcile".into()],
            RiskLevel::Critical,
        );
        let authorizer = KernelOrphanReconciliationAuthorizer::new(
            verified_genesis,
            owner_verifier,
            audit_sink.clone(),
            policy,
        );

        let approval_for = |permit_id: &str| {
            let payload = OwnerApprovalPayload::new(
                format!("approval:{permit_id}"),
                "owner:iroka",
                "owner-reconciliation-key",
                actor.subject(),
                "g0.orphan.reconcile",
                format!("g0:dispatch-permit:{permit_id}"),
                "policy-orphan-reconcile-v1",
                1_100,
                1_500,
            );
            let signature = owner_signer
                .sign(&payload.signing_bytes().unwrap())
                .to_bytes()
                .to_vec();
            SignedOwnerApproval::from_signature(payload, signature)
        };

        let approval = approval_for("permit:one");
        assert!(authorizer.authorize(&actor, "permit:one", Some(&approval), 1_200,));
        assert!(
            !authorizer.authorize(&actor, "permit:one", Some(&approval), 1_200),
            "the same approval ID must not authorize a replay"
        );

        let wrong_resource_approval = approval_for("permit:two");
        assert!(
            !authorizer.authorize(&actor, "permit:one", Some(&wrong_resource_approval), 1_200,),
            "an approval for a different permit resource must be rejected"
        );
        assert!(
            !authorizer.authorize(&actor, "permit:three", None, 1_200),
            "missing Owner approval must fail closed"
        );
        let expired_payload = OwnerApprovalPayload::new(
            "approval:expired",
            "owner:iroka",
            "owner-reconciliation-key",
            actor.subject(),
            "g0.orphan.reconcile",
            "g0:dispatch-permit:permit:expired",
            "policy-orphan-reconcile-v1",
            900,
            1_199,
        );
        let expired_signature = owner_signer
            .sign(&expired_payload.signing_bytes().unwrap())
            .to_bytes()
            .to_vec();
        let expired_approval =
            SignedOwnerApproval::from_signature(expired_payload, expired_signature);
        assert!(
            !authorizer.authorize(&actor, "permit:expired", Some(&expired_approval), 1_200),
            "expired Owner approval must fail closed"
        );
        assert_eq!(audit_sink.verify_integrity(), Ok(()));
        assert_eq!(audit_sink.head().unwrap().0, 5);
    }

    #[test]
    fn pool_rejects_a_single_slot_configuration_that_cannot_reserve_control_capacity() {
        let mut config = Config::new();
        config.host("127.0.0.1").port(1).user("unused");
        assert!(PostgresConnectionPool::new(
            config,
            TlsConnector::builder().build().unwrap(),
            Duration::from_secs(1),
            1,
            Duration::from_millis(50),
        )
        .is_err());
    }

    #[test]
    fn pool_checkout_deadline_is_deterministic_without_postgres() {
        let mut config = Config::new();
        config.host("127.0.0.1").port(1).user("unused");
        let pool = PostgresConnectionPool::new(
            config,
            TlsConnector::builder().build().unwrap(),
            Duration::from_secs(1),
            2,
            Duration::from_millis(90),
        )
        .unwrap();
        {
            let mut state = pool.state.lock().unwrap();
            state.total = 2;
        }
        let started = Instant::now();
        assert!(pool.checkout(false).is_err());
        let elapsed = started.elapsed();
        assert!(elapsed >= Duration::from_millis(70));
        assert!(elapsed < Duration::from_millis(500));
        assert_eq!(pool.state.lock().unwrap().total, 2);
    }

    #[test]
    fn dispatch_checkout_deadline_preserves_reserved_control_slot() {
        let mut config = Config::new();
        config.host("127.0.0.1").port(1).user("unused");
        let pool = PostgresConnectionPool::new(
            config,
            TlsConnector::builder().build().unwrap(),
            Duration::from_secs(1),
            2,
            Duration::from_millis(90),
        )
        .unwrap();
        {
            let mut state = pool.state.lock().unwrap();
            state.total = 1;
            state.dispatch_in_use = 1;
        }
        let started = Instant::now();
        assert!(pool.checkout(true).is_err());
        let elapsed = started.elapsed();
        assert!(elapsed >= Duration::from_millis(70));
        assert!(elapsed < Duration::from_millis(500));
        let state = pool.state.lock().unwrap();
        assert_eq!(state.total, 1);
        assert_eq!(state.dispatch_in_use, 1);
    }

    #[test]
    fn bounded_pool_exhaustion_times_out_without_creating_an_extra_connection() {
        let Some((_fixture, config)) = test_coordinator() else {
            eprintln!("IROKA_TEST_POSTGRES_URL not set; PostgreSQL acceptance test skipped");
            return;
        };
        let tls = TlsConnector::builder().build().unwrap();
        let pool = PostgresConnectionPool::new(
            config,
            tls,
            Duration::from_secs(2),
            2,
            Duration::from_millis(120),
        )
        .unwrap();
        let first = pool.checkout(false).unwrap();
        let second = pool.checkout(false).unwrap();
        let started = Instant::now();
        assert!(
            pool.checkout(false).is_err(),
            "a full pool must fail closed at its checkout deadline"
        );
        let elapsed = started.elapsed();
        assert!(
            elapsed >= Duration::from_millis(100),
            "checkout must wait for the configured bound"
        );
        assert!(
            elapsed < Duration::from_millis(700),
            "checkout must not exceed a bounded scheduling allowance"
        );
        drop(first);
        drop(second);
        assert!(
            pool.checkout(false).is_ok(),
            "a released slot must become reusable"
        );
    }

    #[test]
    fn pool_never_exceeds_its_configured_connection_limit() {
        let Some((_fixture, config)) = test_coordinator() else {
            eprintln!("IROKA_TEST_POSTGRES_URL not set; PostgreSQL acceptance test skipped");
            return;
        };
        let tls = TlsConnector::builder().build().unwrap();
        let pool = PostgresConnectionPool::new(
            config,
            tls,
            Duration::from_secs(2),
            2,
            Duration::from_millis(150),
        )
        .unwrap();
        let first = pool.checkout(false).unwrap();
        let second = pool.checkout(false).unwrap();
        assert_eq!(pool.state.lock().unwrap().total, 2);
        assert!(pool.checkout(false).is_err());
        assert_eq!(pool.state.lock().unwrap().total, 2);
        drop(first);
        drop(second);
        assert_eq!(pool.state.lock().unwrap().idle.len(), 2);
    }

    #[test]
    fn bounded_pool_reserves_a_connection_for_stop_control_operations() {
        let Some((_fixture, config)) = test_coordinator() else {
            eprintln!("IROKA_TEST_POSTGRES_URL not set; PostgreSQL acceptance test skipped");
            return;
        };
        let pool = PostgresConnectionPool::new(
            config,
            TlsConnector::builder().build().unwrap(),
            Duration::from_secs(2),
            2,
            Duration::from_millis(150),
        )
        .unwrap();
        let dispatch = pool.checkout(true).unwrap();
        assert_eq!(pool.state.lock().unwrap().dispatch_in_use, 1);
        let control = pool
            .checkout(false)
            .expect("reserved control slot must remain available");
        assert_eq!(pool.state.lock().unwrap().total, 2);
        assert!(
            pool.checkout(false).is_err(),
            "the hard pool maximum must still apply"
        );
        drop(dispatch);
        drop(control);
        assert_eq!(pool.state.lock().unwrap().dispatch_in_use, 0);
    }

    #[test]
    fn migration_is_idempotent_and_new_installation_starts_stopped() {
        let Some((coordinator, config)) = test_coordinator() else {
            eprintln!("IROKA_TEST_POSTGRES_URL not set; PostgreSQL acceptance test skipped");
            return;
        };
        let mut client = config.connect(NoTls).unwrap();
        client
            .batch_execute(POSTGRES_EMERGENCY_STOP_MIGRATION)
            .unwrap();
        assert_eq!(coordinator.is_active(), Ok(true));
        let generation: i64 = client
            .query_one(
                "SELECT fencing_generation FROM iroka_g0_emergency_stop WHERE singleton_key = TRUE",
                &[],
            )
            .unwrap()
            .get(0);
        assert_eq!(generation, 0);
        client
            .execute(
                "UPDATE iroka_g0_emergency_stop SET active = FALSE WHERE singleton_key = TRUE",
                &[],
            )
            .unwrap();
        client
            .batch_execute(POSTGRES_EMERGENCY_STOP_MIGRATION)
            .unwrap();
        assert_eq!(coordinator.is_active(), Ok(false));
        let preserved_generation: i64 = client
            .query_one(
                "SELECT fencing_generation FROM iroka_g0_emergency_stop WHERE singleton_key = TRUE",
                &[],
            )
            .unwrap()
            .get(0);
        assert_eq!(preserved_generation, 0);
    }

    fn assert_postgres_g11_chain_is_valid(client: &mut Client) {
        let rows = client
            .query(
                "SELECT event_id, correlation_id, subject, capability, resource,
                    policy_version, decision, occurred_at, previous_hash, event_hash
             FROM iroka_g11_audit_events ORDER BY sequence",
                &[],
            )
            .unwrap();
        let mut previous = vec![0_u8; 32];
        for row in rows {
            let event_id: String = row.get(0);
            let correlation_id: String = row.get(1);
            let subject: String = row.get(2);
            let capability: String = row.get(3);
            let resource: String = row.get(4);
            let policy_version: String = row.get(5);
            let decision: String = row.get(6);
            let occurred_at: i64 = row.get(7);
            let stored_previous: Vec<u8> = row.get(8);
            let stored_hash: Vec<u8> = row.get(9);
            assert_eq!(
                stored_previous, previous,
                "previous-hash link must be continuous"
            );
            let expected = g11_hash(
                &previous,
                &event_id,
                &correlation_id,
                &subject,
                &capability,
                &resource,
                &policy_version,
                &decision,
                occurred_at,
            );
            assert_eq!(
                stored_hash, expected,
                "event hash must cover every persisted field"
            );
            previous = stored_hash;
        }
    }

    #[test]
    fn activation_and_drain_are_durably_audited_and_audit_rows_are_immutable() {
        let Some((_fixture_coordinator, config)) = test_coordinator() else {
            eprintln!("IROKA_TEST_POSTGRES_URL not set; PostgreSQL acceptance test skipped");
            return;
        };
        deactivate_for_test(&config);
        let g11_audit = Arc::new(SqliteAuditSink::open_in_memory().unwrap());
        let coordinator = PostgresEmergencyStop::with_audit_sink(
            config.clone(),
            Duration::from_secs(2),
            Duration::from_millis(500),
            g11_audit.clone(),
        )
        .unwrap();
        assert_eq!(
            coordinator.activate_for_test("verified-test-owner", "operator initiated stop"),
            Ok(1)
        );
        assert_eq!(g11_audit.head().unwrap().0, 1);
        assert_eq!(g11_audit.verify_integrity(), Ok(()));

        let mut client = config.connect(NoTls).unwrap();
        let events = client
            .query(
                "SELECT event_type, actor_subject, fencing_generation
                 FROM iroka_g0_lifecycle_audit ORDER BY occurred_at, event_id",
                &[],
            )
            .unwrap();
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].get::<_, String>(0), "activation_committed");
        assert_eq!(events[0].get::<_, String>(1), "verified-test-owner");
        assert_eq!(events[0].get::<_, i64>(2), 1);
        assert_eq!(events[1].get::<_, String>(0), "drain_completed");
        let g11_rows = client
            .query(
                "SELECT previous_hash, event_hash FROM iroka_g11_audit_events ORDER BY sequence",
                &[],
            )
            .unwrap();
        assert_eq!(
            g11_rows.len(),
            3,
            "request, activation, and drain are persisted in PostgreSQL"
        );
        assert_eq!(g11_rows[0].get::<_, Vec<u8>>(0), vec![0_u8; 32]);
        assert_eq!(
            g11_rows[1].get::<_, Vec<u8>>(0),
            g11_rows[0].get::<_, Vec<u8>>(1),
            "each G11 event links to the preceding event hash"
        );
        assert_postgres_g11_chain_is_valid(&mut client);
        assert!(client
            .execute(
                "UPDATE iroka_g11_audit_events SET subject = 'tampered'",
                &[],
            )
            .is_err());
        assert!(client
            .execute("DELETE FROM iroka_g11_audit_events", &[])
            .is_err());

        assert!(client
            .execute(
                "UPDATE iroka_g0_lifecycle_audit SET reason = 'tampered'",
                &[],
            )
            .is_err());
        assert!(client
            .execute("DELETE FROM iroka_g0_lifecycle_audit", &[])
            .is_err());
    }

    struct FailingG11Audit;

    impl AuditSink for FailingG11Audit {
        fn append(&self, _event: &AuditEvent) -> Result<(), AuditError> {
            Err(AuditError::Unavailable)
        }
    }

    #[test]
    fn g11_audit_failure_prevents_stop_activation() {
        let Some((_coordinator, config)) = test_coordinator() else {
            eprintln!("IROKA_TEST_POSTGRES_URL not set; PostgreSQL acceptance test skipped");
            return;
        };
        deactivate_for_test(&config);
        let coordinator = PostgresEmergencyStop::with_audit_sink(
            config.clone(),
            Duration::from_secs(2),
            Duration::from_millis(500),
            Arc::new(FailingG11Audit),
        )
        .unwrap();

        assert_eq!(
            coordinator.activate_for_test("test-owner", "G11 audit unavailable"),
            Err(EmergencyStopError::Unavailable)
        );
        let mut admin = config.connect(NoTls).unwrap();
        let active: bool = admin
            .query_one(
                "SELECT active FROM iroka_g0_emergency_stop WHERE singleton_key = TRUE",
                &[],
            )
            .unwrap()
            .get(0);
        assert!(!active, "G11 audit failure must prevent stop activation");
        let requested: i64 = admin
            .query_one(
                "SELECT COUNT(*) FROM iroka_g11_audit_events
             WHERE capability = 'g0.stop.activation_requested'",
                &[],
            )
            .unwrap()
            .get(0);
        let committed: i64 = admin
            .query_one(
                "SELECT COUNT(*) FROM iroka_g11_audit_events
             WHERE capability = 'g0.stop.activation_committed'",
                &[],
            )
            .unwrap()
            .get(0);
        assert_eq!(
            requested, 1,
            "PostgreSQL retains the durable request-intent event"
        );
        assert_eq!(
            committed, 0,
            "no activation event may exist when the secondary sink fails"
        );
    }

    #[test]
    fn postgres_g11_store_unavailable_fails_before_g0_state_transition() {
        let Some((_fixture_coordinator, config)) = test_coordinator() else {
            eprintln!("IROKA_TEST_POSTGRES_URL not set; PostgreSQL acceptance test skipped");
            return;
        };
        deactivate_for_test(&config);
        let mut admin = config.connect(NoTls).unwrap();
        admin
            .batch_execute("DROP TABLE iroka_g11_audit_events")
            .unwrap();
        let coordinator = PostgresEmergencyStop::with_config(
            config.clone(),
            Duration::from_secs(2),
            Duration::from_millis(500),
        )
        .unwrap();
        assert_eq!(
            coordinator.activate_for_test("test-owner", "G11 table unavailable"),
            Err(EmergencyStopError::Unavailable)
        );
        let active: bool = admin
            .query_one(
                "SELECT active FROM iroka_g0_emergency_stop WHERE singleton_key = TRUE",
                &[],
            )
            .unwrap()
            .get(0);
        assert!(
            !active,
            "missing G11 persistence must prevent G0 activation"
        );
    }

    #[test]
    fn postgres_g11_failure_rolls_back_g0_state_and_lifecycle_event() {
        let Some((_fixture_coordinator, config)) = test_coordinator() else {
            eprintln!("IROKA_TEST_POSTGRES_URL not set; PostgreSQL acceptance test skipped");
            return;
        };
        deactivate_for_test(&config);
        let mut admin = config.connect(NoTls).unwrap();
        admin
            .batch_execute(
                "CREATE FUNCTION reject_activation_g11() RETURNS trigger LANGUAGE plpgsql AS $iroka$
             BEGIN
               IF NEW.capability = 'g0.stop.activation_committed' THEN
                 RAISE EXCEPTION 'injected G11 persistence failure';
               END IF;
               RETURN NEW;
             END $iroka$;
             CREATE TRIGGER reject_activation_g11 BEFORE INSERT ON iroka_g11_audit_events
             FOR EACH ROW EXECUTE FUNCTION reject_activation_g11();",
            )
            .unwrap();
        let coordinator = PostgresEmergencyStop::with_config(
            config.clone(),
            Duration::from_secs(2),
            Duration::from_millis(500),
        )
        .unwrap();
        assert_eq!(
            coordinator.activate_for_test("test-owner", "G11 atomic rollback"),
            Err(EmergencyStopError::Unavailable)
        );
        let active: bool = admin
            .query_one(
                "SELECT active FROM iroka_g0_emergency_stop WHERE singleton_key = TRUE",
                &[],
            )
            .unwrap()
            .get(0);
        let lifecycle_count: i64 = admin
            .query_one("SELECT COUNT(*) FROM iroka_g0_lifecycle_audit", &[])
            .unwrap()
            .get(0);
        assert!(
            !active,
            "G0 activation must roll back with failed G11 insert"
        );
        assert_eq!(
            lifecycle_count, 0,
            "G0 lifecycle row must roll back with G11"
        );
        let request_count: i64 = admin.query_one(
            "SELECT COUNT(*) FROM iroka_g11_audit_events WHERE capability = 'g0.stop.activation_requested'", &[]
        ).unwrap().get(0);
        assert_eq!(
            request_count, 1,
            "the prior request-intent record remains durable"
        );
    }

    #[test]
    fn lifecycle_audit_unavailable_rolls_back_stop_activation() {
        let Some((coordinator, config)) = test_coordinator() else {
            eprintln!("IROKA_TEST_POSTGRES_URL not set; PostgreSQL acceptance test skipped");
            return;
        };
        deactivate_for_test(&config);
        let mut admin = config.connect(NoTls).unwrap();
        admin
            .batch_execute("DROP TABLE iroka_g0_lifecycle_audit")
            .unwrap();

        assert_eq!(
            coordinator.activate_for_test("test-owner", "audit store unavailable"),
            Err(EmergencyStopError::Unavailable)
        );
        let active: bool = admin
            .query_one(
                "SELECT active FROM iroka_g0_emergency_stop WHERE singleton_key = TRUE",
                &[],
            )
            .unwrap()
            .get(0);
        assert!(
            !active,
            "activation must roll back when lifecycle audit cannot persist"
        );
    }

    #[test]
    fn missing_schema_and_missing_singleton_row_fail_closed() {
        let Some((coordinator, config)) = test_coordinator() else {
            eprintln!("IROKA_TEST_POSTGRES_URL not set; PostgreSQL acceptance test skipped");
            return;
        };
        let mut client = config.connect(NoTls).unwrap();
        client
            .batch_execute(
                "DROP TABLE iroka_g0_dispatch_permits;
                 DROP TABLE iroka_g0_emergency_stop;",
            )
            .unwrap();
        assert_eq!(
            coordinator.is_active(),
            Err(EmergencyStopError::Unavailable)
        );
        assert_eq!(
            coordinator.acquire_dispatch_permit().err().map(|_| ()),
            Some(())
        );
    }

    #[test]
    fn malformed_schema_version_fails_closed_for_reads_and_admission() {
        let Some((coordinator, config)) = test_coordinator() else {
            eprintln!("IROKA_TEST_POSTGRES_URL not set; PostgreSQL acceptance test skipped");
            return;
        };
        let mut client = config.connect(NoTls).unwrap();
        client
            .batch_execute(
                "ALTER TABLE iroka_g0_emergency_stop
                    DROP CONSTRAINT iroka_g0_emergency_stop_schema_version_check;
                 UPDATE iroka_g0_emergency_stop SET schema_version = 99
                 WHERE singleton_key = TRUE;",
            )
            .unwrap();
        assert_eq!(
            coordinator.is_active(),
            Err(EmergencyStopError::Unavailable)
        );
        assert_eq!(
            coordinator.acquire_dispatch_permit().err().map(|_| ()),
            Some(())
        );
    }

    #[test]
    fn independent_instances_share_durable_stop_state_across_reconstruction() {
        let Some((first, config)) = test_coordinator() else {
            eprintln!("IROKA_TEST_POSTGRES_URL not set; PostgreSQL acceptance test skipped");
            return;
        };
        let second = PostgresEmergencyStop::with_config(
            config.clone(),
            Duration::from_secs(2),
            Duration::from_millis(500),
        )
        .unwrap();
        assert_eq!(first.is_active(), Ok(true));
        assert_eq!(second.is_active(), Ok(true));
        deactivate_for_test(&config);
        assert_eq!(first.is_active(), Ok(false));
        assert_eq!(second.is_active(), Ok(false));
        first
            .activate_for_test("test-owner", "restart persistence")
            .unwrap();
        let reconstructed = PostgresEmergencyStop::with_config(
            config,
            Duration::from_secs(2),
            Duration::from_millis(500),
        )
        .unwrap();
        assert_eq!(reconstructed.is_active(), Ok(true));
    }

    #[test]
    fn activation_waits_for_every_admitted_permit_across_instances() {
        let Some((first, config)) = test_coordinator() else {
            eprintln!("IROKA_TEST_POSTGRES_URL not set; PostgreSQL acceptance test skipped");
            return;
        };
        deactivate_for_test(&config);
        let second = PostgresEmergencyStop::with_config(
            config,
            Duration::from_secs(2),
            Duration::from_millis(500),
        )
        .unwrap();
        let permit_a = first.acquire_dispatch_permit().unwrap();
        let permit_b = second.acquire_dispatch_permit().unwrap();
        let activation_coordinator = first.clone();
        let (done_tx, done_rx) = mpsc::channel();
        let activation = thread::spawn(move || {
            let result = activation_coordinator.activate_for_test("test-owner", "concurrency test");
            done_tx.send(result).unwrap();
        });
        assert!(done_rx.recv_timeout(Duration::from_millis(80)).is_err());
        drop(permit_a);
        assert!(done_rx.recv_timeout(Duration::from_millis(80)).is_err());
        drop(permit_b);
        assert_eq!(done_rx.recv_timeout(Duration::from_secs(2)).unwrap(), Ok(1));
        activation.join().unwrap();
        assert_eq!(first.is_active(), Ok(true));
        assert!(matches!(
            first.acquire_dispatch_permit(),
            Err(EmergencyStopError::Active)
        ));
    }

    #[test]
    fn orphaned_permit_record_keeps_activation_fail_closed_until_reconciled() {
        let Some((coordinator, config)) = test_coordinator() else {
            eprintln!("IROKA_TEST_POSTGRES_URL not set; PostgreSQL acceptance test skipped");
            return;
        };
        deactivate_for_test(&config);
        let mut client = config.connect(NoTls).unwrap();
        client
            .execute(
                "INSERT INTO iroka_g0_dispatch_permits
                    (permit_id, fencing_generation, admitted_at, backend_pid, backend_start)
                 VALUES ('orphaned-test-permit', 0, clock_timestamp(), -1, 'orphaned-session')",
                &[],
            )
            .unwrap();
        assert_eq!(
            coordinator.is_active(),
            Err(EmergencyStopError::Unavailable)
        );
        assert_eq!(
            coordinator.acquire_dispatch_permit().err().map(|_| ()),
            Some(())
        );
        assert_eq!(
            coordinator.activate_for_test("test-owner", "orphan record test"),
            Err(EmergencyStopError::Unavailable)
        );
        client
            .execute(
                "DELETE FROM iroka_g0_dispatch_permits WHERE permit_id = 'orphaned-test-permit'",
                &[],
            )
            .unwrap();
        assert_eq!(
            coordinator.activate_for_test("test-owner", "reconciled"),
            Ok(1)
        );
        assert_eq!(coordinator.is_active(), Ok(true));
    }

    #[test]
    fn orphan_reconciliation_denial_is_atomically_recorded_in_g0_and_g11() {
        let Some((coordinator, _config)) = test_coordinator() else {
            eprintln!("IROKA_TEST_POSTGRES_URL not set; PostgreSQL acceptance test skipped");
            return;
        };
        let mut client = coordinator.connect().unwrap();
        append_lifecycle_event_atomic(
            &mut client,
            "orphan_reconciliation_denied",
            "verified-but-unauthorized-operator",
            "authorization denied for orphan permit: permit-denied-test",
            0,
        )
        .unwrap();
        let lifecycle: i64 = client
            .query_one(
                "SELECT COUNT(*) FROM iroka_g0_lifecycle_audit
             WHERE event_type = 'orphan_reconciliation_denied'
               AND actor_subject = 'verified-but-unauthorized-operator'",
                &[],
            )
            .unwrap()
            .get(0);
        let audit: i64 = client
            .query_one(
                "SELECT COUNT(*) FROM iroka_g11_audit_events
             WHERE capability = 'g0.stop.orphan_reconciliation_denied'
               AND decision = 'ESCALATE'",
                &[],
            )
            .unwrap()
            .get(0);
        assert_eq!(lifecycle, 1);
        assert_eq!(audit, 1);
        assert_postgres_g11_chain_is_valid(&mut client);
    }

    #[test]
    fn orphan_reconciliation_is_guarded_and_actor_attributed() {
        let Some((coordinator, config)) = test_coordinator() else {
            eprintln!("IROKA_TEST_POSTGRES_URL not set; PostgreSQL acceptance test skipped");
            return;
        };
        deactivate_for_test(&config);
        let permit_id = "orphan-reconcile-acceptance";
        let mut admin = config.connect(NoTls).unwrap();
        admin
            .execute(
                "INSERT INTO iroka_g0_dispatch_permits
                (permit_id, fencing_generation, admitted_at, backend_pid, backend_start)
             VALUES ($1, 0, clock_timestamp(), -1, 'definitely-not-a-live-backend')",
                &[&permit_id],
            )
            .unwrap();

        assert_eq!(
            coordinator.reconcile_orphaned_permit_for_test("verified-security-operator", permit_id),
            Ok(())
        );
        let remaining: i64 = admin
            .query_one(
                "SELECT COUNT(*) FROM iroka_g0_dispatch_permits WHERE permit_id = $1",
                &[&permit_id],
            )
            .unwrap()
            .get(0);
        assert_eq!(remaining, 0);
        let actor: String = admin
            .query_one(
                "SELECT actor_subject FROM iroka_g0_lifecycle_audit
             WHERE event_type = 'orphan_reconciled' AND reason LIKE $1",
                &[&format!("%{permit_id}")],
            )
            .unwrap()
            .get(0);
        assert_eq!(actor, "verified-security-operator");
        let g11_count: i64 = admin
            .query_one(
                "SELECT COUNT(*) FROM iroka_g11_audit_events
             WHERE capability = 'g0.stop.orphan_reconciled'",
                &[],
            )
            .unwrap()
            .get(0);
        assert_eq!(g11_count, 1);
    }

    #[test]
    fn orphan_reconciliation_refuses_a_live_backend_and_unknown_permit() {
        let Some((coordinator, config)) = test_coordinator() else {
            eprintln!("IROKA_TEST_POSTGRES_URL not set; PostgreSQL acceptance test skipped");
            return;
        };
        deactivate_for_test(&config);
        let permit = coordinator.acquire_dispatch_permit().unwrap();
        let mut admin = config.connect(NoTls).unwrap();
        let permit_id: String = admin
            .query_one(
                "SELECT permit_id FROM iroka_g0_dispatch_permits ORDER BY admitted_at DESC LIMIT 1",
                &[],
            )
            .unwrap()
            .get(0);
        assert_eq!(
            coordinator.reconcile_orphaned_permit_for_test("verified-operator", &permit_id),
            Err(EmergencyStopError::Unavailable),
            "a live backend must never be reconciled"
        );
        assert_eq!(
            coordinator.reconcile_orphaned_permit_for_test("verified-operator", "missing-permit"),
            Err(EmergencyStopError::Unavailable)
        );
        assert_eq!(
            admin
                .query_one(
                    "SELECT COUNT(*) FROM iroka_g0_dispatch_permits WHERE permit_id = $1",
                    &[&permit_id],
                )
                .unwrap()
                .get::<_, i64>(0),
            1
        );
        drop(permit);
    }

    #[test]
    fn stale_backend_start_is_not_mistaken_for_a_reused_live_pid() {
        let Some((coordinator, config)) = test_coordinator() else {
            eprintln!("IROKA_TEST_POSTGRES_URL not set; PostgreSQL acceptance test skipped");
            return;
        };
        deactivate_for_test(&config);
        let mut admin = config.connect(NoTls).unwrap();
        let backend_pid: i32 = admin
            .query_one("SELECT pg_backend_pid()", &[])
            .unwrap()
            .get(0);
        let permit_id = "stale-backend-identity";
        admin
            .execute(
                "INSERT INTO iroka_g0_dispatch_permits
                    (permit_id, fencing_generation, admitted_at, backend_pid, backend_start)
                 VALUES ($1, 0, clock_timestamp(), $2, $3)",
                &[&permit_id, &backend_pid, &"1900-01-01 00:00:00+00"],
            )
            .unwrap();

        let mut coordinator_client = coordinator.connect().unwrap();
        assert!(
            coordinator
                .has_orphaned_permits(&mut coordinator_client)
                .unwrap(),
            "PID reuse with a different backend_start must be treated as an orphan"
        );
        drop(coordinator_client);
        assert_eq!(
            coordinator.reconcile_orphaned_permit_for_test("verified-operator", permit_id),
            Ok(())
        );
        let remaining: i64 = admin
            .query_one(
                "SELECT COUNT(*) FROM iroka_g0_dispatch_permits WHERE permit_id = $1",
                &[&permit_id],
            )
            .unwrap()
            .get(0);
        assert_eq!(remaining, 0);
    }

    #[cfg(feature = "test-support")]
    #[test]
    fn unauthorized_orphan_reconciliation_is_denied_and_audited_without_deleting_permit() {
        let Some((coordinator, config)) = test_coordinator() else {
            eprintln!("IROKA_TEST_POSTGRES_URL not set; PostgreSQL acceptance test skipped");
            return;
        };
        let actor = VerifiedPrincipal::test_support_from_verified_credential(
            "operator:unauthorized",
            "issuer:test",
            "credential:unauthorized",
        );
        let permit_id = "unauthorized-orphan-permit";
        let mut admin = config.connect(NoTls).unwrap();
        admin
            .execute(
                "INSERT INTO iroka_g0_dispatch_permits
                    (permit_id, fencing_generation, admitted_at, backend_pid, backend_start)
                 VALUES ($1, 0, clock_timestamp(), -1, $2)",
                &[&permit_id, &"terminated-backend"],
            )
            .unwrap();

        assert_eq!(
            coordinator.reconcile_orphaned_permit(&actor, permit_id, None),
            Err(EmergencyStopError::Unavailable),
            "the default authorizer must deny reconciliation"
        );
        let remaining: i64 = admin
            .query_one(
                "SELECT COUNT(*) FROM iroka_g0_dispatch_permits WHERE permit_id = $1",
                &[&permit_id],
            )
            .unwrap()
            .get(0);
        assert_eq!(remaining, 1);
        let denied: i64 = admin
            .query_one(
                "SELECT COUNT(*) FROM iroka_g0_lifecycle_audit
                 WHERE event_type = 'orphan_reconciliation_denied'
                   AND actor_subject = $1",
                &[&"operator:unauthorized"],
            )
            .unwrap()
            .get(0);
        let g11_denied: i64 = admin
            .query_one(
                "SELECT COUNT(*) FROM iroka_g11_audit_events
                 WHERE capability = 'g0.stop.orphan_reconciliation_denied'
                   AND decision = 'ESCALATE'",
                &[],
            )
            .unwrap()
            .get(0);
        assert_eq!(denied, 1);
        assert_eq!(g11_denied, 1);
        assert_postgres_g11_chain_is_valid(&mut admin);
    }

    #[test]
    fn unavailable_database_fails_closed() {
        let mut config = Config::new();
        config.host("127.0.0.1").port(1).user("invalid");
        config.ssl_mode(SslMode::Disable);
        let g11_audit = Arc::new(SqliteAuditSink::open_in_memory().unwrap());
        let coordinator = PostgresEmergencyStop::with_audit_sink(
            config,
            Duration::from_millis(100),
            Duration::from_millis(100),
            g11_audit.clone(),
        )
        .unwrap();
        assert_eq!(
            coordinator.is_active(),
            Err(EmergencyStopError::Unavailable)
        );
        assert_eq!(
            coordinator.acquire_dispatch_permit().err().map(|_| ()),
            Some(())
        );
        assert_eq!(g11_audit.head().unwrap().0, 0);
    }

    #[test]
    fn restricted_runtime_role_can_use_only_coordinator_objects_and_own_backend_stats() {
        let Some((coordinator, config)) = test_coordinator() else {
            eprintln!("IROKA_TEST_POSTGRES_URL not set; PostgreSQL acceptance test skipped");
            return;
        };
        let mut admin = config.connect(NoTls).unwrap();
        let role = format!(
            "iroka_g0_runtime_{}_{}",
            std::process::id(),
            NEXT_SCHEMA.fetch_add(1, Ordering::Relaxed)
        );
        let password = "test-only-restricted-password";
        admin
            .batch_execute(&format!("CREATE ROLE {role} LOGIN PASSWORD '{password}'"))
            .unwrap();
        let schema: String = admin
            .query_one("SELECT current_schema()", &[])
            .unwrap()
            .get(0);
        admin
            .batch_execute(&format!(
                "GRANT USAGE ON SCHEMA {schema} TO {role};
             GRANT SELECT, UPDATE ON iroka_g0_emergency_stop TO {role};
             GRANT SELECT, INSERT, DELETE ON iroka_g0_dispatch_permits TO {role};
             GRANT SELECT, INSERT ON iroka_g0_lifecycle_audit TO {role};
             GRANT SELECT, INSERT ON iroka_g11_audit_events TO {role};
             GRANT USAGE, SELECT ON SEQUENCE iroka_g11_audit_events_sequence_seq TO {role};
             GRANT EXECUTE ON FUNCTION iroka_g0_backend_identity_alive(INTEGER, TEXT) TO {role};"
            ))
            .unwrap();

        let url = env::var("IROKA_TEST_POSTGRES_URL").unwrap();
        let mut runtime_config = Config::from_str(&url).unwrap();
        runtime_config.ssl_mode(SslMode::Disable);
        runtime_config.user(&role).password(password);
        runtime_config.options(&format!("-c search_path={schema}"));
        let runtime = PostgresEmergencyStop::with_config(
            runtime_config,
            Duration::from_secs(2),
            Duration::from_millis(500),
        )
        .unwrap();

        deactivate_for_test(&config);

        // The runtime role must see the exact liveness result through the
        // SECURITY DEFINER function without joining pg_read_all_stats.
        let backend = admin
            .query_one("SELECT pg_backend_pid(), backend_start::text FROM pg_stat_activity WHERE pid = pg_backend_pid()", &[])
            .unwrap();
        let backend_pid: i32 = backend.get(0);
        let backend_start: String = backend.get(1);
        admin
            .execute(
                "INSERT INTO iroka_g0_dispatch_permits
                (permit_id, fencing_generation, admitted_at, backend_pid, backend_start)
             VALUES ('live-admin-backend-probe', 0, clock_timestamp(), $1, $2)",
                &[&backend_pid, &backend_start],
            )
            .unwrap();
        assert_eq!(
            runtime.is_active(),
            Ok(false),
            "restricted role must not misclassify another live backend as orphaned"
        );
        admin
            .execute(
                "DELETE FROM iroka_g0_dispatch_permits WHERE permit_id = 'live-admin-backend-probe'",
                &[],
            )
            .unwrap();
        let has_stats_role: bool = runtime
            .connect()
            .unwrap()
            .query_one(
                "SELECT pg_has_role(current_user, 'pg_read_all_stats', 'MEMBER')",
                &[],
            )
            .unwrap()
            .get(0);
        assert!(
            !has_stats_role,
            "runtime role must not receive broad pg_read_all_stats"
        );

        let permit = runtime
            .acquire_dispatch_permit()
            .expect("least-privilege role admits dispatch");
        drop(permit);
        assert_eq!(runtime.is_active(), Ok(false));
        assert_eq!(
            runtime.activate_for_test("restricted-runtime", "role acceptance"),
            Ok(1)
        );
        assert_eq!(runtime.is_active(), Ok(true));
        let mut restricted_client = runtime.connect().unwrap();
        assert!(restricted_client
            .batch_execute("TRUNCATE TABLE iroka_g0_lifecycle_audit")
            .is_err());
        assert!(restricted_client
            .batch_execute("TRUNCATE TABLE iroka_g11_audit_events")
            .is_err());
        drop(restricted_client);

        admin
            .batch_execute(&format!("DROP OWNED BY {role}; DROP ROLE {role};"))
            .unwrap();
        let _ = coordinator;
    }

    #[test]
    fn terminated_postgres_backend_leaves_orphan_and_never_reopens_dispatch() {
        let Some((coordinator, config)) = test_coordinator() else {
            eprintln!("IROKA_TEST_POSTGRES_URL not set; PostgreSQL acceptance test skipped");
            return;
        };
        deactivate_for_test(&config);
        let permit = coordinator.acquire_dispatch_permit().unwrap();
        let mut admin = config.connect(NoTls).unwrap();
        let (pid,): (i32,) = admin
            .query_one(
                "SELECT backend_pid FROM iroka_g0_dispatch_permits ORDER BY admitted_at DESC LIMIT 1",
                &[],
            )
            .map(|row| (row.get(0),))
            .unwrap();
        let terminated: bool = admin
            .query_one("SELECT pg_terminate_backend($1)", &[&pid])
            .unwrap()
            .get(0);
        assert!(terminated);
        drop(permit);

        assert_eq!(
            coordinator.is_active(),
            Err(EmergencyStopError::Unavailable)
        );
        assert_eq!(
            coordinator.acquire_dispatch_permit().err().map(|_| ()),
            Some(())
        );
        assert_eq!(
            coordinator.activate_for_test("test-owner", "backend-loss acceptance"),
            Err(EmergencyStopError::Unavailable)
        );
        let active: bool = admin
            .query_one(
                "SELECT active FROM iroka_g0_emergency_stop WHERE singleton_key = TRUE",
                &[],
            )
            .unwrap()
            .get(0);
        assert!(
            active,
            "activation commits the stop before reporting drain failure"
        );
        assert_eq!(
            admin
                .execute("DELETE FROM iroka_g0_dispatch_permits", &[])
                .unwrap(),
            1
        );
    }

    #[test]
    fn live_tls_accepts_trusted_ca_and_matching_localhost_hostname() {
        let (port, handshake) = tls_probe_server_with_identity(
            TLS_LOCALHOST_TEST_CERTIFICATE,
            TLS_LOCALHOST_TEST_PRIVATE_KEY,
        );
        let trusted_ca = Certificate::from_pem(TLS_TRUSTED_TEST_CA.as_bytes()).unwrap();
        let tls = TlsConnector::builder()
            .add_root_certificate(trusted_ca)
            .build()
            .unwrap();
        let coordinator = tls_probe_coordinator(port, tls);

        // The probe server completes TLS and then closes without speaking the
        // PostgreSQL wire protocol. connect() therefore fails after the TLS
        // handshake; the server-side success proves both CA and hostname checks
        // passed before the expected protocol-level failure.
        assert_eq!(
            coordinator.connect().err(),
            Some(EmergencyStopError::Unavailable)
        );
        assert!(
            handshake.recv_timeout(Duration::from_secs(2)).unwrap(),
            "trusted CA plus matching localhost SAN must complete the TLS handshake"
        );
    }

    #[test]
    fn live_tls_rejects_an_untrusted_server_certificate() {
        let (port, handshake) = tls_probe_server();
        let tls = TlsConnector::builder().build().unwrap();
        let coordinator = tls_probe_coordinator(port, tls);

        assert_eq!(
            coordinator.connect().err(),
            Some(EmergencyStopError::Unavailable)
        );
        assert!(
            !handshake.recv_timeout(Duration::from_secs(2)).unwrap(),
            "server-side TLS handshake must fail when its certificate is untrusted"
        );
    }

    #[test]
    fn live_tls_rejects_a_trusted_certificate_with_the_wrong_hostname() {
        let (port, handshake) = tls_probe_server();
        let trusted_test_ca = Certificate::from_pem(TLS_TEST_CERTIFICATE.as_bytes()).unwrap();
        let tls = TlsConnector::builder()
            .add_root_certificate(trusted_test_ca)
            .build()
            .unwrap();
        let coordinator = tls_probe_coordinator(port, tls);

        assert_eq!(
            coordinator.connect().err(),
            Some(EmergencyStopError::Unavailable)
        );
        assert!(
            !handshake.recv_timeout(Duration::from_secs(2)).unwrap(),
            "a trusted certificate for wrong.test must not authenticate localhost"
        );
    }

    #[test]
    fn process_restart_child_observes_the_committed_postgres_stop() {
        let (Ok(url), Ok(schema)) = (
            env::var("IROKA_TEST_POSTGRES_URL"),
            env::var("IROKA_RESTART_TEST_SCHEMA"),
        ) else {
            // The helper is invoked explicitly by the parent acceptance test.
            return;
        };
        let mut config = Config::from_str(&url).unwrap();
        config.ssl_mode(SslMode::Disable);
        config.options(&format!("-c search_path={schema}"));
        let coordinator = PostgresEmergencyStop::with_config(
            config,
            Duration::from_secs(2),
            Duration::from_millis(500),
        )
        .unwrap();
        assert_eq!(coordinator.is_active(), Ok(true));
    }

    #[test]
    fn committed_stop_survives_a_real_process_restart() {
        let Some((coordinator, config)) = test_coordinator() else {
            eprintln!("IROKA_TEST_POSTGRES_URL not set; PostgreSQL acceptance test skipped");
            return;
        };
        let url = env::var("IROKA_TEST_POSTGRES_URL").unwrap();
        let mut admin = config.connect(NoTls).unwrap();
        let schema: String = admin
            .query_one("SELECT current_schema()", &[])
            .unwrap()
            .get(0);

        deactivate_for_test(&config);
        assert_eq!(
            coordinator.activate_for_test("restart-parent", "process restart acceptance"),
            Ok(1)
        );

        let status = Command::new(env::current_exe().unwrap())
            .arg("--exact")
            .arg("postgres_emergency_stop::tests::process_restart_child_observes_the_committed_postgres_stop")
            .arg("--nocapture")
            .env("IROKA_TEST_POSTGRES_URL", &url)
            .env("IROKA_RESTART_TEST_SCHEMA", &schema)
            .status()
            .expect("spawn fresh test process");
        assert!(
            status.success(),
            "fresh process must observe committed stop"
        );

        admin
            .batch_execute(&format!("DROP SCHEMA {schema} CASCADE"))
            .unwrap();
    }

    #[test]
    fn production_database_url_does_not_fall_back_to_plaintext_when_tls_is_unavailable() {
        let audit_sink = Arc::new(SqliteAuditSink::open_in_memory().unwrap());
        let Some(url) = env::var("IROKA_TEST_POSTGRES_URL").ok() else {
            eprintln!("IROKA_TEST_POSTGRES_URL not set; PostgreSQL acceptance test skipped");
            return;
        };
        let coordinator = PostgresEmergencyStop::from_database_url(
            &url,
            audit_sink.clone(),
            Duration::from_millis(500),
            Duration::from_millis(500),
        )
        .expect("valid coordinator configuration must be constructible");
        assert_eq!(
            coordinator.is_active(),
            Err(EmergencyStopError::Unavailable),
            "the CI PostgreSQL service has no TLS endpoint; production constructor must fail closed rather than downgrade"
        );
        assert_eq!(
            audit_sink.head().unwrap().0,
            0,
            "a failed TLS connection must not fabricate a locally persisted G11 event"
        );
    }
}
