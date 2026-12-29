//! Standalone PostgreSQL-backed G0 safety boundary.
//!
//! This crate owns durable stop state and dispatch permits only. It does not
//! invoke providers, execute tools, access memory, provision roles, or apply
//! migrations. New databases are initialized STOPPED by migration 0001.
//!
//! Dispatch and stop/control traffic use separate database identities and
//! connections so dispatch cannot mutate stop state. All database failures
//! fail closed.

use std::{
    path::Path,
    str::FromStr,
    sync::{Arc, Mutex, TryLockError},
};

use iroka_kernel::VerifiedPrincipal;
use openssl::ssl::{SslConnector, SslMethod, SslVerifyMode};
use postgres::{config::SslMode, Client, Config};
use postgres_openssl::MakeTlsConnector;

/// SQL is exposed for independent review. This crate never executes it.
pub const POSTGRES_G0_MIGRATIONS: &str = concat!(
    include_str!("../migrations/0001_g0_boundary.sql"),
    "\n",
    include_str!("../migrations/0002_g0_backend_liveness.sql"),
);

/// Fail-closed errors. Database details are deliberately not returned to callers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum G0Error {
    Unavailable,
    Busy,
    Stopped,
    InvalidInput,
    PermitNotFound,
    LiveBackend,
    Unauthorized,
}

impl std::fmt::Display for G0Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for G0Error {}

/// Authorization port for destructive orphan reconciliation.
/// The default implementation always denies; authentication alone is not enough.
pub trait OrphanReconciliationAuthorizer: Send + Sync {
    fn authorize(&self, actor: &VerifiedPrincipal, permit_id: &str, now: u64) -> bool;
}

struct DenyOrphanReconciliation;

impl OrphanReconciliationAuthorizer for DenyOrphanReconciliation {
    fn authorize(&self, _actor: &VerifiedPrincipal, _permit_id: &str, _now: u64) -> bool {
        false
    }
}

/// Opaque durable permit. Dropping this value does not release the database row.
/// Completion must be explicit so a lost process/session cannot imply that the
/// protected operation has stopped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DispatchPermit {
    permit_id: String,
    actor_subject: String,
    fencing_generation: i64,
}

impl DispatchPermit {
    pub fn permit_id(&self) -> &str {
        &self.permit_id
    }

    pub fn fencing_generation(&self) -> u64 {
        self.fencing_generation.max(0) as u64
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct G0Status {
    pub active: bool,
    pub fencing_generation: u64,
    pub outstanding_permits: u64,
}

/// Two-connection coordinator. The dispatch connection and control connection
/// are separately locked and independently bounded to one in-flight operation.
pub struct PostgresG0Boundary {
    dispatch: Mutex<Client>,
    control: Mutex<Client>,
    reconciliation_authorizer: Arc<dyn OrphanReconciliationAuthorizer>,
}

impl PostgresG0Boundary {
    /// Connect with certificate and hostname verification. The caller must
    /// separately apply reviewed migrations and provision least-privilege roles.
    pub fn connect(
        dispatch_database_url: &str,
        control_database_url: &str,
    ) -> Result<Self, G0Error> {
        Self::connect_with_authorizer(
            dispatch_database_url,
            control_database_url,
            Arc::new(DenyOrphanReconciliation),
        )
    }

    pub fn connect_with_ca(
        dispatch_database_url: &str,
        control_database_url: &str,
        ca_certificate: &Path,
    ) -> Result<Self, G0Error> {
        Self::connect_with_authorizer_and_ca(
            dispatch_database_url,
            control_database_url,
            Arc::new(DenyOrphanReconciliation),
            ca_certificate,
        )
    }

    pub fn connect_with_authorizer(
        dispatch_database_url: &str,
        control_database_url: &str,
        reconciliation_authorizer: Arc<dyn OrphanReconciliationAuthorizer>,
    ) -> Result<Self, G0Error> {
        Self::connect_inner(
            dispatch_database_url,
            control_database_url,
            reconciliation_authorizer,
            None,
        )
    }

    pub fn connect_with_authorizer_and_ca(
        dispatch_database_url: &str,
        control_database_url: &str,
        reconciliation_authorizer: Arc<dyn OrphanReconciliationAuthorizer>,
        ca_certificate: &Path,
    ) -> Result<Self, G0Error> {
        Self::connect_inner(
            dispatch_database_url,
            control_database_url,
            reconciliation_authorizer,
            Some(ca_certificate),
        )
    }

    fn connect_inner(
        dispatch_database_url: &str,
        control_database_url: &str,
        reconciliation_authorizer: Arc<dyn OrphanReconciliationAuthorizer>,
        ca_certificate: Option<&Path>,
    ) -> Result<Self, G0Error> {
        let mut dispatch_config =
            Config::from_str(dispatch_database_url).map_err(|_| G0Error::InvalidInput)?;
        dispatch_config.ssl_mode(SslMode::Require);
        let mut control_config =
            Config::from_str(control_database_url).map_err(|_| G0Error::InvalidInput)?;
        control_config.ssl_mode(SslMode::Require);

        let dispatch = dispatch_config
            .connect(make_tls_connector(ca_certificate)?)
            .map_err(|_| G0Error::Unavailable)?;
        let control = control_config
            .connect(make_tls_connector(ca_certificate)?)
            .map_err(|_| G0Error::Unavailable)?;

        Ok(Self {
            dispatch: Mutex::new(dispatch),
            control: Mutex::new(control),
            reconciliation_authorizer,
        })
    }

    /// Admit a dispatch only when the durable stop flag is inactive. A shared
    /// transaction advisory lock serializes admission against stop activation.
    pub fn admit_dispatch(
        &self,
        actor: &VerifiedPrincipal,
        permit_id: &str,
    ) -> Result<DispatchPermit, G0Error> {
        if !valid_field(actor.subject()) || !valid_id(permit_id) {
            return Err(G0Error::InvalidInput);
        }
        let mut client = self.dispatch.try_lock().map_err(map_lock)?;
        let mut tx = client.transaction().map_err(|_| G0Error::Unavailable)?;
        tx.query_one("SELECT pg_advisory_xact_lock_shared(720166001)", &[])
            .map_err(|_| G0Error::Unavailable)?;
        let state = tx
            .query_one(
                "SELECT active, schema_version, fencing_generation
                 FROM iroka_g0_emergency_stop WHERE singleton_key = TRUE",
                &[],
            )
            .map_err(|_| G0Error::Unavailable)?;
        let active: bool = state.get(0);
        let schema_version: i32 = state.get(1);
        let generation: i64 = state.get(2);
        if active || schema_version != 1 || generation < 0 {
            return Err(if active {
                G0Error::Stopped
            } else {
                G0Error::Unavailable
            });
        }
        let backend = tx
            .query_one(
                "SELECT pg_backend_pid(), backend_start::text
                 FROM pg_stat_activity WHERE pid = pg_backend_pid()",
                &[],
            )
            .map_err(|_| G0Error::Unavailable)?;
        let backend_pid: i32 = backend.get(0);
        let backend_start: String = backend.get(1);
        tx.execute(
            "INSERT INTO iroka_g0_dispatch_permits
             (permit_id, actor_subject, fencing_generation, backend_pid, backend_start)
             VALUES ($1, $2, $3, $4, $5)",
            &[
                &permit_id,
                &actor.subject(),
                &generation,
                &backend_pid,
                &backend_start,
            ],
        )
        .map_err(|_| G0Error::Unavailable)?;
        tx.execute(
            "INSERT INTO iroka_g0_lifecycle_audit
             (event_type, actor_subject, permit_id, fencing_generation)
             VALUES ('dispatch_admitted', $1, $2, $3)",
            &[&actor.subject(), &permit_id, &generation],
        )
        .map_err(|_| G0Error::Unavailable)?;
        tx.commit().map_err(|_| G0Error::Unavailable)?;
        Ok(DispatchPermit {
            permit_id: permit_id.to_owned(),
            actor_subject: actor.subject().to_owned(),
            fencing_generation: generation,
        })
    }

    /// Explicitly complete a permit. No implicit cleanup occurs on Drop.
    pub fn complete_dispatch(&self, permit: DispatchPermit) -> Result<(), G0Error> {
        let mut client = self.dispatch.try_lock().map_err(map_lock)?;
        let mut tx = client.transaction().map_err(|_| G0Error::Unavailable)?;
        let deleted = tx
            .execute(
                "DELETE FROM iroka_g0_dispatch_permits
                 WHERE permit_id = $1 AND actor_subject = $2 AND fencing_generation = $3",
                &[
                    &permit.permit_id,
                    &permit.actor_subject,
                    &permit.fencing_generation,
                ],
            )
            .map_err(|_| G0Error::Unavailable)?;
        if deleted != 1 {
            return Err(G0Error::PermitNotFound);
        }
        tx.execute(
            "INSERT INTO iroka_g0_lifecycle_audit
             (event_type, actor_subject, permit_id, fencing_generation)
             VALUES ('dispatch_completed', $1, $2, $3)",
            &[
                &permit.actor_subject,
                &permit.permit_id,
                &permit.fencing_generation,
            ],
        )
        .map_err(|_| G0Error::Unavailable)?;
        tx.commit().map_err(|_| G0Error::Unavailable)
    }

    /// Activate the durable stop and advance the fencing generation atomically.
    /// Existing permits remain visible and must drain or be separately reconciled.
    pub fn activate(&self, actor: &VerifiedPrincipal) -> Result<u64, G0Error> {
        if !valid_field(actor.subject()) {
            return Err(G0Error::InvalidInput);
        }
        let mut client = self.control.try_lock().map_err(map_lock)?;
        let mut tx = client.transaction().map_err(|_| G0Error::Unavailable)?;
        tx.query_one("SELECT pg_advisory_xact_lock(720166001)", &[])
            .map_err(|_| G0Error::Unavailable)?;
        let row = tx
            .query_one(
                "UPDATE iroka_g0_emergency_stop
                 SET active = TRUE, fencing_generation = fencing_generation + 1,
                     updated_at = clock_timestamp()
                 WHERE singleton_key = TRUE AND schema_version = 1
                 RETURNING fencing_generation",
                &[],
            )
            .map_err(|_| G0Error::Unavailable)?;
        let generation: i64 = row.get(0);
        if generation < 0 {
            return Err(G0Error::Unavailable);
        }
        tx.execute(
            "INSERT INTO iroka_g0_lifecycle_audit
             (event_type, actor_subject, fencing_generation)
             VALUES ('activation_committed', $1, $2)",
            &[&actor.subject(), &generation],
        )
        .map_err(|_| G0Error::Unavailable)?;
        tx.commit().map_err(|_| G0Error::Unavailable)?;
        Ok(generation as u64)
    }

    pub fn status(&self) -> Result<G0Status, G0Error> {
        let mut client = self.control.try_lock().map_err(map_lock)?;
        let row = client
            .query_one(
                "SELECT state.active, state.fencing_generation,
                        (SELECT count(*) FROM iroka_g0_dispatch_permits)
                 FROM iroka_g0_emergency_stop AS state
                 WHERE state.singleton_key = TRUE AND state.schema_version = 1",
                &[],
            )
            .map_err(|_| G0Error::Unavailable)?;
        let generation: i64 = row.get(1);
        let permits: i64 = row.get(2);
        if generation < 0 || permits < 0 {
            return Err(G0Error::Unavailable);
        }
        Ok(G0Status {
            active: row.get(0),
            fencing_generation: generation as u64,
            outstanding_permits: permits as u64,
        })
    }

    /// Remove only a proven-dead backend permit, after explicit authorization.
    /// A permit-scoped advisory lock serializes reconcilers; the liveness check
    /// is repeated in the guarded DELETE statement.
    pub fn reconcile_orphan(
        &self,
        actor: &VerifiedPrincipal,
        permit_id: &str,
        now: u64,
    ) -> Result<(), G0Error> {
        if !valid_field(actor.subject()) || !valid_id(permit_id) {
            return Err(G0Error::InvalidInput);
        }
        let authorized = self
            .reconciliation_authorizer
            .authorize(actor, permit_id, now);
        let mut client = self.control.try_lock().map_err(map_lock)?;
        let mut tx = client.transaction().map_err(|_| G0Error::Unavailable)?;
        tx.query_one(
            "SELECT pg_advisory_xact_lock(hashtextextended($1, 0))",
            &[&permit_id],
        )
        .map_err(|_| G0Error::Unavailable)?;
        let row = tx
            .query_opt(
                "SELECT fencing_generation, backend_pid, backend_start
                 FROM iroka_g0_dispatch_permits WHERE permit_id = $1",
                &[&permit_id],
            )
            .map_err(|_| G0Error::Unavailable)?
            .ok_or(G0Error::PermitNotFound)?;
        let generation: i64 = row.get(0);
        let backend_pid: i32 = row.get(1);
        let backend_start: String = row.get(2);

        if !authorized {
            tx.execute(
                "INSERT INTO iroka_g0_lifecycle_audit
                 (event_type, actor_subject, permit_id, fencing_generation)
                 VALUES ('orphan_reconciliation_denied', $1, $2, $3)",
                &[&actor.subject(), &permit_id, &generation],
            )
            .map_err(|_| G0Error::Unavailable)?;
            tx.commit().map_err(|_| G0Error::Unavailable)?;
            return Err(G0Error::Unauthorized);
        }

        let alive: bool = tx
            .query_one(
                "SELECT iroka_g0_backend_identity_alive($1, $2)",
                &[&backend_pid, &backend_start],
            )
            .map_err(|_| G0Error::Unavailable)?
            .get(0);
        if alive {
            return Err(G0Error::LiveBackend);
        }
        let deleted = tx
            .execute(
                "DELETE FROM iroka_g0_dispatch_permits
                 WHERE permit_id = $1 AND backend_pid = $2 AND backend_start = $3
                   AND NOT iroka_g0_backend_identity_alive(backend_pid, backend_start)",
                &[&permit_id, &backend_pid, &backend_start],
            )
            .map_err(|_| G0Error::Unavailable)?;
        if deleted != 1 {
            return Err(G0Error::LiveBackend);
        }
        tx.execute(
            "INSERT INTO iroka_g0_lifecycle_audit
             (event_type, actor_subject, permit_id, fencing_generation)
             VALUES ('orphan_reconciled', $1, $2, $3)",
            &[&actor.subject(), &permit_id, &generation],
        )
        .map_err(|_| G0Error::Unavailable)?;
        tx.commit().map_err(|_| G0Error::Unavailable)
    }
}

fn map_lock<T>(error: TryLockError<T>) -> G0Error {
    match error {
        TryLockError::WouldBlock => G0Error::Busy,
        TryLockError::Poisoned(_) => G0Error::Unavailable,
    }
}

fn make_tls_connector(ca_certificate: Option<&Path>) -> Result<MakeTlsConnector, G0Error> {
    let mut builder = SslConnector::builder(SslMethod::tls()).map_err(|_| G0Error::Unavailable)?;
    builder.set_verify(SslVerifyMode::PEER);
    if let Some(ca_certificate) = ca_certificate {
        builder
            .set_ca_file(ca_certificate)
            .map_err(|_| G0Error::Unavailable)?;
    } else {
        builder
            .set_default_verify_paths()
            .map_err(|_| G0Error::Unavailable)?;
    }
    let mut connector = MakeTlsConnector::new(builder.build());
    connector.set_callback(|config, _domain| {
        config.set_verify_hostname(true);
        Ok(())
    });
    Ok(connector)
}

fn valid_field(value: &str) -> bool {
    !value.trim().is_empty() && value.len() <= 512 && !value.chars().any(char::is_control)
}

fn valid_id(value: &str) -> bool {
    valid_field(value) && value.len() <= 256
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn migration_starts_stopped_and_is_non_destructive_on_reapply() {
        assert!(POSTGRES_G0_MIGRATIONS.contains("active BOOLEAN NOT NULL DEFAULT TRUE"));
        assert!(POSTGRES_G0_MIGRATIONS.contains("ON CONFLICT (singleton_key) DO NOTHING"));
        assert!(!POSTGRES_G0_MIGRATIONS.contains("DELETE FROM iroka_g0_dispatch_permits"));
        assert!(POSTGRES_G0_MIGRATIONS.contains("SECURITY DEFINER"));
        assert!(POSTGRES_G0_MIGRATIONS.contains("SET search_path = pg_catalog"));
    }

    #[test]
    fn permit_identifiers_are_bounded_and_control_free() {
        assert!(valid_id("permit:one"));
        assert!(!valid_id(""));
        assert!(!valid_id("permit\nforged"));
        assert!(!valid_id(&"x".repeat(257)));
    }

    #[test]
    fn actor_fields_are_bounded_and_control_free() {
        assert!(valid_field("principal:verified"));
        assert!(!valid_field("principal\nforged"));
        assert!(!valid_field(&"x".repeat(513)));
    }
}
