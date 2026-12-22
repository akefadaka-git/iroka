//! PostgreSQL-backed, multi-instance emergency-stop coordinator.
//!
//! Admission is protected by a shared row lock and a durable permit record.
//! The permit record survives a lost coordinator connection; activation remains
//! blocked until it is explicitly reconciled rather than assuming the provider
//! stopped when its database session disappeared.

use std::{
    str::FromStr,
    sync::atomic::{AtomicU64, Ordering},
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use native_tls::TlsConnector;
use postgres::{config::SslMode, Client, Config};
use postgres_native_tls::MakeTlsConnector;

use crate::{EmergencyStopCoordinator, EmergencyStopError, ProviderDispatchPermit};

const SCHEMA_VERSION: i32 = 1;
const STATEMENT_TIMEOUT: &str = "SET statement_timeout = '5000ms'";
static NEXT_PERMIT: AtomicU64 = AtomicU64::new(1);

/// Versioned SQL migration. Applying it repeatedly is safe; it never resets an
/// existing stop state or deletes outstanding dispatch permits.
pub const POSTGRES_EMERGENCY_STOP_MIGRATION: &str =
    include_str!("../migrations/0001_g0_emergency_stop.sql");

#[derive(Clone)]
pub struct PostgresEmergencyStop {
    config: Config,
    tls: TlsConnector,
    connect_timeout: Duration,
    drain_timeout: Duration,
}

impl PostgresEmergencyStop {
    /// Construct the production coordinator from a PostgreSQL URL.
    ///
    /// TLS certificate-chain and hostname verification are mandatory. The
    /// database role should have only the coordinator table privileges needed
    /// by the runtime and the separately controlled migration role.
    pub fn from_database_url(
        database_url: &str,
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
        Self::with_config(config, connect_timeout, drain_timeout)
    }

    fn with_config(
        config: Config,
        connect_timeout: Duration,
        drain_timeout: Duration,
    ) -> Result<Self, EmergencyStopError> {
        if connect_timeout.is_zero() || drain_timeout.is_zero() {
            return Err(EmergencyStopError::Unavailable);
        }
        let tls = TlsConnector::builder()
            .build()
            .map_err(|_| EmergencyStopError::Unavailable)?;
        Ok(Self {
            config,
            tls,
            connect_timeout,
            drain_timeout,
        })
    }

    fn connect(&self) -> Result<Client, EmergencyStopError> {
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

    /// Activate the durable stop. The state is committed before draining.
    /// A timeout leaves the stop active and returns Unavailable; it never
    /// reopens dispatch or claims that outstanding provider work has stopped.
    pub fn activate(&self, actor: &str, reason: &str) -> Result<u64, EmergencyStopError> {
        if !valid_audit_field(actor) || !valid_audit_field(reason) {
            return Err(EmergencyStopError::Unavailable);
        }

        let mut client = self.connect()?;
        client
            .batch_execute("BEGIN")
            .map_err(|_| EmergencyStopError::Unavailable)?;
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
                return Err(EmergencyStopError::Unavailable);
            }
        };
        if schema_version != SCHEMA_VERSION || generation < 0 {
            let _ = client.batch_execute("ROLLBACK");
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
                return Err(EmergencyStopError::Unavailable);
            }
            generation
                .checked_add(1)
                .ok_or(EmergencyStopError::Unavailable)?
        };
        client
            .batch_execute("COMMIT")
            .map_err(|_| EmergencyStopError::Unavailable)?;

        let deadline = Instant::now() + self.drain_timeout;
        loop {
            let outstanding: i64 = client
                .query_one("SELECT COUNT(*) FROM iroka_g0_dispatch_permits", &[])
                .map_err(|_| EmergencyStopError::Unavailable)?
                .get(0);
            if outstanding == 0 {
                return Ok(next_generation as u64);
            }
            if Instant::now() >= deadline {
                // The active state remains committed. Outstanding rows may
                // represent a lost session and require explicit reconciliation.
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
                    LEFT JOIN pg_stat_activity a
                      ON a.pid = p.backend_pid
                     AND a.backend_start::text = p.backend_start
                    WHERE a.pid IS NULL
                 )",
                &[],
            )
            .map_err(|_| EmergencyStopError::Unavailable)?;
        Ok(row.get(0))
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
    client: Option<Client>,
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
        let mut client = self.connect()?;
        let row = client
            .query_one(
                "SELECT active, schema_version
                 FROM iroka_g0_emergency_stop
                 WHERE singleton_key = TRUE",
                &[],
            )
            .map_err(|_| EmergencyStopError::Unavailable)?;
        let active: bool = row.get(0);
        let schema_version: i32 = row.get(1);
        if schema_version != SCHEMA_VERSION {
            return Err(EmergencyStopError::Unavailable);
        }
        if !active && self.has_orphaned_permits(&mut client)? {
            return Err(EmergencyStopError::Unavailable);
        }
        Ok(active)
    }

    fn acquire_dispatch_permit(
        &self,
    ) -> Result<Box<dyn ProviderDispatchPermit + '_>, EmergencyStopError> {
        let mut client = self.connect()?;
        client
            .batch_execute("BEGIN")
            .map_err(|_| EmergencyStopError::Unavailable)?;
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
                return Err(EmergencyStopError::Unavailable);
            }
        };
        if schema_version != SCHEMA_VERSION || generation < 0 {
            let _ = client.batch_execute("ROLLBACK");
            return Err(EmergencyStopError::Unavailable);
        }
        if active {
            let _ = client.batch_execute("ROLLBACK");
            return Err(EmergencyStopError::Active);
        }
        if self.has_orphaned_permits(&mut client)? {
            let _ = client.batch_execute("ROLLBACK");
            return Err(EmergencyStopError::Unavailable);
        }

        let backend = client
            .query_one(
                "SELECT pid, backend_start::text
                 FROM pg_stat_activity
                 WHERE pid = pg_backend_pid()",
                &[],
            )
            .map_err(|_| EmergencyStopError::Unavailable)?;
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
            return Err(EmergencyStopError::Unavailable);
        }
        client
            .batch_execute("COMMIT")
            .map_err(|_| EmergencyStopError::Unavailable)?;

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
    use std::{env, sync::mpsc, thread, time::Duration};

    static NEXT_SCHEMA: AtomicU64 = AtomicU64::new(1);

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
        first.activate("test-owner", "restart persistence").unwrap();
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
            let result = activation_coordinator.activate("test-owner", "concurrency test");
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
            coordinator.activate("test-owner", "orphan record test"),
            Err(EmergencyStopError::Unavailable)
        );
        client
            .execute(
                "DELETE FROM iroka_g0_dispatch_permits WHERE permit_id = 'orphaned-test-permit'",
                &[],
            )
            .unwrap();
        assert_eq!(coordinator.activate("test-owner", "reconciled"), Ok(1));
        assert_eq!(coordinator.is_active(), Ok(true));
    }

    #[test]
    fn unavailable_database_fails_closed() {
        let mut config = Config::new();
        config.host("127.0.0.1").port(1).user("invalid");
        config.ssl_mode(SslMode::Disable);
        let coordinator = PostgresEmergencyStop::with_config(
            config,
            Duration::from_millis(100),
            Duration::from_millis(100),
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
             GRANT SELECT, INSERT, DELETE ON iroka_g0_dispatch_permits TO {role};"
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
        let permit = runtime
            .acquire_dispatch_permit()
            .expect("least-privilege role admits dispatch");
        drop(permit);
        assert_eq!(runtime.is_active(), Ok(false));
        assert_eq!(
            runtime.activate("restricted-runtime", "role acceptance"),
            Ok(1)
        );
        assert_eq!(runtime.is_active(), Ok(true));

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
            coordinator.activate("test-owner", "backend-loss acceptance"),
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
    fn production_database_url_does_not_fall_back_to_plaintext_when_tls_is_unavailable() {
        let Some(url) = env::var("IROKA_TEST_POSTGRES_URL").ok() else {
            eprintln!("IROKA_TEST_POSTGRES_URL not set; PostgreSQL acceptance test skipped");
            return;
        };
        let coordinator = PostgresEmergencyStop::from_database_url(
            &url,
            Duration::from_millis(500),
            Duration::from_millis(500),
        )
        .expect("valid coordinator configuration must be constructible");
        assert_eq!(
            coordinator.is_active(),
            Err(EmergencyStopError::Unavailable),
            "the CI PostgreSQL service has no TLS endpoint; production constructor must fail closed rather than downgrade"
        );
    }

}
