#![cfg(feature = "postgres-integration")]

use std::sync::{Arc, Barrier};
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

use iroka_kernel::{
    ApprovalConsumptionError, ApprovalReceipt, AuthorityCheckpointStore, PostgresSecurityStore,
    RevocationChecker, RevocationTarget, SecurityStore, SecurityStoreError,
};
use openssl::ssl::{SslConnector, SslMethod, SslVerifyMode, SslVersion};
use postgres::config::SslMode;
use postgres::{Client, Config};
use postgres_openssl::MakeTlsConnector;
use std::path::{Path, PathBuf};
use std::str::FromStr;

fn tls_client(database_url: &str, ca_certificate: &Path) -> Result<Client, postgres::Error> {
    let mut builder = SslConnector::builder(SslMethod::tls()).expect("create TLS connector");
    builder
        .set_ca_file(ca_certificate)
        .expect("load trusted CA");
    builder.set_verify(SslVerifyMode::PEER);
    builder
        .set_min_proto_version(Some(SslVersion::TLS1_2))
        .expect("require TLS 1.2+");
    let mut tls = MakeTlsConnector::new(builder.build());
    tls.set_callback(|configuration, _domain| {
        configuration.set_verify(SslVerifyMode::PEER);
        configuration.set_verify_hostname(true);
        configuration.set_use_server_name_indication(true);
        Ok(())
    });
    let mut config = Config::from_str(database_url).expect("parse test database URL");
    config.ssl_mode(SslMode::Require);
    config.connect(tls)
}

struct Harness {
    store: Option<PostgresSecurityStore>,
    database_url: String,
    admin_database_url: String,
    ca_certificate: PathBuf,
    schema: String,
}

impl Harness {
    fn new() -> Self {
        let database_url = std::env::var("IROKA_TEST_DATABASE_URL")
            .expect("IROKA_TEST_DATABASE_URL must point to the least-privilege CI PostgreSQL role");
        let admin_database_url = std::env::var("IROKA_TEST_ADMIN_DATABASE_URL").expect(
            "IROKA_TEST_ADMIN_DATABASE_URL must point to the disposable CI PostgreSQL owner",
        );
        let ca_certificate = PathBuf::from(
            std::env::var("IROKA_TEST_CA_CERT")
                .expect("IROKA_TEST_CA_CERT must point to the CI PostgreSQL CA certificate"),
        );
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock must be after UNIX epoch")
            .as_nanos();
        let schema = format!("test_{}_{}", std::process::id(), nonce);
        PostgresSecurityStore::initialize_schema(&admin_database_url, &schema, &ca_certificate)
            .expect("initialize isolated PostgreSQL test schema");
        let mut admin = tls_client(&admin_database_url, &ca_certificate)
            .expect("connect migration role with verified TLS");
        admin.batch_execute(&format!(
            "GRANT USAGE ON SCHEMA {schema} TO iroka_runtime; GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA {schema} TO iroka_runtime;"
        )).expect("grant runtime DML privileges");
        drop(admin);
        let store =
            PostgresSecurityStore::connect_with_schema(&database_url, &schema, &ca_certificate)
                .expect("connect least-privilege runtime role to initialized schema");
        Self {
            store: Some(store),
            database_url,
            admin_database_url,
            ca_certificate,
            schema,
        }
    }

    fn store(&self) -> &PostgresSecurityStore {
        self.store.as_ref().expect("harness store is available")
    }

    fn another_connection(&self) -> PostgresSecurityStore {
        PostgresSecurityStore::connect_with_schema(
            &self.database_url,
            &self.schema,
            &self.ca_certificate,
        )
        .expect("open independent PostgreSQL connection")
    }
}

impl Drop for Harness {
    fn drop(&mut self) {
        drop(self.store.take());
        if let Ok(mut client) = tls_client(&self.admin_database_url, &self.ca_certificate) {
            let _ = client.batch_execute(&format!(
                "DROP SCHEMA IF EXISTS \"{}\" CASCADE",
                self.schema
            ));
        }
    }
}

fn receipt<'a>(approval_id: &'a str, signer_key_id: &'a str) -> ApprovalReceipt<'a> {
    ApprovalReceipt {
        approval_id,
        payload_digest: &[7; 32],
        owner_subject: "owner:test",
        signer_issuer: "iroka:owner-authority",
        signer_key_id,
        request_subject: "principal:test",
        capability: "records.read",
        resource: "records:1",
        policy_version: "policy:v1",
        issued_at: 10,
        expires_at: 100,
        consumed_at: 20,
    }
}

#[test]
fn postgres_trust_versions_are_monotonic_idempotent_and_conflict_safe() {
    let harness = Harness::new();
    let store = harness.store();
    assert_eq!(store.install_trust_bundle(1, &[1; 32], 10, 100, 11), Ok(()));
    assert_eq!(store.install_trust_bundle(1, &[1; 32], 10, 100, 12), Ok(()));
    assert_eq!(store.highest_trust_bundle_version(), Ok(Some(1)));
    assert_eq!(
        store.install_trust_bundle(1, &[2; 32], 10, 100, 11),
        Err(SecurityStoreError::ConflictingVersion)
    );
    assert_eq!(
        store.install_trust_bundle(0, &[2; 32], 10, 100, 11),
        Err(SecurityStoreError::InvalidVersion)
    );
    assert_eq!(store.install_trust_bundle(2, &[2; 32], 20, 200, 21), Ok(()));
    assert_eq!(
        store.install_trust_bundle(1, &[1; 32], 10, 100, 11),
        Err(SecurityStoreError::Rollback)
    );
    let fresh = harness.another_connection();
    assert_eq!(fresh.highest_trust_bundle_version(), Ok(Some(2)));
}

#[test]
fn postgres_approval_consumption_is_single_use_and_rechecks_revocation() {
    let harness = Harness::new();
    let store = harness.store();
    assert_eq!(
        store.consume_approval(receipt("approval:once", "owner-key")),
        Ok(true)
    );
    assert_eq!(
        store.consume_approval(receipt("approval:once", "owner-key")),
        Ok(false)
    );

    assert_eq!(
        store.apply_signed_revocation(
            "command:key-revoke",
            "owner:test",
            "owner-key",
            &[8; 32],
            21,
            RevocationTarget::Key {
                issuer: "iroka:owner-authority".into(),
                key_id: "revoked-key".into(),
                reason: "compromised".into(),
            },
        ),
        Ok(true)
    );
    assert_eq!(
        store.apply_signed_revocation(
            "command:key-revoke",
            "owner:test",
            "owner-key",
            &[8; 32],
            21,
            RevocationTarget::Key {
                issuer: "iroka:owner-authority".into(),
                key_id: "revoked-key".into(),
                reason: "compromised".into(),
            },
        ),
        Ok(false)
    );
    assert_eq!(
        store.key_revoked("iroka:owner-authority", "revoked-key"),
        Ok(true)
    );
    assert_eq!(
        store.consume_approval(receipt("approval:blocked", "revoked-key")),
        Err(ApprovalConsumptionError::SigningKeyRevoked)
    );
}

#[test]
fn postgres_independent_connections_allow_only_one_successful_consumption() {
    let harness = Harness::new();
    let first = harness.another_connection();
    let second = harness.another_connection();
    let barrier = Arc::new(Barrier::new(3));

    let b1 = Arc::clone(&barrier);
    let t1 = thread::spawn(move || {
        b1.wait();
        first.consume_approval(receipt("approval:race-once", "owner-key"))
    });
    let b2 = Arc::clone(&barrier);
    let t2 = thread::spawn(move || {
        b2.wait();
        second.consume_approval(receipt("approval:race-once", "owner-key"))
    });
    barrier.wait();

    let a = t1
        .join()
        .expect("first worker joins")
        .expect("first transaction succeeds");
    let b = t2
        .join()
        .expect("second worker joins")
        .expect("second transaction succeeds");
    assert_ne!(
        a, b,
        "exactly one independent transaction must consume the approval"
    );
    assert!(matches!((a, b), (true, false) | (false, true)));
}

#[test]
fn postgres_revocation_race_is_serialized_across_independent_connections() {
    let harness = Harness::new();
    let revoker = harness.another_connection();
    let consumer = harness.another_connection();
    let barrier = Arc::new(Barrier::new(3));

    let revoke_barrier = Arc::clone(&barrier);
    let revoke_thread = thread::spawn(move || {
        revoke_barrier.wait();
        revoker.apply_signed_revocation(
            "command:race-revoke",
            "owner:test",
            "owner-key",
            &[9; 32],
            19,
            RevocationTarget::Key {
                issuer: "iroka:owner-authority".into(),
                key_id: "owner-key-race".into(),
                reason: "concurrent compromise".into(),
            },
        )
    });

    let consume_barrier = Arc::clone(&barrier);
    let consume_thread = thread::spawn(move || {
        consume_barrier.wait();
        consumer.consume_approval(receipt("approval:race-revocation", "owner-key-race"))
    });

    barrier.wait();
    assert_eq!(revoke_thread.join().expect("revoker joins"), Ok(true));
    let consumption = consume_thread.join().expect("consumer joins");
    let verifier = harness.another_connection();
    assert_eq!(
        verifier.key_revoked("iroka:owner-authority", "owner-key-race"),
        Ok(true)
    );
    match consumption {
        Ok(true) => {}
        Err(ApprovalConsumptionError::SigningKeyRevoked) => {}
        other => panic!("unexpected serialized outcome: {other:?}"),
    }
}

#[test]
fn postgres_transaction_failure_rolls_back_replay_marker_and_revocation() {
    let harness = Harness::new();
    {
        let mut client = tls_client(&harness.admin_database_url, &harness.ca_certificate)
            .expect("connect test client");
        client
            .batch_execute(&format!("SET search_path TO \"{}\"", harness.schema))
            .expect("select isolated schema");
        client
            .batch_execute(
                "CREATE FUNCTION reject_security_log() RETURNS trigger
             LANGUAGE plpgsql AS $$
             BEGIN RAISE EXCEPTION 'injected write failure'; END;
             $$;
             CREATE TRIGGER reject_security_log_insert
             BEFORE INSERT ON security_command_log
             FOR EACH ROW EXECUTE FUNCTION reject_security_log();",
            )
            .expect("install deterministic failure trigger");
    }

    let result = harness.store().apply_signed_revocation(
        "command:rollback",
        "owner:test",
        "owner-key",
        &[10; 32],
        30,
        RevocationTarget::Key {
            issuer: "iroka:owner-authority".into(),
            key_id: "must-not-be-revoked".into(),
            reason: "injected failure".into(),
        },
    );
    assert_eq!(result, Err(SecurityStoreError::Unavailable));
    assert_eq!(
        harness
            .store()
            .key_revoked("iroka:owner-authority", "must-not-be-revoked"),
        Ok(false),
        "the earlier replay-marker and revocation writes must roll back"
    );
    {
        let mut admin = tls_client(&harness.admin_database_url, &harness.ca_certificate)
            .expect("connect admin TLS client");
        admin.batch_execute(&format!("SET search_path TO \"{}\"; DROP TRIGGER reject_security_log_insert ON security_command_log; DROP FUNCTION reject_security_log();", harness.schema))
            .expect("remove injected failure");
    }
    assert_eq!(
        harness.store().apply_signed_revocation(
            "command:rollback",
            "owner:test",
            "owner-key",
            &[10; 32],
            30,
            RevocationTarget::Key {
                issuer: "iroka:owner-authority".into(),
                key_id: "must-not-be-revoked".into(),
                reason: "retry after rollback".into(),
            },
        ),
        Ok(true),
        "the replay record must roll back with the failed command transaction"
    );
}

#[test]
fn postgres_credential_and_approval_revocations_are_visible_through_contract() {
    let harness = Harness::new();
    let store = harness.store();
    assert_eq!(
        store.apply_signed_revocation(
            "command:credential-revoke",
            "owner:test",
            "owner-key",
            &[11; 32],
            31,
            RevocationTarget::Credential {
                issuer: "issuer:test".into(),
                credential_id: "credential:revoked".into(),
                reason: "compromised".into(),
            },
        ),
        Ok(true)
    );
    assert_eq!(
        store.apply_signed_revocation(
            "command:approval-revoke",
            "owner:test",
            "owner-key",
            &[12; 32],
            32,
            RevocationTarget::Approval {
                approval_id: "approval:withdrawn".into(),
                reason: "withdrawn".into(),
            },
        ),
        Ok(true)
    );
    assert_eq!(
        store.credential_revoked("issuer:test", "credential:revoked"),
        Ok(true)
    );
    assert_eq!(store.approval_is_revoked("approval:withdrawn"), Ok(true));
}

#[test]
fn postgres_signed_command_replay_uses_dedicated_namespace_and_digest_conflicts() {
    let harness = Harness::new();
    let store = harness.store();
    assert_eq!(
        store.apply_signed_revocation(
            "approval:looks-like-an-approval",
            "owner:test",
            "owner-key",
            &[31; 32],
            40,
            RevocationTarget::Credential {
                issuer: "issuer:test".into(),
                credential_id: "credential:first".into(),
                reason: "first".into(),
            },
        ),
        Ok(true)
    );
    assert_eq!(
        store.consume_approval(receipt("approval:looks-like-an-approval", "owner-key")),
        Ok(true),
        "a command identifier must not consume the approval namespace"
    );
    assert_eq!(
        store.apply_signed_revocation(
            "approval:looks-like-an-approval",
            "owner:test",
            "owner-key",
            &[32; 32],
            41,
            RevocationTarget::Credential {
                issuer: "issuer:test".into(),
                credential_id: "credential:second".into(),
                reason: "second".into(),
            },
        ),
        Err(SecurityStoreError::CommandConflict)
    );
}

#[test]
fn postgres_signed_command_rejects_previously_revoked_signer() {
    let harness = Harness::new();
    let store = harness.store();
    assert_eq!(
        store.apply_signed_revocation(
            "command:self-revoke",
            "owner:test",
            "owner-key",
            &[33; 32],
            42,
            RevocationTarget::Key {
                issuer: "iroka:owner-authority".into(),
                key_id: "owner-key".into(),
                reason: "retire signer".into(),
            },
        ),
        Ok(true),
        "the command that revokes its own signer is allowed to commit"
    );
    assert_eq!(
        store.apply_signed_revocation(
            "command:after-self-revoke",
            "owner:test",
            "owner-key",
            &[34; 32],
            43,
            RevocationTarget::Credential {
                issuer: "issuer:test".into(),
                credential_id: "credential:blocked".into(),
                reason: "must be blocked".into(),
            },
        ),
        Err(SecurityStoreError::SignerRevoked)
    );
}

#[test]
fn postgres_tls_accepts_trusted_server_certificate() {
    let harness = Harness::new();
    let mut client = tls_client(&harness.database_url, &harness.ca_certificate)
        .expect("trusted CA and matching localhost SAN must connect");
    let tls_active: bool = client
        .query_one(
            "SELECT ssl FROM pg_stat_ssl WHERE pid = pg_backend_pid()",
            &[],
        )
        .expect("inspect current TLS session")
        .get(0);
    assert!(tls_active, "PostgreSQL session must be encrypted");
}

#[test]
fn postgres_tls_rejects_untrusted_ca() {
    let harness = Harness::new();
    let untrusted = PathBuf::from(
        std::env::var("IROKA_TEST_UNTRUSTED_CA_CERT")
            .expect("CI must provide a separate, untrusted CA certificate"),
    );
    assert_ne!(untrusted, harness.ca_certificate);
    assert_eq!(
        PostgresSecurityStore::connect_with_schema(
            &harness.database_url,
            &harness.schema,
            &untrusted,
        )
        .err(),
        Some(SecurityStoreError::Unavailable)
    );
}

#[test]
fn postgres_tls_rejects_hostname_mismatch() {
    let harness = Harness::new();
    let wrong_host = harness.database_url.replace("localhost", "127.0.0.1");
    assert_ne!(wrong_host, harness.database_url);
    assert_eq!(
        PostgresSecurityStore::connect_with_schema(
            &wrong_host,
            &harness.schema,
            &harness.ca_certificate,
        )
        .err(),
        Some(SecurityStoreError::Unavailable)
    );
}

#[test]
fn postgres_tls_rejects_missing_trust_configuration() {
    let harness = Harness::new();
    let missing = harness.ca_certificate.with_file_name("missing-ca.pem");
    assert_eq!(
        PostgresSecurityStore::connect_with_schema(
            &harness.database_url,
            &harness.schema,
            &missing,
        )
        .err(),
        Some(SecurityStoreError::Unavailable)
    );
}

#[test]
fn postgres_runtime_role_cannot_create_schema_or_tables_or_temp_objects() {
    let harness = Harness::new();
    let mut runtime = tls_client(&harness.database_url, &harness.ca_certificate)
        .expect("runtime role connects with verified TLS");
    assert!(runtime
        .batch_execute("CREATE SCHEMA forbidden_schema")
        .is_err());
    assert!(runtime
        .batch_execute("CREATE TABLE forbidden_table(id INT)")
        .is_err());
    assert!(runtime
        .batch_execute("CREATE TEMP TABLE shadow_revoked_keys(id INT)")
        .is_err());
}

#[test]
fn postgres_runtime_role_can_execute_required_security_operations() {
    let harness = Harness::new();
    let store = harness.store();
    assert_eq!(
        store.install_trust_bundle(1, &[51; 32], 10, 100, 11),
        Ok(())
    );
    assert_eq!(
        store.consume_approval(receipt("approval:least-privilege", "runtime-owner")),
        Ok(true)
    );
    assert_eq!(
        store.apply_signed_revocation(
            "command:least-privilege",
            "owner:test",
            "runtime-owner",
            &[52; 32],
            21,
            RevocationTarget::Credential {
                issuer: "issuer:runtime".into(),
                credential_id: "credential:runtime".into(),
                reason: "test".into(),
            },
        ),
        Ok(true)
    );
}

#[test]
fn postgres_schema_isolation_prevents_cross_schema_reads() {
    let harness = Harness::new();
    let other_schema = format!("other_{}", harness.schema);
    PostgresSecurityStore::initialize_schema(
        &harness.admin_database_url,
        &other_schema,
        &harness.ca_certificate,
    )
    .expect("initialize separate schema");
    let mut admin = tls_client(&harness.admin_database_url, &harness.ca_certificate)
        .expect("admin TLS connection");
    admin.batch_execute(&format!(
        "GRANT USAGE ON SCHEMA {other_schema} TO iroka_runtime; GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA {other_schema} TO iroka_runtime;"
    )).expect("grant limited access for isolation assertion");
    let other = PostgresSecurityStore::connect_with_schema(
        &harness.database_url,
        &other_schema,
        &harness.ca_certificate,
    )
    .expect("connect to the explicitly selected second schema");
    other
        .install_trust_bundle(2, &[53; 32], 20, 200, 21)
        .unwrap();
    assert_eq!(harness.store().highest_trust_bundle_version(), Ok(None));
    assert_eq!(other.highest_trust_bundle_version(), Ok(Some(2)));
    drop(other);
    admin
        .batch_execute(&format!("DROP SCHEMA {other_schema} CASCADE"))
        .expect("remove second test schema");
}

#[test]
fn postgres_search_path_cannot_redirect_security_queries() {
    let harness = Harness::new();
    let mut runtime =
        tls_client(&harness.database_url, &harness.ca_certificate).expect("runtime TLS connection");
    runtime
        .batch_execute(&format!("SET search_path TO \"{}\"", harness.schema))
        .expect("select only the configured schema");
    let current_schema: String = runtime
        .query_one("SELECT current_schema()", &[])
        .expect("read selected schema")
        .get(0);
    assert_eq!(current_schema, harness.schema);
    assert!(runtime
        .batch_execute("CREATE TEMP TABLE revoked_keys(issuer TEXT, key_id TEXT)")
        .is_err());

    let mut admin = tls_client(&harness.admin_database_url, &harness.ca_certificate)
        .expect("admin TLS connection");
    admin.batch_execute(
        "CREATE TABLE public.revoked_keys(issuer TEXT, key_id TEXT, revoked_at BIGINT, reason TEXT, PRIMARY KEY(issuer,key_id));
         INSERT INTO public.revoked_keys VALUES('issuer:shadow','key:shadow',1,'shadow');"
    ).expect("create a public-schema shadow relation");
    assert_eq!(
        harness.store().key_revoked("issuer:shadow", "key:shadow"),
        Ok(false)
    );
    admin
        .batch_execute("DROP TABLE public.revoked_keys")
        .expect("remove public shadow relation");
}

#[test]
fn postgres_approval_receipt_rejects_invalid_time_window() {
    let harness = Harness::new();
    let mut invalid = receipt("approval:bad-window", "owner-key");
    invalid.expires_at = invalid.issued_at;
    assert_eq!(
        harness.store().consume_approval(invalid),
        Err(ApprovalConsumptionError::Store(
            SecurityStoreError::InvalidVersion
        ))
    );

    let mut overflowing = receipt("approval:overflowing-window", "owner-key");
    overflowing.issued_at = 0;
    overflowing.expires_at = u64::MAX;
    overflowing.consumed_at = 0;
    assert_eq!(
        harness.store().consume_approval(overflowing),
        Err(ApprovalConsumptionError::Store(
            SecurityStoreError::InvalidVersion
        )),
        "extreme timestamp values must fail closed without arithmetic overflow"
    );
}

#[test]
fn postgres_signer_revocation_race_serializes_with_later_signed_command() {
    let harness = Harness::new();
    let revoker = harness.another_connection();
    let command = harness.another_connection();
    let barrier = Arc::new(Barrier::new(3));

    let revoke_barrier = Arc::clone(&barrier);
    let revoke_thread = thread::spawn(move || {
        revoke_barrier.wait();
        revoker.apply_signed_revocation(
            "command:revoke-command-signer",
            "owner:test",
            "owner-root",
            &[61; 32],
            60,
            RevocationTarget::Key {
                issuer: "iroka:owner-authority".into(),
                key_id: "owner-command-key".into(),
                reason: "retire command signer".into(),
            },
        )
    });

    let command_barrier = Arc::clone(&barrier);
    let command_thread = thread::spawn(move || {
        command_barrier.wait();
        command.apply_signed_revocation(
            "command:uses-revocable-signer",
            "owner:test",
            "owner-command-key",
            &[62; 32],
            61,
            RevocationTarget::Credential {
                issuer: "issuer:race".into(),
                credential_id: "credential:race".into(),
                reason: "race outcome".into(),
            },
        )
    });

    barrier.wait();
    assert_eq!(revoke_thread.join().expect("revoker joins"), Ok(true));
    match command_thread.join().expect("command worker joins") {
        Ok(true) => {
            assert_eq!(
                harness
                    .store()
                    .credential_revoked("issuer:race", "credential:race"),
                Ok(true),
                "command committed before signer revocation"
            );
        }
        Err(SecurityStoreError::SignerRevoked) => {
            assert_eq!(
                harness
                    .store()
                    .credential_revoked("issuer:race", "credential:race"),
                Ok(false),
                "signer revocation committed before command"
            );
        }
        other => panic!("unexpected serialized command outcome: {other:?}"),
    }
}

#[test]
fn postgres_tls_rejects_plaintext_only_server_without_fallback() {
    let url = std::env::var("IROKA_TEST_PLAINTEXT_DATABASE_URL")
        .expect("CI must provide a separate plaintext-only PostgreSQL endpoint");
    let ca =
        PathBuf::from(std::env::var("IROKA_TEST_CA_CERT").expect("CI must provide the trusted CA"));
    assert!(
        tls_client(&url, &ca).is_err(),
        "TLS-required client must fail rather than downgrade to plaintext"
    );
}

#[test]
fn postgres_tls_rejects_expired_server_certificate() {
    let url = std::env::var("IROKA_TEST_EXPIRED_DATABASE_URL")
        .expect("CI must provide PostgreSQL with an expired server certificate");
    let ca =
        PathBuf::from(std::env::var("IROKA_TEST_CA_CERT").expect("CI must provide the trusted CA"));
    assert!(
        tls_client(&url, &ca).is_err(),
        "an expired server certificate must not be accepted"
    );
}

#[test]
fn postgres_tls_accepts_rotated_certificate_from_trusted_ca() {
    let url = std::env::var("IROKA_TEST_ROTATED_DATABASE_URL")
        .expect("CI must provide PostgreSQL with a rotated server certificate");
    let ca =
        PathBuf::from(std::env::var("IROKA_TEST_CA_CERT").expect("CI must provide the trusted CA"));
    let mut client = tls_client(&url, &ca)
        .expect("a replacement server certificate signed by the trusted CA must connect");
    let tls_active: bool = client
        .query_one(
            "SELECT ssl FROM pg_stat_ssl WHERE pid = pg_backend_pid()",
            &[],
        )
        .expect("inspect rotated TLS session")
        .get(0);
    assert!(tls_active);
}

#[test]
fn postgres_reviewer_proof_consumption_is_unique_and_durable() {
    let harness = Harness::new();
    let store = harness.store();
    assert_eq!(
        store.consume_reviewer_proof("issuer:test", "credential:1", "proof:1", &[9; 32], 30),
        Ok(())
    );
    assert_eq!(
        store.consume_reviewer_proof("issuer:test", "credential:1", "proof:1", &[9; 32], 31),
        Err(SecurityStoreError::ConflictingVersion)
    );
    let independent = harness.another_connection();
    assert_eq!(
        independent.consume_reviewer_proof("issuer:test", "credential:1", "proof:2", &[8; 32], 32),
        Ok(())
    );
}

#[test]
fn postgres_tenant_membership_is_pair_scoped_and_version_monotonic() {
    let harness = Harness::new();
    let store = harness.store();
    assert_eq!(
        store.apply_signed_revocation(
            "command:tenant-membership-1",
            "owner:test",
            "owner-key",
            &[4; 32],
            40,
            RevocationTarget::TenantMembership {
                subject: "principal:alice".into(),
                tenant_id: "tenant:one".into(),
                active: true,
                version: 1,
                reason: "initial membership".into(),
            },
        ),
        Ok(true)
    );
    assert_eq!(
        store
            .tenant_membership("principal:alice", "tenant:one")
            .map(
                |entry| entry.map(|(active, version, updated_at, _)| (active, version, updated_at))
            ),
        Ok(Some((true, 1, 40)))
    );
    assert_eq!(
        store.tenant_membership("principal:bob", "tenant:one"),
        Ok(None)
    );
    assert_eq!(
        store.tenant_membership("principal:alice", "tenant:two"),
        Ok(None)
    );
    assert_eq!(
        store.apply_signed_revocation(
            "command:tenant-membership-rollback",
            "owner:test",
            "owner-key",
            &[5; 32],
            41,
            RevocationTarget::TenantMembership {
                subject: "principal:alice".into(),
                tenant_id: "tenant:one".into(),
                active: false,
                version: 1,
                reason: "stale membership".into(),
            },
        ),
        Err(SecurityStoreError::ConflictingVersion)
    );
    assert_eq!(
        store
            .tenant_membership("principal:alice", "tenant:one")
            .map(
                |entry| entry.map(|(active, version, updated_at, _)| (active, version, updated_at))
            ),
        Ok(Some((true, 1, 40)))
    );
}

#[test]
fn postgres_authority_checkpoints_are_monotonic_and_shared() {
    let harness = Harness::new();
    let store = harness.store();
    assert_eq!(
        store.advance_checkpoint("identity_roots", 1, &[1; 32]),
        Ok(())
    );
    assert_eq!(
        store.verify_checkpoint("identity_roots", 1, &[1; 32]),
        Ok(())
    );
    assert_eq!(
        store.advance_checkpoint("identity_roots", 1, &[2; 32]),
        Err(SecurityStoreError::AuthorityCheckpointConflict)
    );
    assert_eq!(
        store.advance_checkpoint("identity_roots", 0, &[2; 32]),
        Err(SecurityStoreError::InvalidVersion)
    );
    assert_eq!(
        store.advance_checkpoint("identity_roots", 2, &[2; 32]),
        Ok(())
    );
    assert_eq!(
        store.verify_checkpoint("identity_roots", 1, &[1; 32]),
        Err(SecurityStoreError::AuthorityCheckpointRollback)
    );
    let independent = harness.another_connection();
    assert_eq!(
        independent.verify_checkpoint("identity_roots", 2, &[2; 32]),
        Ok(())
    );
    assert_eq!(
        independent.advance_checkpoint("unregistered_registry", 3, &[3; 32]),
        Err(SecurityStoreError::InvalidVersion)
    );
}

#[test]
fn postgres_tenant_membership_versions_are_digest_bound_and_idempotent() {
    let harness = Harness::new();
    let store = harness.store();
    let active = RevocationTarget::TenantMembership {
        subject: "principal:tenant-test".into(),
        tenant_id: "tenant:alpha".into(),
        active: true,
        version: 1,
        reason: "fixture".into(),
    };
    assert_eq!(
        store.apply_signed_revocation(
            "membership:v1:first",
            "owner:test",
            "owner-key",
            &[71; 32],
            100,
            active.clone()
        ),
        Ok(true)
    );
    assert_eq!(
        store.apply_signed_revocation(
            "membership:v1:retry",
            "owner:test",
            "owner-key",
            &[72; 32],
            101,
            active
        ),
        Ok(true),
        "same version and same record digest must be idempotent"
    );
    assert!(
        store
            .tenant_membership("principal:tenant-test", "tenant:alpha")
            .unwrap()
            .unwrap()
            .0
    );
    assert_eq!(
        store.apply_signed_revocation(
            "membership:v1:conflict",
            "owner:test",
            "owner-key",
            &[73; 32],
            102,
            RevocationTarget::TenantMembership {
                subject: "principal:tenant-test".into(),
                tenant_id: "tenant:alpha".into(),
                active: false,
                version: 1,
                reason: "conflicting fixture".into(),
            }
        ),
        Err(SecurityStoreError::ConflictingVersion)
    );
    assert_eq!(
        store.apply_signed_revocation(
            "membership:v0:rollback",
            "owner:test",
            "owner-key",
            &[74; 32],
            103,
            RevocationTarget::TenantMembership {
                subject: "principal:tenant-test".into(),
                tenant_id: "tenant:alpha".into(),
                active: false,
                version: 0,
                reason: "rollback fixture".into(),
            }
        ),
        Err(SecurityStoreError::InvalidVersion)
    );
    let (_, version, _, digest) = store
        .tenant_membership("principal:tenant-test", "tenant:alpha")
        .unwrap()
        .unwrap();
    assert_eq!(version, 1);
    assert_ne!(digest, [0u8; 32]);
}
