#![cfg(feature = "postgres-integration")]

use std::sync::{Arc, Barrier};
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

use iroka_kernel::{
    ApprovalConsumptionError, ApprovalReceipt, PostgresSecurityStore, RevocationChecker,
    RevocationTarget, SecurityStore, SecurityStoreError,
};
use postgres::{Client, NoTls};

struct Harness {
    store: Option<PostgresSecurityStore>,
    database_url: String,
    schema: String,
}

impl Harness {
    fn new() -> Self {
        let database_url = std::env::var("IROKA_TEST_DATABASE_URL")
            .expect("IROKA_TEST_DATABASE_URL must point to the disposable CI PostgreSQL database");
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock must be after UNIX epoch")
            .as_nanos();
        let schema = format!("test_{}_{}", std::process::id(), nonce);
        let store = PostgresSecurityStore::connect_with_schema(&database_url, &schema)
            .expect("create isolated PostgreSQL test schema");
        Self {
            store: Some(store),
            database_url,
            schema,
        }
    }

    fn store(&self) -> &PostgresSecurityStore {
        self.store.as_ref().expect("harness store is available")
    }

    fn another_connection(&self) -> PostgresSecurityStore {
        PostgresSecurityStore::connect_with_schema(&self.database_url, &self.schema)
            .expect("open independent PostgreSQL connection")
    }
}

impl Drop for Harness {
    fn drop(&mut self) {
        drop(self.store.take());
        if let Ok(mut client) = Client::connect(&self.database_url, NoTls) {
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
        let mut client =
            Client::connect(&harness.database_url, NoTls).expect("connect test client");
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
