use std::{
    path::PathBuf,
    str::FromStr,
    sync::{Arc, Barrier},
    thread,
};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use ed25519_dalek::{Signer, SigningKey};
use iroka_g0_postgres::{
    OrphanReconciliationAuthorizer, PostgresG0Boundary, POSTGRES_G0_MIGRATIONS,
};
use iroka_kernel::{
    Ed25519CredentialVerifier, RevocationChecker, RevocationError, SignedTrustBundle,
    SqliteSecurityStore, TrustBundlePayload, TrustRoot, TrustedKey,
};
use openssl::ssl::{SslConnector, SslMethod, SslVerifyMode};
use postgres::{Client, Config};
use postgres_openssl::MakeTlsConnector;

const NOW: u64 = 1_200;

#[derive(Clone, Copy)]
struct NoRevocationForFixture;
impl RevocationChecker for NoRevocationForFixture {
    fn credential_revoked(&self, _: &str, _: &str) -> Result<bool, RevocationError> {
        Ok(false)
    }
    fn key_revoked(&self, _: &str, _: &str) -> Result<bool, RevocationError> {
        Ok(false)
    }
}

struct AllowOrphanReconciliation;
impl OrphanReconciliationAuthorizer for AllowOrphanReconciliation {
    fn authorize(
        &self,
        _actor: &iroka_kernel::VerifiedPrincipal,
        _permit_id: &str,
        _now: u64,
    ) -> bool {
        true
    }
}

struct ScopedOrphanReconciliation {
    actor_subject: String,
    permit_id: String,
}
impl OrphanReconciliationAuthorizer for ScopedOrphanReconciliation {
    fn authorize(
        &self,
        actor: &iroka_kernel::VerifiedPrincipal,
        permit_id: &str,
        _now: u64,
    ) -> bool {
        actor.subject() == self.actor_subject && permit_id == self.permit_id
    }
}

fn tls_connector() -> MakeTlsConnector {
    let mut builder = SslConnector::builder(SslMethod::tls()).expect("TLS builder");
    builder.set_verify(SslVerifyMode::PEER);
    let ca = PathBuf::from(std::env::var("IROKA_TEST_CA_CERT").expect("disposable CI CA path"));
    builder.set_ca_file(ca).expect("load disposable CI CA");
    let mut connector = MakeTlsConnector::new(builder.build());
    connector.set_callback(|config, _domain| {
        config.set_verify_hostname(true);
        Ok(())
    });
    connector
}

fn admin_client_for_audit() -> Client {
    admin()
}

fn admin() -> Client {
    let url = std::env::var("IROKA_TEST_ADMIN_DATABASE_URL").expect("disposable admin URL");
    Config::from_str(&url)
        .expect("valid disposable admin URL")
        .connect(tls_connector())
        .expect("admin TLS connection")
}

fn runtime_url() -> String {
    std::env::var("IROKA_TEST_DATABASE_URL").expect("disposable dispatch URL")
}

fn control_url() -> String {
    std::env::var("IROKA_TEST_CONTROL_DATABASE_URL").expect("disposable control URL")
}

fn principal() -> iroka_kernel::VerifiedPrincipal {
    principal_with_subject("principal:g0-ci")
}

fn principal_with_subject(subject: &str) -> iroka_kernel::VerifiedPrincipal {
    let root_signer = SigningKey::from_bytes(&[71; 32]);
    let issuer_signer = SigningKey::from_bytes(&[72; 32]);
    let root = TrustRoot {
        key_id: "g0-test-root".into(),
        public_key: root_signer.verifying_key().to_bytes(),
        not_before: 900,
        not_after: 5_000,
        provenance_ref: "disposable-ci-fixture".into(),
    };
    let payload = TrustBundlePayload {
        version: 1,
        issued_at: 1_000,
        expires_at: 3_000,
        trusted_issuers: vec!["issuer:g0-test".into()],
        keys: vec![TrustedKey {
            issuer: "issuer:g0-test".into(),
            key_id: "g0-test-issuer-key".into(),
            public_key: issuer_signer.verifying_key().to_bytes(),
            not_before: 1_000,
            not_after: 3_000,
        }],
    };
    let bytes = SignedTrustBundle::signing_bytes_for("g0-test-root", &payload)
        .expect("canonical fixture signing bytes");
    let bundle = SignedTrustBundle::from_signature(
        "g0-test-root",
        payload,
        root_signer.sign(&bytes).to_bytes().to_vec(),
    );
    let store = SqliteSecurityStore::open_in_memory().expect("ephemeral trust store");
    let verifier = Ed25519CredentialVerifier::from_signed_bundle(
        &bundle,
        &root,
        &store,
        NoRevocationForFixture,
        NOW,
    )
    .expect("root-signed test trust bundle");
    let header = URL_SAFE_NO_PAD
        .encode(br#"{"alg":"EdDSA","typ":"IROKA-CREDENTIAL","kid":"g0-test-issuer-key"}"#);
    let claims = URL_SAFE_NO_PAD.encode(
        format!(r#"{{"iss":"issuer:g0-test","sub":"{subject}","aud":"iroka-g0-contract","exp":2000,"nbf":1100,"iat":1100,"jti":"credential:{subject}"}}"#).as_bytes(),
    );
    let signing_input = format!("{header}.{claims}");
    let signature = issuer_signer.sign(signing_input.as_bytes());
    let token = format!(
        "{signing_input}.{}",
        URL_SAFE_NO_PAD.encode(signature.to_bytes())
    );
    verifier
        .authenticate(&token, "iroka-g0-contract", NOW)
        .expect("verified fixture principal")
}

fn prepare_disposable_database() {
    let mut admin = admin();
    admin
        .batch_execute(POSTGRES_G0_MIGRATIONS)
        .expect("apply G0 migrations only to disposable CI database");
    admin
        .batch_execute(POSTGRES_G0_MIGRATIONS)
        .expect("G0 migrations must be safely re-applicable");

    admin.batch_execute(
        "GRANT USAGE ON SCHEMA public TO iroka_runtime;
         GRANT SELECT ON iroka_g0_emergency_stop TO iroka_runtime;
         GRANT SELECT, INSERT, DELETE ON iroka_g0_dispatch_permits TO iroka_runtime;
         GRANT SELECT, INSERT ON iroka_g0_lifecycle_audit TO iroka_runtime;
         GRANT USAGE, SELECT ON SEQUENCE iroka_g0_lifecycle_audit_event_id_seq TO iroka_runtime;
         GRANT EXECUTE ON FUNCTION iroka_g0_backend_identity_alive(INTEGER, TEXT) TO iroka_runtime;
         GRANT USAGE ON SCHEMA public TO iroka_control;
         GRANT SELECT ON iroka_g0_emergency_stop TO iroka_control;
         GRANT UPDATE (active, fencing_generation, updated_at) ON iroka_g0_emergency_stop TO iroka_control;
         GRANT SELECT, DELETE ON iroka_g0_dispatch_permits TO iroka_control;
         GRANT SELECT, INSERT ON iroka_g0_lifecycle_audit TO iroka_control;
         GRANT USAGE, SELECT ON SEQUENCE iroka_g0_lifecycle_audit_event_id_seq TO iroka_control;
         GRANT EXECUTE ON FUNCTION iroka_g0_backend_identity_alive(INTEGER, TEXT) TO iroka_control;",
    ).expect("provision least-privilege grants in disposable CI database");

    // Ensure the runtime role cannot mutate or truncate the append-only audit.
    admin
        .batch_execute(
            "REVOKE UPDATE, DELETE, TRUNCATE ON iroka_g0_lifecycle_audit FROM iroka_runtime;",
        )
        .expect("remove audit mutation grants");
}

#[test]
fn disposable_postgres_g0_contracts() {
    prepare_disposable_database();
    let actor = principal();
    let url = runtime_url();
    let control = control_url();
    let ca = PathBuf::from(std::env::var("IROKA_TEST_CA_CERT").expect("disposable CI CA path"));
    let boundary = PostgresG0Boundary::connect_with_ca(&url, &control, &ca)
        .expect("runtime G0 TLS connections");
    // Negative privilege checks: dispatch identity cannot mutate the stop or truncate audit.
    let mut dispatch_probe = Config::from_str(&url)
        .expect("dispatch URL")
        .connect(tls_connector())
        .expect("dispatch TLS");
    assert!(
        dispatch_probe
            .execute(
                "UPDATE iroka_g0_emergency_stop SET active = FALSE WHERE singleton_key = TRUE",
                &[],
            )
            .is_err(),
        "dispatch identity must not change emergency-stop state"
    );
    assert!(
        dispatch_probe
            .batch_execute("TRUNCATE iroka_g0_lifecycle_audit")
            .is_err(),
        "dispatch identity must not truncate lifecycle audit"
    );
    drop(dispatch_probe);

    let initial = boundary.status().expect("read initialized stop state");
    assert!(initial.active, "new G0 installation must start stopped");
    assert_eq!(initial.fencing_generation, 0);
    assert_eq!(initial.outstanding_permits, 0);
    assert_eq!(
        boundary.admit_dispatch(&actor, "permit:initial-stop"),
        Err(iroka_g0_postgres::G0Error::Stopped)
    );

    let mut admin_client = admin();
    admin_client
        .execute(
            "UPDATE iroka_g0_emergency_stop SET active = FALSE WHERE singleton_key = TRUE",
            &[],
        )
        .expect("open the disposable test gate");
    drop(admin_client);

    let admitted = boundary
        .admit_dispatch(&actor, "permit:durable-1")
        .expect("admit with inactive stop");
    assert_eq!(admitted.fencing_generation(), 0);
    assert_eq!(boundary.status().unwrap().outstanding_permits, 1);

    // A distinct control connection cannot classify a still-live dispatch
    // backend as an orphan, even when the actor/permit scope is authorized.
    let live_reconciler = PostgresG0Boundary::connect_with_authorizer_and_ca(
        &url,
        &control,
        Arc::new(ScopedOrphanReconciliation {
            actor_subject: actor.subject().to_owned(),
            permit_id: "permit:durable-1".into(),
        }),
        &ca,
    )
    .expect("live-backend reconciliation coordinator");
    assert_eq!(
        live_reconciler.reconcile_orphan(&actor, "permit:durable-1", NOW),
        Err(iroka_g0_postgres::G0Error::LiveBackend),
        "a live dispatch backend must never be reconciled"
    );
    assert_eq!(
        live_reconciler.status().unwrap().outstanding_permits,
        1,
        "live-backend refusal must preserve the durable permit"
    );
    boundary
        .complete_dispatch(admitted.clone())
        .expect("explicitly complete live-backend test permit");

    // A second independently connected coordinator races admission against stop.
    let contender = PostgresG0Boundary::connect_with_ca(&url, &control, &ca)
        .expect("second runtime coordinator");
    let barrier = Arc::new(Barrier::new(3));
    let admission_barrier = Arc::clone(&barrier);
    let admission_actor = actor.clone();
    let admission = thread::spawn(move || {
        admission_barrier.wait();
        contender.admit_dispatch(&admission_actor, "permit:race")
    });
    let stop_barrier = Arc::clone(&barrier);
    let stop_actor = actor.clone();
    let stop_url = url.clone();
    let stopper = thread::spawn(move || {
        let stop = PostgresG0Boundary::connect_with_ca(
            &stop_url,
            &std::env::var("IROKA_TEST_CONTROL_DATABASE_URL").expect("disposable control URL"),
            &PathBuf::from(std::env::var("IROKA_TEST_CA_CERT").expect("disposable CI CA path")),
        )
        .expect("stop coordinator");
        stop_barrier.wait();
        stop.activate(&stop_actor)
    });
    barrier.wait();
    let admission_result = admission.join().expect("admission thread joins");
    let generation = stopper
        .join()
        .expect("stop thread joins")
        .expect("stop activates");
    assert_eq!(generation, 1);
    let race_admitted = admission_result.is_ok();
    assert!(matches!(
        &admission_result,
        Ok(_) | Err(iroka_g0_postgres::G0Error::Stopped)
    ));
    let stopped = boundary.status().expect("observe durable stop");
    assert!(stopped.active);
    assert_eq!(stopped.fencing_generation, 1);
    assert_eq!(
        stopped.outstanding_permits,
        1 + if race_admitted { 1 } else { 0 }
    );

    // Completion is explicit and remains available after stop activation.
    boundary
        .complete_dispatch(admitted)
        .expect("complete the original durable permit");
    assert_eq!(
        boundary.status().unwrap().outstanding_permits,
        if race_admitted { 1 } else { 0 }
    );

    // Default reconciliation authorization denies and leaves the permit intact.
    if admission_result.is_ok() {
        assert_eq!(
            boundary.reconcile_orphan(&actor, "permit:race", NOW),
            Err(iroka_g0_postgres::G0Error::Unauthorized)
        );
        let mut denied = admin_client_for_audit();
        let row = denied
            .query_one(
                "SELECT actor_subject, permit_id, fencing_generation
                 FROM iroka_g0_lifecycle_audit
                 WHERE event_type = 'orphan_reconciliation_denied'
                   AND actor_subject = $1 AND permit_id = $2
                 ORDER BY event_id DESC LIMIT 1",
                &[&actor.subject(), &"permit:race"],
            )
            .expect("default-deny audit row");
        let denied_actor: String = row.get(0);
        let denied_permit: String = row.get(1);
        let denied_generation: i64 = row.get(2);
        assert_eq!(denied_actor, actor.subject());
        assert_eq!(denied_permit, "permit:race");
        assert_eq!(denied_generation, 1);

        // Authentication as a different principal must not authorize this
        // actor/permit scope; the denial itself must be durably audited.
        let other_actor = principal_with_subject("principal:g0-other");
        let actor_scoped = PostgresG0Boundary::connect_with_authorizer_and_ca(
            &url,
            &control,
            Arc::new(ScopedOrphanReconciliation {
                actor_subject: actor.subject().to_owned(),
                permit_id: "permit:race".into(),
            }),
            &ca,
        )
        .expect("actor-scoped reconciler");
        assert_eq!(
            actor_scoped.reconcile_orphan(&other_actor, "permit:race", NOW),
            Err(iroka_g0_postgres::G0Error::Unauthorized)
        );

        // Correct actor but wrong permit scope must also be denied and audited.
        let permit_scoped = PostgresG0Boundary::connect_with_authorizer_and_ca(
            &url,
            &control,
            Arc::new(ScopedOrphanReconciliation {
                actor_subject: actor.subject().to_owned(),
                permit_id: "permit:another".into(),
            }),
            &ca,
        )
        .expect("permit-scoped reconciler");
        assert_eq!(
            permit_scoped.reconcile_orphan(&actor, "permit:race", NOW),
            Err(iroka_g0_postgres::G0Error::Unauthorized)
        );
        let mut denied = admin_client_for_audit();
        let count: i64 = denied
            .query_one(
                "SELECT count(*) FROM iroka_g0_lifecycle_audit
                 WHERE event_type = 'orphan_reconciliation_denied'
                   AND permit_id = 'permit:race'
                   AND actor_subject IN ($1, $2)",
                &[&other_actor.subject(), &actor.subject()],
            )
            .expect("scoped denial audit count")
            .get(0);
        assert_eq!(
            count, 3,
            "default denial plus wrong actor and wrong permit scope must each be audited"
        );
        assert_eq!(
            boundary.status().unwrap().outstanding_permits,
            1,
            "denied reconciliations must preserve the permit"
        );
    }

    // Audit mutation and TRUNCATE are rejected by the trigger and grants.
    assert!(
        admin()
            .batch_execute("UPDATE iroka_g0_lifecycle_audit SET event_type = event_type")
            .is_err(),
        "audit trigger must reject UPDATE"
    );
    assert!(
        admin()
            .batch_execute("TRUNCATE iroka_g0_lifecycle_audit")
            .is_err(),
        "statement trigger must reject TRUNCATE"
    );

    // The racing coordinator is dropped when its worker exits. Its permit remains
    // durable, then an explicit authorizer can reconcile the now-dead backend.
    drop(admission_result);
    if race_admitted {
        let reconciler_a = PostgresG0Boundary::connect_with_authorizer_and_ca(
            &url,
            &control,
            Arc::new(AllowOrphanReconciliation),
            &ca,
        )
        .expect("first authorized reconciliation coordinator");
        let reconciler_b = PostgresG0Boundary::connect_with_authorizer_and_ca(
            &url,
            &control,
            Arc::new(AllowOrphanReconciliation),
            &ca,
        )
        .expect("second authorized reconciliation coordinator");
        let reconcile_barrier = Arc::new(Barrier::new(3));
        let barrier_a = Arc::clone(&reconcile_barrier);
        let actor_a = actor.clone();
        let thread_a = thread::spawn(move || {
            barrier_a.wait();
            reconciler_a.reconcile_orphan(&actor_a, "permit:race", NOW)
        });
        let barrier_b = Arc::clone(&reconcile_barrier);
        let actor_b = actor.clone();
        let thread_b = thread::spawn(move || {
            barrier_b.wait();
            reconciler_b.reconcile_orphan(&actor_b, "permit:race", NOW)
        });
        reconcile_barrier.wait();
        let result_a = thread_a.join().expect("first reconciler joins");
        let result_b = thread_b.join().expect("second reconciler joins");
        assert!(
            (result_a.is_ok() && result_b == Err(iroka_g0_postgres::G0Error::PermitNotFound))
                || (result_b.is_ok() && result_a == Err(iroka_g0_postgres::G0Error::PermitNotFound)),
            "concurrent reconciliation must remove the orphan exactly once: {result_a:?}, {result_b:?}"
        );
    }

    let final_status = boundary.status().expect("final G0 status");
    assert_eq!(final_status.outstanding_permits, 0);
}
