//! Read-only PostgreSQL adapter for the existing G0 G11 audit chain.
//!
//! The G0 schema contains one global audit chain and no stream_id column.
//! Therefore stream_id supplied here is the logical identity of this database
//! chain, not a tenant selector. The caller must provide a TLS-verified
//! PostgreSQL client using a least-privilege SELECT-only role. Every operation
//! uses a READ ONLY, REPEATABLE READ transaction. This crate issues no DDL/DML.

use std::{io, path::Path, sync::Mutex};

use iroka_g11::{
    AuditChainReader, AuditHead, ChainReadError, VerifiedAuditHead, VerifiedAuditSnapshot,
    G0_G11_CHAIN_FORMAT_V1,
};
use openssl::ssl::{SslConnector, SslMethod, SslVerifyMode};
use postgres::config::SslMode;
use postgres::{Client, Config, IsolationLevel};
use postgres_openssl::MakeTlsConnector;
use sha2::{Digest, Sha256};

const ZERO: [u8; 32] = [0; 32];
const SELECT_CHAIN: &str = "SELECT sequence,event_id,correlation_id,subject,capability,resource,policy_version,decision,occurred_at,previous_hash,event_hash FROM iroka_g11_audit_events ORDER BY sequence ASC";

/// Read-only view of one G0 G11 PostgreSQL audit stream.
pub struct PostgresAuditChainReader {
    client: Mutex<Client>,
    stream_id: String,
}

impl PostgresAuditChainReader {
    /// Establishes PostgreSQL using mandatory TLS, an explicit trusted CA
    /// bundle, peer-certificate verification, and hostname verification.
    /// No public constructor accepts an arbitrary pre-connected Client.
    pub fn connect_verified(
        mut config: Config,
        ca_file: impl AsRef<Path>,
        stream_id: impl Into<String>,
    ) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        let stream_id = stream_id.into();
        if !valid_stream_id(&stream_id) {
            return Err(Box::new(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid G11 stream identity",
            )));
        }
        let mut builder = SslConnector::builder(SslMethod::tls())?;
        builder.set_ca_file(ca_file)?;
        builder.set_verify(SslVerifyMode::PEER);
        config.ssl_mode(SslMode::Require);
        let client = config.connect(MakeTlsConnector::new(builder.build()))?;
        Ok(Self {
            client: Mutex::new(client),
            stream_id,
        })
    }

    #[cfg(test)]
    fn from_test_client(
        client: Client,
        stream_id: impl Into<String>,
    ) -> Result<Self, ChainReadError> {
        let stream_id = stream_id.into();
        if !valid_stream_id(&stream_id) {
            return Err(ChainReadError::IntegrityFailure);
        }
        Ok(Self {
            client: Mutex::new(client),
            stream_id,
        })
    }

    fn lock_client(&self) -> Result<std::sync::MutexGuard<'_, Client>, ChainReadError> {
        self.client.lock().map_err(|_| ChainReadError::Unavailable)
    }

    fn read_snapshot(
        &self,
        prefix: Option<(u64, &[u8; 32])>,
    ) -> Result<VerifiedAuditSnapshot, ChainReadError> {
        let mut client = self.lock_client()?;
        let mut tx = client
            .build_transaction()
            .isolation_level(IsolationLevel::RepeatableRead)
            .read_only(true)
            .start()
            .map_err(|_| ChainReadError::Unavailable)?;
        tx.batch_execute(&format!(
            "DECLARE iroka_g11_reader_cursor NO SCROLL CURSOR FOR {SELECT_CHAIN}"
        ))
        .map_err(|_| ChainReadError::Unavailable)?;

        let mut previous = ZERO;
        let mut first = None;
        let mut last = 0_u64;
        let mut count = 0_u64;
        loop {
            let rows = tx
                .query("FETCH FORWARD 256 FROM iroka_g11_reader_cursor", &[])
                .map_err(|_| ChainReadError::Unavailable)?;
            if rows.is_empty() {
                break;
            }
            for row in rows {
                let seq_i64: i64 = row
                    .try_get(0)
                    .map_err(|_| ChainReadError::IntegrityFailure)?;
                let seq = u64::try_from(seq_i64).map_err(|_| ChainReadError::IntegrityFailure)?;
                if seq == 0 || seq <= last {
                    return Err(ChainReadError::IntegrityFailure);
                }
                let event_id: String = row
                    .try_get(1)
                    .map_err(|_| ChainReadError::IntegrityFailure)?;
                let correlation_id: String = row
                    .try_get(2)
                    .map_err(|_| ChainReadError::IntegrityFailure)?;
                let subject: String = row
                    .try_get(3)
                    .map_err(|_| ChainReadError::IntegrityFailure)?;
                let capability: String = row
                    .try_get(4)
                    .map_err(|_| ChainReadError::IntegrityFailure)?;
                let resource: String = row
                    .try_get(5)
                    .map_err(|_| ChainReadError::IntegrityFailure)?;
                let policy_version: String = row
                    .try_get(6)
                    .map_err(|_| ChainReadError::IntegrityFailure)?;
                let decision: String = row
                    .try_get(7)
                    .map_err(|_| ChainReadError::IntegrityFailure)?;
                let occurred_at: i64 = row
                    .try_get(8)
                    .map_err(|_| ChainReadError::IntegrityFailure)?;
                let previous_hash: Vec<u8> = row
                    .try_get(9)
                    .map_err(|_| ChainReadError::IntegrityFailure)?;
                let event_hash: Vec<u8> = row
                    .try_get(10)
                    .map_err(|_| ChainReadError::IntegrityFailure)?;

                if occurred_at < 0
                    || !valid_field(&event_id)
                    || !valid_field(&correlation_id)
                    || !valid_field(&subject)
                    || !valid_field(&capability)
                    || !valid_field(&resource)
                    || !valid_field(&policy_version)
                    || !matches!(
                        decision.as_str(),
                        "ALLOW" | "DENY" | "REQUIRE_APPROVAL" | "ESCALATE"
                    )
                    || previous_hash.len() != 32
                    || event_hash.len() != 32
                    || previous_hash.as_slice() != previous.as_slice()
                {
                    return Err(ChainReadError::IntegrityFailure);
                }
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
                if event_hash.as_slice() != expected.as_slice() {
                    return Err(ChainReadError::IntegrityFailure);
                }
                first.get_or_insert(seq);
                last = seq;
                count = count
                    .checked_add(1)
                    .ok_or(ChainReadError::IntegrityFailure)?;
                previous = expected;
            }
        }
        tx.batch_execute("CLOSE iroka_g11_reader_cursor")
            .map_err(|_| ChainReadError::Unavailable)?;

        // Same REPEATABLE READ transaction and snapshot as the full chain scan.
        let prefix_matches = if let Some((sequence, expected_hash)) = prefix {
            let sequence = i64::try_from(sequence).map_err(|_| ChainReadError::IntegrityFailure)?;
            match tx
                .query_opt(
                    "SELECT event_hash FROM iroka_g11_audit_events WHERE sequence = $1",
                    &[&sequence],
                )
                .map_err(|_| ChainReadError::Unavailable)?
            {
                None => false,
                Some(row) => {
                    let hash: Vec<u8> = row
                        .try_get(0)
                        .map_err(|_| ChainReadError::IntegrityFailure)?;
                    hash.len() == 32 && hash.as_slice() == expected_hash.as_slice()
                }
            }
        } else {
            false
        };
        tx.commit().map_err(|_| ChainReadError::Unavailable)?;

        Ok(VerifiedAuditSnapshot {
            head: first.map(|first_sequence| VerifiedAuditHead {
                stream_id: self.stream_id.clone(),
                head: AuditHead {
                    first_sequence,
                    last_sequence: last,
                    event_count: count,
                    head_event_hash: previous,
                    chain_format: G0_G11_CHAIN_FORMAT_V1.to_owned(),
                },
            }),
            prefix_matches,
        })
    }
}

fn valid_stream_id(value: &str) -> bool {
    !value.trim().is_empty() && value.len() <= 256 && !value.chars().any(char::is_control)
}

impl AuditChainReader for PostgresAuditChainReader {
    fn verify_chain_from_genesis(&self) -> Result<Option<VerifiedAuditHead>, ChainReadError> {
        Ok(self.read_snapshot(None)?.head)
    }

    fn verify_prefix_head(
        &self,
        sequence: u64,
        expected_hash: &[u8; 32],
    ) -> Result<bool, ChainReadError> {
        Ok(self
            .read_snapshot(Some((sequence, expected_hash)))?
            .prefix_matches)
    }

    fn verify_chain_and_prefix(
        &self,
        sequence: u64,
        expected_hash: &[u8; 32],
    ) -> Result<VerifiedAuditSnapshot, ChainReadError> {
        self.read_snapshot(Some((sequence, expected_hash)))
    }
}

fn valid_field(value: &str) -> bool {
    !value.trim().is_empty() && value.len() <= 2_048 && !value.chars().any(char::is_control)
}

#[allow(clippy::too_many_arguments)]
fn g11_hash(
    previous: &[u8; 32],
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
        previous.as_slice(),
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

#[cfg(test)]
mod tests {
    use super::*;
    use postgres::{Config, NoTls};
    use std::{
        env,
        str::FromStr,
        sync::atomic::{AtomicU64, Ordering},
    };
    static NEXT: AtomicU64 = AtomicU64::new(1);

    fn fixture() -> Option<(Client, Client, String)> {
        let url = env::var("IROKA_TEST_POSTGRES_URL").ok()?;
        let mut admin = Config::from_str(&url).ok()?.connect(NoTls).ok()?;
        let schema = format!(
            "iroka_g11_reader_{}_{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        );
        admin
            .batch_execute(&format!("CREATE SCHEMA {schema}"))
            .ok()?;
        admin
            .batch_execute(&format!("SET search_path TO {schema}"))
            .ok()?;
        admin.batch_execute("CREATE TABLE iroka_g11_audit_events (
            sequence BIGSERIAL PRIMARY KEY, event_id TEXT NOT NULL UNIQUE,
            correlation_id TEXT NOT NULL, subject TEXT NOT NULL, capability TEXT NOT NULL,
            resource TEXT NOT NULL, policy_version TEXT NOT NULL,
            decision TEXT NOT NULL CHECK (decision IN ('ALLOW','DENY','REQUIRE_APPROVAL','ESCALATE')),
            occurred_at BIGINT NOT NULL CHECK (occurred_at >= 0),
            previous_hash BYTEA NOT NULL CHECK (octet_length(previous_hash)=32),
            event_hash BYTEA NOT NULL UNIQUE CHECK (octet_length(event_hash)=32)
        )").ok()?;
        let mut cfg = Config::from_str(&url).ok()?;
        cfg.options(&format!("-c search_path={schema}"));
        let reader = cfg.connect(NoTls).ok()?;
        Some((admin, reader, schema))
    }

    fn event_hash(previous: &[u8; 32], seq: i64) -> [u8; 32] {
        g11_hash(
            previous,
            &format!("event-{seq}"),
            "corr",
            "subject",
            "g0.stop.test",
            "generation:1",
            "g0-schema-v1",
            "ALLOW",
            1_700_000_000 + seq,
        )
    }

    fn insert(client: &mut Client, seq: i64, previous: &[u8; 32]) -> [u8; 32] {
        let hash = event_hash(previous, seq);
        let event_id = format!("event-{seq}");
        let occurred = 1_700_000_000 + seq;
        client.execute("INSERT INTO iroka_g11_audit_events
            (sequence,event_id,correlation_id,subject,capability,resource,policy_version,decision,occurred_at,previous_hash,event_hash)
            VALUES ($1,$2,'corr','subject','g0.stop.test','generation:1','g0-schema-v1','ALLOW',$3,$4,$5)",
            &[&seq, &event_id, &occurred, &&previous[..], &&hash[..]]).unwrap();
        hash
    }

    #[test]
    fn verified_tls_requires_trusted_ca_and_matching_hostname() {
        let (Ok(url), Ok(ca), Ok(untrusted_ca)) = (
            env::var("IROKA_TEST_POSTGRES_URL"),
            env::var("IROKA_TEST_POSTGRES_CA_FILE"),
            env::var("IROKA_TEST_POSTGRES_UNTRUSTED_CA_FILE"),
        ) else {
            eprintln!("TLS PostgreSQL test environment not configured; test skipped");
            return;
        };
        let trusted = Config::from_str(&url).unwrap();
        let reader =
            PostgresAuditChainReader::connect_verified(trusted, &ca, "stream:tls-verified")
                .expect("trusted CA and matching hostname must connect");
        drop(reader);

        let wrong_host_url = url.replace("127.0.0.1", "localhost");
        let mut wrong_host = Config::from_str(&wrong_host_url).unwrap();
        // Keep the TCP destination fixed while changing only the TLS hostname.
        // This prevents DNS/socket failures from masquerading as hostname checks.
        wrong_host.hostaddr("127.0.0.1".parse().expect("valid loopback IP"));
        let hostname_error = PostgresAuditChainReader::connect_verified(
            wrong_host,
            &ca,
            "stream:tls-wrong-host",
        )
        .err()
        .expect("a trusted CA must not make a wrong hostname acceptable");
        let hostname_error_text = format!("{hostname_error:#}").to_lowercase();
        assert!(
            hostname_error_text.contains("hostname mismatch")
                || hostname_error_text.contains("certificate verify failed"),
            "expected a certificate hostname-verification failure, got: {hostname_error_text}"
        );

        let wrong_ca = Config::from_str(&url).unwrap();
        assert!(
            PostgresAuditChainReader::connect_verified(
                wrong_ca,
                untrusted_ca,
                "stream:tls-untrusted-ca",
            )
            .is_err(),
            "an untrusted CA must fail closed"
        );
    }

    #[test]
    fn postgres_reader_recomputes_chain_accepts_sequence_gaps_and_detects_tampering() {
        let Some((mut admin, reader_client, schema)) = fixture() else {
            eprintln!("IROKA_TEST_POSTGRES_URL not set; PostgreSQL reader test skipped");
            return;
        };
        assert_eq!(
            event_hash(&ZERO, 1),
            [
                0xeb, 0x93, 0xbf, 0xe9, 0xdb, 0x2f, 0x04, 0xd3, 0x5a, 0xa5, 0x8f, 0x2d, 0xaf, 0xad,
                0x96, 0x20, 0x49, 0xa9, 0xe4, 0xe7, 0xdd, 0x4f, 0xe9, 0xd3, 0xb7, 0x4b, 0x5a, 0x8b,
                0xeb, 0x5a, 0xa7, 0xa3,
            ],
            "G0's canonical hash domain and field encoding must match exactly"
        );
        let one = insert(&mut admin, 1, &ZERO);
        let three = insert(&mut admin, 3, &one);
        let reader =
            PostgresAuditChainReader::from_test_client(reader_client, "stream:iroka-test").unwrap();
        let verified = reader.verify_chain_from_genesis().unwrap().unwrap();
        assert_eq!(
            (
                verified.head.first_sequence,
                verified.head.last_sequence,
                verified.head.event_count
            ),
            (1, 3, 2)
        );
        assert_eq!(verified.head.head_event_hash, three);
        assert!(reader.verify_prefix_head(3, &three).unwrap());
        assert!(!reader.verify_prefix_head(2, &three).unwrap());
        let rows: i64 = admin
            .query_one("SELECT COUNT(*) FROM iroka_g11_audit_events", &[])
            .unwrap()
            .get(0);
        assert_eq!(rows, 2, "reader must not mutate audit rows");

        let bad = [9_u8; 32];
        admin
            .execute(
                "UPDATE iroka_g11_audit_events SET event_hash=$1 WHERE sequence=3",
                &[&&bad[..]],
            )
            .unwrap();
        assert_eq!(
            reader.verify_chain_from_genesis(),
            Err(ChainReadError::IntegrityFailure)
        );
        drop(reader);
        admin
            .batch_execute(&format!("DROP SCHEMA {schema} CASCADE"))
            .unwrap();
    }

    #[test]
    fn postgres_reader_transaction_is_read_only_even_for_privileged_test_role() {
        let Some((mut admin, reader_client, schema)) = fixture() else {
            eprintln!("IROKA_TEST_POSTGRES_URL not set; PostgreSQL reader test skipped");
            return;
        };
        let reader =
            PostgresAuditChainReader::from_test_client(reader_client, "stream:iroka-test").unwrap();
        let mut client = reader.lock_client().unwrap();
        let mut tx = client
            .build_transaction()
            .isolation_level(IsolationLevel::RepeatableRead)
            .read_only(true)
            .start()
            .unwrap();
        assert!(
            tx.execute("UPDATE iroka_g11_audit_events SET decision='DENY'", &[])
                .is_err(),
            "PostgreSQL must reject DML in the reader's READ ONLY transaction"
        );
        tx.rollback().unwrap();
        drop(client);
        drop(reader);
        admin
            .batch_execute(&format!("DROP SCHEMA {schema} CASCADE"))
            .unwrap();
    }

    #[test]
    fn postgres_reader_rejects_a_broken_previous_hash_link() {
        let Some((mut admin, reader_client, schema)) = fixture() else {
            eprintln!("IROKA_TEST_POSTGRES_URL not set; PostgreSQL reader test skipped");
            return;
        };
        insert(&mut admin, 1, &ZERO);
        insert(&mut admin, 3, &[8_u8; 32]);
        let reader =
            PostgresAuditChainReader::from_test_client(reader_client, "stream:iroka-test").unwrap();
        assert_eq!(
            reader.verify_chain_from_genesis(),
            Err(ChainReadError::IntegrityFailure)
        );
        drop(reader);
        admin
            .batch_execute(&format!("DROP SCHEMA {schema} CASCADE"))
            .unwrap();
    }
}
