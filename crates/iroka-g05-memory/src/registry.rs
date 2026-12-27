//! Durable G05 consent and organizational reviewer registries.
//! Consent is granted by a G01-verified subject, scoped to a Kernel-resolved
//! tenant and authorized by G02. Reviewer designation is G02-authorized and
//! the target identity/key binding is verified by G01. Approval proof
//! cryptography remains in G01; this registry enforces current designation
//! and one-time use. SQLite is single-node only.

use crate::{
    AuthorizationRequest, Classification, DesignatedReviewerAuthority, DurableApprovalReceipt,
    EpisodicConsentAuthority, G02AuthorizationAuthority, G05Error, MemoryRecord, Operation, Purpose,
};
use iroka_kernel::{TenantContext, VerifiedPrincipal, VerifiedReviewerProof};
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use sha2::Digest;
use std::path::Path;
use std::sync::{Arc, Mutex};

#[derive(Clone)]
pub struct SqliteG05AuthorityRegistry {
    connection: Arc<Mutex<Connection>>,
}

impl SqliteG05AuthorityRegistry {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, G05Error> {
        let path = path.as_ref();
        #[cfg(unix)]
        {
            use std::fs::{symlink_metadata, OpenOptions};
            use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
            match symlink_metadata(path) {
                Ok(metadata)
                    if metadata.file_type().is_symlink()
                        || metadata.permissions().mode() & 0o077 != 0 =>
                {
                    return Err(G05Error::AuthorityUnavailable)
                }
                Ok(_) => (),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .mode(0o600)
                        .open(path)
                        .map_err(|_| G05Error::AuthorityUnavailable)?;
                }
                Err(_) => return Err(G05Error::AuthorityUnavailable),
            }
        }
        let c = Connection::open(path).map_err(|_| G05Error::AuthorityUnavailable)?;
        Self::from_connection(c)
    }
    pub fn open_in_memory() -> Result<Self, G05Error> {
        let c = Connection::open_in_memory().map_err(|_| G05Error::AuthorityUnavailable)?;
        Self::from_connection(c)
    }
    fn from_connection(c: Connection) -> Result<Self, G05Error> {
        c.busy_timeout(std::time::Duration::from_secs(5))
            .map_err(|_| G05Error::AuthorityUnavailable)?;
        c.execute_batch("PRAGMA foreign_keys=ON; PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;
          CREATE TABLE IF NOT EXISTS g05_episodic_consents(
            consent_ref TEXT PRIMARY KEY, tenant_ref TEXT NOT NULL, subject_ref TEXT NOT NULL,
            purpose TEXT NOT NULL, grant_issuer TEXT NOT NULL, grant_credential_id TEXT NOT NULL,
            granted_at INTEGER NOT NULL, expires_at INTEGER NOT NULL, revoked_at INTEGER,
            version INTEGER NOT NULL CHECK(version>0), action_ref TEXT NOT NULL);
          CREATE INDEX IF NOT EXISTS g05_consent_scope ON g05_episodic_consents(tenant_ref,subject_ref,purpose);
          CREATE TABLE IF NOT EXISTS g05_reviewer_designations(
            designation_ref TEXT PRIMARY KEY, tenant_ref TEXT NOT NULL, organization_ref TEXT NOT NULL,
            reviewer_ref TEXT NOT NULL, reviewer_key_ref TEXT NOT NULL, designated_by TEXT NOT NULL,
            version INTEGER NOT NULL CHECK(version>0), valid_from INTEGER NOT NULL,
            valid_until INTEGER NOT NULL, created_at INTEGER NOT NULL, revoked_at INTEGER,
            UNIQUE(tenant_ref,organization_ref,reviewer_ref,version));
          CREATE INDEX IF NOT EXISTS g05_reviewer_scope ON g05_reviewer_designations
            (tenant_ref,organization_ref,reviewer_ref,version);
          CREATE TABLE IF NOT EXISTS g05_consumed_reviewer_approvals(
            approval_ref TEXT PRIMARY KEY, receipt_digest BLOB NOT NULL CHECK(length(receipt_digest)=32),
            designation_ref TEXT NOT NULL, designation_version INTEGER NOT NULL, consumed_at INTEGER NOT NULL);
          CREATE TABLE IF NOT EXISTS g05_authority_outbox(
            event_id TEXT PRIMARY KEY, event_type TEXT NOT NULL, aggregate_ref TEXT NOT NULL,
            tenant_ref TEXT NOT NULL, actor_ref TEXT NOT NULL, purpose TEXT NOT NULL,
            record_version INTEGER NOT NULL, outcome TEXT NOT NULL, correlation_ref TEXT NOT NULL,
            occurred_at INTEGER NOT NULL, content_sha256 TEXT NOT NULL,
            delivered_at INTEGER);")
          .map_err(|_| G05Error::AuthorityUnavailable)?;
        let has_operation_id: bool = c.query_row(
            "SELECT EXISTS(SELECT 1 FROM pragma_table_info('g05_consumed_reviewer_approvals') WHERE name='operation_id')",
            [], |row| row.get(0),
        ).map_err(|_| G05Error::AuthorityUnavailable)?;
        if !has_operation_id {
            c.execute(
                "ALTER TABLE g05_consumed_reviewer_approvals ADD COLUMN operation_id TEXT NOT NULL DEFAULT 'legacy'",
                [],
            ).map_err(|_| G05Error::AuthorityUnavailable)?;
        }
        Ok(Self {
            connection: Arc::new(Mutex::new(c)),
        })
    }

    /// Explicit authenticated user action only; do not call from passive signup.
    #[allow(clippy::too_many_arguments)]
    pub fn grant_episodic_consent<G: G02AuthorizationAuthority>(
        &self,
        actor: &VerifiedPrincipal,
        tenant: &TenantContext,
        purpose: Purpose,
        consent_ref: &str,
        action_ref: &str,
        expires_at: u64,
        now: u64,
        max_ttl_secs: u64,
        g02: &G,
    ) -> Result<(), G05Error> {
        if actor.subject() != tenant.subject()
            || consent_ref.trim().is_empty()
            || consent_ref.len() > 512
            || action_ref.trim().is_empty()
            || action_ref.len() > 512
            || expires_at <= now
            || max_ttl_secs == 0
            || expires_at.saturating_sub(now) > max_ttl_secs
        {
            return Err(G05Error::MalformedRecord);
        }
        let req = AuthorizationRequest {
            operation: Operation::GrantEpisodicConsent,
            principal_ref: actor.subject().into(),
            tenant_ref: tenant.tenant_id().into(),
            subject_ref: actor.subject().into(),
            purpose,
            classification: Classification::Internal,
            memory_id: None,
            recipient_refs: Vec::new(),
            correlation_ref: action_ref.into(),
        };
        g02.authorize_g05(&req)?;
        let mut c = self
            .connection
            .lock()
            .map_err(|_| G05Error::AuthorityUnavailable)?;
        let tx = c
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| G05Error::AuthorityUnavailable)?;
        tx.execute("INSERT INTO g05_episodic_consents
          (consent_ref,tenant_ref,subject_ref,purpose,grant_issuer,grant_credential_id,granted_at,expires_at,revoked_at,version,action_ref)
          VALUES(?1,?2,?3,?4,?5,?6,?7,?8,NULL,1,?9)",
          params![consent_ref,tenant.tenant_id(),actor.subject(),purpose_key(purpose),actor.issuer(),
            actor.credential_id(),to_i64(now)?,to_i64(expires_at)?,action_ref])
          .map_err(|_|G05Error::DuplicateRecord)?;
        enqueue_authority_event(
            &tx,
            AuthorityOutboxEvent {
                event_type: "memory.consent.granted",
                aggregate_ref: consent_ref,
                tenant_ref: tenant.tenant_id(),
                actor_ref: actor.subject(),
                purpose,
                version: 1,
                outcome: "granted",
                correlation_ref: action_ref,
                now,
            },
        )?;
        tx.commit().map_err(|_| G05Error::AuthorityUnavailable)
    }

    /// Withdrawal is self-only and permanent for this consent reference.
    #[allow(clippy::too_many_arguments)]
    pub fn withdraw_episodic_consent<G: G02AuthorizationAuthority>(
        &self,
        actor: &VerifiedPrincipal,
        tenant: &TenantContext,
        consent_ref: &str,
        action_ref: &str,
        now: u64,
        g02: &G,
    ) -> Result<(), G05Error> {
        if actor.subject() != tenant.subject()
            || consent_ref.trim().is_empty()
            || consent_ref.len() > 512
            || action_ref.trim().is_empty()
            || action_ref.len() > 512
        {
            return Err(G05Error::MalformedRecord);
        }
        let purpose_text: String = {
            let c = self
                .connection
                .lock()
                .map_err(|_| G05Error::AuthorityUnavailable)?;
            c.query_row(
                "SELECT purpose FROM g05_episodic_consents
              WHERE consent_ref=?1 AND tenant_ref=?2 AND subject_ref=?3 AND revoked_at IS NULL",
                params![consent_ref, tenant.tenant_id(), actor.subject()],
                |r| r.get(0),
            )
            .optional()
            .map_err(|_| G05Error::AuthorityUnavailable)?
            .ok_or(G05Error::EpisodicOptInRequired)?
        };
        let purpose = purpose_from_key(&purpose_text)?;
        let req = AuthorizationRequest {
            operation: Operation::WithdrawEpisodicConsent,
            principal_ref: actor.subject().into(),
            tenant_ref: tenant.tenant_id().into(),
            subject_ref: actor.subject().into(),
            purpose,
            classification: Classification::Internal,
            memory_id: None,
            recipient_refs: Vec::new(),
            correlation_ref: action_ref.into(),
        };
        g02.authorize_g05(&req)?;
        let mut c = self
            .connection
            .lock()
            .map_err(|_| G05Error::AuthorityUnavailable)?;
        let tx = c
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| G05Error::AuthorityUnavailable)?;
        let current_purpose: String = tx
            .query_row(
                "SELECT purpose FROM g05_episodic_consents
          WHERE consent_ref=?1 AND tenant_ref=?2 AND subject_ref=?3 AND revoked_at IS NULL",
                params![consent_ref, tenant.tenant_id(), actor.subject()],
                |r| r.get(0),
            )
            .optional()
            .map_err(|_| G05Error::AuthorityUnavailable)?
            .ok_or(G05Error::EpisodicOptInRequired)?;
        if current_purpose != purpose_text {
            return Err(G05Error::VersionConflict);
        }
        let n = tx
            .execute(
                "UPDATE g05_episodic_consents SET revoked_at=?1,version=version+1
          WHERE consent_ref=?2 AND tenant_ref=?3 AND subject_ref=?4 AND revoked_at IS NULL",
                params![
                    to_i64(now)?,
                    consent_ref,
                    tenant.tenant_id(),
                    actor.subject()
                ],
            )
            .map_err(|_| G05Error::AuthorityUnavailable)?;
        if n != 1 {
            return Err(G05Error::EpisodicOptInRequired);
        }
        enqueue_authority_event(
            &tx,
            AuthorityOutboxEvent {
                event_type: "memory.consent.withdrawn",
                aggregate_ref: consent_ref,
                tenant_ref: tenant.tenant_id(),
                actor_ref: actor.subject(),
                purpose,
                version: 2,
                outcome: "withdrawn",
                correlation_ref: action_ref,
                now,
            },
        )?;
        tx.commit().map_err(|_| G05Error::AuthorityUnavailable)
    }

    /// G02 authorizes the organizational action; G01 verifies that the target
    /// reviewer and key reference are a valid current identity/key binding.
    #[allow(clippy::too_many_arguments)]
    pub fn designate_reviewer<G, I>(
        &self,
        actor: &VerifiedPrincipal,
        tenant: &TenantContext,
        organization_ref: &str,
        reviewer_ref: &str,
        reviewer_key_ref: &str,
        designation_ref: &str,
        version: u64,
        valid_from: u64,
        valid_until: u64,
        now: u64,
        g02: &G,
        g01: &I,
    ) -> Result<(), G05Error>
    where
        G: G02AuthorizationAuthority,
        I: G01ReviewerProofAuthority,
    {
        if actor.subject() != tenant.subject()
            || organization_ref.trim().is_empty()
            || organization_ref.len() > 512
            || reviewer_ref.trim().is_empty()
            || reviewer_ref.len() > 512
            || reviewer_key_ref.trim().is_empty()
            || reviewer_key_ref.len() > 512
            || designation_ref.trim().is_empty()
            || designation_ref.len() > 512
            || version == 0
            || valid_from > now
            || valid_until <= now
            || valid_until <= valid_from
        {
            return Err(G05Error::MalformedRecord);
        }
        let req = AuthorizationRequest {
            operation: Operation::DesignateReviewer,
            principal_ref: actor.subject().into(),
            tenant_ref: tenant.tenant_id().into(),
            subject_ref: organization_ref.into(),
            purpose: Purpose::OrganizationalContext,
            classification: Classification::Confidential,
            memory_id: None,
            recipient_refs: vec![reviewer_ref.into()],
            correlation_ref: designation_ref.into(),
        };
        // Authorize the actor and organization scope before resolving the target
        // reviewer's identity/key binding; denied callers must not probe G01.
        g02.authorize_g05(&req)?;
        g02.authorize_organization_scope(&req, organization_ref)?;
        g01.validate_reviewer_key_binding(reviewer_ref, reviewer_key_ref, now)?;
        let mut c = self
            .connection
            .lock()
            .map_err(|_| G05Error::AuthorityUnavailable)?;
        let tx = c
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| G05Error::AuthorityUnavailable)?;
        let high: Option<i64> = tx
            .query_row(
                "SELECT MAX(version) FROM g05_reviewer_designations
          WHERE tenant_ref=?1 AND organization_ref=?2 AND reviewer_ref=?3",
                params![tenant.tenant_id(), organization_ref, reviewer_ref],
                |r| r.get(0),
            )
            .map_err(|_| G05Error::AuthorityUnavailable)?;
        if high.is_some_and(|v| i64::try_from(version).map_or(true, |n| n <= v)) {
            return Err(G05Error::VersionConflict);
        }
        tx.execute("INSERT INTO g05_reviewer_designations
          (designation_ref,tenant_ref,organization_ref,reviewer_ref,reviewer_key_ref,designated_by,version,valid_from,valid_until,created_at,revoked_at)
          VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,NULL)",
          params![designation_ref,tenant.tenant_id(),organization_ref,reviewer_ref,reviewer_key_ref,
            actor.subject(),to_i64(version)?,to_i64(valid_from)?,to_i64(valid_until)?,to_i64(now)?])
          .map_err(|_|G05Error::DuplicateRecord)?;
        enqueue_authority_event(
            &tx,
            AuthorityOutboxEvent {
                event_type: "memory.reviewer.designated",
                aggregate_ref: designation_ref,
                tenant_ref: tenant.tenant_id(),
                actor_ref: actor.subject(),
                purpose: Purpose::OrganizationalContext,
                version,
                outcome: "designated",
                correlation_ref: designation_ref,
                now,
            },
        )?;
        tx.commit().map_err(|_| G05Error::AuthorityUnavailable)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn revoke_reviewer_designation<G: G02AuthorizationAuthority>(
        &self,
        actor: &VerifiedPrincipal,
        tenant: &TenantContext,
        organization_ref: &str,
        designation_ref: &str,
        action_ref: &str,
        now: u64,
        g02: &G,
    ) -> Result<(), G05Error> {
        if actor.subject() != tenant.subject()
            || organization_ref.trim().is_empty()
            || organization_ref.len() > 512
            || designation_ref.trim().is_empty()
            || designation_ref.len() > 512
            || action_ref.trim().is_empty()
            || action_ref.len() > 512
        {
            return Err(G05Error::MalformedRecord);
        }
        let req = AuthorizationRequest {
            operation: Operation::RevokeReviewerDesignation,
            principal_ref: actor.subject().into(),
            tenant_ref: tenant.tenant_id().into(),
            subject_ref: organization_ref.into(),
            purpose: Purpose::OrganizationalContext,
            classification: Classification::Confidential,
            memory_id: None,
            recipient_refs: Vec::new(),
            correlation_ref: action_ref.into(),
        };
        g02.authorize_g05(&req)?;
        g02.authorize_organization_scope(&req, organization_ref)?;
        let mut c = self
            .connection
            .lock()
            .map_err(|_| G05Error::AuthorityUnavailable)?;
        let tx = c
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| G05Error::AuthorityUnavailable)?;
        let version:i64=tx.query_row("SELECT version FROM g05_reviewer_designations
          WHERE designation_ref=?1 AND tenant_ref=?2 AND organization_ref=?3 AND revoked_at IS NULL",
          params![designation_ref,tenant.tenant_id(),organization_ref],|r|r.get(0))
          .optional().map_err(|_|G05Error::AuthorityUnavailable)?
          .ok_or(G05Error::ReviewerNotAuthorized)?;
        let n=tx.execute("UPDATE g05_reviewer_designations SET revoked_at=?1
          WHERE designation_ref=?2 AND tenant_ref=?3 AND organization_ref=?4 AND revoked_at IS NULL",
          params![to_i64(now)?,designation_ref,tenant.tenant_id(),organization_ref])
          .map_err(|_|G05Error::AuthorityUnavailable)?;
        if n != 1 {
            return Err(G05Error::ReviewerNotAuthorized);
        }
        enqueue_authority_event(
            &tx,
            AuthorityOutboxEvent {
                event_type: "memory.reviewer.revoked",
                aggregate_ref: designation_ref,
                tenant_ref: tenant.tenant_id(),
                actor_ref: actor.subject(),
                purpose: Purpose::OrganizationalContext,
                version: from_i64(version)?,
                outcome: "revoked",
                correlation_ref: action_ref,
                now,
            },
        )?;
        tx.commit().map_err(|_| G05Error::AuthorityUnavailable)
    }

    fn active_designation(
        &self,
        tenant: &str,
        org: &str,
        reviewer: &str,
        now: u64,
    ) -> Result<ReviewerDesignation, G05Error> {
        let c = self
            .connection
            .lock()
            .map_err(|_| G05Error::AuthorityUnavailable)?;
        c.query_row("SELECT designation_ref,tenant_ref,organization_ref,reviewer_ref,reviewer_key_ref,version,valid_from,valid_until
          FROM g05_reviewer_designations d WHERE tenant_ref=?1 AND organization_ref=?2 AND reviewer_ref=?3
          AND version=(SELECT MAX(version) FROM g05_reviewer_designations
            WHERE tenant_ref=?1 AND organization_ref=?2 AND reviewer_ref=?3)
          AND revoked_at IS NULL AND valid_from<=?4 AND valid_until>?4 LIMIT 1",
          params![tenant,org,reviewer,to_i64(now)?],|r|Ok(ReviewerDesignation{
            designation_ref:r.get(0)?,tenant_ref:r.get(1)?,organization_ref:r.get(2)?,
            reviewer_ref:r.get(3)?,reviewer_key_ref:r.get(4)?,version:r.get::<_,u64>(5)?,
            valid_from:r.get::<_,u64>(6)?,valid_until:r.get::<_,u64>(7)?}))
          .optional().map_err(|_|G05Error::AuthorityUnavailable)?
          .ok_or(G05Error::ReviewerNotAuthorized)
    }

    /// Independently consume the G05 approval for a trusted activation operation.
    /// Only an exact receipt/designation/operation retry is idempotent.
    fn consume_approval_for_operation(
        &self, receipt: &DurableApprovalReceipt, d: &ReviewerDesignation,
        operation_id: &str, now: u64,
    ) -> Result<(), G05Error> {
        if operation_id.trim().is_empty() || operation_id.len() > 128 {
            return Err(G05Error::MalformedRecord);
        }
        let bytes = serde_json::to_vec(receipt).map_err(|_| G05Error::MalformedRecord)?;
        let digest: [u8; 32] = sha2::Sha256::digest(&bytes).into();
        let mut c = self.connection.lock().map_err(|_| G05Error::AuthorityUnavailable)?;
        let tx = c.transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| G05Error::AuthorityUnavailable)?;
        let active:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM g05_reviewer_designations
          WHERE designation_ref=?1 AND tenant_ref=?2 AND organization_ref=?3 AND reviewer_ref=?4
          AND reviewer_key_ref=?5 AND version=?6 AND version=(SELECT MAX(version)
            FROM g05_reviewer_designations WHERE tenant_ref=?2 AND organization_ref=?3 AND reviewer_ref=?4)
          AND revoked_at IS NULL AND valid_from<=?7 AND valid_until>?7)",
          params![d.designation_ref,d.tenant_ref,d.organization_ref,d.reviewer_ref,d.reviewer_key_ref,
            to_i64(d.version)?,to_i64(now)?],|r|r.get(0)).map_err(|_|G05Error::AuthorityUnavailable)?;
        if !active { return Err(G05Error::ReviewerNotAuthorized); }
        let existing: Option<(Vec<u8>,String,String,i64)> = tx.query_row(
            "SELECT receipt_digest,designation_ref,operation_id,designation_version
             FROM g05_consumed_reviewer_approvals WHERE approval_ref=?1",
            [&receipt.approval_ref],
            |r| Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?)),
        ).optional().map_err(|_|G05Error::AuthorityUnavailable)?;
        if let Some((stored_digest,stored_designation,stored_operation,stored_version)) = existing {
            if stored_digest == digest && stored_designation == d.designation_ref
                && stored_operation == operation_id && stored_version == to_i64(d.version)? {
                tx.commit().map_err(|_|G05Error::AuthorityUnavailable)?;
                return Ok(());
            }
            return Err(G05Error::ApprovalReplay);
        }
        tx.execute("INSERT INTO g05_consumed_reviewer_approvals
          (approval_ref,receipt_digest,designation_ref,designation_version,consumed_at,operation_id)
          VALUES(?1,?2,?3,?4,?5,?6)",
          params![receipt.approval_ref,digest.as_slice(),d.designation_ref,to_i64(d.version)?,to_i64(now)?,operation_id])
          .map_err(|_|G05Error::AuthorityUnavailable)?;
        enqueue_authority_event(&tx, AuthorityOutboxEvent {
            event_type: "memory.reviewer.approval_consumed",
            aggregate_ref: &receipt.approval_ref, tenant_ref: &receipt.tenant_ref,
            actor_ref: &receipt.reviewer_ref, purpose: Purpose::OrganizationalContext,
            version: d.version, outcome: "consumed", correlation_ref: operation_id, now,
        })?;
        tx.commit().map_err(|_| G05Error::AuthorityUnavailable)
    }

    /// Deliver committed G05 authority events to G11. G11 must deduplicate by
    /// event ID; a crash after append and before marking delivery causes retry.
    pub fn drain_g11_outbox<A: crate::G11MemoryAuditAuthority>(
        &self,
        g11: &A,
        now: u64,
        limit: usize,
    ) -> Result<usize, G05Error> {
        if limit == 0 {
            return Ok(0);
        }
        let rows = {
            let c = self
                .connection
                .lock()
                .map_err(|_| G05Error::AuthorityUnavailable)?;
            let mut stmt = c
                .prepare(
                    "SELECT event_id,event_type,aggregate_ref,tenant_ref,actor_ref,
              purpose,record_version,outcome,correlation_ref,occurred_at,content_sha256
              FROM g05_authority_outbox WHERE delivered_at IS NULL ORDER BY rowid LIMIT ?1",
                )
                .map_err(|_| G05Error::AuthorityUnavailable)?;
            let mapped = stmt
                .query_map([i64::try_from(limit.min(500)).unwrap_or(500)], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, String>(4)?,
                        r.get::<_, String>(5)?,
                        r.get::<_, i64>(6)?,
                        r.get::<_, String>(7)?,
                        r.get::<_, String>(8)?,
                        r.get::<_, i64>(9)?,
                        r.get::<_, String>(10)?,
                    ))
                })
                .map_err(|_| G05Error::AuthorityUnavailable)?;
            mapped
                .collect::<Result<Vec<_>, _>>()
                .map_err(|_| G05Error::AuthorityUnavailable)?
        };
        let mut delivered = 0;
        for row in rows {
            let (
                id,
                kind,
                aggregate,
                tenant,
                actor,
                purpose,
                version,
                outcome,
                correlation,
                occurred,
                digest,
            ) = row;
            let event = crate::AuditEvent {
                event_id: id.clone(),
                event_type: kind,
                memory_id: aggregate,
                tenant_ref: tenant,
                actor_ref: actor,
                purpose: purpose_from_key(&purpose)?,
                record_version: from_i64(version)?,
                outcome,
                correlation_ref: correlation,
                occurred_at: from_i64(occurred)?,
                content_sha256: digest,
            };
            g11.append_memory_event(&event)?;
            let c = self
                .connection
                .lock()
                .map_err(|_| G05Error::AuthorityUnavailable)?;
            c.execute("UPDATE g05_authority_outbox SET delivered_at=?1 WHERE event_id=?2 AND delivered_at IS NULL",
                params![to_i64(now)?,id]).map_err(|_|G05Error::AuthorityUnavailable)?;
            delivered += 1;
        }
        Ok(delivered)
    }
}

impl EpisodicConsentAuthority for SqliteG05AuthorityRegistry {
    fn verify_active_opt_in(
        &self,
        reference: &str,
        tenant: &str,
        subject: &str,
        purpose: Purpose,
        now: u64,
    ) -> Result<(), G05Error> {
        let c = self
            .connection
            .lock()
            .map_err(|_| G05Error::AuthorityUnavailable)?;
        let row:Option<(String,String,String,i64,i64,Option<i64>)>=c.query_row(
          "SELECT tenant_ref,subject_ref,purpose,granted_at,expires_at,revoked_at FROM g05_episodic_consents WHERE consent_ref=?1",
          [reference],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?)))
          .optional().map_err(|_|G05Error::AuthorityUnavailable)?;
        let (t, s, p, g, e, rev) = row.ok_or(G05Error::EpisodicOptInRequired)?;
        if t != tenant || s != subject || p != purpose_key(purpose) {
            return Err(G05Error::ConsentScopeMismatch);
        }
        if rev.is_some() || now < from_i64(g)? || now >= from_i64(e)? {
            return Err(G05Error::EpisodicOptInRequired);
        }
        Ok(())
    }
}

/// G01 identity/key boundary. Implementations resolve current key state and
/// revocation; proof_ref is only a selector into the trusted proof service.
pub trait G01ReviewerProofAuthority: Send + Sync {
    /// Designation-time identity/key resolution is a separate G01 trust boundary.
    /// Implementations without an authoritative reviewer-to-credential resolver deny.
    fn validate_reviewer_key_binding(
        &self,
        _reviewer: &str,
        _key_ref: &str,
        _now: u64,
    ) -> Result<(), G05Error> {
        Err(G05Error::ReviewerNotAuthorized)
    }

    /// Accepts only the unforgeable result produced by G01's cryptographic verifier.
    /// This adapter rechecks every G05-owned scope field against canonical state.
    fn verify_approval_proof(
        &self,
        proof: &VerifiedReviewerProof,
        receipt: &DurableApprovalReceipt,
        designation: &ReviewerDesignation,
        record: &MemoryRecord,
        now: u64,
    ) -> Result<(), G05Error>;
}

/// G05-side adapter for the G01 verified-proof type. Signature, identity/key
/// binding, revocation and proof-ID replay are completed by G01 before this
/// boundary. G05 independently compares the immutable proof claims with its
/// current designation, canonical receipt and current memory record.
#[derive(Debug, Default, Clone, Copy)]
pub struct KernelG01ReviewerProofAuthority;

impl G01ReviewerProofAuthority for KernelG01ReviewerProofAuthority {
    fn verify_approval_proof(
        &self,
        proof: &VerifiedReviewerProof,
        receipt: &DurableApprovalReceipt,
        designation: &ReviewerDesignation,
        record: &MemoryRecord,
        now: u64,
    ) -> Result<(), G05Error> {
        let expected_resource = format!(
            "g05:durable-approval:{}:{}:{}:v{}:{}",
            record.candidate.tenant_ref,
            record.candidate.subject_ref,
            record.candidate.memory_id,
            record.candidate.record_version,
            record.candidate.content_sha256
        );
        let valid = proof.reviewer_id() == receipt.reviewer_ref
            && proof.approval_id() == receipt.approval_ref
            && proof.proof_id() == receipt.proof_ref
            && proof.tenant_id() == record.candidate.tenant_ref
            && proof.organization_id() == record.candidate.subject_ref
            && proof.designation_id() == designation.designation_ref
            && proof.designation_version() == designation.version
            && proof.key_id() == designation.reviewer_key_ref
            && proof.memory_id() == record.candidate.memory_id
            && proof.record_version() == record.candidate.record_version
            && proof.content_sha256() == record.candidate.content_sha256
            && proof.purpose() == purpose_key(record.candidate.purpose)
            && proof.classification() == classification_key(record.candidate.classification)
            && proof.capability() == "g05.memory.durable.approve"
            && proof.resource() == expected_resource
            && proof.policy_version() == crate::CONTRACT_VERSION
            && proof.verified_at() <= now
            && now.saturating_sub(proof.verified_at()) <= 30
            && proof.expires_at() > now
            && receipt.issued_at == proof.issued_at()
            && receipt.issued_at <= proof.expires_at()
            && receipt.expires_at == proof.expires_at()
            && record.candidate.memory_class == crate::MemoryClass::Durable
            && record.candidate.record_version > 0;
        if valid { Ok(()) } else { Err(G05Error::ApprovalBindingMismatch) }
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
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReviewerDesignation {
    pub designation_ref: String,
    pub tenant_ref: String,
    pub organization_ref: String,
    pub reviewer_ref: String,
    pub reviewer_key_ref: String,
    pub version: u64,
    pub valid_from: u64,
    pub valid_until: u64,
}
pub struct RegistryDesignatedReviewerAuthority<P> {
    registry: SqliteG05AuthorityRegistry,
    g01: P,
}
impl<P> RegistryDesignatedReviewerAuthority<P> {
    pub fn new(registry: SqliteG05AuthorityRegistry, g01: P) -> Self {
        Self { registry, g01 }
    }
}
impl<P: G01ReviewerProofAuthority> DesignatedReviewerAuthority
    for RegistryDesignatedReviewerAuthority<P>
{
    fn verify_designated_reviewer(
        &self,
        receipt: &DurableApprovalReceipt,
        proof: &VerifiedReviewerProof,
        record: &MemoryRecord,
        org: &str,
        now: u64,
    ) -> Result<(), G05Error> {
        if receipt.approval_ref.trim().is_empty()
            || receipt.memory_id.trim().is_empty()
            || receipt.reviewer_ref.trim().is_empty()
            || receipt.proof_ref.trim().is_empty()
        {
            return Err(G05Error::InvalidReference);
        }
        if receipt.content_sha256.len() != 64
            || !receipt.content_sha256.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(G05Error::DigestMismatch);
        }
        if record.candidate.memory_class != crate::MemoryClass::Durable
            || (record.lifecycle_state != crate::LifecycleState::Proposed
                && record.lifecycle_state != crate::LifecycleState::PendingReview)
            || receipt.memory_id != record.candidate.memory_id
            || receipt.tenant_ref != record.candidate.tenant_ref
            || receipt.subject_ref != record.candidate.subject_ref
            || receipt.subject_ref != org
            || receipt.content_sha256 != record.candidate.content_sha256
            || receipt.reviewer_ref != proof.reviewer_id()
            || receipt.approval_ref != proof.approval_id()
            || receipt.proof_ref != proof.proof_id()
            || receipt.issued_at > now
            || receipt.expires_at <= now
            || receipt.expires_at <= receipt.issued_at
            || receipt.issued_at != proof.issued_at()
            || receipt.expires_at != proof.expires_at()
        {
            return Err(G05Error::ApprovalBindingMismatch);
        }
        let designation = self.registry.active_designation(
            &receipt.tenant_ref, org, &receipt.reviewer_ref, now,
        )?;
        if receipt.issued_at < designation.valid_from
            || receipt.expires_at > designation.valid_until
        {
            return Err(G05Error::ReviewerNotAuthorized);
        }
        // Re-resolve the current designation immediately before the G05
        // consume transaction; the transaction repeats this check atomically.
        self.g01.verify_approval_proof(proof, receipt, &designation, record, now)?;
        let operation_id = durable_activation_operation_id(
            receipt, record, proof.proof_id(), proof.designation_id(), proof.designation_version(),
        );
        self.registry.consume_approval_for_operation(receipt, &designation, &operation_id, now)
    }
}


/// Stable, domain-separated activation operation identity derived inside the
/// trusted G05 adapter. It binds the approval receipt digest and exact record
/// scope/version; callers cannot choose an idempotency key.
pub fn durable_activation_operation_id(
    receipt: &DurableApprovalReceipt,
    record: &MemoryRecord,
    proof_id: &str,
    designation_id: &str,
    designation_version: u64,
) -> String {
    let receipt_bytes = serde_json::to_vec(receipt).unwrap_or_default();
    let receipt_digest = sha2::Sha256::digest(&receipt_bytes);
    let mut input = b"IROKA:G05:DURABLE_ACTIVATION:OPERATION:V1\0".to_vec();
    for value in [
        receipt.approval_ref.as_bytes(), receipt.proof_ref.as_bytes(),
        receipt.memory_id.as_bytes(), receipt.tenant_ref.as_bytes(),
        receipt.subject_ref.as_bytes(), receipt.reviewer_ref.as_bytes(),
        designation_id.as_bytes(), proof_id.as_bytes(),
        record.candidate.memory_id.as_bytes(), record.candidate.tenant_ref.as_bytes(),
        record.candidate.subject_ref.as_bytes(), record.candidate.content_sha256.as_bytes(),
    ] {
        input.extend_from_slice(&(value.len() as u64).to_be_bytes());
        input.extend_from_slice(value);
    }
    input.extend_from_slice(&designation_version.to_be_bytes());
    input.extend_from_slice(&receipt.issued_at.to_be_bytes());
    input.extend_from_slice(&receipt.expires_at.to_be_bytes());
    input.extend_from_slice(&record.candidate.record_version.to_be_bytes());
    input.extend_from_slice(&receipt_digest);
    crate::sha256_hex(&input)
}

struct AuthorityOutboxEvent<'a> {
    event_type: &'a str,
    aggregate_ref: &'a str,
    tenant_ref: &'a str,
    actor_ref: &'a str,
    purpose: Purpose,
    version: u64,
    outcome: &'a str,
    correlation_ref: &'a str,
    now: u64,
}

fn enqueue_authority_event(
    tx: &rusqlite::Transaction<'_>,
    event: AuthorityOutboxEvent<'_>,
) -> Result<(), G05Error> {
    let aggregate_digest = crate::sha256_hex(event.aggregate_ref.as_bytes());
    let event_id = format!(
        "g05-authority:{}:{}:v{}",
        event.event_type, aggregate_digest, event.version
    );
    tx.execute(
        "INSERT INTO g05_authority_outbox
         (event_id,event_type,aggregate_ref,tenant_ref,actor_ref,purpose,record_version,
          outcome,correlation_ref,occurred_at,content_sha256,delivered_at)
         VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,NULL)",
        params![
            event_id,
            event.event_type,
            event.aggregate_ref,
            event.tenant_ref,
            event.actor_ref,
            purpose_key(event.purpose),
            to_i64(event.version)?,
            event.outcome,
            event.correlation_ref,
            to_i64(event.now)?,
            crate::sha256_hex(&[])
        ],
    )
    .map_err(|_| G05Error::AuthorityUnavailable)?;
    Ok(())
}
#[cfg(test)]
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

fn purpose_from_key(value: &str) -> Result<Purpose, G05Error> {
    match value {
        "TASK_CONTINUITY" => Ok(Purpose::TaskContinuity),
        "USER_PREFERENCE" => Ok(Purpose::UserPreference),
        "PROJECT_CONTEXT" => Ok(Purpose::ProjectContext),
        "ORGANIZATIONAL_CONTEXT" => Ok(Purpose::OrganizationalContext),
        "OPERATIONAL_HISTORY" => Ok(Purpose::OperationalHistory),
        "AUTHORIZED_SYSTEM_ASSURANCE" => Ok(Purpose::AuthorizedSystemAssurance),
        _ => Err(G05Error::AuthorityUnavailable),
    }
}

fn purpose_key(p: Purpose) -> &'static str {
    match p {
        Purpose::TaskContinuity => "TASK_CONTINUITY",
        Purpose::UserPreference => "USER_PREFERENCE",
        Purpose::ProjectContext => "PROJECT_CONTEXT",
        Purpose::OrganizationalContext => "ORGANIZATIONAL_CONTEXT",
        Purpose::OperationalHistory => "OPERATIONAL_HISTORY",
        Purpose::AuthorizedSystemAssurance => "AUTHORIZED_SYSTEM_ASSURANCE",
    }
}
fn to_i64(v: u64) -> Result<i64, G05Error> {
    i64::try_from(v).map_err(|_| G05Error::MalformedRecord)
}
fn from_i64(v: i64) -> Result<u64, G05Error> {
    u64::try_from(v).map_err(|_| G05Error::AuthorityUnavailable)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use iroka_kernel::{
        ReviewerKeyBinding, ReviewerKeyBindingResolver, ReviewerProofError,
        ReviewerProofPayload, ReviewerProofVerifier, SignedReviewerProof,
        SqliteSecurityStore, VerifiedPrincipal,
    };
    use std::sync::Arc;

    struct TestReviewerBindings([u8; 32]);
    impl ReviewerKeyBindingResolver for TestReviewerBindings {
        fn resolve_current_binding(
            &self, _: &str, _: &str, _: &str, _: &str, now: u64,
        ) -> Result<Option<ReviewerKeyBinding>, ReviewerProofError> {
            Ok(Some(ReviewerKeyBinding {
                public_key: self.0, not_before: 100, not_after: 300,
                revoked: false, credential_revoked: false, resolved_at: now,
            }))
        }
    }

    struct TestDesignationKey;
    impl crate::ReviewerDesignationKeyResolver for TestDesignationKey {
        fn validate_reviewer_key_binding(
            &self, _: &str, _: &str, _: u64,
        ) -> Result<(), G05Error> { Ok(()) }
    }

    fn signed_cross_authority_proof(
        key: &SigningKey,
        record: &MemoryRecord,
        receipt: &DurableApprovalReceipt,
        proof_id: &str,
    ) -> SignedReviewerProof {
        let resource = format!(
            "g05:durable-approval:{}:{}:{}:v{}:{}",
            record.candidate.tenant_ref, record.candidate.subject_ref,
            record.candidate.memory_id, record.candidate.record_version,
            record.candidate.content_sha256
        );
        let payload = ReviewerProofPayload {
            proof_id: proof_id.into(),
            issuer: "issuer:test".into(),
            subject: "reviewer:1".into(),
            credential_id: "credential:1".into(),
            reviewer_id: receipt.reviewer_ref.clone(),
            designation_id: "designation:cross".into(),
            designation_version: 1,
            key_id: "key:cross".into(),
            approval_id: receipt.approval_ref.clone(),
            tenant_id: record.candidate.tenant_ref.clone(),
            organization_id: record.candidate.subject_ref.clone(),
            memory_id: record.candidate.memory_id.clone(),
            record_version: record.candidate.record_version,
            content_sha256: record.candidate.content_sha256.clone(),
            purpose: "ORGANIZATIONAL_CONTEXT".into(),
            classification: "CONFIDENTIAL".into(),
            capability: "g05.memory.durable.approve".into(),
            resource,
            policy_version: crate::CONTRACT_VERSION.into(),
            issued_at: receipt.issued_at,
            expires_at: receipt.expires_at,
        };
        let signature = key.sign(&payload.signing_bytes().unwrap()).to_bytes().to_vec();
        SignedReviewerProof::from_signature(payload, signature)
    }

    fn cross_authority_fixture(
        record: &MemoryRecord,
        receipt: &DurableApprovalReceipt,
    ) -> (
        SigningKey,
        crate::KernelG01ReviewerProofAdapter<TestReviewerBindings, TestDesignationKey>,
        VerifiedPrincipal,
        SignedReviewerProof,
    ) {
        let key = SigningKey::from_bytes(&[117u8; 32]);
        let store = Arc::new(SqliteSecurityStore::open_in_memory().unwrap());
        let verifier = ReviewerProofVerifier::new(
            TestReviewerBindings(key.verifying_key().to_bytes()), store,
        );
        let adapter = crate::KernelG01ReviewerProofAdapter::new(verifier, TestDesignationKey);
        let principal = VerifiedPrincipal::from_verified_credential(
            "reviewer:1".into(), "issuer:test".into(), "credential:1".into(),
        );
        let proof = signed_cross_authority_proof(&key, record, receipt, &receipt.proof_ref);
        (key, adapter, principal, proof)
    }

    fn record_fixture(tenant: &str, organization: &str, memory: &str, digest: &str) -> MemoryRecord {
        MemoryRecord {
            candidate: crate::MemoryCandidate {
                schema_id: crate::RECORD_SCHEMA_ID.into(),
                contract_version: crate::CONTRACT_VERSION.into(),
                memory_id: memory.into(),
                tenant_ref: tenant.into(),
                subject_ref: organization.into(),
                actor_ref: "actor:owner".into(),
                memory_class: crate::MemoryClass::Durable,
                content: "synthetic test content".into(),
                content_sha256: digest.into(),
                purpose: Purpose::OrganizationalContext,
                classification: Classification::Confidential,
                provenance: crate::Provenance {
                    kind: crate::ProvenanceKind::OwnerApproved,
                    source_refs: vec![],
                    source_revision_refs: vec![],
                    derived_from: vec![],
                    recorded_by_ref: "actor:owner".into(),
                    recorded_at: 110,
                },
                confidence_milli: None,
                created_at: 110,
                expires_at: None,
                retention_policy_ref: "retention:v1".into(),
                episodic_opt_in_ref: None,
                record_version: 1,
            },
            lifecycle_state: crate::LifecycleState::PendingReview,
            approval_ref: None,
            approved_by_ref: None,
            approved_at: None,
            updated_at: 110,
        }
    }

    fn receipt_fixture(record: &MemoryRecord, approval: &str, proof_id: &str) -> DurableApprovalReceipt {
        DurableApprovalReceipt {
            approval_ref: approval.into(),
            memory_id: record.candidate.memory_id.clone(),
            tenant_ref: record.candidate.tenant_ref.clone(),
            subject_ref: record.candidate.subject_ref.clone(),
            content_sha256: record.candidate.content_sha256.clone(),
            reviewer_ref: "reviewer:1".into(),
            issued_at: 120,
            expires_at: 200,
            proof_ref: proof_id.into(),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn designation_fixture(
        id: &str, tenant: &str, organization: &str, reviewer: &str, key: &str,
        version: u64, valid_from: u64, valid_until: u64,
    ) -> ReviewerDesignation {
        ReviewerDesignation {
            designation_ref: id.into(),
            tenant_ref: tenant.into(),
            organization_ref: organization.into(),
            reviewer_ref: reviewer.into(),
            reviewer_key_ref: key.into(),
            version,
            valid_from,
            valid_until,
        }
    }

    fn verified_fixture(
        record: &MemoryRecord,
        receipt: &DurableApprovalReceipt,
        designation: &ReviewerDesignation,
        verified_at: u64,
    ) -> VerifiedReviewerProof {
        let resource = format!(
            "g05:durable-approval:{}:{}:{}:v{}:{}",
            record.candidate.tenant_ref, record.candidate.subject_ref,
            record.candidate.memory_id, record.candidate.record_version,
            record.candidate.content_sha256
        );
        let payload = iroka_kernel::ReviewerProofPayload {
            proof_id: receipt.proof_ref.clone(),
            issuer: "issuer:community".into(),
            subject: "reviewer:alice".into(),
            credential_id: "credential:42".into(),
            reviewer_id: receipt.reviewer_ref.clone(),
            designation_id: designation.designation_ref.clone(),
            designation_version: designation.version,
            key_id: designation.reviewer_key_ref.clone(),
            approval_id: receipt.approval_ref.clone(),
            tenant_id: record.candidate.tenant_ref.clone(),
            organization_id: record.candidate.subject_ref.clone(),
            memory_id: record.candidate.memory_id.clone(),
            record_version: record.candidate.record_version,
            content_sha256: record.candidate.content_sha256.clone(),
            purpose: purpose_key(record.candidate.purpose).into(),
            classification: classification_key(record.candidate.classification).into(),
            capability: "g05.memory.durable.approve".into(),
            resource,
            policy_version: crate::CONTRACT_VERSION.into(),
            issued_at: receipt.issued_at,
            expires_at: receipt.expires_at,
        };
        VerifiedReviewerProof::for_test(&payload, verified_at)
    }

    #[test]
    fn consent_scope_purpose_expiry_and_revocation_fail_closed() {
        let r = SqliteG05AuthorityRegistry::open_in_memory().unwrap();
        {
            let c = r.connection.lock().unwrap();
            c.execute(
                "INSERT INTO g05_episodic_consents VALUES
   ('c1','t1','s1','TASK_CONTINUITY','iss','cred',100,200,NULL,1,'action')",
                [],
            )
            .unwrap();
        }
        assert_eq!(
            r.verify_active_opt_in("missing", "t1", "s1", Purpose::TaskContinuity, 150),
            Err(G05Error::EpisodicOptInRequired)
        );
        assert_eq!(
            r.verify_active_opt_in("c1", "t1", "s1", Purpose::TaskContinuity, 150),
            Ok(())
        );
        assert_eq!(
            r.verify_active_opt_in("c1", "t2", "s1", Purpose::TaskContinuity, 150),
            Err(G05Error::ConsentScopeMismatch)
        );
        assert_eq!(
            r.verify_active_opt_in("c1", "t1", "other-subject", Purpose::TaskContinuity, 150),
            Err(G05Error::ConsentScopeMismatch)
        );
        assert_eq!(
            r.verify_active_opt_in("c1", "t1", "s1", Purpose::UserPreference, 150),
            Err(G05Error::ConsentScopeMismatch)
        );
        assert_eq!(
            r.verify_active_opt_in("c1", "t1", "s1", Purpose::TaskContinuity, 200),
            Err(G05Error::EpisodicOptInRequired)
        );
        let c = r.connection.lock().unwrap();
        c.execute(
            "UPDATE g05_episodic_consents SET revoked_at=160 WHERE consent_ref='c1'",
            [],
        )
        .unwrap();
        drop(c);
        assert_eq!(
            r.verify_active_opt_in("c1", "t1", "s1", Purpose::TaskContinuity, 170),
            Err(G05Error::EpisodicOptInRequired)
        );
    }
    #[test]
    fn reviewer_scope_expiry_revocation_and_exact_operation_retry() {
        let r = SqliteG05AuthorityRegistry::open_in_memory().unwrap();
        {
            let c = r.connection.lock().unwrap();
            c.execute(
                "INSERT INTO g05_reviewer_designations VALUES
   ('d1','t1','org1','reviewer:1','key:1','admin',1,100,300,100,NULL)",
                [],
            ).unwrap();
        }
        let record = record_fixture("t1", "org1", "m1", &"a".repeat(64));
        let receipt = receipt_fixture(&record, "a1", "proof:valid");
        let designation = designation_fixture("d1", "t1", "org1", "reviewer:1", "key:1", 1, 100, 300);
        let proof = verified_fixture(&record, &receipt, &designation, 150);
        let authority = RegistryDesignatedReviewerAuthority::new(r.clone(), KernelG01ReviewerProofAuthority);
        assert_eq!(authority.verify_designated_reviewer(&receipt, &proof, &record, "org1", 150), Ok(()));
        assert_eq!(
            authority.verify_designated_reviewer(&receipt, &proof, &record, "org1", 151),
            Ok(())
        );

        let mut wrong_tenant = receipt.clone();
        wrong_tenant.tenant_ref = "t2".into();
        assert_eq!(
            authority.verify_designated_reviewer(&wrong_tenant, &proof, &record, "org1", 152),
            Err(G05Error::ApprovalBindingMismatch)
        );
        let wrong_org = receipt.clone();
        assert_eq!(
            authority.verify_designated_reviewer(&wrong_org, &proof, &record, "other-org", 152),
            Err(G05Error::ApprovalBindingMismatch)
        );
        let mut wrong_reviewer = receipt.clone();
        wrong_reviewer.reviewer_ref = "reviewer:other".into();
        assert_eq!(
            authority.verify_designated_reviewer(&wrong_reviewer, &proof, &record, "org1", 152),
            Err(G05Error::ApprovalBindingMismatch)
        );
        let mut wrong_approval = receipt.clone();
        wrong_approval.approval_ref = "a-proof".into();
        assert_eq!(
            authority.verify_designated_reviewer(&wrong_approval, &proof, &record, "org1", 152),
            Err(G05Error::ApprovalBindingMismatch)
        );
        let mut wrong_memory = record.clone();
        wrong_memory.candidate.record_version = 2;
        assert_eq!(
            authority.verify_designated_reviewer(&receipt, &proof, &wrong_memory, "org1", 152),
            Err(G05Error::ApprovalBindingMismatch)
        );

        {
            let c = r.connection.lock().unwrap();
            c.execute(
                "INSERT INTO g05_reviewer_designations VALUES
    ('d2','t1','org1','reviewer:1','key:2','admin',2,140,300,140,NULL)",
                [],
            ).unwrap();
        }
        let prior = receipt_fixture(&record, "a-prior", "proof:prior");
        let prior_proof = verified_fixture(&record, &prior, &designation, 150);
        assert_eq!(
            authority.verify_designated_reviewer(&prior, &prior_proof, &record, "org1", 152),
            Err(G05Error::ReviewerNotAuthorized)
        );
        let c = r.connection.lock().unwrap();
        c.execute(
            "UPDATE g05_reviewer_designations SET revoked_at=153 WHERE designation_ref='d2'",
            [],
        ).unwrap();
        drop(c);
        let next = receipt_fixture(&record, "a2", "proof:next");
        let next_proof = verified_fixture(&record, &next, &designation, 154);
        assert_eq!(
            authority.verify_designated_reviewer(&next, &next_proof, &record, "org1", 154),
            Err(G05Error::ReviewerNotAuthorized)
        );
    }

    #[test]
    fn trusted_governance_adapter_composes_sqlite_consent_and_reviewer_registries() {
        struct AllowG02;
        impl G02AuthorizationAuthority for AllowG02 {
            fn authorize_g05(&self, _: &AuthorizationRequest) -> Result<(), G05Error> { Ok(()) }
        }
        struct Audit;
        impl crate::G11MemoryAuditAuthority for Audit {
            fn append_memory_event(&self, _: &crate::AuditEvent) -> Result<(), G05Error> { Ok(()) }
        }
        let registry = SqliteG05AuthorityRegistry::open_in_memory().unwrap();
        {
            let c = registry.connection.lock().unwrap();
            c.execute("INSERT INTO g05_episodic_consents VALUES
    ('consent:one','tenant:one','subject:one','TASK_CONTINUITY','issuer','credential',100,300,NULL,1,'action:one')",[]).unwrap();
            c.execute("INSERT INTO g05_reviewer_designations VALUES
    ('designation:one','tenant:one','org:one','reviewer:1','key:1','governor:1',1,100,300,100,NULL)",[]).unwrap();
        }
        let reviewers = RegistryDesignatedReviewerAuthority::new(registry.clone(), KernelG01ReviewerProofAuthority);
        let adapter = crate::TrustedGovernanceAdapter::new(AllowG02, registry, reviewers, Audit);
        assert_eq!(
            crate::GovernancePort::verify_episodic_opt_in(
                &adapter, "consent:one", "tenant:one", "subject:one", Purpose::TaskContinuity, 150
            ), Ok(())
        );
        let record = record_fixture("tenant:one", "org:one", "memory:one", &"b".repeat(64));
        let receipt = receipt_fixture(&record, "approval:one", "proof:valid");
        let designation = designation_fixture("designation:one", "tenant:one", "org:one", "reviewer:1", "key:1", 1, 100, 300);
        let proof = verified_fixture(&record, &receipt, &designation, 150);
        assert_eq!(
            crate::GovernancePort::verify_durable_approval(&adapter, &receipt, &proof, &record, 150),
            Ok(())
        );
    }

    #[test]
    fn g01_consumption_recovers_after_interruption_before_g05_consumption() {
        let registry = SqliteG05AuthorityRegistry::open_in_memory().unwrap();
        let record = record_fixture("tenant:cross", "org:cross", "memory:cross", &"a".repeat(64));
        let receipt = receipt_fixture(&record, "approval:cross", "proof:cross");
        let (_key, g01, principal, signed) = cross_authority_fixture(&record, &receipt);
        let g05 = RegistryDesignatedReviewerAuthority::new(
            registry.clone(), KernelG01ReviewerProofAuthority,
        );

        let verified = g01.verify_signed_approval(&signed, &principal, &receipt, &record, 150).unwrap();
        assert_eq!(
            g05.verify_designated_reviewer(&receipt, &verified, &record, "org:cross", 150),
            Err(G05Error::ReviewerNotAuthorized),
        );

        registry.connection.lock().unwrap().execute(
            "INSERT INTO g05_reviewer_designations VALUES
             ('designation:cross','tenant:cross','org:cross','reviewer:1','key:cross',
              'governor:cross',1,100,300,100,NULL)", [],
        ).unwrap();
        let verified = g01.verify_signed_approval(&signed, &principal, &receipt, &record, 151).unwrap();
        assert_eq!(
            g05.verify_designated_reviewer(&receipt, &verified, &record, "org:cross", 151),
            Ok(()),
        );
    }

    #[test]
    fn g05_consumption_recovers_after_interruption_and_rejects_cross_authority_replay() {
        let registry = SqliteG05AuthorityRegistry::open_in_memory().unwrap();
        registry.connection.lock().unwrap().execute(
            "INSERT INTO g05_reviewer_designations VALUES
             ('designation:cross','tenant:cross','org:cross','reviewer:1','key:cross',
              'governor:cross',1,100,300,100,NULL)", [],
        ).unwrap();
        let record = record_fixture("tenant:cross", "org:cross", "memory:cross", &"b".repeat(64));
        let receipt = receipt_fixture(&record, "approval:cross", "proof:cross");
        let (key, g01, principal, signed) = cross_authority_fixture(&record, &receipt);
        let g05 = RegistryDesignatedReviewerAuthority::new(
            registry.clone(), KernelG01ReviewerProofAuthority,
        );

        let verified = g01.verify_signed_approval(&signed, &principal, &receipt, &record, 150).unwrap();
        assert_eq!(
            g05.verify_designated_reviewer(&receipt, &verified, &record, "org:cross", 150),
            Ok(()),
        );

        let verified = g01.verify_signed_approval(&signed, &principal, &receipt, &record, 151).unwrap();
        assert_eq!(
            g05.verify_designated_reviewer(&receipt, &verified, &record, "org:cross", 151),
            Ok(()),
        );

        let replay_receipt = receipt_fixture(&record, "approval:cross", "proof:replay");
        let replay_signed = signed_cross_authority_proof(&key, &record, &replay_receipt, "proof:replay");
        let replay_verified = g01.verify_signed_approval(
            &replay_signed, &principal, &replay_receipt, &record, 152,
        ).unwrap();
        assert_eq!(
            g05.verify_designated_reviewer(
                &replay_receipt, &replay_verified, &record, "org:cross", 152,
            ),
            Err(G05Error::ApprovalReplay),
        );
    }

    #[test]
    fn reviewer_registry_rejects_expired_designation() {
        let r = SqliteG05AuthorityRegistry::open_in_memory().unwrap();
        {
            let c = r.connection.lock().unwrap();
            c.execute(
                "INSERT INTO g05_reviewer_designations VALUES
   ('d-expired','t','org','reviewer:1','key:1','admin',1,100,140,100,NULL)",
                [],
            ).unwrap();
        }
        let record = record_fixture("t", "org", "m", &"c".repeat(64));
        let receipt = receipt_fixture(&record, "a-expired", "proof:expired");
        let designation = designation_fixture("d-expired", "t", "org", "reviewer:1", "key:1", 1, 100, 140);
        let proof = verified_fixture(&record, &receipt, &designation, 150);
        let authority = RegistryDesignatedReviewerAuthority::new(r, KernelG01ReviewerProofAuthority);
        assert_eq!(
            authority.verify_designated_reviewer(&receipt, &proof, &record, "org", 150),
            Err(G05Error::ReviewerNotAuthorized)
        );
    }

    #[test]
    fn g11_outbox_retries_after_sink_failure_and_marks_delivery() {
        struct Fail;
        impl crate::G11MemoryAuditAuthority for Fail {
            fn append_memory_event(&self, _: &crate::AuditEvent) -> Result<(), G05Error> {
                Err(G05Error::AuditUnavailable)
            }
        }
        struct Accept;
        impl crate::G11MemoryAuditAuthority for Accept {
            fn append_memory_event(&self, e: &crate::AuditEvent) -> Result<(), G05Error> {
                assert_eq!(e.event_id, "evt1");
                assert_eq!(e.event_type, "memory.consent.granted");
                Ok(())
            }
        }
        let r = SqliteG05AuthorityRegistry::open_in_memory().unwrap();
        {
            let c = r.connection.lock().unwrap();
            c.execute(
                "INSERT INTO g05_authority_outbox
                 (event_id,event_type,aggregate_ref,tenant_ref,actor_ref,purpose,record_version,outcome,
                  correlation_ref,occurred_at,content_sha256,delivered_at)
                 VALUES('evt1','memory.consent.granted','consent:1','tenant:1','subject:1',
                  'TASK_CONTINUITY',1,'granted','trace:1',100,?1,NULL)",
                ["0".repeat(64)],
            )
            .unwrap();
        }
        assert_eq!(
            r.drain_g11_outbox(&Fail, 110, 10),
            Err(G05Error::AuditUnavailable)
        );
        assert_eq!(r.drain_g11_outbox(&Accept, 111, 10), Ok(1));
        assert_eq!(r.drain_g11_outbox(&Accept, 112, 10), Ok(0));
    }

    #[test]
    fn g05_operations_map_to_distinct_g02_capabilities() {
        assert_eq!(
            g05_capability(Operation::GrantEpisodicConsent),
            "g05.memory.consent.grant"
        );
        assert_eq!(
            g05_capability(Operation::WithdrawEpisodicConsent),
            "g05.memory.consent.withdraw"
        );
        assert_eq!(
            g05_capability(Operation::DesignateReviewer),
            "g05.memory.reviewer.designate"
        );
        assert_eq!(
            g05_capability(Operation::RevokeReviewerDesignation),
            "g05.memory.reviewer.revoke"
        );
    }
    #[test]
    fn operation_bound_approval_consumption_is_idempotent_only_for_exact_scope() {
        let r = SqliteG05AuthorityRegistry::open_in_memory().unwrap();
        {
            let c = r.connection.lock().unwrap();
            c.execute(
                "INSERT INTO g05_reviewer_designations VALUES
                 ('d-op','t-op','org-op','reviewer:op','key:op','admin',1,100,300,100,NULL)",
                [],
            ).unwrap();
        }
        let record = record_fixture("t-op", "org-op", "m-op", &"d".repeat(64));
        let receipt = receipt_fixture(&record, "approval:op", "proof:op");
        let designation = designation_fixture(
            "d-op", "t-op", "org-op", "reviewer:op", "key:op", 1, 100, 300,
        );
        assert_eq!(r.consume_approval_for_operation(&receipt, &designation, "activation:exact", 150), Ok(()));
        assert_eq!(r.consume_approval_for_operation(&receipt, &designation, "activation:exact", 151), Ok(()));
        assert_eq!(
            r.consume_approval_for_operation(&receipt, &designation, "activation:other", 152),
            Err(G05Error::ApprovalReplay)
        );
        let mut altered = receipt.clone();
        altered.proof_ref = "proof:altered".into();
        assert_eq!(
            r.consume_approval_for_operation(&altered, &designation, "activation:exact", 153),
            Err(G05Error::ApprovalReplay)
        );
    }

    #[test]
    fn legacy_consumption_schema_is_upgraded_without_losing_rows() {
        let c = Connection::open_in_memory().unwrap();
        c.execute_batch(
            "CREATE TABLE g05_consumed_reviewer_approvals(
               approval_ref TEXT PRIMARY KEY, receipt_digest BLOB NOT NULL CHECK(length(receipt_digest)=32),
               designation_ref TEXT NOT NULL, designation_version INTEGER NOT NULL, consumed_at INTEGER NOT NULL);
             INSERT INTO g05_consumed_reviewer_approvals
               VALUES('approval:legacy',zeroblob(32),'designation:legacy',1,100);"
        ).unwrap();
        let registry = SqliteG05AuthorityRegistry::from_connection(c).unwrap();
        let c = registry.connection.lock().unwrap();
        let has_column: bool = c.query_row(
            "SELECT EXISTS(SELECT 1 FROM pragma_table_info('g05_consumed_reviewer_approvals') WHERE name='operation_id')",
            [], |row| row.get(0),
        ).unwrap();
        assert!(has_column);
        let legacy: (String, Vec<u8>) = c.query_row(
            "SELECT operation_id,receipt_digest FROM g05_consumed_reviewer_approvals WHERE approval_ref='approval:legacy'",
            [], |row| Ok((row.get(0)?,row.get(1)?)),
        ).unwrap();
        assert_eq!(legacy.0, "legacy");
        assert_eq!(legacy.1, vec![0u8;32]);
    }


}
