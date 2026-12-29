//! Provider-neutral G11 checkpoint and read-only recovery contracts.
//!
//! No network client, signer, secret loader, database migration, or production
//! anchor is included. A production adapter must use an independently
//! administered trust domain. Checkpoints are integrity evidence, never authority.

use sha2::{Digest, Sha256};
#[cfg(test)]
use std::{collections::BTreeMap, sync::Mutex};

pub const CHECKPOINT_PROTOCOL_V1: &str = "IROKA-G11-CHECKPOINT-V1";
pub const G0_G11_CHAIN_FORMAT_V1: &str = "IROKA:G11:AUDIT-EVENT:V1";
pub const HASH_ALGORITHM_SHA256: &str = "SHA-256";
const DOMAIN: &[u8] = b"IROKA:G11:CHECKPOINT:V1\0";
const ZERO: [u8; 32] = [0; 32];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditHead {
    pub first_sequence: u64,
    pub last_sequence: u64,
    pub event_count: u64,
    pub head_event_hash: [u8; 32],
    pub chain_format: String,
}

impl AuditHead {
    pub fn validate(&self) -> Result<(), CheckpointError> {
        if self.first_sequence == 0
            || self.last_sequence < self.first_sequence
            || self.event_count == 0
            || self.chain_format.trim().is_empty()
        {
            return Err(CheckpointError::InvalidAuditHead);
        }
        let span = self
            .last_sequence
            .checked_sub(self.first_sequence)
            .and_then(|v| v.checked_add(1))
            .ok_or(CheckpointError::InvalidAuditHead)?;
        // PostgreSQL sequences may have gaps after rolled-back transactions.
        if self.event_count > span {
            return Err(CheckpointError::InvalidAuditHead);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckpointPayload {
    pub protocol: String,
    pub stream_id: String,
    pub checkpoint_number: u64,
    pub first_sequence: u64,
    pub last_sequence: u64,
    pub event_count: u64,
    pub head_event_hash: [u8; 32],
    pub previous_checkpoint_digest: [u8; 32],
    pub chain_format: String,
    pub hash_algorithm: String,
    pub created_at_unix_seconds: u64,
}

impl CheckpointPayload {
    pub fn validate(&self) -> Result<(), CheckpointError> {
        if self.protocol != CHECKPOINT_PROTOCOL_V1
            || self.stream_id.trim().is_empty()
            || self.stream_id.len() > 256
            || self.checkpoint_number == 0
            || self.chain_format.trim().is_empty()
            || self.chain_format.len() > 128
            || self.hash_algorithm != HASH_ALGORITHM_SHA256
        {
            return Err(CheckpointError::InvalidPayload);
        }
        AuditHead {
            first_sequence: self.first_sequence,
            last_sequence: self.last_sequence,
            event_count: self.event_count,
            head_event_hash: self.head_event_hash,
            chain_format: self.chain_format.clone(),
        }
        .validate()
        .map_err(|_| CheckpointError::InvalidPayload)?;
        if (self.checkpoint_number == 1 && self.previous_checkpoint_digest != ZERO)
            || (self.checkpoint_number > 1 && self.previous_checkpoint_digest == ZERO)
        {
            return Err(CheckpointError::InvalidPredecessor);
        }
        Ok(())
    }

    /// Fixed-order, length-prefixed encoding; independent of JSON/map ordering.
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, CheckpointError> {
        self.validate()?;
        let mut out = Vec::with_capacity(256);
        out.extend_from_slice(DOMAIN);
        push_bytes(&mut out, self.protocol.as_bytes())?;
        push_bytes(&mut out, self.stream_id.as_bytes())?;
        out.extend_from_slice(&self.checkpoint_number.to_be_bytes());
        out.extend_from_slice(&self.first_sequence.to_be_bytes());
        out.extend_from_slice(&self.last_sequence.to_be_bytes());
        out.extend_from_slice(&self.event_count.to_be_bytes());
        out.extend_from_slice(&self.head_event_hash);
        out.extend_from_slice(&self.previous_checkpoint_digest);
        push_bytes(&mut out, self.chain_format.as_bytes())?;
        push_bytes(&mut out, self.hash_algorithm.as_bytes())?;
        out.extend_from_slice(&self.created_at_unix_seconds.to_be_bytes());
        Ok(out)
    }

    pub fn digest(&self) -> Result<[u8; 32], CheckpointError> {
        Ok(Sha256::digest(self.canonical_bytes()?).into())
    }
}

fn push_bytes(out: &mut Vec<u8>, value: &[u8]) -> Result<(), CheckpointError> {
    let len = u32::try_from(value.len()).map_err(|_| CheckpointError::InvalidPayload)?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(value);
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckpointRecord {
    pub payload: CheckpointPayload,
    pub digest: [u8; 32],
}

impl CheckpointRecord {
    pub fn new(payload: CheckpointPayload) -> Result<Self, CheckpointError> {
        let digest = payload.digest()?;
        Ok(Self { payload, digest })
    }

    pub fn verify(&self) -> Result<(), CheckpointError> {
        if self.payload.digest()? != self.digest {
            return Err(CheckpointError::DigestMismatch);
        }
        Ok(())
    }
}

pub struct CheckpointBuilder;

impl CheckpointBuilder {
    pub fn build(
        stream_id: impl Into<String>,
        checkpoint_number: u64,
        head: &AuditHead,
        previous_checkpoint_digest: [u8; 32],
        created_at_unix_seconds: u64,
    ) -> Result<CheckpointRecord, CheckpointError> {
        head.validate()?;
        CheckpointRecord::new(CheckpointPayload {
            protocol: CHECKPOINT_PROTOCOL_V1.to_owned(),
            stream_id: stream_id.into(),
            checkpoint_number,
            first_sequence: head.first_sequence,
            last_sequence: head.last_sequence,
            event_count: head.event_count,
            head_event_hash: head.head_event_hash,
            previous_checkpoint_digest,
            chain_format: head.chain_format.clone(),
            hash_algorithm: HASH_ALGORITHM_SHA256.to_owned(),
            created_at_unix_seconds,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AnchorHead {
    pub checkpoint_number: u64,
    pub checkpoint_digest: [u8; 32],
    pub last_sequence: u64,
    pub head_event_hash: [u8; 32],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AnchorAppendOutcome {
    Inserted,
    AlreadyPresent,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AnchorError {
    InvalidCheckpoint,
    SequenceConflict,
    CheckpointGap,
    PreviousDigestMismatch,
    Unavailable,
}

/// Append must be linearizable per stream. Same-number/same-digest retries are
/// idempotent; conflicting payloads, gaps and predecessor mismatches are denied.
/// Reads must come from the independent anchor trust domain.
pub trait CheckpointAnchor: Send + Sync {
    fn append_checkpoint(
        &self,
        record: &CheckpointRecord,
    ) -> Result<AnchorAppendOutcome, AnchorError>;
    fn high_water(&self, stream_id: &str) -> Result<Option<AnchorHead>, AnchorError>;
    /// Returns the complete retained history from genesis, never a silent prefix.
    fn checkpoint_history(&self, stream_id: &str) -> Result<Vec<CheckpointRecord>, AnchorError>;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedAuditHead {
    pub stream_id: String,
    pub head: AuditHead,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChainReadError {
    Unavailable,
    IntegrityFailure,
}

/// A verified chain head and prefix result read from one consistent storage snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedAuditSnapshot {
    pub head: Option<VerifiedAuditHead>,
    pub prefix_matches: bool,
}

/// Implementations must verify the entire primary event chain from genesis.
/// The combined operation must verify the head and anchored prefix in one
/// storage snapshot; recovery must never combine observations from different
/// database states.
pub trait AuditChainReader: Send + Sync {
    fn verify_chain_from_genesis(&self) -> Result<Option<VerifiedAuditHead>, ChainReadError>;
    fn verify_prefix_head(
        &self,
        sequence: u64,
        expected_hash: &[u8; 32],
    ) -> Result<bool, ChainReadError>;
    fn verify_chain_and_prefix(
        &self,
        sequence: u64,
        expected_hash: &[u8; 32],
    ) -> Result<VerifiedAuditSnapshot, ChainReadError>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckpointError {
    InvalidPayload,
    InvalidAuditHead,
    InvalidPredecessor,
    DigestMismatch,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoveryError {
    AnchorUnavailable,
    AnchorHistoryEmpty,
    AnchorHistoryInvalid,
    AnchorHighWaterMismatch,
    LocalChainUnavailable,
    LocalChainInvalid,
    LocalChainMissing,
    LocalRollbackOrTruncation,
    LocalPrefixMismatch,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryReport {
    pub stream_id: String,
    pub verified_checkpoint_number: u64,
    pub verified_checkpoint_digest: [u8; 32],
    pub anchored_sequence: u64,
    pub local_sequence: u64,
    pub local_ahead_of_anchor: bool,
}

/// Read-only verification. Never writes, repairs, resets, or authorizes dispatch.
/// A local unanchored tail is reported; rollback or mismatch fails closed.
pub struct RecoveryVerifier;

impl RecoveryVerifier {
    pub fn verify(
        stream_id: &str,
        local: &dyn AuditChainReader,
        anchor: &dyn CheckpointAnchor,
    ) -> Result<RecoveryReport, RecoveryError> {
        if stream_id.trim().is_empty() || stream_id.len() > 256 {
            return Err(RecoveryError::AnchorHistoryInvalid);
        }
        let history = anchor
            .checkpoint_history(stream_id)
            .map_err(|_| RecoveryError::AnchorUnavailable)?;
        if history.is_empty() {
            return Err(RecoveryError::AnchorHistoryEmpty);
        }

        let mut previous_digest = ZERO;
        let mut previous_sequence = 0_u64;
        let mut previous_event_count = 0_u64;
        let mut expected_first_sequence = None;
        let mut expected_chain_format: Option<&str> = None;
        for (index, record) in history.iter().enumerate() {
            record
                .verify()
                .map_err(|_| RecoveryError::AnchorHistoryInvalid)?;
            let number = u64::try_from(index)
                .ok()
                .and_then(|v| v.checked_add(1))
                .ok_or(RecoveryError::AnchorHistoryInvalid)?;
            let p = &record.payload;
            if p.stream_id != stream_id
                || p.checkpoint_number != number
                || p.previous_checkpoint_digest != previous_digest
                || p.last_sequence <= previous_sequence
                || p.event_count <= previous_event_count
                || expected_first_sequence.is_some_and(|first| first != p.first_sequence)
                || expected_chain_format.is_some_and(|format| format != p.chain_format)
            {
                return Err(RecoveryError::AnchorHistoryInvalid);
            }
            expected_first_sequence = Some(p.first_sequence);
            expected_chain_format = Some(&p.chain_format);
            previous_digest = record.digest;
            previous_sequence = p.last_sequence;
            previous_event_count = p.event_count;
        }
        let last = history.last().ok_or(RecoveryError::AnchorHistoryEmpty)?;
        let high = anchor
            .high_water(stream_id)
            .map_err(|_| RecoveryError::AnchorUnavailable)?
            .ok_or(RecoveryError::AnchorHistoryEmpty)?;
        if high.checkpoint_number != last.payload.checkpoint_number
            || high.checkpoint_digest != last.digest
            || high.last_sequence != last.payload.last_sequence
            || high.head_event_hash != last.payload.head_event_hash
        {
            return Err(RecoveryError::AnchorHighWaterMismatch);
        }

        // The chain head and anchored-prefix check must come from the same
        // storage snapshot. Separate reads permit a privileged rewrite or
        // rollback between observations and can produce a false recovery pass.
        let snapshot = local
            .verify_chain_and_prefix(high.last_sequence, &high.head_event_hash)
            .map_err(map_chain_error)?;
        let local_head = snapshot.head.ok_or(RecoveryError::LocalChainMissing)?;
        if local_head.stream_id != stream_id
            || local_head.head.first_sequence != last.payload.first_sequence
            || local_head.head.chain_format != last.payload.chain_format
        {
            return Err(RecoveryError::LocalChainInvalid);
        }
        local_head
            .head
            .validate()
            .map_err(|_| RecoveryError::LocalChainInvalid)?;
        if local_head.head.last_sequence < high.last_sequence {
            return Err(RecoveryError::LocalRollbackOrTruncation);
        }
        if !snapshot.prefix_matches {
            return Err(RecoveryError::LocalPrefixMismatch);
        }
        if local_head.head.last_sequence == high.last_sequence
            && local_head.head.head_event_hash != high.head_event_hash
        {
            return Err(RecoveryError::LocalPrefixMismatch);
        }
        Ok(RecoveryReport {
            stream_id: stream_id.to_owned(),
            verified_checkpoint_number: high.checkpoint_number,
            verified_checkpoint_digest: high.checkpoint_digest,
            anchored_sequence: high.last_sequence,
            local_sequence: local_head.head.last_sequence,
            local_ahead_of_anchor: local_head.head.last_sequence > high.last_sequence,
        })
    }
}

fn map_chain_error(error: ChainReadError) -> RecoveryError {
    match error {
        ChainReadError::Unavailable => RecoveryError::LocalChainUnavailable,
        ChainReadError::IntegrityFailure => RecoveryError::LocalChainInvalid,
    }
}

/// Test-only deterministic anchor. It is not an independent witness or a
/// production implementation.
#[cfg(test)]
#[derive(Default)]
struct MemoryAnchor {
    streams: Mutex<BTreeMap<String, Vec<CheckpointRecord>>>,
}

#[cfg(test)]
impl CheckpointAnchor for MemoryAnchor {
    fn append_checkpoint(
        &self,
        record: &CheckpointRecord,
    ) -> Result<AnchorAppendOutcome, AnchorError> {
        record
            .verify()
            .map_err(|_| AnchorError::InvalidCheckpoint)?;
        let p = &record.payload;
        let mut streams = self.streams.lock().map_err(|_| AnchorError::Unavailable)?;
        let history = streams.entry(p.stream_id.clone()).or_default();
        if let Some(old) = history
            .iter()
            .find(|item| item.payload.checkpoint_number == p.checkpoint_number)
        {
            return if old.digest == record.digest {
                Ok(AnchorAppendOutcome::AlreadyPresent)
            } else {
                Err(AnchorError::SequenceConflict)
            };
        }
        let expected = u64::try_from(history.len())
            .ok()
            .and_then(|v| v.checked_add(1))
            .ok_or(AnchorError::CheckpointGap)?;
        if p.checkpoint_number != expected {
            return Err(AnchorError::CheckpointGap);
        }
        let (previous, sequence) = history
            .last()
            .map_or((ZERO, 0), |r| (r.digest, r.payload.last_sequence));
        if p.previous_checkpoint_digest != previous {
            return Err(AnchorError::PreviousDigestMismatch);
        }
        if p.last_sequence <= sequence {
            return Err(AnchorError::SequenceConflict);
        }
        if let Some(last) = history.last() {
            if p.first_sequence != last.payload.first_sequence
                || p.chain_format != last.payload.chain_format
                || p.event_count <= last.payload.event_count
            {
                return Err(AnchorError::SequenceConflict);
            }
        }
        history.push(record.clone());
        Ok(AnchorAppendOutcome::Inserted)
    }

    fn high_water(&self, stream_id: &str) -> Result<Option<AnchorHead>, AnchorError> {
        let streams = self.streams.lock().map_err(|_| AnchorError::Unavailable)?;
        Ok(streams
            .get(stream_id)
            .and_then(|h| h.last())
            .map(|r| AnchorHead {
                checkpoint_number: r.payload.checkpoint_number,
                checkpoint_digest: r.digest,
                last_sequence: r.payload.last_sequence,
                head_event_hash: r.payload.head_event_hash,
            }))
    }

    fn checkpoint_history(&self, stream_id: &str) -> Result<Vec<CheckpointRecord>, AnchorError> {
        let streams = self.streams.lock().map_err(|_| AnchorError::Unavailable)?;
        Ok(streams.get(stream_id).cloned().unwrap_or_default())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TestChain {
        stream: String,
        head: Option<AuditHead>,
        prefix: Option<(u64, [u8; 32])>,
        error: Option<ChainReadError>,
    }
    impl AuditChainReader for TestChain {
        fn verify_chain_from_genesis(&self) -> Result<Option<VerifiedAuditHead>, ChainReadError> {
            if let Some(e) = self.error {
                return Err(e);
            }
            Ok(self.head.clone().map(|head| VerifiedAuditHead {
                stream_id: self.stream.clone(),
                head,
            }))
        }
        fn verify_prefix_head(&self, seq: u64, hash: &[u8; 32]) -> Result<bool, ChainReadError> {
            if let Some(e) = self.error {
                return Err(e);
            }
            Ok(self.prefix == Some((seq, *hash)))
        }
        fn verify_chain_and_prefix(
            &self,
            seq: u64,
            hash: &[u8; 32],
        ) -> Result<VerifiedAuditSnapshot, ChainReadError> {
            if let Some(e) = self.error {
                return Err(e);
            }
            Ok(VerifiedAuditSnapshot {
                head: self.head.clone().map(|head| VerifiedAuditHead {
                    stream_id: self.stream.clone(),
                    head,
                }),
                prefix_matches: self.prefix == Some((seq, *hash)),
            })
        }
    }

    fn head(last: u64, count: u64, hash: u8) -> AuditHead {
        AuditHead {
            first_sequence: 1,
            last_sequence: last,
            event_count: count,
            head_event_hash: [hash; 32],
            chain_format: G0_G11_CHAIN_FORMAT_V1.to_owned(),
        }
    }
    fn record(n: u64, last: u64, count: u64, hash: u8, prev: [u8; 32]) -> CheckpointRecord {
        CheckpointBuilder::build(
            "stream:test",
            n,
            &head(last, count, hash),
            prev,
            1_700_000_000 + n,
        )
        .unwrap()
    }
    fn anchored() -> (MemoryAnchor, CheckpointRecord) {
        let a = MemoryAnchor::default();
        let one = record(1, 10, 9, 10, ZERO);
        assert_eq!(a.append_checkpoint(&one), Ok(AnchorAppendOutcome::Inserted));
        let two = record(2, 20, 18, 20, one.digest);
        assert_eq!(a.append_checkpoint(&two), Ok(AnchorAppendOutcome::Inserted));
        (a, two)
    }
    fn chain(last: u64, count: u64, hash: u8, prefix_hash: u8) -> TestChain {
        TestChain {
            stream: "stream:test".to_owned(),
            head: Some(head(last, count, hash)),
            prefix: Some((20, [prefix_hash; 32])),
            error: None,
        }
    }

    #[test]
    fn canonical_encoding_and_digest_are_deterministic() {
        let a = record(1, 10, 9, 10, ZERO);
        let b = record(1, 10, 9, 10, ZERO);
        assert_eq!(a.payload.canonical_bytes(), b.payload.canonical_bytes());
        assert_eq!(a.digest, b.digest);
        assert!(a.payload.canonical_bytes().unwrap().starts_with(DOMAIN));
    }

    #[test]
    fn event_sequence_gaps_are_allowed_but_impossible_counts_are_rejected() {
        assert!(head(10, 9, 10).validate().is_ok());
        assert_eq!(
            head(10, 11, 10).validate(),
            Err(CheckpointError::InvalidAuditHead)
        );
    }

    #[test]
    fn malformed_predecessors_are_rejected() {
        let mut first = record(1, 10, 10, 10, ZERO).payload;
        first.previous_checkpoint_digest = [1; 32];
        assert_eq!(first.validate(), Err(CheckpointError::InvalidPredecessor));
        let mut next = record(2, 20, 10, 20, [1; 32]).payload;
        next.previous_checkpoint_digest = ZERO;
        assert_eq!(next.validate(), Err(CheckpointError::InvalidPredecessor));
    }

    #[test]
    fn anchor_append_is_idempotent_and_rejects_equivocation() {
        let a = MemoryAnchor::default();
        let first = record(1, 10, 10, 10, ZERO);
        assert_eq!(
            a.append_checkpoint(&first),
            Ok(AnchorAppendOutcome::Inserted)
        );
        assert_eq!(
            a.append_checkpoint(&first),
            Ok(AnchorAppendOutcome::AlreadyPresent)
        );
        assert_eq!(
            a.append_checkpoint(&record(1, 10, 9, 11, ZERO)),
            Err(AnchorError::SequenceConflict)
        );
    }

    #[test]
    fn anchor_rejects_gaps_wrong_predecessors_and_non_monotonic_heads() {
        let a = MemoryAnchor::default();
        assert_eq!(
            a.append_checkpoint(&record(2, 20, 20, 20, [1; 32])),
            Err(AnchorError::CheckpointGap)
        );
        let first = record(1, 10, 10, 10, ZERO);
        a.append_checkpoint(&first).unwrap();
        assert_eq!(
            a.append_checkpoint(&record(2, 20, 20, 20, [9; 32])),
            Err(AnchorError::PreviousDigestMismatch)
        );
        assert_eq!(
            a.append_checkpoint(&record(2, 9, 9, 9, first.digest)),
            Err(AnchorError::SequenceConflict)
        );
    }

    #[test]
    fn anchor_rejects_non_monotonic_event_counts_and_chain_identity() {
        let a = MemoryAnchor::default();
        let first = record(1, 10, 9, 10, ZERO);
        a.append_checkpoint(&first).unwrap();
        let lower_count = record(2, 20, 8, 20, first.digest);
        assert_eq!(
            a.append_checkpoint(&lower_count),
            Err(AnchorError::SequenceConflict)
        );
        let wrong_format_head = AuditHead {
            first_sequence: 2,
            last_sequence: 20,
            event_count: 18,
            head_event_hash: [20; 32],
            chain_format: "different-chain".to_owned(),
        };
        let wrong_format = CheckpointBuilder::build(
            "stream:test",
            2,
            &wrong_format_head,
            first.digest,
            1_700_000_002,
        )
        .unwrap();
        assert_eq!(
            a.append_checkpoint(&wrong_format),
            Err(AnchorError::SequenceConflict)
        );
    }

    #[test]
    fn checkpoint_digest_detects_payload_tampering() {
        let mut r = record(1, 10, 10, 10, ZERO);
        r.payload.head_event_hash = [99; 32];
        assert_eq!(r.verify(), Err(CheckpointError::DigestMismatch));
    }

    struct SplitReadTrap {
        chain: TestChain,
    }
    impl AuditChainReader for SplitReadTrap {
        fn verify_chain_from_genesis(&self) -> Result<Option<VerifiedAuditHead>, ChainReadError> {
            self.chain.verify_chain_from_genesis()
        }
        fn verify_prefix_head(&self, seq: u64, hash: &[u8; 32]) -> Result<bool, ChainReadError> {
            self.chain.verify_prefix_head(seq, hash)
        }
        fn verify_chain_and_prefix(
            &self,
            _seq: u64,
            _hash: &[u8; 32],
        ) -> Result<VerifiedAuditSnapshot, ChainReadError> {
            Ok(VerifiedAuditSnapshot {
                head: self.chain.head.clone().map(|head| VerifiedAuditHead {
                    stream_id: self.chain.stream.clone(),
                    head,
                }),
                prefix_matches: true,
            })
        }
    }

    #[test]
    fn recovery_uses_single_snapshot_result_for_head_and_prefix() {
        let (anchor, _) = anchored();
        let split = SplitReadTrap {
            chain: chain(20, 18, 20, 99),
        };
        let report = RecoveryVerifier::verify("stream:test", &split, &anchor).unwrap();
        assert_eq!(report.anchored_sequence, 20);
    }

    #[test]
    fn recovery_accepts_exact_match_and_reports_unanchored_tail() {
        let (a, last) = anchored();
        let exact = chain(20, 18, 20, 20);
        let report = RecoveryVerifier::verify("stream:test", &exact, &a).unwrap();
        assert_eq!(report.verified_checkpoint_number, 2);
        assert_eq!(report.verified_checkpoint_digest, last.digest);
        assert!(!report.local_ahead_of_anchor);
        let ahead = chain(25, 23, 25, 20);
        assert!(
            RecoveryVerifier::verify("stream:test", &ahead, &a)
                .unwrap()
                .local_ahead_of_anchor
        );
    }

    #[test]
    fn recovery_detects_rollback_truncation_and_forked_prefix() {
        let (a, _) = anchored();
        assert_eq!(
            RecoveryVerifier::verify("stream:test", &chain(19, 17, 19, 20), &a),
            Err(RecoveryError::LocalRollbackOrTruncation)
        );
        assert_eq!(
            RecoveryVerifier::verify("stream:test", &chain(20, 18, 99, 99), &a),
            Err(RecoveryError::LocalPrefixMismatch)
        );
    }

    #[test]
    fn recovery_detects_corrupt_history_and_high_water_disagreement() {
        let (a, _) = anchored();
        let mut history = a.checkpoint_history("stream:test").unwrap();
        history[0].payload.head_event_hash = [77; 32];
        let corrupt = MemoryAnchor::default();
        corrupt
            .streams
            .lock()
            .unwrap()
            .insert("stream:test".to_owned(), history);
        assert_eq!(
            RecoveryVerifier::verify("stream:test", &chain(20, 18, 20, 20), &corrupt),
            Err(RecoveryError::AnchorHistoryInvalid)
        );
        let empty = MemoryAnchor::default();
        assert_eq!(
            RecoveryVerifier::verify("stream:test", &chain(20, 18, 20, 20), &empty),
            Err(RecoveryError::AnchorHistoryEmpty)
        );
    }

    #[test]
    fn recovery_rejects_non_monotonic_anchor_history_even_when_records_are_well_formed() {
        let first = record(1, 10, 9, 10, ZERO);
        let second = record(2, 20, 8, 20, first.digest);
        let corrupt = MemoryAnchor::default();
        corrupt
            .streams
            .lock()
            .unwrap()
            .insert("stream:test".to_owned(), vec![first, second]);
        assert_eq!(
            RecoveryVerifier::verify("stream:test", &chain(20, 18, 20, 20), &corrupt),
            Err(RecoveryError::AnchorHistoryInvalid)
        );
    }

    struct DivergentHighWater<'a>(&'a MemoryAnchor);
    impl CheckpointAnchor for DivergentHighWater<'_> {
        fn append_checkpoint(
            &self,
            record: &CheckpointRecord,
        ) -> Result<AnchorAppendOutcome, AnchorError> {
            self.0.append_checkpoint(record)
        }
        fn high_water(&self, stream_id: &str) -> Result<Option<AnchorHead>, AnchorError> {
            Ok(self.0.high_water(stream_id)?.map(|mut head| {
                head.checkpoint_digest[0] ^= 0xff;
                head
            }))
        }
        fn checkpoint_history(
            &self,
            stream_id: &str,
        ) -> Result<Vec<CheckpointRecord>, AnchorError> {
            self.0.checkpoint_history(stream_id)
        }
    }

    #[test]
    fn recovery_rejects_high_water_disagreement_with_retained_history() {
        let (anchor, _) = anchored();
        let divergent = DivergentHighWater(&anchor);
        assert_eq!(
            RecoveryVerifier::verify("stream:test", &chain(20, 18, 20, 20), &divergent),
            Err(RecoveryError::AnchorHighWaterMismatch)
        );
    }

    #[test]
    fn recovery_fails_closed_for_missing_local_chain_or_unavailable_reader() {
        let (a, _) = anchored();
        let missing = TestChain {
            head: None,
            ..chain(20, 18, 20, 20)
        };
        assert_eq!(
            RecoveryVerifier::verify("stream:test", &missing, &a),
            Err(RecoveryError::LocalChainMissing)
        );
        let down = TestChain {
            error: Some(ChainReadError::Unavailable),
            ..missing
        };
        assert_eq!(
            RecoveryVerifier::verify("stream:test", &down, &a),
            Err(RecoveryError::LocalChainUnavailable)
        );
    }
}
