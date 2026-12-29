//! Versioned encrypted canonical G05 record codec for the cognitive runtime.
//!
//! The complete canonical MemoryRecord (including actor and provenance) is
//! serialized canonically and sealed as ciphertext. Only the existing
//! content-free MemoryRecordMetadata remains outside the ciphertext.

use crate::memory_boundary::{
    BoundaryError, Classification as RuntimeClassification, EncryptedPayload, MemoryAssociatedData,
    MemoryClass as RuntimeMemoryClass, MemoryContentCipher,
    MemoryLifecycleState as RuntimeLifecycleState, MemoryRecordMetadata, Purpose as RuntimePurpose,
};
use iroka_g05_memory::{
    Classification, LifecycleState, MemoryClass, MemoryRecord, Purpose, CONTRACT_VERSION,
    RECORD_SCHEMA_ID,
};
use sha2::{Digest, Sha256};

const CANONICAL_RECORD_FORMAT_VERSION: u32 = 1;
const ASSOCIATED_DATA_SCHEMA_VERSION: u32 = 1;

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct CanonicalRecordEnvelope {
    format_version: u32,
    record: MemoryRecord,
}

/// Seal the complete canonical G05 record. The caller must already have
/// completed G01 authentication, tenant resolution and G02 authorization.
pub fn seal_canonical_record<C: MemoryContentCipher>(
    cipher: &C,
    metadata: &MemoryRecordMetadata,
    record: &MemoryRecord,
) -> Result<EncryptedPayload, BoundaryError> {
    validate_record_binding(metadata, record)?;
    let envelope = CanonicalRecordEnvelope {
        format_version: CANONICAL_RECORD_FORMAT_VERSION,
        record: record.clone(),
    };
    let plaintext = serde_jcs::to_vec(&envelope).map_err(|_| BoundaryError::IntegrityFailure)?;
    cipher.seal(&plaintext, &associated_data(metadata))
}

/// Reconstruct a canonical G05 record only from authenticated ciphertext.
/// Canonical re-encoding prevents alternate JSON representations from being
/// accepted as equivalent payloads.
pub fn open_canonical_record<C: MemoryContentCipher>(
    cipher: &C,
    metadata: &MemoryRecordMetadata,
    payload: &EncryptedPayload,
) -> Result<MemoryRecord, BoundaryError> {
    let plaintext = cipher.open(payload, &associated_data(metadata))?;
    let envelope: CanonicalRecordEnvelope =
        serde_json::from_slice(&plaintext).map_err(|_| BoundaryError::IntegrityFailure)?;
    if envelope.format_version != CANONICAL_RECORD_FORMAT_VERSION {
        return Err(BoundaryError::IntegrityFailure);
    }
    let canonical = serde_jcs::to_vec(&envelope).map_err(|_| BoundaryError::IntegrityFailure)?;
    if canonical != plaintext {
        return Err(BoundaryError::IntegrityFailure);
    }
    validate_record_binding(metadata, &envelope.record)?;
    Ok(envelope.record)
}

/// Validate all metadata/ciphertext bindings before a reconstructed record
/// may be passed to G01 proof verification or the G05 reviewer registry.
pub fn validate_record_binding(
    metadata: &MemoryRecordMetadata,
    record: &MemoryRecord,
) -> Result<(), BoundaryError> {
    let candidate = &record.candidate;
    let content_digest = iroka_g05_memory::sha256_hex(candidate.content.as_bytes());
    let provenance_bytes =
        serde_jcs::to_vec(&candidate.provenance).map_err(|_| BoundaryError::IntegrityFailure)?;
    let provenance_digest = hex_sha256(&provenance_bytes);

    if candidate.schema_id != RECORD_SCHEMA_ID
        || candidate.contract_version != CONTRACT_VERSION
        || candidate.memory_id != metadata.memory_id
        || candidate.tenant_ref != metadata.tenant_ref
        || candidate.subject_ref != metadata.subject_ref
        || candidate.memory_class != canonical_memory_class(metadata.memory_class)
        || candidate.purpose != canonical_purpose(metadata.purpose)
        || candidate.classification != canonical_classification(metadata.classification)
        || record.lifecycle_state != canonical_lifecycle(metadata.lifecycle_state)
        || candidate.content_sha256 != metadata.content_sha256
        || candidate.content_sha256 != content_digest
        || provenance_digest != metadata.provenance_sha256
        || candidate.record_version != metadata.record_version
        || candidate.expires_at != metadata.expires_at
        || candidate.retention_policy_ref != metadata.retention_policy_ref
        || candidate.episodic_opt_in_ref != metadata.episodic_consent_ref
        || record.approval_ref != metadata.approval_ref
    {
        return Err(BoundaryError::IntegrityFailure);
    }
    if candidate.memory_id.trim().is_empty()
        || candidate.tenant_ref.trim().is_empty()
        || candidate.subject_ref.trim().is_empty()
        || candidate.actor_ref.trim().is_empty()
        || candidate.actor_ref != candidate.provenance.recorded_by_ref
        || candidate.record_version == 0
        || record.updated_at < candidate.created_at
        || candidate.provenance.recorded_at < candidate.created_at
        || candidate.provenance.recorded_at > record.updated_at
        || candidate
            .expires_at
            .is_some_and(|expires| expires <= candidate.created_at)
        || record
            .approved_at
            .is_some_and(|approved| approved > record.updated_at)
        || (record.approved_at.is_some() != record.approved_by_ref.is_some())
        || (record.approved_at.is_some() != record.approval_ref.is_some())
    {
        return Err(BoundaryError::IntegrityFailure);
    }
    Ok(())
}

fn associated_data(metadata: &MemoryRecordMetadata) -> MemoryAssociatedData {
    MemoryAssociatedData {
        memory_id: metadata.memory_id.clone(),
        tenant_ref: metadata.tenant_ref.clone(),
        subject_ref: metadata.subject_ref.clone(),
        application_ref: metadata.application_ref.clone(),
        purpose: metadata.purpose,
        classification: metadata.classification,
        schema_version: ASSOCIATED_DATA_SCHEMA_VERSION,
        record_version: metadata.record_version,
    }
}

fn canonical_memory_class(value: RuntimeMemoryClass) -> MemoryClass {
    match value {
        RuntimeMemoryClass::Working => MemoryClass::Working,
        RuntimeMemoryClass::Episodic => MemoryClass::Episodic,
        RuntimeMemoryClass::Durable => MemoryClass::Durable,
    }
}

fn canonical_purpose(value: RuntimePurpose) -> Purpose {
    match value {
        RuntimePurpose::TaskContinuity => Purpose::TaskContinuity,
        RuntimePurpose::UserPreference => Purpose::UserPreference,
        RuntimePurpose::ProjectContext => Purpose::ProjectContext,
        RuntimePurpose::OrganizationalContext => Purpose::OrganizationalContext,
        RuntimePurpose::OperationalHistory => Purpose::OperationalHistory,
        RuntimePurpose::AuthorizedSystemAssurance => Purpose::AuthorizedSystemAssurance,
    }
}

fn canonical_classification(value: RuntimeClassification) -> Classification {
    match value {
        RuntimeClassification::Public => Classification::Public,
        RuntimeClassification::Internal => Classification::Internal,
        RuntimeClassification::Confidential => Classification::Confidential,
        RuntimeClassification::Restricted => Classification::Restricted,
    }
}

fn canonical_lifecycle(value: RuntimeLifecycleState) -> LifecycleState {
    match value {
        RuntimeLifecycleState::Proposed => LifecycleState::Proposed,
        RuntimeLifecycleState::PendingReview => LifecycleState::PendingReview,
        RuntimeLifecycleState::Active => LifecycleState::Active,
        RuntimeLifecycleState::Rejected => LifecycleState::Rejected,
        RuntimeLifecycleState::Restricted => LifecycleState::Restricted,
        RuntimeLifecycleState::CorrectionPending => LifecycleState::CorrectionPending,
        RuntimeLifecycleState::DeletionPending => LifecycleState::DeletionPending,
        RuntimeLifecycleState::Expired => LifecycleState::Expired,
        RuntimeLifecycleState::Deleted => LifecycleState::Deleted,
    }
}

fn hex_sha256(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut result = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        write!(&mut result, "{byte:02x}").expect("writing to String is infallible");
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::memory_boundary::MemoryContentCipher;

    struct IdentityCipher;

    impl MemoryContentCipher for IdentityCipher {
        fn seal(
            &self,
            plaintext: &[u8],
            _associated_data: &MemoryAssociatedData,
        ) -> Result<EncryptedPayload, BoundaryError> {
            Ok(EncryptedPayload {
                format_version: 1,
                algorithm: "test-only".into(),
                key_id: "test-key".into(),
                nonce: vec![0; 12],
                wrapped_data_key: vec![0; 32],
                ciphertext: plaintext.to_vec(),
            })
        }

        fn open(
            &self,
            payload: &EncryptedPayload,
            _associated_data: &MemoryAssociatedData,
        ) -> Result<Vec<u8>, BoundaryError> {
            Ok(payload.ciphertext.clone())
        }
    }

    fn fixture() -> (MemoryRecordMetadata, MemoryRecord) {
        let content = "canonical encrypted memory";
        let provenance = iroka_g05_memory::Provenance {
            kind: iroka_g05_memory::ProvenanceKind::UserExplicit,
            source_refs: vec!["source:1".into()],
            source_revision_refs: vec!["revision:1".into()],
            derived_from: vec![],
            recorded_by_ref: "actor:owner".into(),
            recorded_at: 100,
        };
        let record = MemoryRecord {
            candidate: iroka_g05_memory::MemoryCandidate {
                schema_id: RECORD_SCHEMA_ID.into(),
                contract_version: CONTRACT_VERSION.into(),
                memory_id: "memory:1".into(),
                tenant_ref: "tenant:1".into(),
                subject_ref: "organization:1".into(),
                actor_ref: "actor:owner".into(),
                memory_class: MemoryClass::Durable,
                content: content.into(),
                content_sha256: iroka_g05_memory::sha256_hex(content.as_bytes()),
                purpose: Purpose::OrganizationalContext,
                classification: Classification::Confidential,
                provenance: provenance.clone(),
                confidence_milli: Some(900),
                created_at: 100,
                expires_at: None,
                retention_policy_ref: "retention:1".into(),
                episodic_opt_in_ref: None,
                record_version: 3,
            },
            lifecycle_state: LifecycleState::PendingReview,
            approval_ref: None,
            approved_by_ref: None,
            approved_at: None,
            updated_at: 110,
        };
        let provenance_bytes = serde_jcs::to_vec(&provenance).unwrap();
        let metadata = MemoryRecordMetadata {
            memory_id: "memory:1".into(),
            tenant_ref: "tenant:1".into(),
            subject_ref: "organization:1".into(),
            application_ref: "application:1".into(),
            memory_class: RuntimeMemoryClass::Durable,
            purpose: RuntimePurpose::OrganizationalContext,
            classification: RuntimeClassification::Confidential,
            lifecycle_state: RuntimeLifecycleState::PendingReview,
            content_sha256: record.candidate.content_sha256.clone(),
            provenance_sha256: hex_sha256(&provenance_bytes),
            record_version: 3,
            expires_at: None,
            retention_policy_ref: "retention:1".into(),
            approval_ref: None,
            episodic_consent_ref: None,
        };
        (metadata, record)
    }

    #[test]
    fn canonical_record_round_trips_through_cipher_boundary() {
        let (metadata, record) = fixture();
        let payload = seal_canonical_record(&IdentityCipher, &metadata, &record).unwrap();
        let restored = open_canonical_record(&IdentityCipher, &metadata, &payload).unwrap();
        assert_eq!(restored, record);
    }

    #[test]
    fn altered_metadata_scope_or_provenance_is_rejected() {
        let (metadata, record) = fixture();
        let payload = seal_canonical_record(&IdentityCipher, &metadata, &record).unwrap();
        let mut wrong_tenant = metadata.clone();
        wrong_tenant.tenant_ref = "tenant:other".into();
        assert_eq!(
            open_canonical_record(&IdentityCipher, &wrong_tenant, &payload),
            Err(BoundaryError::IntegrityFailure)
        );
        let mut altered = record.clone();
        altered.candidate.provenance.recorded_by_ref = "actor:attacker".into();
        assert_eq!(
            validate_record_binding(&metadata, &altered),
            Err(BoundaryError::IntegrityFailure)
        );
        let mut altered_content = record;
        altered_content.candidate.content = "substituted plaintext".into();
        assert_eq!(
            validate_record_binding(&metadata, &altered_content),
            Err(BoundaryError::IntegrityFailure)
        );
    }
}
