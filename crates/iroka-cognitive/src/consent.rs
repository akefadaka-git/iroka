//! Verifier-backed provider consent primitives.
//!
//! This module is intentionally not wired into CognitiveRuntime or HTTP v1.
//! External-provider execution remains disabled until verified trust configuration,
//! a durable atomic consent ledger, and the provider registry are composed together.

use ed25519_dalek::{Signature, Verifier, VerifyingKey};

const MAX_FIELD_BYTES: usize = 512;
const MAX_CONSENT_TTL_SECS: u64 = 30 * 24 * 60 * 60;
const CLOCK_SKEW_SECS: u64 = 30;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProviderConsentPayload {
    pub consent_id: String,
    pub principal_subject: String,
    pub provider_id: String,
    pub capability: String,
    pub resource: String,
    pub issued_at: u64,
    pub expires_at: u64,
    pub nonce: String,
    pub key_id: String,
}

impl ProviderConsentPayload {
    /// Canonical, unambiguous signing representation (length-prefixed UTF-8
    /// fields followed by fixed-width big-endian timestamps).
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut bytes = b"IROKA_PROVIDER_CONSENT_V1\0".to_vec();
        for field in [
            self.consent_id.as_str(),
            self.principal_subject.as_str(),
            self.provider_id.as_str(),
            self.capability.as_str(),
            self.resource.as_str(),
            self.nonce.as_str(),
            self.key_id.as_str(),
        ] {
            let field = field.as_bytes();
            let field_len = u64::try_from(field.len()).unwrap_or(u64::MAX);
            bytes.extend_from_slice(&field_len.to_be_bytes());
            bytes.extend_from_slice(field);
        }
        bytes.extend_from_slice(&self.issued_at.to_be_bytes());
        bytes.extend_from_slice(&self.expires_at.to_be_bytes());
        bytes
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedProviderConsent {
    pub payload: ProviderConsentPayload,
    pub signature: [u8; 64],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustedConsentKey {
    pub key_id: String,
    pub public_key: [u8; 32],
    pub not_before: u64,
    pub not_after: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConsentVerificationError {
    Malformed,
    UnknownKey,
    KeyOutsideValidity,
    InvalidSignature,
    WrongPrincipal,
    WrongProvider,
    WrongCapability,
    WrongResource,
    NotYetValid,
    Expired,
    ExcessiveLifetime,
    Revoked,
    Replay,
    LedgerUnavailable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConsentLedgerError {
    UnknownConsent,
    Expired,
    Revoked,
    Replay,
    Unavailable,
}

/// The implementation must atomically check revocation and claim the consent
/// tuple in one durable transaction. This closes the revocation/replay TOCTOU
/// window and prevents concurrent duplicate requests from both being accepted.
pub trait ConsentLedger: Send + Sync {
    fn claim_if_active_once(
        &self,
        consent_id: &str,
        nonce: &str,
        request_id: &str,
        now: u64,
    ) -> Result<(), ConsentLedgerError>;
}

#[derive(Debug, Clone)]
struct ConsentKey {
    key_id: String,
    key: VerifyingKey,
    not_before: u64,
    not_after: u64,
}

/// Trust keys are installed only by crate-internal composition after verifying
/// the deployment's signed trust configuration. This constructor is not public.
#[allow(dead_code)] // Deliberately staged; external-provider execution remains disabled.
pub(crate) struct ProviderConsentVerifier<L> {
    keys: Vec<ConsentKey>,
    ledger: L,
}

#[allow(dead_code)] // Deliberately staged; runtime wiring awaits durable ledger composition.
impl<L: ConsentLedger> ProviderConsentVerifier<L> {
    pub(crate) fn new(
        trusted_keys: Vec<TrustedConsentKey>,
        ledger: L,
    ) -> Result<Self, ConsentVerificationError> {
        if trusted_keys.is_empty() {
            return Err(ConsentVerificationError::UnknownKey);
        }
        let mut keys = Vec::with_capacity(trusted_keys.len());
        for trusted in trusted_keys {
            if !valid_field(&trusted.key_id)
                || trusted.not_before >= trusted.not_after
                || keys
                    .iter()
                    .any(|key: &ConsentKey| key.key_id == trusted.key_id)
            {
                return Err(ConsentVerificationError::Malformed);
            }
            let key = VerifyingKey::from_bytes(&trusted.public_key)
                .map_err(|_| ConsentVerificationError::Malformed)?;
            keys.push(ConsentKey {
                key_id: trusted.key_id,
                key,
                not_before: trusted.not_before,
                not_after: trusted.not_after,
            });
        }
        Ok(Self { keys, ledger })
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn verify_and_claim(
        &self,
        signed: &SignedProviderConsent,
        principal_subject: &str,
        provider_id: &str,
        capability: &str,
        resource: &str,
        request_id: &str,
        now: u64,
    ) -> Result<VerifiedProviderConsent, ConsentVerificationError> {
        let payload = &signed.payload;
        for field in [
            payload.consent_id.as_str(),
            payload.principal_subject.as_str(),
            payload.provider_id.as_str(),
            payload.capability.as_str(),
            payload.resource.as_str(),
            payload.nonce.as_str(),
            payload.key_id.as_str(),
            principal_subject,
            provider_id,
            capability,
            resource,
            request_id,
        ] {
            if !valid_field(field) {
                return Err(ConsentVerificationError::Malformed);
            }
        }
        if payload.principal_subject != principal_subject {
            return Err(ConsentVerificationError::WrongPrincipal);
        }
        if payload.provider_id != provider_id {
            return Err(ConsentVerificationError::WrongProvider);
        }
        if payload.capability != capability {
            return Err(ConsentVerificationError::WrongCapability);
        }
        if payload.resource != resource {
            return Err(ConsentVerificationError::WrongResource);
        }
        if payload.issued_at > now.saturating_add(CLOCK_SKEW_SECS) {
            return Err(ConsentVerificationError::NotYetValid);
        }
        if payload.expires_at <= now {
            return Err(ConsentVerificationError::Expired);
        }
        if payload.expires_at <= payload.issued_at
            || payload.expires_at - payload.issued_at > MAX_CONSENT_TTL_SECS
        {
            return Err(ConsentVerificationError::ExcessiveLifetime);
        }
        let key = self
            .keys
            .iter()
            .find(|key| key.key_id == payload.key_id)
            .ok_or(ConsentVerificationError::UnknownKey)?;
        if now < key.not_before
            || now >= key.not_after
            || payload.issued_at < key.not_before
            || payload.issued_at >= key.not_after
        {
            return Err(ConsentVerificationError::KeyOutsideValidity);
        }
        let signature = Signature::from_bytes(&signed.signature);
        key.key
            .verify(&payload.signing_bytes(), &signature)
            .map_err(|_| ConsentVerificationError::InvalidSignature)?;
        self.ledger
            .claim_if_active_once(&payload.consent_id, &payload.nonce, request_id, now)
            .map_err(|error| match error {
                ConsentLedgerError::UnknownConsent => ConsentVerificationError::LedgerUnavailable,
                ConsentLedgerError::Expired => ConsentVerificationError::Expired,
                ConsentLedgerError::Revoked => ConsentVerificationError::Revoked,
                ConsentLedgerError::Replay => ConsentVerificationError::Replay,
                ConsentLedgerError::Unavailable => ConsentVerificationError::LedgerUnavailable,
            })?;
        Ok(VerifiedProviderConsent {
            consent_id: payload.consent_id.clone(),
            principal_subject: payload.principal_subject.clone(),
            provider_id: payload.provider_id.clone(),
            capability: payload.capability.clone(),
            resource: payload.resource.clone(),
            expires_at: payload.expires_at,
        })
    }
}

fn valid_field(value: &str) -> bool {
    !value.trim().is_empty()
        && value.len() <= MAX_FIELD_BYTES
        && !value.chars().any(char::is_control)
}

/// Opaque proof that signature, scope, validity, revocation and replay checks passed.
/// Fields are private so callers cannot manufacture verified consent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedProviderConsent {
    consent_id: String,
    principal_subject: String,
    provider_id: String,
    capability: String,
    resource: String,
    expires_at: u64,
}

impl VerifiedProviderConsent {
    pub fn consent_id(&self) -> &str {
        &self.consent_id
    }
    pub fn principal_subject(&self) -> &str {
        &self.principal_subject
    }
    pub fn provider_id(&self) -> &str {
        &self.provider_id
    }
    pub fn capability(&self) -> &str {
        &self.capability
    }
    pub fn resource(&self) -> &str {
        &self.resource
    }
    pub fn expires_at(&self) -> u64 {
        self.expires_at
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use std::{collections::HashSet, sync::Mutex};

    #[derive(Default)]
    struct MemoryLedger {
        revoked: HashSet<String>,
        claims: Mutex<HashSet<(String, String, String)>>,
        unavailable: bool,
    }

    impl ConsentLedger for MemoryLedger {
        fn claim_if_active_once(
            &self,
            id: &str,
            nonce: &str,
            request: &str,
            _now: u64,
        ) -> Result<(), ConsentLedgerError> {
            if self.unavailable {
                return Err(ConsentLedgerError::Unavailable);
            }
            if self.revoked.contains(id) {
                return Err(ConsentLedgerError::Revoked);
            }
            let claim = (id.to_owned(), nonce.to_owned(), request.to_owned());
            if !self.claims.lock().unwrap().insert(claim) {
                return Err(ConsentLedgerError::Replay);
            }
            Ok(())
        }
    }

    fn make_verifier(
        signing: &SigningKey,
        ledger: MemoryLedger,
    ) -> ProviderConsentVerifier<MemoryLedger> {
        ProviderConsentVerifier::new(
            vec![TrustedConsentKey {
                key_id: "consent-key-1".into(),
                public_key: signing.verifying_key().to_bytes(),
                not_before: 900,
                not_after: 5_000,
            }],
            ledger,
        )
        .unwrap()
    }

    fn signed(signing: &SigningKey) -> SignedProviderConsent {
        let payload = ProviderConsentPayload {
            consent_id: "consent:1".into(),
            principal_subject: "principal:1".into(),
            provider_id: "provider:trusted".into(),
            capability: "study.exposition".into(),
            resource: "sermon:1".into(),
            issued_at: 1_000,
            expires_at: 2_000,
            nonce: "nonce:1".into(),
            key_id: "consent-key-1".into(),
        };
        let signature = signing.sign(&payload.signing_bytes()).to_bytes();
        SignedProviderConsent { payload, signature }
    }

    fn verify(
        verifier: &ProviderConsentVerifier<MemoryLedger>,
        grant: &SignedProviderConsent,
        request: &str,
    ) -> Result<VerifiedProviderConsent, ConsentVerificationError> {
        verifier.verify_and_claim(
            grant,
            "principal:1",
            "provider:trusted",
            "study.exposition",
            "sermon:1",
            request,
            1_200,
        )
    }

    #[test]
    fn verifies_signature_and_exact_scope_before_returning_opaque_proof() {
        let signing = SigningKey::from_bytes(&[41u8; 32]);
        let verifier = make_verifier(&signing, MemoryLedger::default());
        let proof = verify(&verifier, &signed(&signing), "request:1").unwrap();
        assert_eq!(proof.principal_subject(), "principal:1");
        assert_eq!(proof.provider_id(), "provider:trusted");
        assert_eq!(proof.capability(), "study.exposition");
        assert_eq!(proof.resource(), "sermon:1");
        assert_eq!(proof.expires_at(), 2_000);
    }

    #[test]
    fn rejects_wrong_principal_provider_capability_and_resource() {
        let signing = SigningKey::from_bytes(&[41u8; 32]);
        let verifier = make_verifier(&signing, MemoryLedger::default());
        let grant = signed(&signing);
        assert_eq!(
            verifier.verify_and_claim(
                &grant,
                "principal:other",
                "provider:trusted",
                "study.exposition",
                "sermon:1",
                "request:1",
                1_200
            ),
            Err(ConsentVerificationError::WrongPrincipal)
        );
        assert_eq!(
            verifier.verify_and_claim(
                &grant,
                "principal:1",
                "provider:other",
                "study.exposition",
                "sermon:1",
                "request:2",
                1_200
            ),
            Err(ConsentVerificationError::WrongProvider)
        );
        assert_eq!(
            verifier.verify_and_claim(
                &grant,
                "principal:1",
                "provider:trusted",
                "study.other",
                "sermon:1",
                "request:3",
                1_200
            ),
            Err(ConsentVerificationError::WrongCapability)
        );
        let mut other_resource = grant.clone();
        other_resource.payload.resource = "sermon:other".into();
        assert_eq!(
            verify(&verifier, &other_resource, "request:4"),
            Err(ConsentVerificationError::WrongResource)
        );
    }

    #[test]
    fn rejects_consent_signed_before_trusted_key_becomes_valid() {
        let signing = SigningKey::from_bytes(&[41u8; 32]);
        let verifier = make_verifier(&signing, MemoryLedger::default());
        let mut grant = signed(&signing);
        grant.payload.issued_at = 800;
        grant.signature = signing.sign(&grant.payload.signing_bytes()).to_bytes();

        assert_eq!(
            verify(&verifier, &grant, "request:before-key-validity"),
            Err(ConsentVerificationError::KeyOutsideValidity)
        );
    }

    #[test]
    fn rejects_expired_consent_and_excessive_lifetime() {
        let signing = SigningKey::from_bytes(&[41u8; 32]);
        let verifier = make_verifier(&signing, MemoryLedger::default());
        let mut expired = signed(&signing);
        expired.payload.expires_at = 1_199;
        assert_eq!(
            verify(&verifier, &expired, "request:1"),
            Err(ConsentVerificationError::Expired)
        );
        let mut long = signed(&signing);
        long.payload.expires_at = long.payload.issued_at + MAX_CONSENT_TTL_SECS + 1;
        assert_eq!(
            verify(&verifier, &long, "request:2"),
            Err(ConsentVerificationError::ExcessiveLifetime)
        );
    }

    #[test]
    fn rejects_replay_revocation_and_ledger_unavailability() {
        let signing = SigningKey::from_bytes(&[41u8; 32]);
        let grant = signed(&signing);
        let verifier = make_verifier(&signing, MemoryLedger::default());
        verify(&verifier, &grant, "request:1").unwrap();
        assert_eq!(
            verify(&verifier, &grant, "request:1"),
            Err(ConsentVerificationError::Replay)
        );

        let mut revoked = MemoryLedger::default();
        revoked.revoked.insert("consent:1".into());
        assert_eq!(
            verify(&make_verifier(&signing, revoked), &grant, "request:2"),
            Err(ConsentVerificationError::Revoked)
        );

        let unavailable = MemoryLedger {
            unavailable: true,
            ..MemoryLedger::default()
        };
        assert_eq!(
            verify(&make_verifier(&signing, unavailable), &grant, "request:3"),
            Err(ConsentVerificationError::LedgerUnavailable)
        );
    }

    #[test]
    fn rejects_unknown_key_and_invalid_signature() {
        let signing = SigningKey::from_bytes(&[41u8; 32]);
        let verifier = make_verifier(&signing, MemoryLedger::default());
        let mut unknown = signed(&signing);
        unknown.payload.key_id = "unknown-key".into();
        assert_eq!(
            verify(&verifier, &unknown, "request:1"),
            Err(ConsentVerificationError::UnknownKey)
        );
        let mut tampered = signed(&signing);
        tampered.signature[0] ^= 0x80;
        assert_eq!(
            verify(&verifier, &tampered, "request:2"),
            Err(ConsentVerificationError::InvalidSignature)
        );
    }
}
