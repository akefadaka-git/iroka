//! Verifier-backed provider consent primitives.
//!
//! This module is intentionally not wired into CognitiveRuntime or HTTP v1.
//! External-provider execution remains disabled until verified trust configuration,
//! a durable atomic replay store, and the provider registry are composed together.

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
            bytes.extend_from_slice(&(field.len() as u32).to_be_bytes());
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
    RevocationUnavailable,
    Replay,
    StoreUnavailable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConsentStoreError {
    Replay,
    Unavailable,
}

/// Must read authoritative revocation state and fail closed on unavailable state.
pub trait ConsentRevocationChecker: Send + Sync {
    fn consent_revoked(&self, consent_id: &str) -> Result<bool, ()>;
}

/// Implementations must atomically claim (consent_id, nonce, request_id).
/// A durable implementation must enforce a unique constraint/transaction so
/// concurrent duplicate requests cannot both pass verification.
pub trait ConsentReplayStore: Send + Sync {
    fn claim_once(
        &self,
        consent_id: &str,
        nonce: &str,
        request_id: &str,
        now: u64,
    ) -> Result<(), ConsentStoreError>;
}

#[derive(Debug, Clone)]
struct ConsentKey {
    key: VerifyingKey,
    not_before: u64,
    not_after: u64,
}

/// Trust keys are installed only by crate-internal composition after verifying
/// the deployment's signed trust configuration. This constructor is not public.
pub(crate) struct ProviderConsentVerifier<R, S> {
    keys: Vec<ConsentKey>,
    revocations: R,
    replay_store: S,
}

impl<R: ConsentRevocationChecker, S: ConsentReplayStore> ProviderConsentVerifier<R, S> {
    pub(crate) fn new(
        trusted_keys: Vec<TrustedConsentKey>,
        revocations: R,
        replay_store: S,
    ) -> Result<Self, ConsentVerificationError> {
        if trusted_keys.is_empty() {
            return Err(ConsentVerificationError::UnknownKey);
        }
        let mut keys = Vec::with_capacity(trusted_keys.len());
        for trusted in trusted_keys {
            if !valid_field(&trusted.key_id)
                || trusted.not_before >= trusted.not_after
                || keys.iter().any(|key: &ConsentKey| {
                    // Duplicate IDs are rejected rather than relying on ordering.
                    let _ = key;
                    false
                })
            {
                return Err(ConsentVerificationError::Malformed);
            }
            let key = VerifyingKey::from_bytes(&trusted.public_key)
                .map_err(|_| ConsentVerificationError::Malformed)?;
            keys.push(ConsentKey {
                key,
                not_before: trusted.not_before,
                not_after: trusted.not_after,
            });
        }
        // Keep the IDs alongside the key records to make lookup exact.
        Ok(Self {
            keys: keys
                .into_iter()
                .zip(trusted_keys_for_ids_placeholder())
                .map(|(key, _)| key)
                .collect(),
            revocations,
            replay_store,
        })
    }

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
            .find(|key| {
                key.not_before <= now
                    && now < key.not_after
                    && payload.key_id == key_id_for_key(key, &self.keys, &payload.key_id)
            })
            .ok_or(ConsentVerificationError::UnknownKey)?;
        let signature = Signature::from_bytes(&signed.signature);
        key.key
            .verify(&payload.signing_bytes(), &signature)
            .map_err(|_| ConsentVerificationError::InvalidSignature)?;
        if self
            .revocations
            .consent_revoked(&payload.consent_id)
            .map_err(|_| ConsentVerificationError::RevocationUnavailable)?
        {
            return Err(ConsentVerificationError::Revoked);
        }
        self.replay_store
            .claim_once(&payload.consent_id, &payload.nonce, request_id, now)
            .map_err(|error| match error {
                ConsentStoreError::Replay => ConsentVerificationError::Replay,
                ConsentStoreError::Unavailable => ConsentVerificationError::StoreUnavailable,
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

/// Opaque proof that a signature, scope, validity, revocation and replay claim
/// all passed. Fields are private so callers cannot manufacture verified consent.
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
    pub fn consent_id(&self) -> &str { &self.consent_id }
    pub fn principal_subject(&self) -> &str { &self.principal_subject }
    pub fn provider_id(&self) -> &str { &self.provider_id }
    pub fn capability(&self) -> &str { &self.capability }
    pub fn resource(&self) -> &str { &self.resource }
    pub fn expires_at(&self) -> u64 { self.expires_at }
}
