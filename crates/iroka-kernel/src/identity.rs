//! G01 identity boundary.
//!
//! Cryptographic token verification is supplied by a trusted verifier adapter.
//! This module binds the resulting verified principal to authorization input.

// Synthetic principals exist only for debug/test-support builds. Refuse release
// builds that enable the feature so the bypass cannot enter production artifacts.
#[cfg(all(feature = "test-support", not(debug_assertions)))]
compile_error!("test-support is forbidden in release builds; synthetic principals must never ship");

#[cfg(test)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct IdentityAssertion {
    issuer: String,
    subject: String,
    audience: String,
    expires_at: u64,
    credential_id: String,
}

#[cfg(test)]
impl IdentityAssertion {
    pub fn new(
        issuer: impl Into<String>,
        subject: impl Into<String>,
        audience: impl Into<String>,
        expires_at: u64,
        credential_id: impl Into<String>,
    ) -> Self {
        Self {
            issuer: issuer.into(),
            subject: subject.into(),
            audience: audience.into(),
            expires_at,
            credential_id: credential_id.into(),
        }
    }
}

/// Trusted adapter contract. Implementations must verify credential integrity,
/// issuer trust, audience, subject binding, revocation and required assurance.
/// The adapter itself is part of the trusted computing base.
#[cfg(test)]
pub(crate) trait IdentityVerifier {
    fn verify_credential(
        &self,
        assertion: &IdentityAssertion,
        now: u64,
    ) -> Result<(), IdentityError>;
}

#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum IdentityError {
    Malformed,
    Expired,
    VerificationFailed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedPrincipal {
    subject: String,
    issuer: String,
    credential_id: String,
}

impl VerifiedPrincipal {
    pub(crate) fn from_verified_credential(
        subject: String,
        issuer: String,
        credential_id: String,
    ) -> Self {
        Self {
            subject,
            issuer,
            credential_id,
        }
    }

    /// Construct a synthetic principal in tests only. This is not compiled
    /// into production builds and must never be used as an authentication path.
    #[cfg(all(feature = "test-support", debug_assertions))]
    pub fn for_test(
        subject: impl Into<String>,
        issuer: impl Into<String>,
        credential_id: impl Into<String>,
    ) -> Self {
        Self {
            subject: subject.into(),
            issuer: issuer.into(),
            credential_id: credential_id.into(),
        }
    }

    /// Construct a principal only for downstream test-support builds.
    /// Production builds cannot call this; production principals must come
    /// from the cryptographic credential verifier.
    #[cfg(all(feature = "test-support", debug_assertions))]
    #[doc(hidden)]
    pub fn test_support_from_verified_credential(
        subject: impl Into<String>,
        issuer: impl Into<String>,
        credential_id: impl Into<String>,
    ) -> Self {
        Self {
            subject: subject.into(),
            issuer: issuer.into(),
            credential_id: credential_id.into(),
        }
    }

    pub fn subject(&self) -> &str {
        &self.subject
    }
    pub fn issuer(&self) -> &str {
        &self.issuer
    }
    pub fn credential_id(&self) -> &str {
        &self.credential_id
    }
}

/// Verify an assertion before producing the opaque principal used by the service.
#[cfg(test)]
pub(crate) fn authenticate<V: IdentityVerifier>(
    verifier: &V,
    assertion: &IdentityAssertion,
    expected_audience: &str,
    now: u64,
) -> Result<VerifiedPrincipal, IdentityError> {
    if assertion.issuer.trim().is_empty()
        || assertion.subject.trim().is_empty()
        || assertion.audience.trim().is_empty()
        || assertion.credential_id.trim().is_empty()
        || expected_audience.trim().is_empty()
    {
        return Err(IdentityError::Malformed);
    }
    if assertion.expires_at <= now {
        return Err(IdentityError::Expired);
    }
    if assertion.audience != expected_audience {
        return Err(IdentityError::VerificationFailed);
    }
    verifier.verify_credential(assertion, now)?;
    Ok(VerifiedPrincipal {
        subject: assertion.subject.clone(),
        issuer: assertion.issuer.clone(),
        credential_id: assertion.credential_id.clone(),
    })
}
