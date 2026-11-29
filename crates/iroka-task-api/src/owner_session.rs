//! Owner-only mobile session exchange and rotation contract.
//!
//! This module deliberately does not authenticate a person from client claims.
//! A trusted Owner authentication authority must issue a one-time authorization
//! code only after authenticating the Owner and checking current G02 authority.
//! The code store consumes that code atomically and validates its PKCE binding.
//! Session storage must hash refresh tokens at rest and atomically rotate them.
//! Access credentials are signed only by a server-side issuer.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use sha2::{Digest, Sha256};

pub const OWNER_CONSOLE_AUDIENCE: &str = "iroka-android-console";
pub const OWNER_ACCESS_TTL_SECONDS: u64 = 600;
pub const OWNER_REFRESH_TTL_SECONDS: u64 = 2_592_000;
pub const MAX_OWNER_CODE_BYTES: usize = 512;
pub const MAX_OWNER_REFRESH_TOKEN_BYTES: usize = 512;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OwnerSessionError {
    InvalidRequest,
    InvalidAuthorizationCode,
    InvalidPkceProof,
    OwnerNotAuthorized,
    SessionExpired,
    SessionRevoked,
    RefreshTokenReused,
    AuthorityUnavailable,
    StoreUnavailable,
    CredentialIssuerUnavailable,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnerCodeExchange {
    pub authorization_code: String,
    pub client_id: String,
    pub redirect_uri: String,
    pub code_verifier: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsumedOwnerAuthorizationCode {
    pub owner_subject: String,
    pub client_id: String,
    pub redirect_uri: String,
    pub code_challenge_s256: String,
    pub expires_at: u64,
}

/// Must atomically consume a single-use code. Implementations must return only
/// codes created after a trusted Owner authentication and G02 Owner-authority
/// check; client-supplied roles or Owner booleans are never inputs.
pub trait OwnerAuthorizationCodeStore: Send + Sync {
    fn consume_code(
        &self,
        input: &OwnerCodeExchange,
        now: u64,
    ) -> Result<ConsumedOwnerAuthorizationCode, OwnerSessionError>;
}

/// Re-resolves Owner status from authoritative G02 state on every exchange and
/// refresh. Implementations fail closed when authority state is unavailable.
pub trait OwnerSessionAuthority: Send + Sync {
    fn require_active_owner(
        &self,
        owner_subject: &str,
        client_id: &str,
        now: u64,
    ) -> Result<(), OwnerSessionError>;
}

/// Server-side session store. Refresh tokens must be generated with a CSPRNG,
/// stored only as a cryptographic hash, and consumed/rotated in one transaction.
/// A refresh-token reuse attempt must revoke the token family/session.
pub trait OwnerSessionStore: Send + Sync {
    fn create_session(
        &self,
        owner_subject: &str,
        client_id: &str,
        now: u64,
        refresh_expires_at: u64,
    ) -> Result<OwnerSessionMaterial, OwnerSessionError>;

    /// Atomically consumes the presented refresh token and returns a replacement
    /// token plus a fresh access-credential ID. Reuse, expiry and revoked sessions
    /// must fail closed; reuse should revoke the affected token family.
    fn rotate_refresh_token(
        &self,
        refresh_token: &str,
        now: u64,
        refresh_expires_at: u64,
    ) -> Result<OwnerSessionMaterial, OwnerSessionError>;

    fn revoke_session(
        &self,
        session_id: &str,
        now: u64,
    ) -> Result<(), OwnerSessionError>;

    /// Implements the G01 credential-revocation lookup for access-token jti.
    fn access_credential_revoked(
        &self,
        issuer: &str,
        credential_id: &str,
    ) -> Result<bool, OwnerSessionError>;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnerSessionMaterial {
    pub owner_subject: String,
    pub client_id: String,
    pub session_id: String,
    pub access_credential_id: String,
    pub refresh_token: String,
    pub refresh_expires_at: u64,
}

/// Signs a short-lived G01 compact-JWS access credential. The signing key must
/// remain in the server trust boundary (KMS/HSM or protected server key store).
/// Claims must include issuer, subject, audience, exp, nbf, iat and jti.
pub trait OwnerAccessCredentialIssuer: Send + Sync {
    fn issue_access_credential(
        &self,
        owner_subject: &str,
        session_id: &str,
        credential_id: &str,
        client_id: &str,
        issued_at: u64,
        expires_at: u64,
    ) -> Result<String, OwnerSessionError>;

    fn issuer(&self) -> &str;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnerSessionTokens {
    pub access_token: String,
    pub access_expires_at: u64,
    pub refresh_token: String,
    pub refresh_expires_at: u64,
    pub session_id: String,
}

pub struct OwnerSessionService<C, A, S, I> {
    codes: C,
    authority: A,
    sessions: S,
    issuer: I,
}

impl<C, A, S, I> OwnerSessionService<C, A, S, I>
where
    C: OwnerAuthorizationCodeStore,
    A: OwnerSessionAuthority,
    S: OwnerSessionStore,
    I: OwnerAccessCredentialIssuer,
{
    pub fn new(codes: C, authority: A, sessions: S, issuer: I) -> Self {
        Self { codes, authority, sessions, issuer }
    }

    pub fn exchange_code(
        &self,
        input: &OwnerCodeExchange,
        now: u64,
    ) -> Result<OwnerSessionTokens, OwnerSessionError> {
        validate_exchange_input(input)?;
        let grant = self.codes.consume_code(input, now)?;
        if grant.expires_at <= now
            || grant.client_id != input.client_id
            || grant.redirect_uri != input.redirect_uri
            || !verify_pkce_s256(&input.code_verifier, &grant.code_challenge_s256)
        {
            return Err(OwnerSessionError::InvalidAuthorizationCode);
        }
        self.authority.require_active_owner(&grant.owner_subject, &grant.client_id, now)?;
        let refresh_expires_at = now
            .checked_add(OWNER_REFRESH_TTL_SECONDS)
            .ok_or(OwnerSessionError::InvalidRequest)?;
        let material = self.sessions.create_session(
            &grant.owner_subject,
            &grant.client_id,
            now,
            refresh_expires_at,
        )?;
        self.issue_tokens(material, now)
    }

    pub fn refresh(
        &self,
        refresh_token: &str,
        now: u64,
    ) -> Result<OwnerSessionTokens, OwnerSessionError> {
        if refresh_token.is_empty() || refresh_token.len() > MAX_OWNER_REFRESH_TOKEN_BYTES {
            return Err(OwnerSessionError::InvalidRequest);
        }
        let refresh_expires_at = now
            .checked_add(OWNER_REFRESH_TTL_SECONDS)
            .ok_or(OwnerSessionError::InvalidRequest)?;
        let material = self.sessions.rotate_refresh_token(refresh_token, now, refresh_expires_at)?;
        if self.authority
            .require_active_owner(&material.owner_subject, &material.client_id, now)
            .is_err()
        {
            let _ = self.sessions.revoke_session(&material.session_id, now);
            return Err(OwnerSessionError::OwnerNotAuthorized);
        }
        self.issue_tokens(material, now)
    }

    pub fn revoke(
        &self,
        session_id: &str,
        now: u64,
    ) -> Result<(), OwnerSessionError> {
        if session_id.trim().is_empty() || session_id.len() > 256 {
            return Err(OwnerSessionError::InvalidRequest);
        }
        self.sessions.revoke_session(session_id, now)
    }

    fn issue_tokens(
        &self,
        material: OwnerSessionMaterial,
        now: u64,
    ) -> Result<OwnerSessionTokens, OwnerSessionError> {
        let access_expires_at = now
            .checked_add(OWNER_ACCESS_TTL_SECONDS)
            .ok_or(OwnerSessionError::InvalidRequest)?;
        let access_token = match self.issuer.issue_access_credential(
            &material.owner_subject,
            &material.session_id,
            &material.access_credential_id,
            &material.client_id,
            now,
            access_expires_at,
        ) {
            Ok(token) if !token.is_empty() => token,
            _ => {
                let _ = self.sessions.revoke_session(&material.session_id, now);
                return Err(OwnerSessionError::CredentialIssuerUnavailable);
            }
        };
        Ok(OwnerSessionTokens {
            access_token,
            access_expires_at,
            refresh_token: material.refresh_token,
            refresh_expires_at: material.refresh_expires_at,
            session_id: material.session_id,
        })
    }
}

fn validate_exchange_input(input: &OwnerCodeExchange) -> Result<(), OwnerSessionError> {
    if input.authorization_code.is_empty()
        || input.authorization_code.len() > MAX_OWNER_CODE_BYTES
        || input.client_id.trim().is_empty()
        || input.client_id.len() > 256
        || input.redirect_uri.trim().is_empty()
        || input.redirect_uri.len() > 2_048
        || !valid_pkce_verifier(&input.code_verifier)
    {
        return Err(OwnerSessionError::InvalidRequest);
    }
    Ok(())
}

fn valid_pkce_verifier(verifier: &str) -> bool {
    (43..=128).contains(&verifier.len())
        && verifier.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~')
        })
}

fn verify_pkce_s256(verifier: &str, expected_challenge: &str) -> bool {
    if !valid_pkce_verifier(verifier) || expected_challenge.len() != 43 {
        return false;
    }
    let digest = Sha256::digest(verifier.as_bytes());
    let actual = URL_SAFE_NO_PAD.encode(digest);
    constant_time_eq(actual.as_bytes(), expected_challenge.as_bytes())
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    left.iter()
        .zip(right)
        .fold(0u8, |difference, (a, b)| difference | (a ^ b))
        == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    const _: () = assert!(OWNER_ACCESS_TTL_SECONDS < OWNER_REFRESH_TTL_SECONDS);

    #[test]
    fn pkce_s256_matches_rfc_7636_example() {
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        let challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
        assert!(verify_pkce_s256(verifier, challenge));
    }

    #[test]
    fn pkce_rejects_modified_or_malformed_verifiers() {
        let challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstawg8";
        assert!(!verify_pkce_s256("short", challenge));
        assert!(!verify_pkce_s256(
            "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk!",
            challenge
        ));
        assert!(!verify_pkce_s256(
            "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk",
            "wrong-challenge-0000000000000000000000000000000"
        ));
    }

    #[test]
    fn access_and_refresh_lifetimes_are_bounded() {
        assert_eq!(OWNER_ACCESS_TTL_SECONDS, 600);
        assert_eq!(OWNER_REFRESH_TTL_SECONDS, 2_592_000);
    }
}
