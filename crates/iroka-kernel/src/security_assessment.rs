//! AEGIS ONE security-assessment ingress for IROKA G02/G11.
//!
//! This module validates bounded, typed bot findings, submits the assessment
//! through the existing authenticated authorization pipeline, and signs a
//! short-lived receipt. It never executes a device command.
use crate::{
    authorize_authenticated_with_owner_approval, AuditSink, DecisionCode, OwnerApprovalVerifier,
    Policy, RiskLevel, SignedOwnerApproval, SqliteSecurityStore, VerifiedGenesis,
    VerifiedPrincipal,
};
use ed25519_dalek::{Signer, SigningKey};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

const MAX_FINDINGS: usize = 256;
const MAX_RECEIPT_TTL_SECONDS: u64 = 60;
const SECURITY_ASSESS_CAPABILITY: &str = "security.assess";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum SecurityFindingSeverity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum SecurityFindingRecommendation {
    Allow,
    Deny,
    RequireApproval,
    Escalate,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecurityFinding {
    pub bot_id: String,
    pub code: String,
    pub severity: SecurityFindingSeverity,
    pub recommendation: SecurityFindingRecommendation,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecurityAssessmentRequest {
    pub schema_version: u8,
    pub request_id: String,
    pub nonce: String,
    pub device_ref: String,
    pub policy_version: String,
    pub findings: Vec<SecurityFinding>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecurityAssessmentError {
    MalformedRequest,
    UnsupportedSchema,
    DuplicateFinding,
    PolicyVersionMismatch,
    InvalidReceiptTtl,
    InvalidSigningKeyId,
    ReplayOrStoreUnavailable,
    CanonicalizationFailed,
}

impl SecurityAssessmentRequest {
    pub fn validate(&self) -> Result<(), SecurityAssessmentError> {
        if self.schema_version != 1 {
            return Err(SecurityAssessmentError::UnsupportedSchema);
        }
        if !valid_token(&self.request_id, 128)
            || !valid_token(&self.nonce, 256)
            || self.nonce.len() < 16
            || !is_sha256_ref(&self.device_ref)
            || !valid_policy_version(&self.policy_version)
            || self.findings.len() > MAX_FINDINGS
        {
            return Err(SecurityAssessmentError::MalformedRequest);
        }

        let mut seen = BTreeSet::new();
        for finding in &self.findings {
            if !matches!(
                finding.bot_id.as_str(),
                "integrity" | "threat-intelligence" | "policy-drift" | "runtime-anomaly"
            ) || !valid_token(&finding.code, 64)
                || !valid_finding_code(&finding.code)
            {
                return Err(SecurityAssessmentError::MalformedRequest);
            }
            let key = (finding.bot_id.as_str(), finding.code.as_str());
            if !seen.insert(key) {
                return Err(SecurityAssessmentError::DuplicateFinding);
            }
        }
        Ok(())
    }

    fn maximum_risk(&self) -> RiskLevel {
        self.findings
            .iter()
            .map(|finding| match finding.severity {
                SecurityFindingSeverity::Info | SecurityFindingSeverity::Low => RiskLevel::Low,
                SecurityFindingSeverity::Medium => RiskLevel::Moderate,
                SecurityFindingSeverity::High => RiskLevel::High,
                SecurityFindingSeverity::Critical => RiskLevel::Critical,
            })
            .max()
            .unwrap_or(RiskLevel::Low)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
struct SecurityAssessmentReceiptPayload {
    schema_version: u8,
    request_id: String,
    nonce: String,
    device_ref: String,
    policy_version: String,
    decision: ReceiptDecision,
    issued_at_epoch_seconds: u64,
    expires_at_epoch_seconds: u64,
    key_id: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
enum ReceiptDecision {
    Allow,
    Deny,
    RequireApproval,
    Escalate,
}

impl From<DecisionCode> for ReceiptDecision {
    fn from(value: DecisionCode) -> Self {
        match value {
            DecisionCode::Allow => Self::Allow,
            DecisionCode::Deny => Self::Deny,
            DecisionCode::RequireApproval => Self::RequireApproval,
            DecisionCode::Escalate => Self::Escalate,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SecurityAssessmentReceipt {
    pub schema_version: u8,
    pub request_id: String,
    pub nonce: String,
    pub device_ref: String,
    pub policy_version: String,
    pub decision: String,
    pub issued_at_epoch_seconds: u64,
    pub expires_at_epoch_seconds: u64,
    pub key_id: String,
    pub signature: Vec<u8>,
}

/// Authenticate the caller upstream through G01, then route the assessment
/// through G02 and G11. This returns a signed decision receipt only; G09 must
/// separately authorize any protected side effect.
#[allow(clippy::too_many_arguments)]
pub fn authorize_and_sign_security_assessment<S: AuditSink>(
    request: &SecurityAssessmentRequest,
    principal: &VerifiedPrincipal,
    genesis: &VerifiedGenesis,
    approval: Option<&SignedOwnerApproval>,
    owner_approval_verifier: &OwnerApprovalVerifier,
    audit_sink: &S,
    security_store: &SqliteSecurityStore,
    policy: &Policy,
    now: u64,
    emergency_stop_active: bool,
    event_id: &str,
    correlation_id: &str,
    signing_key_id: &str,
    signing_key: &SigningKey,
    receipt_ttl_seconds: u64,
) -> Result<SecurityAssessmentReceipt, SecurityAssessmentError> {
    request.validate()?;
    if request.policy_version != policy.version() {
        return Err(SecurityAssessmentError::PolicyVersionMismatch);
    }
    if signing_key_id.trim().is_empty() || signing_key_id.len() > 128 {
        return Err(SecurityAssessmentError::InvalidSigningKeyId);
    }
    if receipt_ttl_seconds == 0 || receipt_ttl_seconds > MAX_RECEIPT_TTL_SECONDS {
        return Err(SecurityAssessmentError::InvalidReceiptTtl);
    }
    let expires_at = now
        .checked_add(receipt_ttl_seconds)
        .ok_or(SecurityAssessmentError::InvalidReceiptTtl)?;

    security_store
        .consume_security_assessment_nonce(
            &request.request_id,
            &request.nonce,
            &request.device_ref,
            &request.policy_version,
            now,
        )
        .map_err(|_| SecurityAssessmentError::ReplayOrStoreUnavailable)?;

    let authorization = crate::AuthorizationRequest::new(
        principal.subject(),
        SECURITY_ASSESS_CAPABILITY,
        format!("device:{}", request.device_ref),
        request.maximum_risk(),
    );
    let decision = authorize_authenticated_with_owner_approval(
        &authorization,
        principal,
        genesis,
        approval,
        owner_approval_verifier,
        audit_sink,
        policy,
        now,
        emergency_stop_active,
        event_id,
        correlation_id,
    );

    let payload = SecurityAssessmentReceiptPayload {
        schema_version: 1,
        request_id: request.request_id.clone(),
        nonce: request.nonce.clone(),
        device_ref: request.device_ref.clone(),
        policy_version: request.policy_version.clone(),
        decision: decision.code().into(),
        issued_at_epoch_seconds: now,
        expires_at_epoch_seconds: expires_at,
        key_id: signing_key_id.to_owned(),
    };
    let canonical =
        serde_jcs::to_vec(&payload).map_err(|_| SecurityAssessmentError::CanonicalizationFailed)?;
    let signature = signing_key.sign(&canonical).to_bytes().to_vec();

    Ok(SecurityAssessmentReceipt {
        schema_version: payload.schema_version,
        request_id: payload.request_id,
        nonce: payload.nonce,
        device_ref: payload.device_ref,
        policy_version: payload.policy_version,
        decision: match payload.decision {
            ReceiptDecision::Allow => "ALLOW",
            ReceiptDecision::Deny => "DENY",
            ReceiptDecision::RequireApproval => "REQUIRE_APPROVAL",
            ReceiptDecision::Escalate => "ESCALATE",
        }
        .to_owned(),
        issued_at_epoch_seconds: payload.issued_at_epoch_seconds,
        expires_at_epoch_seconds: payload.expires_at_epoch_seconds,
        key_id: payload.key_id,
        signature,
    })
}

fn valid_token(value: &str, max_len: usize) -> bool {
    !value.is_empty()
        && value.len() <= max_len
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b':'))
}

fn valid_policy_version(value: &str) -> bool {
    valid_token(value, 128)
}

fn is_sha256_ref(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn valid_finding_code(value: &str) -> bool {
    matches!(
        value,
        "AUDIT_CHAIN_TAMPERED"
            | "AUDIT_STORAGE_UNAVAILABLE"
            | "SIGNED_ARTIFACT_INVALID"
            | "MALWARE_SIGNATURE_MATCH"
            | "PHISHING_INDICATOR"
            | "PERMISSION_DRIFT"
            | "POLICY_STALE"
            | "CAPABILITY_EVIDENCE_STALE"
            | "CONSENT_MISSING"
            | "AUTH_FAILURE_BURST"
            | "UNEXPECTED_NETWORK_EGRESS"
            | "RESOURCE_EXHAUSTION"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request() -> SecurityAssessmentRequest {
        SecurityAssessmentRequest {
            schema_version: 1,
            request_id: "assessment-001".into(),
            nonce: "0123456789abcdef0123456789abcdef".into(),
            device_ref: "a".repeat(64),
            policy_version: "policy-v1".into(),
            findings: vec![SecurityFinding {
                bot_id: "integrity".into(),
                code: "AUDIT_CHAIN_TAMPERED".into(),
                severity: SecurityFindingSeverity::Critical,
                recommendation: SecurityFindingRecommendation::Escalate,
            }],
        }
    }

    #[test]
    fn accepts_bounded_typed_assessment_and_maps_critical_risk() {
        let value = request();
        assert_eq!(value.validate(), Ok(()));
        assert_eq!(value.maximum_risk(), RiskLevel::Critical);
    }

    #[test]
    fn rejects_unknown_schema_malformed_device_and_oversized_findings() {
        let mut value = request();
        value.schema_version = 2;
        assert_eq!(
            value.validate(),
            Err(SecurityAssessmentError::UnsupportedSchema)
        );
        let mut value = request();
        value.device_ref = "device-1".into();
        assert_eq!(
            value.validate(),
            Err(SecurityAssessmentError::MalformedRequest)
        );
        let mut value = request();
        value.findings = vec![value.findings[0].clone(); MAX_FINDINGS + 1];
        assert_eq!(
            value.validate(),
            Err(SecurityAssessmentError::MalformedRequest)
        );
    }

    #[test]
    fn rejects_duplicate_bot_finding_pairs_and_unknown_codes() {
        let mut value = request();
        value.findings.push(value.findings[0].clone());
        assert_eq!(
            value.validate(),
            Err(SecurityAssessmentError::DuplicateFinding)
        );
        let mut value = request();
        value.findings[0].code = "ARBITRARY_COMMAND".into();
        assert_eq!(
            value.validate(),
            Err(SecurityAssessmentError::MalformedRequest)
        );
    }

    #[test]
    fn empty_assessment_is_low_risk_and_valid() {
        let mut value = request();
        value.findings.clear();
        assert_eq!(value.validate(), Ok(()));
        assert_eq!(value.maximum_risk(), RiskLevel::Low);
    }
}
