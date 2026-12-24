use serde::Serialize;
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RiskLevel {
    Low,
    Moderate,
    High,
    Critical,
}

/// Trusted in-memory policy snapshot. Owner approval and durable audit are separate Kernel services.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Policy {
    version: String,
    allowed_capabilities: Vec<String>,
    approval_required: Vec<String>,
    maximum_risk: RiskLevel,
}

impl Policy {
    pub fn new(
        version: impl Into<String>,
        allowed_capabilities: Vec<String>,
        approval_required: Vec<String>,
        maximum_risk: RiskLevel,
    ) -> Self {
        Self {
            version: version.into(),
            allowed_capabilities,
            approval_required,
            maximum_risk,
        }
    }

    pub fn version(&self) -> &str {
        &self.version
    }
    pub fn maximum_risk(&self) -> RiskLevel {
        self.maximum_risk
    }

    /// Canonical digest of the complete effective policy snapshot.
    pub fn digest(&self) -> Result<String, PolicyDigestError> {
        let canonical =
            serde_jcs::to_vec(self).map_err(|_| PolicyDigestError::CanonicalizationFailed)?;
        let digest = Sha256::digest(canonical);
        let hex = digest
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        Ok(format!("sha256:{hex}"))
    }

    pub(crate) fn allows_capability(&self, capability: &str) -> bool {
        self.allowed_capabilities
            .iter()
            .any(|item| item == capability)
    }

    pub(crate) fn requires_approval(&self, capability: &str) -> bool {
        self.approval_required.iter().any(|item| item == capability)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyDigestError {
    CanonicalizationFailed,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn policy_digest_is_stable_and_binds_all_policy_fields() {
        let first = Policy::new(
            "policy-v1",
            vec!["brain.neural_adapter.invoke".to_owned()],
            vec!["brain.neural_adapter.invoke".to_owned()],
            RiskLevel::High,
        );
        let same = Policy::new(
            "policy-v1",
            vec!["brain.neural_adapter.invoke".to_owned()],
            vec!["brain.neural_adapter.invoke".to_owned()],
            RiskLevel::High,
        );
        let changed = Policy::new(
            "policy-v1",
            vec!["brain.neural_adapter.invoke".to_owned()],
            Vec::new(),
            RiskLevel::High,
        );
        assert_eq!(first.digest().unwrap(), same.digest().unwrap());
        assert_ne!(first.digest().unwrap(), changed.digest().unwrap());
    }
}
