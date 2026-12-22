//! Trusted provider identity and capability registry.
//!
//! Registry construction is crate-internal so caller-supplied provider IDs are
//! never promoted to trusted identities. The registry is not yet connected to
//! runtime routing; HTTP v1 remains local-only and external execution disabled.

use crate::{DataClassification, ModelProvider, ProviderKind};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProviderRegistryError {
    EmptyRegistry,
    InvalidRegistration,
    DuplicateProvider,
    UnknownProvider,
    ProviderIdentityMismatch,
    ModelNotRegistered,
    CapabilityNotRegistered,
    ClassificationNotPermitted,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProviderRegistration {
    provider_id: String,
    kind: ProviderKind,
    model_ids: Vec<String>,
    capabilities: Vec<String>,
    maximum_classification: DataClassification,
}

impl ProviderRegistration {
    pub fn provider_id(&self) -> &str {
        &self.provider_id
    }
    pub fn kind(&self) -> ProviderKind {
        self.kind
    }
    pub fn model_ids(&self) -> &[String] {
        &self.model_ids
    }
    pub fn capabilities(&self) -> &[String] {
        &self.capabilities
    }
    pub fn maximum_classification(&self) -> DataClassification {
        self.maximum_classification
    }
}

/// Immutable registry snapshot. A production constructor must receive entries
/// only from authenticated, signed deployment configuration.
#[allow(dead_code)] // Deliberately staged; provider routing remains local-only.
pub(crate) struct ProviderRegistry {
    registrations: Vec<ProviderRegistration>,
}

#[allow(dead_code)] // Deliberately staged; provider routing remains local-only.
impl ProviderRegistry {
    pub(crate) fn new(
        registrations: Vec<ProviderRegistration>,
    ) -> Result<Self, ProviderRegistryError> {
        if registrations.is_empty() {
            return Err(ProviderRegistryError::EmptyRegistry);
        }
        for (index, registration) in registrations.iter().enumerate() {
            if !valid_field(&registration.provider_id)
                || registration.model_ids.is_empty()
                || registration.capabilities.is_empty()
                || registration
                    .model_ids
                    .iter()
                    .any(|value| !valid_field(value))
                || registration
                    .capabilities
                    .iter()
                    .any(|value| !valid_field(value))
                || has_duplicates(&registration.model_ids)
                || has_duplicates(&registration.capabilities)
                || registrations[..index]
                    .iter()
                    .any(|previous| previous.provider_id == registration.provider_id)
                || (registration.kind == ProviderKind::External
                    && matches!(
                        registration.maximum_classification,
                        DataClassification::Confidential | DataClassification::Restricted
                    ))
            {
                return Err(ProviderRegistryError::InvalidRegistration);
            }
        }
        Ok(Self { registrations })
    }

    /// Resolve only an exact provider/model/capability tuple. No default,
    /// fallback, prefix match, or automatic provider selection is permitted.
    pub(crate) fn resolve(
        &self,
        provider: &dyn ModelProvider,
        capability: &str,
        classification: DataClassification,
    ) -> Result<&ProviderRegistration, ProviderRegistryError> {
        let registration = self
            .registrations
            .iter()
            .find(|entry| entry.provider_id == provider.provider_id())
            .ok_or(ProviderRegistryError::UnknownProvider)?;
        if registration.kind != provider.kind() {
            return Err(ProviderRegistryError::ProviderIdentityMismatch);
        }
        if !registration
            .model_ids
            .iter()
            .any(|id| id == provider.model_id())
        {
            return Err(ProviderRegistryError::ModelNotRegistered);
        }
        if !registration
            .capabilities
            .iter()
            .any(|item| item == capability)
        {
            return Err(ProviderRegistryError::CapabilityNotRegistered);
        }
        if classification_rank(classification)
            > classification_rank(registration.maximum_classification)
        {
            return Err(ProviderRegistryError::ClassificationNotPermitted);
        }
        Ok(registration)
    }
}

fn valid_field(value: &str) -> bool {
    !value.trim().is_empty() && value.len() <= 512 && !value.chars().any(char::is_control)
}

fn has_duplicates(values: &[String]) -> bool {
    values
        .iter()
        .enumerate()
        .any(|(index, value)| values[..index].iter().any(|previous| previous == value))
}

fn classification_rank(classification: DataClassification) -> u8 {
    match classification {
        DataClassification::Public => 0,
        DataClassification::Internal => 1,
        DataClassification::Confidential => 2,
        DataClassification::Restricted => 3,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TestProvider {
        id: &'static str,
        model: &'static str,
        kind: ProviderKind,
    }

    impl ModelProvider for TestProvider {
        fn provider_id(&self) -> &str {
            self.id
        }
        fn model_id(&self) -> &str {
            self.model
        }
        fn kind(&self) -> ProviderKind {
            self.kind
        }
        fn complete(
            &self,
            _: &crate::ModelRequest,
        ) -> Result<crate::ModelResponse, crate::ProviderFailure> {
            Err(crate::ProviderFailure::Unavailable)
        }
    }

    fn registration(kind: ProviderKind, maximum: DataClassification) -> ProviderRegistration {
        ProviderRegistration {
            provider_id: "provider:local".into(),
            kind,
            model_ids: vec!["model:1".into()],
            capabilities: vec!["study.exposition".into()],
            maximum_classification: maximum,
        }
    }

    #[test]
    fn resolves_only_exact_registered_provider_model_and_capability() {
        let registry = ProviderRegistry::new(vec![registration(
            ProviderKind::Local,
            DataClassification::Confidential,
        )])
        .unwrap();
        let provider = TestProvider {
            id: "provider:local",
            model: "model:1",
            kind: ProviderKind::Local,
        };
        assert!(registry
            .resolve(&provider, "study.exposition", DataClassification::Internal)
            .is_ok());
        assert_eq!(
            registry.resolve(&provider, "study.other", DataClassification::Internal),
            Err(ProviderRegistryError::CapabilityNotRegistered)
        );
    }

    #[test]
    fn rejects_identity_model_and_classification_mismatches() {
        let registry = ProviderRegistry::new(vec![registration(
            ProviderKind::Local,
            DataClassification::Internal,
        )])
        .unwrap();
        let unknown = TestProvider {
            id: "provider:unknown",
            model: "model:1",
            kind: ProviderKind::Local,
        };
        assert_eq!(
            registry.resolve(&unknown, "study.exposition", DataClassification::Public),
            Err(ProviderRegistryError::UnknownProvider)
        );
        let wrong_kind = TestProvider {
            id: "provider:local",
            model: "model:1",
            kind: ProviderKind::External,
        };
        assert_eq!(
            registry.resolve(&wrong_kind, "study.exposition", DataClassification::Public),
            Err(ProviderRegistryError::ProviderIdentityMismatch)
        );
        let wrong_model = TestProvider {
            id: "provider:local",
            model: "model:other",
            kind: ProviderKind::Local,
        };
        assert_eq!(
            registry.resolve(&wrong_model, "study.exposition", DataClassification::Public),
            Err(ProviderRegistryError::ModelNotRegistered)
        );
        let confidential = TestProvider {
            id: "provider:local",
            model: "model:1",
            kind: ProviderKind::Local,
        };
        assert_eq!(
            registry.resolve(
                &confidential,
                "study.exposition",
                DataClassification::Confidential
            ),
            Err(ProviderRegistryError::ClassificationNotPermitted)
        );
    }

    #[test]
    fn refuses_external_registration_for_confidential_or_restricted_data() {
        assert_eq!(
            ProviderRegistry::new(vec![registration(
                ProviderKind::External,
                DataClassification::Confidential
            )])
            .err(),
            Some(ProviderRegistryError::InvalidRegistration)
        );
    }
}
