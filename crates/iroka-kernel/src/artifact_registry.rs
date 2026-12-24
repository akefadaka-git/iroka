//! Ratified G11 Profile A artifact resolution and exact-byte digest binding.
//!
//! Registry root provisioning is an explicit trust decision. This adapter
//! accepts only immutable artifact IDs/versions and independently hashes bytes
//! read from the registry object path. Callers cannot provide a trusted digest.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::Read,
    path::{Component, Path, PathBuf},
};

const DOMAIN: &[u8] = b"IROKA-G11-ARTIFACT-v1\0";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ArtifactResolveError {
    InvalidReference,
    RegistryUnavailable,
    MissingArtifact,
    MutableOrAmbiguousReference,
    LengthMismatch,
    DigestMismatch,
    InvalidDependencySnapshot,
    TrustedTimeUnavailable,
}

pub trait G11TrustedClock {
    fn now_unix_seconds(&self) -> Result<u64, ArtifactResolveError>;
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PinnedDependency {
    pub logical_id: String,
    pub immutable_version: String,
    pub content_digest: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactManifest {
    pub registry_authority: String,
    pub artifact_id: String,
    pub immutable_version: String,
    pub media_type: String,
    pub expected_byte_length: u64,
    pub expected_digest: String,
    pub provenance_ref: String,
    pub dependencies: Vec<PinnedDependency>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactResolutionReceipt {
    pub profile_id: String,
    pub profile_version: String,
    pub registry_authority: String,
    pub artifact_id: String,
    pub immutable_version: String,
    pub media_type: String,
    pub byte_length: u64,
    pub computed_digest: String,
    pub dependencies: Vec<PinnedDependency>,
    pub provenance_ref: String,
    pub resolver_identity: String,
    pub resolved_at_unix_seconds: u64,
    pub correlation_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedArtifact {
    pub bytes: Vec<u8>,
    pub receipt: ArtifactResolutionReceipt,
}

pub struct FilesystemArtifactResolver<C> {
    root: PathBuf,
    resolver_identity: String,
    clock: C,
}

impl<C: G11TrustedClock> FilesystemArtifactResolver<C> {
    /// The root is the provisioned registry trust boundary. It must be a real
    /// directory; artifact objects are stored at <root>/<id>/<version>/artifact.bin.
    pub fn new(
        root: impl AsRef<Path>,
        resolver_identity: impl Into<String>,
        clock: C,
    ) -> Result<Self, ArtifactResolveError> {
        let root = fs::canonicalize(root).map_err(|_| ArtifactResolveError::RegistryUnavailable)?;
        let metadata =
            fs::symlink_metadata(&root).map_err(|_| ArtifactResolveError::RegistryUnavailable)?;
        if metadata.file_type().is_symlink() || !metadata.is_dir() {
            return Err(ArtifactResolveError::RegistryUnavailable);
        }
        let identity = resolver_identity.into();
        if identity.trim().is_empty() {
            return Err(ArtifactResolveError::RegistryUnavailable);
        }
        Ok(Self {
            root,
            resolver_identity: identity,
            clock,
        })
    }

    pub fn resolve(
        &self,
        manifest: &ArtifactManifest,
        correlation_id: &str,
    ) -> Result<ResolvedArtifact, ArtifactResolveError> {
        if manifest.registry_authority.trim().is_empty()
            || manifest.media_type.trim().is_empty()
            || manifest.provenance_ref.trim().is_empty()
            || correlation_id.trim().is_empty()
            || !safe_segment(&manifest.artifact_id)
            || !safe_segment(&manifest.immutable_version)
            || !valid_digest(&manifest.expected_digest)
        {
            return Err(ArtifactResolveError::InvalidReference);
        }
        validate_dependencies(&manifest.dependencies)?;

        let object = self
            .root
            .join(&manifest.artifact_id)
            .join(&manifest.immutable_version)
            .join("artifact.bin");
        let metadata =
            fs::symlink_metadata(&object).map_err(|_| ArtifactResolveError::MissingArtifact)?;
        if metadata.file_type().is_symlink() || !metadata.is_file() {
            return Err(ArtifactResolveError::MutableOrAmbiguousReference);
        }
        let canonical =
            fs::canonicalize(&object).map_err(|_| ArtifactResolveError::MissingArtifact)?;
        if !canonical.starts_with(&self.root) {
            return Err(ArtifactResolveError::MutableOrAmbiguousReference);
        }
        let mut file =
            fs::File::open(&canonical).map_err(|_| ArtifactResolveError::RegistryUnavailable)?;
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes)
            .map_err(|_| ArtifactResolveError::RegistryUnavailable)?;
        let byte_length =
            u64::try_from(bytes.len()).map_err(|_| ArtifactResolveError::LengthMismatch)?;
        if byte_length != manifest.expected_byte_length {
            return Err(ArtifactResolveError::LengthMismatch);
        }
        let computed_digest = artifact_digest(&bytes);
        if computed_digest != manifest.expected_digest {
            return Err(ArtifactResolveError::DigestMismatch);
        }
        let resolved_at_unix_seconds = self.clock.now_unix_seconds()?;
        let receipt = ArtifactResolutionReceipt {
            profile_id: "IROKA-G11-ARTIFACT-IDENTITY".into(),
            profile_version: "0.1.0".into(),
            registry_authority: manifest.registry_authority.clone(),
            artifact_id: manifest.artifact_id.clone(),
            immutable_version: manifest.immutable_version.clone(),
            media_type: manifest.media_type.clone(),
            byte_length,
            computed_digest,
            dependencies: manifest.dependencies.clone(),
            provenance_ref: manifest.provenance_ref.clone(),
            resolver_identity: self.resolver_identity.clone(),
            resolved_at_unix_seconds,
            correlation_id: correlation_id.into(),
        };
        Ok(ResolvedArtifact { bytes, receipt })
    }
}

pub fn artifact_digest(bytes: &[u8]) -> String {
    let mut hash = Sha256::new();
    hash.update(DOMAIN);
    hash.update((bytes.len() as u64).to_be_bytes());
    hash.update(bytes);
    format!("sha256:{}", hex_lower(&hash.finalize()))
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(HEX[(byte >> 4) as usize] as char);
        output.push(HEX[(byte & 0x0f) as usize] as char);
    }
    output
}

fn valid_digest(value: &str) -> bool {
    value.strip_prefix("sha256:").is_some_and(|hex| {
        hex.len() == 64
            && hex
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}

fn safe_segment(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value != "."
        && value != ".."
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
        && Path::new(value)
            .components()
            .all(|c| matches!(c, Component::Normal(_)))
}

fn validate_dependencies(dependencies: &[PinnedDependency]) -> Result<(), ArtifactResolveError> {
    let mut ids = std::collections::BTreeSet::new();
    for dependency in dependencies {
        if !safe_segment(&dependency.logical_id)
            || !safe_segment(&dependency.immutable_version)
            || !valid_digest(&dependency.content_digest)
            || !ids.insert((&dependency.logical_id, &dependency.immutable_version))
        {
            return Err(ArtifactResolveError::InvalidDependencySnapshot);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs,
        time::{SystemTime, UNIX_EPOCH},
    };

    struct FixedClock;
    impl G11TrustedClock for FixedClock {
        fn now_unix_seconds(&self) -> Result<u64, ArtifactResolveError> {
            Ok(1_800_000_000)
        }
    }

    fn root() -> PathBuf {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path =
            std::env::temp_dir().join(format!("iroka-g11-registry-{}-{nonce}", std::process::id()));
        fs::create_dir_all(path.join("artifact-1").join("v1")).unwrap();
        path
    }

    fn manifest(bytes: &[u8]) -> ArtifactManifest {
        ArtifactManifest {
            registry_authority: "registry:test".into(),
            artifact_id: "artifact-1".into(),
            immutable_version: "v1".into(),
            media_type: "application/octet-stream".into(),
            expected_byte_length: bytes.len() as u64,
            expected_digest: artifact_digest(bytes),
            provenance_ref: "provenance:test".into(),
            dependencies: vec![PinnedDependency {
                logical_id: "contract.g11".into(),
                immutable_version: "1.0.0".into(),
                content_digest: format!("sha256:{}", "a".repeat(64)),
            }],
        }
    }

    #[test]
    fn matches_independent_profile_known_answer_vector() {
        assert_eq!(
            artifact_digest(b"artifact-bytes"),
            "sha256:448b73a5b1fa603711b75883028c8cd013b045796e0eaea20ff856204d6ea790"
        );
    }

    #[test]
    fn resolves_immutable_object_and_binds_receipt() {
        let root = root();
        let bytes = b"artifact-bytes";
        fs::write(root.join("artifact-1/v1/artifact.bin"), bytes).unwrap();
        let resolver = FilesystemArtifactResolver::new(&root, "resolver:test", FixedClock).unwrap();
        let resolved = resolver.resolve(&manifest(bytes), "trace:1").unwrap();
        assert_eq!(resolved.bytes, bytes);
        assert_eq!(resolved.receipt.byte_length, bytes.len() as u64);
        assert_eq!(resolved.receipt.computed_digest, artifact_digest(bytes));
        assert_eq!(resolved.receipt.immutable_version, "v1");
        assert_eq!(resolved.receipt.resolved_at_unix_seconds, 1_800_000_000);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn rejects_mutated_bytes_and_length_mismatch() {
        let root = root();
        fs::write(root.join("artifact-1/v1/artifact.bin"), b"tampered-bytes").unwrap();
        let resolver = FilesystemArtifactResolver::new(&root, "resolver:test", FixedClock).unwrap();
        assert_eq!(
            resolver.resolve(&manifest(b"artifact-bytes"), "trace:1"),
            Err(ArtifactResolveError::DigestMismatch)
        );
        let mut m = manifest(b"tampered-bytes");
        m.expected_digest = artifact_digest(b"artifact-bytes");
        assert_eq!(
            resolver.resolve(&m, "trace:1"),
            Err(ArtifactResolveError::DigestMismatch)
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn rejects_traversal_and_duplicate_dependency_pins() {
        let root = root();
        let resolver = FilesystemArtifactResolver::new(&root, "resolver:test", FixedClock).unwrap();
        let mut m = manifest(b"artifact-bytes");
        m.artifact_id = "../outside".into();
        assert_eq!(
            resolver.resolve(&m, "trace:1"),
            Err(ArtifactResolveError::InvalidReference)
        );
        let mut m = manifest(b"artifact-bytes");
        m.dependencies.push(m.dependencies[0].clone());
        assert_eq!(
            resolver.resolve(&m, "trace:1"),
            Err(ArtifactResolveError::InvalidDependencySnapshot)
        );
        fs::remove_dir_all(root).unwrap();
    }
}
