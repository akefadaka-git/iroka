//! Ratified G11 Profile A artifact resolution and exact-byte digest binding.
//!
//! The manifest is read from the provisioned registry root; callers provide
//! only an immutable artifact ID/version and cannot choose its expected digest.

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

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ArtifactResolutionReceipt {
    profile_id: String,
    profile_version: String,
    registry_authority: String,
    artifact_id: String,
    immutable_version: String,
    media_type: String,
    byte_length: u64,
    computed_digest: String,
    dependencies: Vec<PinnedDependency>,
    provenance_ref: String,
    resolver_identity: String,
    resolved_at_unix_seconds: u64,
    correlation_id: String,
}

impl ArtifactResolutionReceipt {
    pub fn profile_id(&self) -> &str {
        &self.profile_id
    }
    pub fn profile_version(&self) -> &str {
        &self.profile_version
    }
    pub fn registry_authority(&self) -> &str {
        &self.registry_authority
    }
    pub fn artifact_id(&self) -> &str {
        &self.artifact_id
    }
    pub fn immutable_version(&self) -> &str {
        &self.immutable_version
    }
    pub fn media_type(&self) -> &str {
        &self.media_type
    }
    pub fn byte_length(&self) -> u64 {
        self.byte_length
    }
    pub fn computed_digest(&self) -> &str {
        &self.computed_digest
    }
    pub fn dependencies(&self) -> &[PinnedDependency] {
        &self.dependencies
    }
    pub fn provenance_ref(&self) -> &str {
        &self.provenance_ref
    }
    pub fn resolver_identity(&self) -> &str {
        &self.resolver_identity
    }
    pub fn resolved_at_unix_seconds(&self) -> u64 {
        self.resolved_at_unix_seconds
    }
    pub fn correlation_id(&self) -> &str {
        &self.correlation_id
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedArtifact {
    bytes: Vec<u8>,
    receipt: ArtifactResolutionReceipt,
}

impl ResolvedArtifact {
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
    pub fn receipt(&self) -> &ArtifactResolutionReceipt {
        &self.receipt
    }
}

pub struct FilesystemArtifactResolver<C> {
    root: PathBuf,
    registry_authority: String,
    resolver_identity: String,
    clock: C,
}

impl<C: G11TrustedClock> FilesystemArtifactResolver<C> {
    /// The registry root and authority are provisioned trust configuration.
    /// Each immutable version contains manifest.json and artifact.bin.
    pub fn new(
        root: impl AsRef<Path>,
        registry_authority: impl Into<String>,
        resolver_identity: impl Into<String>,
        clock: C,
    ) -> Result<Self, ArtifactResolveError> {
        let root = fs::canonicalize(root).map_err(|_| ArtifactResolveError::RegistryUnavailable)?;
        let metadata =
            fs::symlink_metadata(&root).map_err(|_| ArtifactResolveError::RegistryUnavailable)?;
        let registry_authority = registry_authority.into();
        let resolver_identity = resolver_identity.into();
        if metadata.file_type().is_symlink()
            || !metadata.is_dir()
            || registry_authority.trim().is_empty()
            || resolver_identity.trim().is_empty()
        {
            return Err(ArtifactResolveError::RegistryUnavailable);
        }
        Ok(Self {
            root,
            registry_authority,
            resolver_identity,
            clock,
        })
    }

    pub fn resolve(
        &self,
        artifact_id: &str,
        immutable_version: &str,
        correlation_id: &str,
    ) -> Result<ResolvedArtifact, ArtifactResolveError> {
        if !safe_segment(artifact_id)
            || !safe_segment(immutable_version)
            || correlation_id.trim().is_empty()
        {
            return Err(ArtifactResolveError::InvalidReference);
        }
        let version_root = self.root.join(artifact_id).join(immutable_version);
        let manifest_path = self.trusted_file(&version_root.join("manifest.json"))?;
        let manifest_bytes =
            fs::read(manifest_path).map_err(|_| ArtifactResolveError::RegistryUnavailable)?;
        let manifest: ArtifactManifest = serde_json::from_slice(&manifest_bytes)
            .map_err(|_| ArtifactResolveError::InvalidReference)?;
        if manifest.registry_authority != self.registry_authority
            || manifest.artifact_id != artifact_id
            || manifest.immutable_version != immutable_version
            || manifest.media_type.trim().is_empty()
            || manifest.provenance_ref.trim().is_empty()
            || !valid_digest(&manifest.expected_digest)
        {
            return Err(ArtifactResolveError::InvalidReference);
        }
        validate_dependencies(&manifest.dependencies)?;

        let artifact_path = self.trusted_file(&version_root.join("artifact.bin"))?;
        let mut file =
            fs::File::open(artifact_path).map_err(|_| ArtifactResolveError::RegistryUnavailable)?;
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

        // Dependency pins are resolved from the same provisioned immutable
        // registry, then independently hashed; caller-supplied pins are never trusted.
        for dependency in &manifest.dependencies {
            let dependency_path = self.trusted_file(
                &self
                    .root
                    .join("dependencies")
                    .join(&dependency.logical_id)
                    .join(&dependency.immutable_version)
                    .join("content.bin"),
            )?;
            let dependency_bytes = fs::read(dependency_path)
                .map_err(|_| ArtifactResolveError::InvalidDependencySnapshot)?;
            if artifact_digest(&dependency_bytes) != dependency.content_digest {
                return Err(ArtifactResolveError::InvalidDependencySnapshot);
            }
        }

        let resolved_at_unix_seconds = self
            .clock
            .now_unix_seconds()
            .map_err(|_| ArtifactResolveError::TrustedTimeUnavailable)?;
        let receipt = ArtifactResolutionReceipt {
            profile_id: "IROKA-G11-ARTIFACT-IDENTITY".into(),
            profile_version: "0.1.0".into(),
            registry_authority: manifest.registry_authority,
            artifact_id: manifest.artifact_id,
            immutable_version: manifest.immutable_version,
            media_type: manifest.media_type,
            byte_length,
            computed_digest,
            dependencies: manifest.dependencies,
            provenance_ref: manifest.provenance_ref,
            resolver_identity: self.resolver_identity.clone(),
            resolved_at_unix_seconds,
            correlation_id: correlation_id.into(),
        };
        Ok(ResolvedArtifact { bytes, receipt })
    }

    fn trusted_file(&self, path: &Path) -> Result<PathBuf, ArtifactResolveError> {
        let metadata =
            fs::symlink_metadata(path).map_err(|_| ArtifactResolveError::MissingArtifact)?;
        if metadata.file_type().is_symlink() || !metadata.is_file() {
            return Err(ArtifactResolveError::MutableOrAmbiguousReference);
        }
        let canonical =
            fs::canonicalize(path).map_err(|_| ArtifactResolveError::MissingArtifact)?;
        if !canonical.starts_with(&self.root) {
            return Err(ArtifactResolveError::MutableOrAmbiguousReference);
        }
        Ok(canonical)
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
        fs::create_dir_all(path.join("dependencies").join("contract.g11").join("1.0.0")).unwrap();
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
                content_digest: artifact_digest(b"contract-bytes"),
            }],
        }
    }

    fn write_registry(root: &Path, bytes: &[u8], value: &ArtifactManifest) {
        fs::write(
            root.join("artifact-1/v1/manifest.json"),
            serde_json::to_vec(value).unwrap(),
        )
        .unwrap();
        fs::write(root.join("artifact-1/v1/artifact.bin"), bytes).unwrap();
        fs::write(
            root.join("dependencies/contract.g11/1.0.0/content.bin"),
            b"contract-bytes",
        )
        .unwrap();
    }

    fn resolver(root: &Path) -> FilesystemArtifactResolver<FixedClock> {
        FilesystemArtifactResolver::new(root, "registry:test", "resolver:test", FixedClock).unwrap()
    }

    #[test]
    fn matches_independent_profile_known_answer_vector() {
        assert_eq!(
            artifact_digest(b"artifact-bytes"),
            "sha256:448b73a5b1fa603711b75883028c8cd013b045796e0eaea20ff856204d6ea790"
        );
    }

    #[test]
    fn resolves_registry_manifest_and_verifies_all_immutable_bytes() {
        let root = root();
        let bytes = b"artifact-bytes";
        write_registry(&root, bytes, &manifest(bytes));
        let resolved = resolver(&root)
            .resolve("artifact-1", "v1", "trace:1")
            .unwrap();
        assert_eq!(resolved.bytes(), bytes);
        assert_eq!(resolved.receipt().byte_length(), bytes.len() as u64);
        assert_eq!(resolved.receipt().computed_digest(), artifact_digest(bytes));
        assert_eq!(resolved.receipt().immutable_version(), "v1");
        assert_eq!(resolved.receipt().resolved_at_unix_seconds(), 1_800_000_000);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn rejects_artifact_and_dependency_tampering() {
        let root = root();
        let bytes = b"artifact-bytes";
        write_registry(&root, bytes, &manifest(bytes));
        fs::write(root.join("artifact-1/v1/artifact.bin"), b"tampered-bytes").unwrap();
        assert_eq!(
            resolver(&root).resolve("artifact-1", "v1", "trace:1"),
            Err(ArtifactResolveError::DigestMismatch)
        );
        write_registry(&root, bytes, &manifest(bytes));
        fs::write(
            root.join("dependencies/contract.g11/1.0.0/content.bin"),
            b"tampered-contract",
        )
        .unwrap();
        assert_eq!(
            resolver(&root).resolve("artifact-1", "v1", "trace:1"),
            Err(ArtifactResolveError::InvalidDependencySnapshot)
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn rejects_wrong_length_traversal_and_duplicate_dependency_pins() {
        let root = root();
        let bytes = b"artifact-bytes";
        let mut wrong_length = manifest(bytes);
        wrong_length.expected_byte_length += 1;
        write_registry(&root, bytes, &wrong_length);
        assert_eq!(
            resolver(&root).resolve("artifact-1", "v1", "trace:1"),
            Err(ArtifactResolveError::LengthMismatch)
        );
        assert_eq!(
            resolver(&root).resolve("../outside", "v1", "trace:1"),
            Err(ArtifactResolveError::InvalidReference)
        );
        let mut duplicate = manifest(bytes);
        duplicate
            .dependencies
            .push(duplicate.dependencies[0].clone());
        write_registry(&root, bytes, &duplicate);
        assert_eq!(
            resolver(&root).resolve("artifact-1", "v1", "trace:1"),
            Err(ArtifactResolveError::InvalidDependencySnapshot)
        );
        fs::remove_dir_all(root).unwrap();
    }
}
