use std::collections::{HashMap, HashSet};

use crypto_pq::HybridVerifyingKey;
use subtle::ConstantTimeEq;

use crate::error::UpdaterError;
use crate::manifest::SignedReleaseBundle;

/// Pinned root public verifying key (Ed25519 + ML-DSA-65) compiled into the client/node.
#[derive(Debug, Clone)]
pub struct TrustedRootKey {
    pub signer_id: u8,
    pub verifying_key: HybridVerifyingKey,
}

/// Boundary trait for cryptographically verifying release bundles before installation.
pub trait UpdateVerifier {
    fn verify_release(
        &self,
        bundle: &SignedReleaseBundle,
        current_version_code: u64,
        now_utc: u64,
        artifact_bytes: &[u8],
    ) -> Result<(), UpdaterError>;
}

/// M-of-N (e.g. 2-of-3) hybrid Ed25519 + FIPS 204 ML-DSA-65 TUF release verifier.
pub struct PqUpdateVerifier {
    trusted_keys: HashMap<u8, HybridVerifyingKey>,
    required_quorum: usize,
}

impl PqUpdateVerifier {
    pub fn new(roots: Vec<TrustedRootKey>, required_quorum: usize) -> Result<Self, UpdaterError> {
        if required_quorum == 0 || required_quorum > roots.len() {
            return Err(UpdaterError::InvalidConfig(
                "required_quorum must be in 1..=roots.len()",
            ));
        }
        let mut trusted_keys = HashMap::with_capacity(roots.len());
        for root in roots {
            if trusted_keys
                .insert(root.signer_id, root.verifying_key)
                .is_some()
            {
                return Err(UpdaterError::InvalidConfig("duplicate root signer_id"));
            }
        }
        Ok(Self {
            trusted_keys,
            required_quorum,
        })
    }

    pub const fn required_quorum(&self) -> usize {
        self.required_quorum
    }

    pub fn root_count(&self) -> usize {
        self.trusted_keys.len()
    }
}

impl UpdateVerifier for PqUpdateVerifier {
    fn verify_release(
        &self,
        bundle: &SignedReleaseBundle,
        current_version_code: u64,
        now_utc: u64,
        artifact_bytes: &[u8],
    ) -> Result<(), UpdaterError> {
        if bundle.signatures.is_empty() {
            return Err(UpdaterError::UnsignedRelease);
        }

        let manifest = &bundle.manifest;
        // TUF Anti-Rollback: strictly monotonic version code.
        if manifest.version_code <= current_version_code {
            return Err(UpdaterError::RollbackDetected {
                candidate: manifest.version_code,
                current: current_version_code,
            });
        }
        // TUF Anti-Freeze: reject stale/expired manifests.
        if manifest.expires_utc <= now_utc {
            return Err(UpdaterError::ManifestExpired {
                expires_utc: manifest.expires_utc,
                now_utc,
            });
        }

        // Verify installer artifact length and BLAKE3 integrity digest in constant time.
        let actual_size = u64::try_from(artifact_bytes.len()).unwrap_or(u64::MAX);
        if actual_size != manifest.artifact_size {
            return Err(UpdaterError::ArtifactSizeMismatch {
                expected: manifest.artifact_size,
                actual: actual_size,
            });
        }
        let actual_digest = *blake3::hash(artifact_bytes).as_bytes();
        if !bool::from(actual_digest.ct_eq(&manifest.artifact_blake3)) {
            return Err(UpdaterError::ArtifactDigestMismatch);
        }

        // Verify M-of-N distinct trusted Ed25519 + ML-DSA-65 signatures over canonical manifest.
        let canonical = manifest.canonical_bytes();
        let mut valid_signers = HashSet::new();
        for entry in &bundle.signatures {
            if valid_signers.contains(&entry.signer_id) {
                continue;
            }
            let Some(vk) = self.trusted_keys.get(&entry.signer_id) else {
                continue;
            };
            if vk.verify(&canonical, &entry.signature).is_ok() {
                valid_signers.insert(entry.signer_id);
            }
        }

        if valid_signers.len() < self.required_quorum {
            return Err(UpdaterError::InsufficientSignatures {
                valid: valid_signers.len(),
                required: self.required_quorum,
            });
        }

        Ok(())
    }
}
