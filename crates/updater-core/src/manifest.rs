use crypto_pq::{HybridSignature, HybridSigner, HybridSigningKeypair};

use crate::constants::MANIFEST_SIGNING_DOMAIN;

/// Release metadata verified under TUF anti-rollback and anti-freeze rules.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseManifest {
    pub version_code: u64,
    pub version_name: String,
    pub expires_utc: u64,
    pub platform: String,
    pub artifact_size: u64,
    pub artifact_blake3: [u8; 32],
}

impl ReleaseManifest {
    /// Produces unambiguous length-prefixed canonical bytes for Ed25519 + ML-DSA-65 signing.
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(
            MANIFEST_SIGNING_DOMAIN.len()
                + 8
                + 4
                + self.version_name.len()
                + 8
                + 4
                + self.platform.len()
                + 8
                + 32,
        );
        out.extend_from_slice(MANIFEST_SIGNING_DOMAIN);
        out.extend_from_slice(&self.version_code.to_be_bytes());
        append_len_prefixed(&mut out, self.version_name.as_bytes());
        out.extend_from_slice(&self.expires_utc.to_be_bytes());
        append_len_prefixed(&mut out, self.platform.as_bytes());
        out.extend_from_slice(&self.artifact_size.to_be_bytes());
        out.extend_from_slice(&self.artifact_blake3);
        out
    }

    pub fn for_artifact(
        version_code: u64,
        version_name: impl Into<String>,
        expires_utc: u64,
        platform: impl Into<String>,
        artifact_bytes: &[u8],
    ) -> Self {
        Self {
            version_code,
            version_name: version_name.into(),
            expires_utc,
            platform: platform.into(),
            artifact_size: u64::try_from(artifact_bytes.len()).unwrap_or(u64::MAX),
            artifact_blake3: *blake3::hash(artifact_bytes).as_bytes(),
        }
    }
}

/// One root maintainer's hybrid Ed25519 + ML-DSA-65 signature over a `ReleaseManifest`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestSignature {
    pub signer_id: u8,
    pub signature: HybridSignature,
}

/// Release manifest paired with M-of-N hybrid post-quantum signatures.
#[derive(Debug, Clone)]
pub struct SignedReleaseBundle {
    pub manifest: ReleaseManifest,
    pub signatures: Vec<ManifestSignature>,
}

impl SignedReleaseBundle {
    pub fn sign_manifest(
        manifest: ReleaseManifest,
        signers: &[(u8, &HybridSigningKeypair)],
    ) -> Self {
        let canonical = manifest.canonical_bytes();
        let signatures = signers
            .iter()
            .map(|&(signer_id, kp)| ManifestSignature {
                signer_id,
                signature: kp.sign(&canonical),
            })
            .collect();
        Self {
            manifest,
            signatures,
        }
    }
}

fn append_len_prefixed(dst: &mut Vec<u8>, slice: &[u8]) {
    let len = u32::try_from(slice.len()).unwrap_or(u32::MAX);
    dst.extend_from_slice(&len.to_be_bytes());
    dst.extend_from_slice(slice);
}
