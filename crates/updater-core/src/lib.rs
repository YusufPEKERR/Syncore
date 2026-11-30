pub mod constants;
pub mod error;
pub mod manifest;
pub mod verifier;

pub use constants::{DEFAULT_REQUIRED_QUORUM, MANIFEST_SIGNING_DOMAIN};
pub use error::UpdaterError;
pub use manifest::{ManifestSignature, ReleaseManifest, SignedReleaseBundle};
pub use verifier::{PqUpdateVerifier, TrustedRootKey, UpdateVerifier};

#[cfg(test)]
mod tests {
    use crypto_pq::{HybridSigner, HybridSigningKeypair};

    use super::*;

    fn setup_roots() -> (
        HybridSigningKeypair,
        HybridSigningKeypair,
        HybridSigningKeypair,
        PqUpdateVerifier,
    ) {
        let k1 = HybridSigningKeypair::generate().unwrap();
        let k2 = HybridSigningKeypair::generate().unwrap();
        let k3 = HybridSigningKeypair::generate().unwrap();
        let verifier = PqUpdateVerifier::new(
            vec![
                TrustedRootKey {
                    signer_id: 1,
                    verifying_key: k1.verifying_key(),
                },
                TrustedRootKey {
                    signer_id: 2,
                    verifying_key: k2.verifying_key(),
                },
                TrustedRootKey {
                    signer_id: 3,
                    verifying_key: k3.verifying_key(),
                },
            ],
            DEFAULT_REQUIRED_QUORUM,
        )
        .unwrap();
        (k1, k2, k3, verifier)
    }

    #[test]
    fn valid_two_of_three_ml_dsa_65_release_passes_and_unsigned_is_rejected() {
        let (k1, k2, _k3, verifier) = setup_roots();
        let installer_bytes = b"syncore-0.2.0-windows-x86_64-nsis-payload";
        let manifest = ReleaseManifest::for_artifact(
            2,
            "0.2.0",
            2_000_000_000,
            "windows-x86_64-nsis",
            installer_bytes,
        );

        // Valid 2-of-3 signed release succeeds.
        let valid_bundle =
            SignedReleaseBundle::sign_manifest(manifest.clone(), &[(1, &k1), (2, &k2)]);
        assert!(
            verifier
                .verify_release(&valid_bundle, 1, 1_900_000_000, installer_bytes)
                .is_ok()
        );

        // Unsigned release MUST be rejected.
        let unsigned = SignedReleaseBundle {
            manifest: manifest.clone(),
            signatures: Vec::new(),
        };
        assert!(matches!(
            verifier.verify_release(&unsigned, 1, 1_900_000_000, installer_bytes),
            Err(UpdaterError::UnsignedRelease)
        ));

        // 1-of-3 signature (even duplicated) MUST be rejected.
        let single_sig =
            SignedReleaseBundle::sign_manifest(manifest.clone(), &[(1, &k1), (1, &k1)]);
        assert!(matches!(
            verifier.verify_release(&single_sig, 1, 1_900_000_000, installer_bytes),
            Err(UpdaterError::InsufficientSignatures {
                valid: 1,
                required: 2
            })
        ));

        // Rollback (version_code <= current) MUST be rejected.
        assert!(matches!(
            verifier.verify_release(&valid_bundle, 2, 1_900_000_000, installer_bytes),
            Err(UpdaterError::RollbackDetected {
                candidate: 2,
                current: 2
            })
        ));

        // Expired manifest (anti-freeze) MUST be rejected.
        assert!(matches!(
            verifier.verify_release(&valid_bundle, 1, 2_000_000_001, installer_bytes),
            Err(UpdaterError::ManifestExpired { .. })
        ));

        // Tampered installer binary MUST be rejected.
        let mut tampered_bin = installer_bytes.to_vec();
        tampered_bin[0] ^= 0xFF;
        assert!(matches!(
            verifier.verify_release(&valid_bundle, 1, 1_900_000_000, &tampered_bin),
            Err(UpdaterError::ArtifactDigestMismatch)
        ));
    }
}
