use ed25519_dalek::{
    Signature as Ed25519Sig, Signer as EdSigner, SigningKey as EdSigningKey,
    Verifier as EdVerifier, VerifyingKey as EdVerifyingKey,
};
use ml_dsa::{
    Generate, KeyExport, KeyInit, Keypair, MlDsa65, Signature as MlDsaSig,
    SigningKey as MlDsaSigningKey, VerifyingKey as MlDsaVerifyingKey,
};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::constants::KEY_LEN;
use crate::error::CryptoError;

/// Abstract signature boundary allowing hybrid PQ/classical verification swaps.
pub trait HybridSigner {
    fn verifying_key(&self) -> HybridVerifyingKey;
    fn sign(&self, message: &[u8]) -> HybridSignature;
}

/// Combined Ed25519 + FIPS 204 ML-DSA-65 public verifying key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HybridVerifyingKey {
    pub ed25519_pk: [u8; KEY_LEN],
    pub ml_dsa_65_pk: Vec<u8>,
}

/// Combined Ed25519 + FIPS 204 ML-DSA-65 signature (both must validate).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HybridSignature {
    pub ed25519_sig: [u8; 64],
    pub ml_dsa_65_sig: Vec<u8>,
}

/// Hybrid signing keypair whose secret seeds are scrubbed from RAM on drop.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct HybridSigningKeypair {
    ed25519_seed: [u8; KEY_LEN],
    ml_dsa_seed: [u8; KEY_LEN],
}

impl HybridSigningKeypair {
    pub fn generate() -> Result<Self, CryptoError> {
        let mut ed25519_seed = [0u8; KEY_LEN];
        let mut ml_dsa_seed = [0u8; KEY_LEN];
        getrandom::fill(&mut ed25519_seed).map_err(|_| CryptoError::RngFailed)?;
        getrandom::fill(&mut ml_dsa_seed).map_err(|_| CryptoError::RngFailed)?;
        Ok(Self {
            ed25519_seed,
            ml_dsa_seed,
        })
    }

    pub const fn from_seeds(ed25519_seed: [u8; KEY_LEN], ml_dsa_seed: [u8; KEY_LEN]) -> Self {
        Self {
            ed25519_seed,
            ml_dsa_seed,
        }
    }

    fn ed25519_key(&self) -> EdSigningKey {
        EdSigningKey::from_bytes(&self.ed25519_seed)
    }

    fn ml_dsa_key(&self) -> MlDsaSigningKey<MlDsa65> {
        MlDsaSigningKey::<MlDsa65>::new(&self.ml_dsa_seed.into())
    }
}

impl HybridSigner for HybridSigningKeypair {
    fn verifying_key(&self) -> HybridVerifyingKey {
        let ed_vk = self.ed25519_key().verifying_key().to_bytes();
        let pq_sk = self.ml_dsa_key();
        let pq_vk = pq_sk.verifying_key().to_bytes().to_vec();
        HybridVerifyingKey {
            ed25519_pk: ed_vk,
            ml_dsa_65_pk: pq_vk,
        }
    }

    fn sign(&self, message: &[u8]) -> HybridSignature {
        let ed_sig = self.ed25519_key().sign(message).to_bytes();
        let pq_sk = self.ml_dsa_key();
        let pq_sig = pq_sk.sign(message).encode().to_vec();
        HybridSignature {
            ed25519_sig: ed_sig,
            ml_dsa_65_sig: pq_sig,
        }
    }
}

impl HybridVerifyingKey {
    /// Verifies BOTH the classical Ed25519 and post-quantum ML-DSA-65 signatures.
    pub fn verify(&self, message: &[u8], signature: &HybridSignature) -> Result<(), CryptoError> {
        let ed_vk = EdVerifyingKey::from_bytes(&self.ed25519_pk)
            .map_err(|_| CryptoError::InvalidKey("invalid Ed25519 verifying key"))?;
        let ed_sig = Ed25519Sig::from_bytes(&signature.ed25519_sig);
        ed_vk
            .verify(message, &ed_sig)
            .map_err(|_| CryptoError::SignatureInvalid)?;

        let pq_vk = MlDsaVerifyingKey::<MlDsa65>::new_from_slice(&self.ml_dsa_65_pk)
            .map_err(|_| CryptoError::InvalidKey("invalid ML-DSA-65 verifying key"))?;
        let pq_sig = MlDsaSig::<MlDsa65>::try_from(signature.ml_dsa_65_sig.as_slice())
            .map_err(|_| CryptoError::InvalidEncoding("invalid ML-DSA-65 signature bytes"))?;
        pq_vk
            .verify(message, &pq_sig)
            .map_err(|_| CryptoError::SignatureInvalid)?;

        Ok(())
    }
}

/// Standalone ML-DSA-65 helper for pure post-quantum signing contexts (e.g. update manifests).
pub fn generate_ml_dsa_65_keypair() -> (MlDsaSigningKey<MlDsa65>, MlDsaVerifyingKey<MlDsa65>) {
    let sk = MlDsaSigningKey::<MlDsa65>::generate();
    let vk = sk.verifying_key().clone();
    (sk, vk)
}
