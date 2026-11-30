use std::collections::HashSet;
use std::sync::Mutex;

use curve25519_dalek::{
    ristretto::{CompressedRistretto, RistrettoPoint},
    scalar::Scalar,
};
use sha3::{Digest, Sha3_512};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::constants::MAX_REPLAY_CACHE_ENTRIES;
use crate::error::NodeError;

const DOMAIN_BLIND_HASH: &[u8] = b"syncore/v1/blind-auth-h2c";
const DOMAIN_POW: &[u8] = b"syncore/v1/blind-auth-pow";

/// Unlinkable Ristretto255 anonymous access token presented to mix/mailbox/blob nodes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlindToken {
    pub nonce: [u8; 32],
    pub authenticator: [u8; 32],
}

impl BlindToken {
    pub const ENCODED_LEN: usize = 64;

    pub fn to_bytes(&self) -> [u8; Self::ENCODED_LEN] {
        let mut out = [0u8; Self::ENCODED_LEN];
        out[..32].copy_from_slice(&self.nonce);
        out[32..64].copy_from_slice(&self.authenticator);
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, NodeError> {
        if bytes.len() != Self::ENCODED_LEN {
            return Err(NodeError::BlindAuthFailed("invalid token byte length"));
        }
        let mut nonce = [0u8; 32];
        nonce.copy_from_slice(&bytes[..32]);
        let mut authenticator = [0u8; 32];
        authenticator.copy_from_slice(&bytes[32..64]);
        Ok(Self {
            nonce,
            authenticator,
        })
    }
}

/// Blinded signing request accompanied by a stateless BLAKE3 Proof-of-Work nonce.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlindTokenRequest {
    pub blinded_element: [u8; 32],
    pub pow_nonce: u64,
}

/// Issuer's blinded OPRF evaluation (`Z = k * B`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlindTokenResponse {
    pub evaluated_element: [u8; 32],
}

/// Client-side blinding state scrubbed automatically on drop.
#[derive(ZeroizeOnDrop)]
pub struct ClientBlindingState {
    nonce: [u8; 32],
    blind_scalar: Scalar,
}

impl ClientBlindingState {
    /// Generates a fresh random token, blinds it on Ristretto255, and solves BLAKE3 PoW.
    pub fn prepare_request(difficulty_bits: u8) -> Result<(Self, BlindTokenRequest), NodeError> {
        let mut nonce = [0u8; 32];
        getrandom::fill(&mut nonce).map_err(|_| NodeError::RngFailed)?;

        let mut wide = [0u8; 64];
        getrandom::fill(&mut wide).map_err(|_| NodeError::RngFailed)?;
        let mut blind_scalar = Scalar::from_bytes_mod_order_wide(&wide);
        wide.zeroize();
        if blind_scalar == Scalar::ZERO {
            blind_scalar = Scalar::ONE;
        }

        let point = hash_nonce_to_ristretto(&nonce);
        let blinded_element = (blind_scalar * point).compress().to_bytes();
        let pow_nonce = solve_blake3_pow(&blinded_element, difficulty_bits);

        Ok((
            Self {
                nonce,
                blind_scalar,
            },
            BlindTokenRequest {
                blinded_element,
                pow_nonce,
            },
        ))
    }

    /// Unblinds the issuer's evaluation (`N = r^{-1} * Z = k * H(t)`).
    pub fn finalize_token(self, response: &BlindTokenResponse) -> Result<BlindToken, NodeError> {
        let evaluated = CompressedRistretto::from_slice(&response.evaluated_element)
            .map_err(|_| NodeError::BlindAuthFailed("invalid response length"))?
            .decompress()
            .ok_or(NodeError::BlindAuthFailed("invalid Ristretto evaluation"))?;

        let inv = self.blind_scalar.invert();
        let unblinded = (inv * evaluated).compress().to_bytes();
        Ok(BlindToken {
            nonce: self.nonce,
            authenticator: unblinded,
        })
    }
}

/// Zero-PII Ristretto255 OPRF Blind Token Issuer & Verifier with RAM-only replay protection.
#[derive(ZeroizeOnDrop)]
pub struct BlindAuthAuthority {
    secret: Scalar,
    #[zeroize(skip)]
    difficulty_bits: u8,
    #[zeroize(skip)]
    spent_nonces: Mutex<HashSet<[u8; 32]>>,
}

impl BlindAuthAuthority {
    pub fn generate(difficulty_bits: u8) -> Result<Self, NodeError> {
        let mut wide = [0u8; 64];
        getrandom::fill(&mut wide).map_err(|_| NodeError::RngFailed)?;
        let mut secret = Scalar::from_bytes_mod_order_wide(&wide);
        wide.zeroize();
        if secret == Scalar::ZERO {
            secret = Scalar::ONE;
        }
        Ok(Self {
            secret,
            difficulty_bits,
            spent_nonces: Mutex::new(HashSet::new()),
        })
    }

    pub fn clone_verifier(&self) -> Self {
        Self {
            secret: self.secret,
            difficulty_bits: self.difficulty_bits,
            spent_nonces: Mutex::new(HashSet::new()),
        }
    }

    /// Verifies stateless BLAKE3 PoW and blindly evaluates `Z = k * B` without seeing `nonce`.
    pub fn issue(&self, request: &BlindTokenRequest) -> Result<BlindTokenResponse, NodeError> {
        if !verify_blake3_pow(
            &request.blinded_element,
            request.pow_nonce,
            self.difficulty_bits,
        ) {
            return Err(NodeError::BlindAuthFailed(
                "proof-of-work verification failed",
            ));
        }
        let blinded = CompressedRistretto::from_slice(&request.blinded_element)
            .map_err(|_| NodeError::BlindAuthFailed("invalid blinded length"))?
            .decompress()
            .ok_or(NodeError::BlindAuthFailed(
                "invalid blinded Ristretto point",
            ))?;
        let evaluated = (self.secret * blinded).compress().to_bytes();
        Ok(BlindTokenResponse {
            evaluated_element: evaluated,
        })
    }

    /// Verifies `authenticator == k * H(nonce)` in constant time and marks `nonce` as spent.
    pub fn verify_and_spend(&self, token: &BlindToken) -> Result<(), NodeError> {
        let expected = (self.secret * hash_nonce_to_ristretto(&token.nonce))
            .compress()
            .to_bytes();
        if !bool::from(expected.ct_eq(&token.authenticator)) {
            return Err(NodeError::BlindAuthFailed(
                "invalid blind token authenticator",
            ));
        }
        let mut spent = self
            .spent_nonces
            .lock()
            .map_err(|_| NodeError::BlindAuthFailed("replay cache poisoned"))?;
        if spent.len() >= MAX_REPLAY_CACHE_ENTRIES {
            spent.clear();
        }
        if !spent.insert(token.nonce) {
            return Err(NodeError::BlindAuthFailed("blind token replay detected"));
        }
        Ok(())
    }
}

fn hash_nonce_to_ristretto(nonce: &[u8; 32]) -> RistrettoPoint {
    let mut hasher = Sha3_512::new();
    hasher.update(DOMAIN_BLIND_HASH);
    hasher.update(nonce);
    let digest = hasher.finalize();
    let mut wide = [0u8; 64];
    wide.copy_from_slice(&digest);
    RistrettoPoint::from_uniform_bytes(&wide)
}

fn solve_blake3_pow(blinded: &[u8; 32], difficulty_bits: u8) -> u64 {
    let mut nonce = 0u64;
    while !verify_blake3_pow(blinded, nonce, difficulty_bits) {
        nonce = nonce.wrapping_add(1);
    }
    nonce
}

fn verify_blake3_pow(blinded: &[u8; 32], pow_nonce: u64, difficulty_bits: u8) -> bool {
    let mut hasher = blake3::Hasher::new();
    hasher.update(DOMAIN_POW);
    hasher.update(blinded);
    hasher.update(&pow_nonce.to_be_bytes());
    let digest = hasher.finalize();
    leading_zero_bits(digest.as_bytes()) >= difficulty_bits
}

fn leading_zero_bits(bytes: &[u8]) -> u8 {
    let mut bits = 0u8;
    for &b in bytes {
        let lz = u8::try_from(b.leading_zeros()).unwrap_or(8);
        bits = bits.saturating_add(lz);
        if lz < 8 {
            break;
        }
    }
    bits
}
