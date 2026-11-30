use hkdf::SimpleHkdf;
use sha3::Sha3_512;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::constants::{DOMAIN_DEVICE_SEED, KEY_LEN};
use crate::error::CryptoError;

/// Fixed 32-byte secret key buffer scrubbed automatically on drop.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SecretKey32([u8; KEY_LEN]);

impl SecretKey32 {
    pub const fn from_bytes(bytes: [u8; KEY_LEN]) -> Self {
        Self(bytes)
    }

    pub fn generate() -> Result<Self, CryptoError> {
        let mut bytes = [0u8; KEY_LEN];
        getrandom::fill(&mut bytes).map_err(|_| CryptoError::RngFailed)?;
        Ok(Self(bytes))
    }

    pub fn as_bytes(&self) -> &[u8; KEY_LEN] {
        &self.0
    }
}

/// Root 256-bit identity seed from which device subkeys are hierarchically derived.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct MasterSeed([u8; KEY_LEN]);

impl MasterSeed {
    pub fn generate() -> Result<Self, CryptoError> {
        let mut bytes = [0u8; KEY_LEN];
        getrandom::fill(&mut bytes).map_err(|_| CryptoError::RngFailed)?;
        Ok(Self(bytes))
    }

    pub const fn from_bytes(bytes: [u8; KEY_LEN]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; KEY_LEN] {
        &self.0
    }

    pub fn derive_device_seed(&self, device_index: u32) -> Result<DeviceSeed, CryptoError> {
        let mut info = Vec::with_capacity(DOMAIN_DEVICE_SEED.len() + 4);
        info.extend_from_slice(DOMAIN_DEVICE_SEED);
        info.extend_from_slice(&device_index.to_be_bytes());
        let derived = hkdf_sha3_512_32(None, &self.0, &info)?;
        Ok(DeviceSeed(derived))
    }

    pub fn derive_subkey(&self, domain: &[u8]) -> Result<SecretKey32, CryptoError> {
        let derived = hkdf_sha3_512_32(None, &self.0, domain)?;
        Ok(SecretKey32(derived))
    }
}

/// Per-device 256-bit derived seed scrubbed automatically on drop.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct DeviceSeed([u8; KEY_LEN]);

impl DeviceSeed {
    pub fn as_bytes(&self) -> &[u8; KEY_LEN] {
        &self.0
    }

    pub fn derive_subkey(&self, domain: &[u8]) -> Result<SecretKey32, CryptoError> {
        let derived = hkdf_sha3_512_32(None, &self.0, domain)?;
        Ok(SecretKey32(derived))
    }
}

/// Derives 32 bytes via HKDF-SHA3-512 with optional salt and domain info.
pub(crate) fn hkdf_sha3_512_32(
    salt: Option<&[u8]>,
    ikm: &[u8],
    info: &[u8],
) -> Result<[u8; KEY_LEN], CryptoError> {
    let hk = SimpleHkdf::<Sha3_512>::new(salt, ikm);
    let mut okm = [0u8; KEY_LEN];
    hk.expand(info, &mut okm)
        .map_err(|_| CryptoError::KdfFailed)?;
    Ok(okm)
}

/// Derives two independent 32-byte keys via HKDF-SHA3-512 (used by Ratchet KDF steps).
pub(crate) fn hkdf_sha3_512_64(
    salt: Option<&[u8]>,
    ikm: &[u8],
    info: &[u8],
) -> Result<([u8; KEY_LEN], [u8; KEY_LEN]), CryptoError> {
    let hk = SimpleHkdf::<Sha3_512>::new(salt, ikm);
    let mut okm = [0u8; KEY_LEN * 2];
    hk.expand(info, &mut okm)
        .map_err(|_| CryptoError::KdfFailed)?;
    let mut left = [0u8; KEY_LEN];
    let mut right = [0u8; KEY_LEN];
    left.copy_from_slice(&okm[..KEY_LEN]);
    right.copy_from_slice(&okm[KEY_LEN..]);
    okm.zeroize();
    Ok((left, right))
}
