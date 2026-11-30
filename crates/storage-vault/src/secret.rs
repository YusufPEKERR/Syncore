use argon2::{Algorithm, Argon2, Params, Version};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::constants::{
    ARGON2_PROD_M_COST_KIB, ARGON2_PROD_P_COST, ARGON2_PROD_T_COST, ARGON2_TEST_M_COST_KIB,
    ARGON2_TEST_P_COST, ARGON2_TEST_T_COST, KEY_LEN, SALT_LEN,
};
use crate::error::VaultError;

/// User-entered PIN bytes scrubbed from memory automatically on drop.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct VaultPin(Vec<u8>);

impl VaultPin {
    pub fn new(bytes: impl AsRef<[u8]>) -> Result<Self, VaultError> {
        let slice = bytes.as_ref();
        if slice.is_empty() {
            return Err(VaultError::InvalidConfig("PIN cannot be empty"));
        }
        Ok(Self(slice.to_vec()))
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

/// 256-bit symmetric vault key scrubbed from memory automatically on drop.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct VaultKey([u8; KEY_LEN]);

impl VaultKey {
    pub const fn from_bytes(bytes: [u8; KEY_LEN]) -> Self {
        Self(bytes)
    }

    pub fn generate() -> Result<Self, VaultError> {
        let mut bytes = [0u8; KEY_LEN];
        getrandom::fill(&mut bytes).map_err(|_| VaultError::RngFailed)?;
        Ok(Self(bytes))
    }

    pub fn as_bytes(&self) -> &[u8; KEY_LEN] {
        &self.0
    }
}

/// 256-bit hardware-bound pepper (TPM 2.0 / FIDO2 HMAC-Secret), scrubbed on drop.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct HardwarePepper([u8; KEY_LEN]);

impl HardwarePepper {
    pub const fn from_bytes(bytes: [u8; KEY_LEN]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; KEY_LEN] {
        &self.0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Argon2Profile {
    Production,
    FastTest,
}

impl Argon2Profile {
    fn params(self) -> Result<Params, VaultError> {
        let (m, t, p) = match self {
            Self::Production => (
                ARGON2_PROD_M_COST_KIB,
                ARGON2_PROD_T_COST,
                ARGON2_PROD_P_COST,
            ),
            Self::FastTest => (
                ARGON2_TEST_M_COST_KIB,
                ARGON2_TEST_T_COST,
                ARGON2_TEST_P_COST,
            ),
        };
        Params::new(m, t, p, Some(KEY_LEN)).map_err(|_| VaultError::KdfFailed)
    }
}

/// Derives a 256-bit slot header key via Argon2id(PIN, Salt, HardwarePepper).
pub fn derive_slot_key(
    pin: &VaultPin,
    salt: &[u8; SALT_LEN],
    pepper: &HardwarePepper,
    profile: Argon2Profile,
) -> Result<VaultKey, VaultError> {
    let params = profile.params()?;
    let argon2 = Argon2::new_with_secret(
        pepper.as_bytes(),
        Algorithm::Argon2id,
        Version::V0x13,
        params,
    )
    .map_err(|_| VaultError::KdfFailed)?;

    let mut out = [0u8; KEY_LEN];
    argon2
        .hash_password_into(pin.as_bytes(), salt, &mut out)
        .map_err(|_| VaultError::KdfFailed)?;
    Ok(VaultKey(out))
}
