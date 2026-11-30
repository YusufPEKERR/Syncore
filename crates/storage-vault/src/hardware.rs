use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::constants::KEY_LEN;
use crate::error::VaultError;
use crate::secret::HardwarePepper;

const DOMAIN_HARDWARE_PEPPER: &[u8] = b"syncore/v1/hardware-pepper";
const DOMAIN_COMPOSITE_PEPPER: &[u8] = b"syncore/v1/composite-pepper";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HardwareBackendKind {
    Tpm2,
    Fido2HmacSecret,
    AndroidStrongBox,
    IosSecureEnclave,
    CompositeTpmFido2,
}

/// Selects the native platform hardware key backend at compile time.
pub const fn default_platform_hardware_backend() -> HardwareBackendKind {
    #[cfg(target_os = "windows")]
    {
        HardwareBackendKind::Tpm2
    }
    #[cfg(target_os = "android")]
    {
        HardwareBackendKind::AndroidStrongBox
    }
    #[cfg(target_os = "ios")]
    {
        HardwareBackendKind::IosSecureEnclave
    }
    #[cfg(not(any(target_os = "windows", target_os = "android", target_os = "ios")))]
    {
        HardwareBackendKind::Fido2HmacSecret
    }
}

/// Hardware security module boundary (TPM 2.0 / DPAPI / FIDO2 HMAC-Secret).
pub trait HardwareKeyProvider {
    fn backend_kind(&self) -> HardwareBackendKind;

    /// Derives a hardware-bound pepper for a given container challenge.
    fn derive_pepper(&self, challenge: &[u8; KEY_LEN]) -> Result<HardwarePepper, VaultError>;

    /// Permanently wipes the hardware root secret (invoked on Panic PIN).
    fn wipe_secret(&mut self) -> Result<(), VaultError>;

    /// Reports whether the hardware secret has been destroyed.
    fn is_wiped(&self) -> bool;
}

/// Software-backed implementation of a TPM 2.0 or FIDO2 HMAC-Secret provider for tests
/// and platforms without a physical token attached.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct LocalHardwareLock {
    #[zeroize(skip)]
    kind: HardwareBackendKind,
    secret: [u8; KEY_LEN],
    #[zeroize(skip)]
    wiped: bool,
}

impl LocalHardwareLock {
    pub fn generate(kind: HardwareBackendKind) -> Result<Self, VaultError> {
        let mut secret = [0u8; KEY_LEN];
        getrandom::fill(&mut secret).map_err(|_| VaultError::RngFailed)?;
        Ok(Self {
            kind,
            secret,
            wiped: false,
        })
    }

    pub const fn from_secret(kind: HardwareBackendKind, secret: [u8; KEY_LEN]) -> Self {
        Self {
            kind,
            secret,
            wiped: false,
        }
    }
}

impl HardwareKeyProvider for LocalHardwareLock {
    fn backend_kind(&self) -> HardwareBackendKind {
        self.kind
    }

    fn derive_pepper(&self, challenge: &[u8; KEY_LEN]) -> Result<HardwarePepper, VaultError> {
        if self.wiped {
            return Err(VaultError::HardwareFailed("hardware secret was wiped"));
        }
        let mut hasher = blake3::Hasher::new_keyed(&self.secret);
        hasher.update(DOMAIN_HARDWARE_PEPPER);
        hasher.update(challenge);
        Ok(HardwarePepper::from_bytes(*hasher.finalize().as_bytes()))
    }

    fn wipe_secret(&mut self) -> Result<(), VaultError> {
        self.secret.zeroize();
        self.wiped = true;
        Ok(())
    }

    fn is_wiped(&self) -> bool {
        self.wiped
    }
}

/// Combines two independent hardware locks (e.g. Windows TPM 2.0 + USB FIDO2 YubiKey).
pub struct CompositeHardwareLock<A, B>
where
    A: HardwareKeyProvider,
    B: HardwareKeyProvider,
{
    primary: A,
    secondary: B,
}

impl<A, B> CompositeHardwareLock<A, B>
where
    A: HardwareKeyProvider,
    B: HardwareKeyProvider,
{
    pub const fn new(primary: A, secondary: B) -> Self {
        Self { primary, secondary }
    }
}

impl<A, B> HardwareKeyProvider for CompositeHardwareLock<A, B>
where
    A: HardwareKeyProvider,
    B: HardwareKeyProvider,
{
    fn backend_kind(&self) -> HardwareBackendKind {
        HardwareBackendKind::CompositeTpmFido2
    }

    fn derive_pepper(&self, challenge: &[u8; KEY_LEN]) -> Result<HardwarePepper, VaultError> {
        let p1 = self.primary.derive_pepper(challenge)?;
        let p2 = self.secondary.derive_pepper(challenge)?;
        let mut hasher = blake3::Hasher::new_keyed(p1.as_bytes());
        hasher.update(DOMAIN_COMPOSITE_PEPPER);
        hasher.update(p2.as_bytes());
        Ok(HardwarePepper::from_bytes(*hasher.finalize().as_bytes()))
    }

    fn wipe_secret(&mut self) -> Result<(), VaultError> {
        let r1 = self.primary.wipe_secret();
        let r2 = self.secondary.wipe_secret();
        r1.and(r2)
    }

    fn is_wiped(&self) -> bool {
        self.primary.is_wiped() && self.secondary.is_wiped()
    }
}
