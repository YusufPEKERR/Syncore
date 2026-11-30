use std::fs::OpenOptions;
use std::path::{Path, PathBuf};

use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::constants::{
    DEFAULT_CONTAINER_SIZE, DEFAULT_MAX_FAILED_PINS, HEADER_OFFSET_DECOY, HEADER_OFFSET_PANIC,
    HEADER_OFFSET_REAL, MAGIC_DECOY, MAGIC_PANIC, MAGIC_REAL, MIN_CONTAINER_SIZE, SALT_LEN,
    SLOT_HEADER_LEN,
};
use crate::container::{
    SlotDescriptor, compute_slot_regions, encode_slot_header, extract_header_salt,
    initialize_noise_container, read_encrypted_payload, read_header_bytes, try_decode_slot_header,
    wipe_range_with_noise, write_encrypted_payload, write_header_bytes,
};
use crate::error::VaultError;
use crate::hardware::HardwareKeyProvider;
use crate::secret::{Argon2Profile, VaultKey, VaultPin, derive_slot_key};
use crate::store::SqliteVaultStore;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VaultSlot {
    /// Slot 0: Real encrypted user vault.
    Real,
    /// Slot 1: Plausibly deniable decoy ("Vitrin") vault.
    Decoy,
}

#[derive(Debug, Clone, Copy)]
pub struct VaultConfig {
    pub container_size: usize,
    pub argon2_profile: Argon2Profile,
    pub max_failed_pins: u8,
}

impl Default for VaultConfig {
    fn default() -> Self {
        Self {
            container_size: DEFAULT_CONTAINER_SIZE,
            argon2_profile: Argon2Profile::Production,
            max_failed_pins: DEFAULT_MAX_FAILED_PINS,
        }
    }
}

impl VaultConfig {
    pub fn validate(&self) -> Result<(), VaultError> {
        if self.container_size < MIN_CONTAINER_SIZE {
            return Err(VaultError::InvalidConfig(
                "container_size below minimum 512 KiB",
            ));
        }
        if self.max_failed_pins == 0 {
            return Err(VaultError::InvalidConfig("max_failed_pins must be >= 1"));
        }
        Ok(())
    }
}

/// Result of attempting to unlock a Dual-Vault container with a user PIN.
pub enum UnlockOutcome {
    Opened(Box<UnlockedVault>),
    /// Panic PIN entered: headers, Slot 0 region, and hardware secret were destroyed.
    PanicDestroyed,
}

/// Dual-Vault manager holding container path, configuration, and PIN-trap counter.
pub struct DualVault {
    path: PathBuf,
    config: VaultConfig,
    failed_attempts: u8,
}

impl DualVault {
    /// Creates a new noise-filled Dual-Vault container with Real (Slot 0), Decoy (Slot 1),
    /// and Panic PIN headers bound to `hardware`.
    pub fn create(
        path: impl AsRef<Path>,
        config: VaultConfig,
        hardware: &dyn HardwareKeyProvider,
        real_pin: &VaultPin,
        decoy_pin: &VaultPin,
        panic_pin: &VaultPin,
    ) -> Result<Self, VaultError> {
        config.validate()?;
        ensure_distinct_pins(real_pin, decoy_pin, panic_pin)?;

        let path_buf = path.as_ref().to_path_buf();
        let mut file = OpenOptions::new()
            .create(true)
            .truncate(true)
            .read(true)
            .write(true)
            .open(&path_buf)?;

        initialize_noise_container(&mut file, config.container_size)?;
        let (real_offset, decoy_offset, slot_capacity) =
            compute_slot_regions(config.container_size)?;

        let empty_store = SqliteVaultStore::new_in_memory()?;
        let mut empty_db_bytes = empty_store.to_bytes()?;

        // Initialize Slot 0 (Real Vault)
        write_initial_slot(
            &mut file,
            HEADER_OFFSET_REAL,
            real_offset,
            slot_capacity,
            MAGIC_REAL,
            real_pin,
            hardware,
            config.argon2_profile,
            &empty_db_bytes,
        )?;

        // Initialize Slot 1 (Decoy / Vitrin Vault)
        write_initial_slot(
            &mut file,
            HEADER_OFFSET_DECOY,
            decoy_offset,
            slot_capacity,
            MAGIC_DECOY,
            decoy_pin,
            hardware,
            config.argon2_profile,
            &empty_db_bytes,
        )?;

        empty_db_bytes.zeroize();

        // Initialize Panic PIN verifier header (indistinguishable encrypted 128-byte block)
        let panic_salt = random_salt()?;
        let panic_pepper = hardware.derive_pepper(&panic_salt)?;
        let panic_key =
            derive_slot_key(panic_pin, &panic_salt, &panic_pepper, config.argon2_profile)?;
        let panic_desc = SlotDescriptor {
            magic: MAGIC_PANIC,
            payload_offset: 0,
            payload_len: 0,
            db_key: VaultKey::generate()?,
        };
        let panic_hdr = encode_slot_header(&panic_salt, &panic_key, &panic_desc)?;
        write_header_bytes(&mut file, HEADER_OFFSET_PANIC, &panic_hdr)?;

        Ok(Self {
            path: path_buf,
            config,
            failed_attempts: 0,
        })
    }

    pub fn open(path: impl AsRef<Path>, config: VaultConfig) -> Result<Self, VaultError> {
        config.validate()?;
        let path_buf = path.as_ref().to_path_buf();
        if !path_buf.exists() {
            return Err(VaultError::CorruptedContainer("vault file does not exist"));
        }
        Ok(Self {
            path: path_buf,
            config,
            failed_attempts: 0,
        })
    }

    pub const fn failed_attempts(&self) -> u8 {
        self.failed_attempts
    }

    /// Unlocks Slot 0 (Real), Slot 1 (Decoy), or executes instant Panic destruction.
    /// Exceeding `max_failed_pins` triggers the PIN Trap, silently destroying Slot 0.
    pub fn unlock(
        &mut self,
        pin: &VaultPin,
        hardware: &mut dyn HardwareKeyProvider,
    ) -> Result<UnlockOutcome, VaultError> {
        let mut file = OpenOptions::new().read(true).write(true).open(&self.path)?;
        let (real_offset, _, slot_capacity) = compute_slot_regions(self.config.container_size)?;

        // Check Panic PIN first so destruction is immediate and unconditional.
        let panic_raw = read_header_bytes(&mut file, HEADER_OFFSET_PANIC)?;
        let panic_salt = extract_header_salt(&panic_raw);
        let panic_pepper = hardware.derive_pepper(&panic_salt)?;
        let panic_key =
            derive_slot_key(pin, &panic_salt, &panic_pepper, self.config.argon2_profile)?;
        if try_decode_slot_header(&panic_raw, &panic_key, &MAGIC_PANIC).is_some() {
            // Wipe all three slot headers and the Real Vault region with fresh OS noise.
            wipe_range_with_noise(&mut file, 0, SLOT_HEADER_LEN * 3)?;
            wipe_range_with_noise(&mut file, real_offset, slot_capacity)?;
            hardware.wipe_secret()?;
            self.failed_attempts = 0;
            return Ok(UnlockOutcome::PanicDestroyed);
        }

        // Attempt Slot 0 (Real Vault)
        if let Some(unlocked) = try_open_slot(
            &mut file,
            &self.path,
            VaultSlot::Real,
            HEADER_OFFSET_REAL,
            MAGIC_REAL,
            slot_capacity,
            pin,
            hardware,
            self.config.argon2_profile,
        )? {
            self.failed_attempts = 0;
            return Ok(UnlockOutcome::Opened(Box::new(unlocked)));
        }

        // Attempt Slot 1 (Decoy / Vitrin Vault)
        if let Some(unlocked) = try_open_slot(
            &mut file,
            &self.path,
            VaultSlot::Decoy,
            HEADER_OFFSET_DECOY,
            MAGIC_DECOY,
            slot_capacity,
            pin,
            hardware,
            self.config.argon2_profile,
        )? {
            self.failed_attempts = 0;
            return Ok(UnlockOutcome::Opened(Box::new(unlocked)));
        }

        // PIN Trap: after max_failed_pins wrong guesses, silently annihilate Slot 0.
        self.failed_attempts = self.failed_attempts.saturating_add(1);
        if self.failed_attempts >= self.config.max_failed_pins {
            wipe_range_with_noise(&mut file, HEADER_OFFSET_REAL as u64, SLOT_HEADER_LEN)?;
            wipe_range_with_noise(&mut file, real_offset, slot_capacity)?;
        }

        Err(VaultError::InvalidPin)
    }
}

/// Active unlocked Dual-Vault session; all cryptographic keys are scrubbed on drop.
#[derive(ZeroizeOnDrop)]
pub struct UnlockedVault {
    #[zeroize(skip)]
    path: PathBuf,
    #[zeroize(skip)]
    slot: VaultSlot,
    #[zeroize(skip)]
    header_offset: usize,
    #[zeroize(skip)]
    slot_offset: u64,
    #[zeroize(skip)]
    slot_capacity: usize,
    #[zeroize(skip)]
    magic: [u8; 8],
    #[zeroize(skip)]
    header_salt: [u8; SALT_LEN],
    slot_key: VaultKey,
    db_key: VaultKey,
    #[zeroize(skip)]
    store: SqliteVaultStore,
}

impl UnlockedVault {
    pub const fn slot(&self) -> VaultSlot {
        self.slot
    }

    pub const fn store(&self) -> &SqliteVaultStore {
        &self.store
    }

    pub fn store_mut(&mut self) -> &mut SqliteVaultStore {
        &mut self.store
    }

    /// Re-encrypts the in-memory SQLite FTS5 database with a fresh nonce into its hidden slot.
    pub fn commit(&mut self) -> Result<(), VaultError> {
        let mut plaintext_db = self.store.to_bytes()?;
        let mut file = OpenOptions::new().read(true).write(true).open(&self.path)?;

        let payload_result = write_encrypted_payload(
            &mut file,
            self.slot_offset,
            self.slot_capacity,
            &self.magic,
            &self.db_key,
            &plaintext_db,
        );
        plaintext_db.zeroize();
        let new_payload_len = payload_result?;

        let descriptor = SlotDescriptor {
            magic: self.magic,
            payload_offset: self.slot_offset,
            payload_len: new_payload_len,
            db_key: self.db_key.clone(),
        };
        let header = encode_slot_header(&self.header_salt, &self.slot_key, &descriptor)?;
        write_header_bytes(&mut file, self.header_offset, &header)?;
        Ok(())
    }
}

#[allow(clippy::too_many_arguments)]
fn write_initial_slot(
    file: &mut std::fs::File,
    header_offset: usize,
    slot_offset: u64,
    slot_capacity: usize,
    magic: [u8; 8],
    pin: &VaultPin,
    hardware: &dyn HardwareKeyProvider,
    profile: Argon2Profile,
    initial_db_bytes: &[u8],
) -> Result<(), VaultError> {
    let salt = random_salt()?;
    let pepper = hardware.derive_pepper(&salt)?;
    let slot_key = derive_slot_key(pin, &salt, &pepper, profile)?;
    let db_key = VaultKey::generate()?;
    let payload_len = write_encrypted_payload(
        file,
        slot_offset,
        slot_capacity,
        &magic,
        &db_key,
        initial_db_bytes,
    )?;
    let descriptor = SlotDescriptor {
        magic,
        payload_offset: slot_offset,
        payload_len,
        db_key,
    };
    let header = encode_slot_header(&salt, &slot_key, &descriptor)?;
    write_header_bytes(file, header_offset, &header)
}

#[allow(clippy::too_many_arguments)]
fn try_open_slot(
    file: &mut std::fs::File,
    path: &Path,
    slot: VaultSlot,
    header_offset: usize,
    expected_magic: [u8; 8],
    slot_capacity: usize,
    pin: &VaultPin,
    hardware: &dyn HardwareKeyProvider,
    profile: Argon2Profile,
) -> Result<Option<UnlockedVault>, VaultError> {
    let raw = read_header_bytes(file, header_offset)?;
    let salt = extract_header_salt(&raw);
    let pepper = hardware.derive_pepper(&salt)?;
    let slot_key = derive_slot_key(pin, &salt, &pepper, profile)?;

    let Some(descriptor) = try_decode_slot_header(&raw, &slot_key, &expected_magic) else {
        return Ok(None);
    };

    let mut plaintext_db = read_encrypted_payload(file, &descriptor, slot_capacity)?;
    let store_res = SqliteVaultStore::from_bytes(&plaintext_db);
    plaintext_db.zeroize();
    let store = store_res?;

    Ok(Some(UnlockedVault {
        path: path.to_path_buf(),
        slot,
        header_offset,
        slot_offset: descriptor.payload_offset,
        slot_capacity,
        magic: expected_magic,
        header_salt: salt,
        slot_key,
        db_key: descriptor.db_key.clone(),
        store,
    }))
}

fn ensure_distinct_pins(
    real_pin: &VaultPin,
    decoy_pin: &VaultPin,
    panic_pin: &VaultPin,
) -> Result<(), VaultError> {
    if pins_equal(real_pin, decoy_pin)
        || pins_equal(real_pin, panic_pin)
        || pins_equal(decoy_pin, panic_pin)
    {
        return Err(VaultError::InvalidConfig(
            "real, decoy, and panic PINs must all be distinct",
        ));
    }
    Ok(())
}

fn pins_equal(a: &VaultPin, b: &VaultPin) -> bool {
    a.as_bytes().len() == b.as_bytes().len() && bool::from(a.as_bytes().ct_eq(b.as_bytes()))
}

fn random_salt() -> Result<[u8; SALT_LEN], VaultError> {
    let mut salt = [0u8; SALT_LEN];
    getrandom::fill(&mut salt).map_err(|_| VaultError::RngFailed)?;
    Ok(salt)
}
