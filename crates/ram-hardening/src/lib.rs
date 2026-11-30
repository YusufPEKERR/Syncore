pub mod error;
pub mod locked;

pub use error::RamHardeningError;
pub use locked::{
    LockedMaskedSecret, MemoryHardening, PlatformMemoryBackend, active_memory_backend,
    disable_crash_dumps,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn virtual_lock_masks_secret_in_ram_and_scrubs_caller_buffer() {
        assert!(disable_crash_dumps());

        let original = *b"syncore-master-seed-32-bytes-key";
        let mut caller_buf = original;
        let locked = LockedMaskedSecret::lock_and_mask(&mut caller_buf).unwrap();

        // Caller buffer MUST be zeroized immediately upon locking.
        assert_eq!(caller_buf, [0u8; 32]);
        assert!(locked.is_page_locked());
        assert_eq!(locked.len(), 32);
        #[cfg(target_os = "windows")]
        assert_eq!(locked.backend(), PlatformMemoryBackend::WindowsVirtualLock);

        // At-rest masked RAM bytes MUST NOT equal the plaintext secret.
        assert_ne!(locked.raw_masked_bytes(), &original);

        // Temporary exposure recovers the exact secret cleanly.
        let recovered = locked.expose_with(|pt| pt.to_vec());
        assert_eq!(recovered.as_slice(), &original);
    }
}
