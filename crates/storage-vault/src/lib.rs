pub mod constants;
pub mod container;
pub mod error;
pub mod hardware;
pub mod notes;
pub mod secret;
pub mod store;
pub mod vault;

pub use constants::{DEFAULT_CONTAINER_SIZE, DEFAULT_MAX_FAILED_PINS, MIN_CONTAINER_SIZE};
pub use error::VaultError;
pub use hardware::{
    CompositeHardwareLock, HardwareBackendKind, HardwareKeyProvider, LocalHardwareLock,
    default_platform_hardware_backend,
};
pub use notes::{SyncoreNote, list_encrypted_notes, save_encrypted_note};
pub use secret::{Argon2Profile, HardwarePepper, VaultKey, VaultPin, derive_slot_key};
pub use store::{SqliteVaultStore, StoredMessage, VaultStore};
pub use vault::{DualVault, UnlockOutcome, UnlockedVault, VaultConfig, VaultSlot};

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;

    static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

    fn temp_vault_path(name: &str) -> PathBuf {
        let id = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "syncore_vault_{name}_{}_{id}.bin",
            std::process::id()
        ))
    }

    fn test_config() -> VaultConfig {
        VaultConfig {
            container_size: MIN_CONTAINER_SIZE,
            argon2_profile: Argon2Profile::FastTest,
            max_failed_pins: 3,
        }
    }

    #[test]
    fn dual_vault_separates_real_and_decoy_slots_with_fts5_and_zero_plaintext_on_disk() {
        let path = temp_vault_path("dual");
        let mut hw = LocalHardwareLock::generate(HardwareBackendKind::Tpm2).unwrap();
        let real_pin = VaultPin::new("918273").unwrap();
        let decoy_pin = VaultPin::new("112233").unwrap();
        let panic_pin = VaultPin::new("999000").unwrap();

        let mut vault =
            DualVault::create(&path, test_config(), &hw, &real_pin, &decoy_pin, &panic_pin)
                .unwrap();

        // Unlock Slot 0 (Real) and persist sensitive message.
        let UnlockOutcome::Opened(mut real_session) = vault.unlock(&real_pin, &mut hw).unwrap()
        else {
            panic!("expected real vault slot");
        };
        assert_eq!(real_session.slot(), VaultSlot::Real);
        real_session
            .store_mut()
            .insert_message(&StoredMessage {
                id: "m-real-1".into(),
                channel_id: "chan-alpha".into(),
                sender_id: "alice".into(),
                body: "Top secret quantum coordinates alfa-99".into(),
                timestamp_ms: 1_700_000_001,
            })
            .unwrap();
        real_session.commit().unwrap();
        drop(real_session);

        // Unlock Slot 1 (Decoy / Vitrin) and persist innocent cover message.
        let UnlockOutcome::Opened(mut decoy_session) = vault.unlock(&decoy_pin, &mut hw).unwrap()
        else {
            panic!("expected decoy vault slot");
        };
        assert_eq!(decoy_session.slot(), VaultSlot::Decoy);
        decoy_session
            .store_mut()
            .insert_message(&StoredMessage {
                id: "m-decoy-1".into(),
                channel_id: "chan-family".into(),
                sender_id: "mom".into(),
                body: "Buy milk and fresh bread on the way home".into(),
                timestamp_ms: 1_700_000_002,
            })
            .unwrap();
        decoy_session.commit().unwrap();

        // Decoy vault MUST NEVER see real vault messages.
        assert!(
            decoy_session
                .store()
                .search_messages("quantum", 10)
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            decoy_session
                .store()
                .search_messages("bread", 10)
                .unwrap()
                .len(),
            1
        );
        drop(decoy_session);

        // Re-open Real vault and verify FTS5 search finds persisted message.
        let UnlockOutcome::Opened(reopened_real) = vault.unlock(&real_pin, &mut hw).unwrap() else {
            panic!("expected reopened real vault");
        };
        let hits = reopened_real
            .store()
            .search_messages("quantum", 10)
            .unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].id, "m-real-1");
        assert!(
            reopened_real
                .store()
                .search_messages("bread", 10)
                .unwrap()
                .is_empty()
        );

        // Raw container file on disk MUST contain zero plaintext substrings or SQLite headers.
        let raw_disk = fs::read(&path).unwrap();
        assert_eq!(raw_disk.len(), MIN_CONTAINER_SIZE);
        assert!(
            !raw_disk
                .windows(b"SQLite format 3".len())
                .any(|w| w == b"SQLite format 3")
        );
        assert!(!raw_disk.windows(b"quantum".len()).any(|w| w == b"quantum"));
        assert!(!raw_disk.windows(b"bread".len()).any(|w| w == b"bread"));

        let _ = fs::remove_file(&path);
    }

    #[test]
    fn panic_pin_destroys_headers_and_wipes_hardware_secret() {
        let path = temp_vault_path("panic");
        let mut hw = LocalHardwareLock::generate(HardwareBackendKind::Fido2HmacSecret).unwrap();
        let real_pin = VaultPin::new("445566").unwrap();
        let decoy_pin = VaultPin::new("778899").unwrap();
        let panic_pin = VaultPin::new("000111").unwrap();

        let mut vault =
            DualVault::create(&path, test_config(), &hw, &real_pin, &decoy_pin, &panic_pin)
                .unwrap();

        let outcome = vault.unlock(&panic_pin, &mut hw).unwrap();
        assert!(matches!(outcome, UnlockOutcome::PanicDestroyed));
        assert!(hw.is_wiped());

        // Hardware secret is wiped, so even retrying any PIN fails permanently.
        assert!(vault.unlock(&real_pin, &mut hw).is_err());
        assert!(vault.unlock(&decoy_pin, &mut hw).is_err());
        assert!(vault.unlock(&panic_pin, &mut hw).is_err());

        // Even with a fresh hardware lock, wiped headers on disk cannot authenticate.
        let mut fresh_hw =
            LocalHardwareLock::generate(HardwareBackendKind::Fido2HmacSecret).unwrap();
        assert!(matches!(
            vault.unlock(&real_pin, &mut fresh_hw),
            Err(VaultError::InvalidPin)
        ));

        let _ = fs::remove_file(&path);
    }

    #[test]
    fn pin_trap_silently_annihilates_real_slot_while_preserving_decoy_slot() {
        let path = temp_vault_path("pintrap");
        let mut hw = LocalHardwareLock::generate(HardwareBackendKind::Tpm2).unwrap();
        let real_pin = VaultPin::new("246810").unwrap();
        let decoy_pin = VaultPin::new("135791").unwrap();
        let panic_pin = VaultPin::new("555555").unwrap();
        let wrong_pin = VaultPin::new("000000").unwrap();

        let mut vault =
            DualVault::create(&path, test_config(), &hw, &real_pin, &decoy_pin, &panic_pin)
                .unwrap();

        // Trigger PIN trap after 3 wrong PINs.
        for _ in 0..3 {
            assert!(matches!(
                vault.unlock(&wrong_pin, &mut hw),
                Err(VaultError::InvalidPin)
            ));
        }

        // Slot 0 (Real) is permanently destroyed.
        assert!(matches!(
            vault.unlock(&real_pin, &mut hw),
            Err(VaultError::InvalidPin)
        ));

        // Slot 1 (Decoy / Vitrin) still opens cleanly for plausible deniability.
        let UnlockOutcome::Opened(decoy) = vault.unlock(&decoy_pin, &mut hw).unwrap() else {
            panic!("decoy vault must remain accessible after PIN trap");
        };
        assert_eq!(decoy.slot(), VaultSlot::Decoy);

        let _ = fs::remove_file(&path);
    }

    #[test]
    fn composite_tpm_and_fido2_hardware_lock_enforces_both_factors() {
        let path = temp_vault_path("composite");
        let tpm = LocalHardwareLock::generate(HardwareBackendKind::Tpm2).unwrap();
        let fido2 = LocalHardwareLock::generate(HardwareBackendKind::Fido2HmacSecret).unwrap();
        let mut composite = CompositeHardwareLock::new(tpm, fido2);

        let real_pin = VaultPin::new("887766").unwrap();
        let decoy_pin = VaultPin::new("223344").unwrap();
        let panic_pin = VaultPin::new("665544").unwrap();

        let mut vault = DualVault::create(
            &path,
            test_config(),
            &composite,
            &real_pin,
            &decoy_pin,
            &panic_pin,
        )
        .unwrap();

        assert_eq!(
            composite.backend_kind(),
            HardwareBackendKind::CompositeTpmFido2
        );
        let UnlockOutcome::Opened(opened) = vault.unlock(&real_pin, &mut composite).unwrap() else {
            panic!("composite hardware lock should unlock real vault");
        };
        assert_eq!(opened.slot(), VaultSlot::Real);

        // Wrong FIDO2 key cannot unlock the vault even with the correct PIN.
        let wrong_tpm = LocalHardwareLock::generate(HardwareBackendKind::Tpm2).unwrap();
        let wrong_fido2 =
            LocalHardwareLock::generate(HardwareBackendKind::Fido2HmacSecret).unwrap();
        let mut wrong_composite = CompositeHardwareLock::new(wrong_tpm, wrong_fido2);
        assert!(matches!(
            vault.unlock(&real_pin, &mut wrong_composite),
            Err(VaultError::InvalidPin)
        ));

        let _ = fs::remove_file(&path);
    }

    #[test]
    fn syncore_notes_persists_encrypted_notes_and_supports_fts5_search() {
        let mut store = SqliteVaultStore::new_in_memory().unwrap();
        let note = SyncoreNote {
            id: "note-42".into(),
            title: "Acil Durum Frekansları".into(),
            content: "LoRa 868MHz SF10 kanal anahtarı kasada".into(),
            updated_at_ms: 1_700_000_777,
        };
        save_encrypted_note(&mut store, &note).unwrap();

        let notes = list_encrypted_notes(&store, 10).unwrap();
        assert_eq!(notes, vec![note]);
        let fts_hits = store.search_messages("868MHz", 10).unwrap();
        assert_eq!(fts_hits.len(), 1);
    }
}
