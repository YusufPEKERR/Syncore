pub mod commands;
pub mod error;
pub mod service;
pub mod stealth;

use std::sync::Mutex;

pub use commands::ManagedCore;
pub use error::DesktopError;
pub use service::{
    AppStatus, CallStatus, EncryptedMessageResult, FileTransferResult, SyncoreDesktopCore,
    UiMessage, UnlockReport, UpdateCheckResult,
};
pub use stealth::StealthProfile;

#[cfg(mobile)]
#[tauri::mobile_entry_point]
pub fn mobile_entry() {
    if let Err(err) = run() {
        eprintln!("syncore mobile failed: {err}");
    }
}

pub fn run() -> Result<(), DesktopError> {
    let vault_path = std::env::temp_dir().join("syncore_desktop_vault.bin");
    let core = SyncoreDesktopCore::init(vault_path)?;

    tauri::Builder::default()
        .manage(ManagedCore(Mutex::new(core)))
        .invoke_handler(tauri::generate_handler![
            commands::get_app_status,
            commands::unlock_vault,
            commands::lock_vault,
            commands::set_privacy_mode,
            commands::send_encrypted_message,
            commands::list_messages,
            commands::search_messages,
            commands::send_sanitized_file,
            commands::start_e2ee_call,
            commands::end_e2ee_call,
            commands::set_stealth_mode,
            commands::verify_update_candidate,
        ])
        .run(tauri::generate_context!())?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::sync::atomic::{AtomicU64, Ordering};

    use common_win::SPHINX_PACKET_SIZE;

    use super::*;

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    fn temp_vault(label: &str) -> std::path::PathBuf {
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "syncore_desktop_{label}_{}_{id}.bin",
            std::process::id()
        ))
    }

    #[test]
    fn desktop_core_e2e_chat_call_file_and_signed_update_verification() {
        let path = temp_vault("e2e");
        let mut core = SyncoreDesktopCore::init(path.clone()).unwrap();

        // 1. Initial locked status
        let status = core.status();
        assert_eq!(status.app_name, "Syncore");
        assert_eq!(status.sphinx_packet_size, SPHINX_PACKET_SIZE);
        assert!(status.ram_only_nodes);
        assert_eq!(status.vault_state, "locked");

        // 2. Unlock Real Vault (Slot 0) -> E2EE MLS message + SQLite FTS5 search
        let unlock = core.unlock_vault("111111").unwrap();
        assert!(unlock.unlocked);
        assert_eq!(unlock.slot, "real");

        let sent = core
            .send_encrypted_message("direct-alpha", "Kuantum güvenli uçtan uca mesaj")
            .unwrap();
        assert!(sent.ciphertext_bytes > 0);
        let hits = core.search_messages("Kuantum").unwrap();
        assert_eq!(hits.len(), 1);

        // 3. E2EE 4 MiB chunked file transfer
        let payload = vec![0x42; 64 * 1024];
        let transfer = core
            .send_sanitized_file("direct-alpha", "rapor.bin", &payload)
            .unwrap();
        assert_eq!(transfer.chunk_count, 1);
        assert_eq!(transfer.total_bytes, 64 * 1024);

        // 4. E2EE SFrame Voice/Video/Screen call
        let call = core.start_e2ee_call("direct-alpha", "video").unwrap();
        assert!(call.active);
        assert!(call.relay_only_ice);
        assert!(call.verified_sframe_bytes > 0);
        let ended = core.end_e2ee_call();
        assert!(!ended.active);

        // 5. ML-DSA-65 signed update accepted; unsigned update MUST be rejected!
        let valid_upd = core.verify_update_candidate(2, "0.2.0", true);
        assert!(valid_upd.accepted);

        let unsigned_upd = core.verify_update_candidate(2, "0.2.0", false);
        assert!(!unsigned_upd.accepted);

        // 6. Switch to Decoy Vault (Slot 1) and verify Real Vault messages are invisible
        core.lock_vault();
        let decoy = core.unlock_vault("222222").unwrap();
        assert_eq!(decoy.slot, "decoy");
        assert!(core.search_messages("Kuantum").unwrap().is_empty());

        // 7. Stealth Mode disguises window title and notifications cleanly
        let stealth = core.set_stealth_mode(true);
        assert!(stealth.enabled);
        assert_ne!(stealth.window_title, "Syncore");
        assert!(!stealth.masked_notification_body.contains("mesaj"));

        let _ = fs::remove_file(&path);
    }
}
