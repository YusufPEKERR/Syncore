use std::sync::Mutex;

use tauri::State;

use crate::error::DesktopError;
use crate::service::{
    AppStatus, CallStatus, EncryptedMessageResult, FileTransferResult, SyncoreDesktopCore,
    UiMessage, UnlockReport, UpdateCheckResult,
};
use crate::stealth::StealthProfile;

pub struct ManagedCore(pub Mutex<SyncoreDesktopCore>);

fn map_err(err: DesktopError) -> String {
    err.to_string()
}

#[tauri::command]
pub fn get_app_status(state: State<'_, ManagedCore>) -> Result<AppStatus, String> {
    let guard = state
        .0
        .lock()
        .map_err(|_| DesktopError::StatePoisoned.to_string())?;
    Ok(guard.status())
}

#[tauri::command]
pub fn unlock_vault(state: State<'_, ManagedCore>, pin: String) -> Result<UnlockReport, String> {
    let mut guard = state
        .0
        .lock()
        .map_err(|_| DesktopError::StatePoisoned.to_string())?;
    guard.unlock_vault(&pin).map_err(map_err)
}

#[tauri::command]
pub fn lock_vault(state: State<'_, ManagedCore>) -> Result<(), String> {
    let mut guard = state
        .0
        .lock()
        .map_err(|_| DesktopError::StatePoisoned.to_string())?;
    guard.lock_vault();
    Ok(())
}

#[tauri::command]
pub fn set_privacy_mode(state: State<'_, ManagedCore>, mode: String) -> Result<String, String> {
    let mut guard = state
        .0
        .lock()
        .map_err(|_| DesktopError::StatePoisoned.to_string())?;
    guard.set_privacy_mode(&mode).map_err(map_err)
}

#[tauri::command]
pub fn send_encrypted_message(
    state: State<'_, ManagedCore>,
    channel_id: String,
    body: String,
) -> Result<EncryptedMessageResult, String> {
    let mut guard = state
        .0
        .lock()
        .map_err(|_| DesktopError::StatePoisoned.to_string())?;
    guard
        .send_encrypted_message(&channel_id, &body)
        .map_err(map_err)
}

#[tauri::command]
pub fn list_messages(
    state: State<'_, ManagedCore>,
    channel_id: String,
) -> Result<Vec<UiMessage>, String> {
    let guard = state
        .0
        .lock()
        .map_err(|_| DesktopError::StatePoisoned.to_string())?;
    guard.list_messages(&channel_id).map_err(map_err)
}

#[tauri::command]
pub fn search_messages(
    state: State<'_, ManagedCore>,
    query: String,
) -> Result<Vec<UiMessage>, String> {
    let guard = state
        .0
        .lock()
        .map_err(|_| DesktopError::StatePoisoned.to_string())?;
    guard.search_messages(&query).map_err(map_err)
}

#[tauri::command]
pub fn send_sanitized_file(
    state: State<'_, ManagedCore>,
    channel_id: String,
    filename: String,
    raw_bytes: Vec<u8>,
) -> Result<FileTransferResult, String> {
    let mut guard = state
        .0
        .lock()
        .map_err(|_| DesktopError::StatePoisoned.to_string())?;
    guard
        .send_sanitized_file(&channel_id, &filename, &raw_bytes)
        .map_err(map_err)
}

#[tauri::command]
pub fn start_e2ee_call(
    state: State<'_, ManagedCore>,
    channel_id: String,
    mode: String,
) -> Result<CallStatus, String> {
    let mut guard = state
        .0
        .lock()
        .map_err(|_| DesktopError::StatePoisoned.to_string())?;
    guard.start_e2ee_call(&channel_id, &mode).map_err(map_err)
}

#[tauri::command]
pub fn end_e2ee_call(state: State<'_, ManagedCore>) -> Result<CallStatus, String> {
    let mut guard = state
        .0
        .lock()
        .map_err(|_| DesktopError::StatePoisoned.to_string())?;
    Ok(guard.end_e2ee_call())
}

#[tauri::command]
pub fn set_stealth_mode(
    state: State<'_, ManagedCore>,
    enabled: bool,
) -> Result<StealthProfile, String> {
    let mut guard = state
        .0
        .lock()
        .map_err(|_| DesktopError::StatePoisoned.to_string())?;
    Ok(guard.set_stealth_mode(enabled))
}

#[tauri::command]
pub fn verify_update_candidate(
    state: State<'_, ManagedCore>,
    version_code: u64,
    version_name: String,
    signed_with_quorum: bool,
) -> Result<UpdateCheckResult, String> {
    let guard = state
        .0
        .lock()
        .map_err(|_| DesktopError::StatePoisoned.to_string())?;
    Ok(guard.verify_update_candidate(version_code, &version_name, signed_with_quorum))
}
