use thiserror::Error;

#[derive(Debug, Error)]
pub enum DesktopError {
    #[error("tauri runtime error: {0}")]
    Tauri(#[from] tauri::Error),

    #[error("vault error: {0}")]
    Vault(#[from] storage_vault::VaultError),

    #[error("MLS error: {0}")]
    Mls(#[from] mls_sync::MlsError),

    #[error("media sanitizer error: {0}")]
    Media(#[from] media_sanitizer::MediaError),

    #[error("RTC/SFrame error: {0}")]
    Rtc(#[from] rtc_media::RtcError),

    #[error("updater error: {0}")]
    Updater(#[from] updater_core::UpdaterError),

    #[error("crypto error: {0}")]
    Crypto(#[from] crypto_pq::CryptoError),

    #[error("vault is locked")]
    VaultLocked,

    #[error("invalid request: {0}")]
    InvalidInput(&'static str),

    #[error("internal state lock poisoned")]
    StatePoisoned,
}
