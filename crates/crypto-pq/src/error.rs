use thiserror::Error;
use wire_rkyv::WireError;

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("operating system CSPRNG failed")]
    RngFailed,

    #[error("key derivation failed")]
    KdfFailed,

    #[error("invalid key material: {0}")]
    InvalidKey(&'static str),

    #[error("invalid ciphertext or encoding: {0}")]
    InvalidEncoding(&'static str),

    #[error("signature verification failed")]
    SignatureInvalid,

    #[error("authenticated decryption failed")]
    DecryptionFailed,

    #[error("deniable transcript authentication failed")]
    DeniableAuthFailed,

    #[error("skipped message limit exceeded: {actual} > {max}")]
    TooManySkippedMessages { actual: usize, max: usize },

    #[error("ratchet state not initialized for sending")]
    RatchetNotReady,

    #[error("invalid shamir parameters: threshold={threshold}, total={total}")]
    InvalidShamirParams { threshold: u8, total: u8 },

    #[error("insufficient or invalid shamir shares: {0}")]
    InvalidShamirShares(&'static str),

    #[error("sphinx authentication or routing failed: {0}")]
    SphinxFailed(&'static str),

    #[error("wire error: {0}")]
    Wire(#[from] WireError),
}
