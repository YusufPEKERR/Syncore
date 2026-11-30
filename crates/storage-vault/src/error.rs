use thiserror::Error;

#[derive(Debug, Error)]
pub enum VaultError {
    #[error("vault I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),

    #[error("OS CSPRNG failure")]
    RngFailed,

    #[error("Argon2id key derivation failed")]
    KdfFailed,

    #[error("invalid vault configuration: {0}")]
    InvalidConfig(&'static str),

    #[error("invalid PIN or locked vault")]
    InvalidPin,

    #[error("vault encryption or authentication failed")]
    CryptoFailed,

    #[error("serialized database exceeds slot capacity: {actual} > {capacity}")]
    SlotOverflow { actual: usize, capacity: usize },

    #[error("hardware security key provider failed: {0}")]
    HardwareFailed(&'static str),

    #[error("corrupted vault container: {0}")]
    CorruptedContainer(&'static str),
}
