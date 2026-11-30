use thiserror::Error;

#[derive(Debug, Error)]
pub enum DpiCloakError {
    #[error("OS CSPRNG failure")]
    RngFailed,

    #[error("Reality handshake rejected (active probe or invalid credentials)")]
    HandshakeRejected,

    #[error("malformed TLS camouflaged record: {0}")]
    MalformedRecord(&'static str),

    #[error("tunnel AEAD encryption/decryption failed")]
    CryptoFailed,

    #[error("payload exceeds TLS 1.3 16 KiB record limit: {actual} > {max}")]
    RecordTooLarge { actual: usize, max: usize },

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}
