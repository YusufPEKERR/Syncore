use thiserror::Error;

#[derive(Debug, Error)]
pub enum NodeError {
    #[error("invalid bind port: {0}")]
    InvalidPort(u16),

    #[error("invalid packet size: expected {expected}, got {actual}")]
    InvalidPacketSize { expected: usize, actual: usize },

    #[error("service initialization failed: {0}")]
    InitFailed(String),

    #[error("OS CSPRNG failure")]
    RngFailed,

    #[error("blind authentication failed: {0}")]
    BlindAuthFailed(&'static str),

    #[error("QUIC transport error: {0}")]
    Quic(String),

    #[error("wire frame error: {0}")]
    Protocol(&'static str),

    #[error("queue blocked or not found")]
    QueueUnavailable,

    #[error("blob integrity or capacity check failed: {0}")]
    BlobRejected(&'static str),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}
