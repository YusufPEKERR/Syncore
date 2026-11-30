use thiserror::Error;

#[derive(Debug, Error)]
pub enum WireError {
    #[error("invalid sphinx packet length: expected {expected}, got {actual}")]
    InvalidPacketLength { expected: usize, actual: usize },

    #[error("unsupported protocol version: {0}")]
    UnsupportedVersion(u8),

    #[error("payload too large for 16 KiB sphinx envelope: {actual} > {max}")]
    PayloadTooLarge { actual: usize, max: usize },

    #[error("rkyv serialization failed: {0}")]
    SerializeFailed(String),

    #[error("rkyv deserialization/validation failed: {0}")]
    DeserializeFailed(String),
}
