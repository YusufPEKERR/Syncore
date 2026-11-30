use thiserror::Error;

#[derive(Debug, Error)]
pub enum MlsError {
    #[error("credential or key generation failed: {0}")]
    KeyGen(String),

    #[error("key package creation or validation failed: {0}")]
    KeyPackage(String),

    #[error("MLS group operation failed: {0}")]
    GroupOp(String),

    #[error("TLS wire serialization failed: {0}")]
    Codec(String),

    #[error("member identity not found in group")]
    MemberNotFound,

    #[error("rkyv sync event codec failed: {0}")]
    SyncCodec(String),
}
