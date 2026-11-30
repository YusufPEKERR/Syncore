use thiserror::Error;

#[derive(Debug, Error)]
pub enum UpdaterError {
    #[error("invalid verifier configuration: {0}")]
    InvalidConfig(&'static str),

    #[error("rollback attack blocked: candidate {candidate} <= current {current}")]
    RollbackDetected { candidate: u64, current: u64 },

    #[error("release manifest expired (expires_utc={expires_utc}, now_utc={now_utc})")]
    ManifestExpired { expires_utc: u64, now_utc: u64 },

    #[error("artifact size mismatch: expected {expected}, got {actual}")]
    ArtifactSizeMismatch { expected: u64, actual: u64 },

    #[error("artifact BLAKE3 digest mismatch")]
    ArtifactDigestMismatch,

    #[error("insufficient valid signatures: got {valid}, required {required}")]
    InsufficientSignatures { valid: usize, required: usize },

    #[error("unsigned release rejected")]
    UnsignedRelease,
}
