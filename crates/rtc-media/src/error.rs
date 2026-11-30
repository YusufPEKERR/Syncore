use thiserror::Error;

#[derive(Debug, Error)]
pub enum RtcError {
    #[error("invalid SFrame key or key_id {0} not registered")]
    UnknownKeyId(u64),

    #[error("SFrame packet truncated or malformed: {0}")]
    MalformedFrame(&'static str),

    #[error("SFrame authenticated decryption failed (wrong key or tampered frame)")]
    SFrameAuthFailed,

    #[error("SFrame frame replay detected (counter={0})")]
    ReplayDetected(u64),

    #[error("media frame exceeds max limit: {actual} > {max}")]
    FrameTooLarge { actual: usize, max: usize },

    #[error("RTP marshal/unmarshal failed: {0}")]
    RtpCodec(String),

    #[error("WebRTC peer connection error: {0}")]
    WebRtc(String),

    #[error("relay network I/O error: {0}")]
    Io(#[from] std::io::Error),
}
