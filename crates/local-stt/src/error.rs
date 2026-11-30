use thiserror::Error;

#[derive(Debug, Error)]
pub enum SttError {
    #[error("unsupported sample rate {0} Hz (expected > 0)")]
    InvalidSampleRate(u32),

    #[error("audio buffer too short for transcription")]
    AudioTooShort,
}
