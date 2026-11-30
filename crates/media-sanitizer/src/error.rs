use thiserror::Error;

#[derive(Debug, Error)]
pub enum MediaError {
    #[error("image decode/encode failed: {0}")]
    Image(#[from] image::ImageError),

    #[error("image dimensions exceed safe limit ({width}x{height} > {max})")]
    DimensionsExceeded { width: u32, height: u32, max: u32 },

    #[error("OS CSPRNG failure")]
    RngFailed,

    #[error("chunk encryption or decryption failed")]
    CryptoFailed,

    #[error("chunk integrity digest mismatch at index {index}")]
    ChunkDigestMismatch { index: usize },

    #[error("reassembled file BLAKE3 digest mismatch")]
    FileDigestMismatch,

    #[error("missing chunk at index {index}")]
    MissingChunk { index: usize },
}
