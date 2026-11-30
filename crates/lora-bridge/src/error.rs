use thiserror::Error;

#[derive(Debug, Error)]
pub enum LoraError {
    #[error("LoRa frame exceeds 200-byte PHY limit: {actual} > {max}")]
    FrameTooLarge { actual: usize, max: usize },

    #[error("malformed LoRa frame: {0}")]
    MalformedFrame(&'static str),

    #[error("rkyv codec error: {0}")]
    Codec(String),

    #[error("compression/decompression error: {0}")]
    Compression(String),

    #[error("AEAD encryption or authentication failed")]
    CryptoFailed,

    #[error("OS CSPRNG failure")]
    RngFailed,

    #[error("UART serial port error: {0}")]
    Serial(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}
