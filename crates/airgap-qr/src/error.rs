use thiserror::Error;

#[derive(Debug, Error)]
pub enum AirgapQrError {
    #[error("empty payload cannot be encoded")]
    EmptyPayload,

    #[error("QR code generation failed: {0}")]
    QrEncode(String),

    #[error("QR code optical detection/decoding failed: {0}")]
    QrDecode(String),

    #[error("malformed fountain QR frame: {0}")]
    MalformedFrame(&'static str),
}
