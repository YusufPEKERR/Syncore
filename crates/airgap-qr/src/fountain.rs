use image::{GrayImage, Luma};
use qrcode::QrCode;
use raptorq::{Decoder, Encoder, EncodingPacket, ObjectTransmissionInformation};

use crate::constants::{
    DEFAULT_QR_REPAIR_FRAMES, QR_FRAME_HEADER_LEN, QR_FRAME_MAGIC, QR_PIXEL_SCALE, QR_SYMBOL_SIZE,
};
use crate::error::AirgapQrError;

/// Encodes arbitrary bytes into a sequence of animated RaptorQ QR code grayscale images.
pub fn encode_animated_qr_frames(
    payload: &[u8],
    repair_frames: u32,
) -> Result<Vec<GrayImage>, AirgapQrError> {
    if payload.is_empty() {
        return Err(AirgapQrError::EmptyPayload);
    }
    let total_len = u32::try_from(payload.len())
        .map_err(|_| AirgapQrError::MalformedFrame("payload too large"))?;

    let encoder = Encoder::with_defaults(payload, QR_SYMBOL_SIZE);
    let packets = encoder.get_encoded_packets(repair_frames.max(DEFAULT_QR_REPAIR_FRAMES));

    let mut frames = Vec::with_capacity(packets.len());
    for pkt in packets {
        let pkt_bytes = pkt.serialize();
        let mut raw_frame = Vec::with_capacity(QR_FRAME_HEADER_LEN + pkt_bytes.len());
        raw_frame.extend_from_slice(&QR_FRAME_MAGIC);
        raw_frame.extend_from_slice(&total_len.to_be_bytes());
        raw_frame.extend_from_slice(&QR_SYMBOL_SIZE.to_be_bytes());
        raw_frame.extend_from_slice(&pkt_bytes);

        // Encode raw bytes as uppercase hex so every QR version stays pure alphanumeric/ASCII-safe.
        let hex_text = encode_hex(&raw_frame);
        let qr = QrCode::new(hex_text.as_bytes())
            .map_err(|err| AirgapQrError::QrEncode(err.to_string()))?;
        let img = qr
            .render::<Luma<u8>>()
            .quiet_zone(true)
            .module_dimensions(QR_PIXEL_SCALE, QR_PIXEL_SCALE)
            .build();
        frames.push(img);
    }

    Ok(frames)
}

/// Stateful animated QR receiver that optically scans frames via `rqrr` and recovers data
/// via RaptorQ fountain decoding even under >= 20% dropped frames.
#[derive(Default)]
pub struct AirgapQrReceiver {
    decoder: Option<Decoder>,
    total_len: Option<u32>,
}

impl AirgapQrReceiver {
    pub const fn new() -> Self {
        Self {
            decoder: None,
            total_len: None,
        }
    }

    /// Scans one grayscale QR frame image via `rqrr` and feeds its RaptorQ symbol into the decoder.
    pub fn scan_qr_frame(&mut self, img: &GrayImage) -> Result<Option<Vec<u8>>, AirgapQrError> {
        let mut prepared = rqrr::PreparedImage::prepare(img.clone());
        let grids = prepared.detect_grids();
        let Some(grid) = grids.first() else {
            return Err(AirgapQrError::QrDecode(
                "no QR grid detected in frame".to_owned(),
            ));
        };
        let (_meta, content) = grid
            .decode()
            .map_err(|err| AirgapQrError::QrDecode(err.to_string()))?;
        let raw_frame = decode_hex(&content)?;

        if raw_frame.len() <= QR_FRAME_HEADER_LEN || raw_frame[..2] != QR_FRAME_MAGIC {
            return Err(AirgapQrError::MalformedFrame("invalid Syncore QR header"));
        }

        let total_len =
            u32::from_be_bytes([raw_frame[2], raw_frame[3], raw_frame[4], raw_frame[5]]);
        let symbol_size = u16::from_be_bytes([raw_frame[6], raw_frame[7]]);

        if self.total_len != Some(total_len) {
            let oti =
                ObjectTransmissionInformation::with_defaults(u64::from(total_len), symbol_size);
            self.decoder = Some(Decoder::new(oti));
            self.total_len = Some(total_len);
        }

        let Some(decoder) = self.decoder.as_mut() else {
            return Err(AirgapQrError::MalformedFrame("decoder unavailable"));
        };
        let packet = EncodingPacket::deserialize(&raw_frame[QR_FRAME_HEADER_LEN..]);
        if let Some(recovered) = decoder.decode(packet) {
            self.decoder = None;
            self.total_len = None;
            return Ok(Some(recovered));
        }
        Ok(None)
    }
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(char::from(HEX[usize::from(b >> 4)]));
        out.push(char::from(HEX[usize::from(b & 0x0F)]));
    }
    out
}

fn decode_hex(text: &str) -> Result<Vec<u8>, AirgapQrError> {
    let bytes = text.as_bytes();
    if bytes.len() % 2 != 0 {
        return Err(AirgapQrError::MalformedFrame("odd hex string length"));
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks_exact(2) {
        let hi = hex_nibble(pair[0])?;
        let lo = hex_nibble(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8, AirgapQrError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        _ => Err(AirgapQrError::MalformedFrame("invalid hex character")),
    }
}
