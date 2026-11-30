pub mod constants;
pub mod error;
pub mod fountain;

pub use constants::{DEFAULT_QR_REPAIR_FRAMES, QR_PIXEL_SCALE, QR_SYMBOL_SIZE};
pub use error::AirgapQrError;
pub use fountain::{AirgapQrReceiver, encode_animated_qr_frames};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn raptorq_animated_qr_recovers_data_with_20_percent_frame_loss() {
        let secret_transfer: Vec<u8> = (0..1_024u32)
            .map(|i| u8::try_from((i * 73 + 19) % 256).unwrap())
            .collect();

        let frames = encode_animated_qr_frames(&secret_transfer, 8).unwrap();
        assert!(frames.len() >= 15);

        // Drop 20% of animated QR frames (every 5th frame lost) and verify optical recovery!
        let mut receiver = AirgapQrReceiver::new();
        let mut recovered = None;
        for (idx, frame_img) in frames.iter().enumerate() {
            if idx % 5 == 0 {
                continue; // 20% frame loss
            }
            if let Some(done) = receiver.scan_qr_frame(frame_img).unwrap() {
                recovered = Some(done);
                break;
            }
        }

        assert_eq!(recovered.as_deref(), Some(secret_transfer.as_slice()));
    }
}
