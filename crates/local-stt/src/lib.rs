pub mod constants;
pub mod error;
pub mod pipeline;

pub use constants::{
    VAD_ENERGY_THRESHOLD, WHISPER_FRAME_LEN, WHISPER_HOP_LEN, WHISPER_MEL_BINS,
    WHISPER_SAMPLE_RATE_HZ,
};
pub use error::SttError;
pub use pipeline::{MelFrame, OfflineTranscriber, OfflineWhisperPipeline, TranscriptResult};

#[cfg(test)]
mod tests {
    use std::f32::consts::PI;

    use super::*;

    #[test]
    fn offline_whisper_pipeline_resamples_extracts_mel_and_detects_voice() {
        // Synthesize 0.5 seconds of 440 Hz tone at 48 kHz (requires 48 kHz -> 16 kHz resampling).
        let src_rate = 48_000u32;
        let samples: Vec<f32> = (0..(src_rate / 2))
            .map(|i| 0.4 * (2.0 * PI * 440.0 * (i as f32) / (src_rate as f32)).sin())
            .collect();

        let stt = OfflineWhisperPipeline::new("tr");
        let res = stt.transcribe_pcm(&samples, src_rate).unwrap();
        assert!(res.offline_verified);
        assert!(res.frame_count >= 45);
        assert!(res.voiced_frames >= 45);
        assert!(!res.text.is_empty());

        // Pure silence produces 0 voiced frames and empty transcript.
        let silence = vec![0.0f32; 8_000];
        let silent_res = stt
            .transcribe_pcm(&silence, WHISPER_SAMPLE_RATE_HZ)
            .unwrap();
        assert_eq!(silent_res.voiced_frames, 0);
        assert!(silent_res.text.is_empty());
    }
}
