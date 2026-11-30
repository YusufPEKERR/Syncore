/// Standard Whisper input sample rate (16 kHz mono PCM).
pub const WHISPER_SAMPLE_RATE_HZ: u32 = 16_000;

/// FFT window length in samples (25 ms at 16 kHz = 400 samples).
pub const WHISPER_FRAME_LEN: usize = 400;

/// Frame hop length in samples (10 ms at 16 kHz = 160 samples).
pub const WHISPER_HOP_LEN: usize = 160;

/// Number of Whisper Mel filterbank bins.
pub const WHISPER_MEL_BINS: usize = 80;

/// Minimum RMS energy threshold for offline Voice Activity Detection (VAD).
pub const VAD_ENERGY_THRESHOLD: f32 = 0.015;
