/// SFrame base key length (256-bit) derived from RFC 9420 MLS secret exporter.
pub const SFRAME_KEY_LEN: usize = 32;

/// Extended nonce length for XChaCha20-Poly1305 SFrame encryption.
pub const SFRAME_NONCE_LEN: usize = 24;

/// Fixed compact SFrame header size: version(1) + key_id(8) + counter(8) + media_kind(1).
pub const SFRAME_HEADER_LEN: usize = 18;

/// SFrame wire header version tag.
pub const SFRAME_VERSION: u8 = 0x01;

/// RFC 9420 MLS Exporter label used to derive SFrame call keys.
pub const MLS_SFRAME_EXPORT_LABEL: &str = "syncore/sframe/v1";

/// Maximum unencrypted audio/video/screen frame accepted in one SFrame packet (256 KiB).
pub const MAX_MEDIA_FRAME_BYTES: usize = 256 * 1024;

/// Maximum UDP relay datagram size (60 KiB safe over loopback/MTU fragmented frames).
pub const MAX_RELAY_DATAGRAM_BYTES: usize = 60 * 1024;

/// Maximum concurrent participants allowed in a single Relay SFU call room.
pub const MAX_RELAY_ROOM_PARTICIPANTS: usize = 64;

/// Maximum sliding replay window for out-of-order UDP RTP media packets.
pub const SFRAME_REPLAY_WINDOW: u64 = 128;

/// RTP payload types used by Syncore E2EE tracks.
pub const RTP_PT_AUDIO_OPUS: u8 = 111;
pub const RTP_PT_VIDEO_VP8: u8 = 96;
pub const RTP_PT_SCREEN_SHARE: u8 = 98;
