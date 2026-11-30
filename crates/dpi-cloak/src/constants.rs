/// Standard HTTPS port camouflaged by uTLS / Reality.
pub const DEFAULT_DPI_CLOAK_PORT: u16 = 443;

/// TLS 1.3 Record Header: Handshake (0x16), Legacy Version TLS 1.0 (0x03, 0x01).
pub const TLS_RECORD_HANDSHAKE: u8 = 0x16;
pub const TLS_RECORD_APP_DATA: u8 = 0x17;
pub const TLS_RECORD_ALERT: u8 = 0x15;
pub const TLS_LEGACY_VERSION: [u8; 2] = [0x03, 0x03];

/// Reality short-id authentication length embedded in ClientHello SessionID.
pub const REALITY_SHORT_ID_LEN: usize = 8;

/// Length of the Reality ClientHello authentication proof tag (16 bytes).
pub const REALITY_AUTH_TAG_LEN: usize = 16;

/// Maximum camouflaged TLS Application Data record length (16 KiB per RFC 8446).
pub const MAX_TLS_RECORD_PAYLOAD: usize = 16_384;

pub const DOMAIN_REALITY_AUTH: &[u8] = b"syncore/v1/reality-clienthello-auth";
pub const DOMAIN_REALITY_TX: &[u8] = b"syncore/v1/reality-tunnel-c2s";
pub const DOMAIN_REALITY_RX: &[u8] = b"syncore/v1/reality-tunnel-s2c";
