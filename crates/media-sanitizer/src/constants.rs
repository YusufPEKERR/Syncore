/// Encrypted blob chunk size (4 MiB) matching `blob-edge`.
pub const BLOB_CHUNK_SIZE: usize = 4 * 1024 * 1024;

/// Poly1305 authentication tag overhead per encrypted chunk.
pub const CHUNK_AEAD_TAG_LEN: usize = 16;

/// Maximum plaintext bytes placed into a single 4 MiB encrypted chunk.
pub const MAX_PLAINTEXT_CHUNK_LEN: usize = BLOB_CHUNK_SIZE - CHUNK_AEAD_TAG_LEN;

/// Maximum allowed image width or height to defend against decompression bombs.
pub const MAX_IMAGE_DIMENSION: u32 = 8_192;

/// Default JPEG re-encoding quality after raw pixel extraction.
pub const DEFAULT_JPEG_QUALITY: u8 = 88;
