/// Default production container size (64 MiB of uniform random noise for plausible deniability).
pub const DEFAULT_CONTAINER_SIZE: usize = 64 * 1024 * 1024;

/// Minimum container size (512 KiB) so headers and both SQLite slots always fit comfortably.
pub const MIN_CONTAINER_SIZE: usize = 512 * 1024;

/// Byte offset where the encrypted data regions begin (4 KiB aligned).
pub const DATA_REGION_OFFSET: usize = 4_096;

/// Salt length in bytes per slot header.
pub const SALT_LEN: usize = 32;

/// Symmetric key length in bytes (XChaCha20-Poly1305 / Argon2id output).
pub const KEY_LEN: usize = 32;

/// XChaCha20-Poly1305 extended nonce length in bytes.
pub const NONCE_LEN: usize = 24;

/// Poly1305 authentication tag length in bytes.
pub const TAG_LEN: usize = 16;

/// Plaintext descriptor length inside each encrypted slot header:
/// magic(8) + payload_offset(8) + payload_len(8) + db_key(32) = 56 bytes.
pub const DESCRIPTOR_LEN: usize = 8 + 8 + 8 + KEY_LEN;

/// Total encoded length of one slot header: salt(32) + nonce(24) + ct(56) + tag(16) = 128 bytes.
pub const SLOT_HEADER_LEN: usize = SALT_LEN + NONCE_LEN + DESCRIPTOR_LEN + TAG_LEN;

/// Offsets of the three indistinguishable random-looking slot headers.
pub const HEADER_OFFSET_REAL: usize = 0;
pub const HEADER_OFFSET_DECOY: usize = SLOT_HEADER_LEN;
pub const HEADER_OFFSET_PANIC: usize = SLOT_HEADER_LEN * 2;

/// Encrypted-only magic markers (never stored in plaintext on disk).
pub const MAGIC_REAL: [u8; 8] = *b"SYNVLT00";
pub const MAGIC_DECOY: [u8; 8] = *b"SYNVLT01";
pub const MAGIC_PANIC: [u8; 8] = *b"SYNVLTPN";

/// Default consecutive failed PIN attempts before the PIN trap wipes Slot 0 (Real Vault).
pub const DEFAULT_MAX_FAILED_PINS: u8 = 5;

/// Chunk size used when filling/wiping container regions with OS CSPRNG noise.
pub const NOISE_CHUNK_LEN: usize = 64 * 1024;

/// Production OWASP Argon2id parameters (64 MiB memory, 3 iterations, 1 lane).
pub const ARGON2_PROD_M_COST_KIB: u32 = 65_536;
pub const ARGON2_PROD_T_COST: u32 = 3;
pub const ARGON2_PROD_P_COST: u32 = 1;

/// Fast Argon2id profile strictly for automated unit tests.
pub const ARGON2_TEST_M_COST_KIB: u32 = 1_024;
pub const ARGON2_TEST_T_COST: u32 = 1;
pub const ARGON2_TEST_P_COST: u32 = 1;

const _: () = assert!(SLOT_HEADER_LEN == 128);
const _: () = assert!(HEADER_OFFSET_PANIC + SLOT_HEADER_LEN <= DATA_REGION_OFFSET);
