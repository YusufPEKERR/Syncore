/// Key size in bytes for symmetric keys, seeds, and X25519 keys.
pub const KEY_LEN: usize = 32;

/// Extended nonce length for XChaCha20-Poly1305 AEAD.
pub const XCHACHA_NONCE_LEN: usize = 24;

/// AEAD authentication tag length in bytes.
pub const AEAD_TAG_LEN: usize = 16;

/// Mix a fresh ML-KEM-1024 encapsulation into the ratchet root key every N sent messages.
pub const PQ_RATCHET_INTERVAL: u32 = 50;

/// Maximum skipped message keys cached per session to bound memory against DoS.
pub const MAX_SKIP_KEYS: usize = 256;

/// Minimum Shamir secret sharing threshold.
pub const MIN_SHAMIR_THRESHOLD: u8 = 2;

/// Domain separation labels for HKDF-SHA3-512 and BLAKE3 derivations.
pub const DOMAIN_DEVICE_SEED: &[u8] = b"syncore/v1/device-seed";
pub const DOMAIN_PQXDH_SK: &[u8] = b"syncore/v1/pqxdh-shared-secret";
pub const DOMAIN_PQXDH_PREKEY_SIG: &[u8] = b"syncore/v1/pqxdh-prekey-bundle";
pub const DOMAIN_DENIABLE_AUTH: &[u8] = b"syncore/v1/pqxdh-deniable-mac";
pub const DOMAIN_RATCHET_ROOT: &[u8] = b"syncore/v1/ratchet-root";
pub const DOMAIN_RATCHET_PQ_ROOT: &[u8] = b"syncore/v1/ratchet-pq-root";
pub const DOMAIN_RATCHET_CHAIN: &[u8] = b"syncore/v1/ratchet-chain";
pub const DOMAIN_RATCHET_MSG: &[u8] = b"syncore/v1/ratchet-msg";
pub const DOMAIN_SPHINX_BLIND: &[u8] = b"syncore/v1/sphinx-blind";
pub const DOMAIN_SPHINX_HOP_KEY: &[u8] = b"syncore/v1/sphinx-hop-key";
pub const DOMAIN_SPHINX_MAC_KEY: &[u8] = b"syncore/v1/sphinx-mac-key";
pub const DOMAIN_SPHINX_STREAM: &[u8] = b"syncore/v1/sphinx-stream";
pub const DOMAIN_SPHINX_EXIT_AEAD: &[u8] = b"syncore/v1/sphinx-exit-aead";
