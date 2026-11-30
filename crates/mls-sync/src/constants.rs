use openmls::prelude::Ciphersuite;

/// Pure-Rust MLS ciphersuite (X25519 + ChaCha20-Poly1305 + SHA-256 + Ed25519).
pub const SYNCORE_MLS_CIPHERSUITE: Ciphersuite =
    Ciphersuite::MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519;

/// Application message padding boundary inside MLS PrivateMessage ciphertexts.
pub const MLS_PADDING_SIZE: usize = 128;

/// Number of out-of-order application messages tolerated per sender ratchet.
pub const OUT_OF_ORDER_TOLERANCE: u32 = 32;

/// Maximum forward ratchet steps tolerated per sender chain.
pub const MAX_FORWARD_DISTANCE: u32 = 2_000;

/// Domain prefix for accountless Self-MLS multi-device sync groups.
pub const SELF_MLS_GROUP_PREFIX: &[u8] = b"syncore/self-mls/";
