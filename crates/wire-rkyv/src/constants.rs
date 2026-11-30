/// Wire protocol version for forward-compatible envelope negotiation.
pub const PROTOCOL_VERSION: u8 = 0x01;

/// Exact Sphinx packet length in bytes (16 KiB) to prevent traffic size fingerprinting.
pub const SPHINX_PACKET_SIZE: usize = 16_384;

/// Number of onion hops in the standard Syncore mixnet circuit.
pub const SPHINX_HOP_COUNT: usize = 3;

pub const SPHINX_VERSION_LEN: usize = 1;
pub const SPHINX_EPHEMERAL_KEY_LEN: usize = 32;
pub const SPHINX_ROUTING_HEADER_LEN: usize = 384;
pub const SPHINX_PAYLOAD_LEN: usize = 15_951;
pub const SPHINX_AUTH_TAG_LEN: usize = 16;

/// Size reserved at the start of the decrypted Sphinx payload for the 2-byte message length prefix.
pub const SPHINX_LENGTH_PREFIX_LEN: usize = 2;

/// Maximum plaintext payload bytes that fit inside one 16 KiB Sphinx envelope.
pub const MAX_SPHINX_PLAINTEXT_LEN: usize = SPHINX_PAYLOAD_LEN - SPHINX_LENGTH_PREFIX_LEN;

/// Size of each encrypted hop routing slot inside the 384-byte routing header.
pub const SPHINX_HOP_SLOT_LEN: usize = 128;

// Compile-time invariant: fixed packet layout must total exactly 16,384 bytes.
const _: () = assert!(
    SPHINX_VERSION_LEN
        + SPHINX_EPHEMERAL_KEY_LEN
        + SPHINX_ROUTING_HEADER_LEN
        + SPHINX_PAYLOAD_LEN
        + SPHINX_AUTH_TAG_LEN
        == SPHINX_PACKET_SIZE
);

const _: () = assert!(SPHINX_HOP_COUNT * SPHINX_HOP_SLOT_LEN == SPHINX_ROUTING_HEADER_LEN);
