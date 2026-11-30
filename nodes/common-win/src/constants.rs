/// Fixed-size Sphinx onion envelope in bytes to defeat traffic size analysis.
pub const SPHINX_PACKET_SIZE: usize = wire_rkyv::SPHINX_PACKET_SIZE;

/// Encrypted blob chunk size (4 MiB) for large media transfers.
pub const BLOB_CHUNK_SIZE: usize = 4 * 1024 * 1024;

/// Maximum serialized protocol frame accepted on QUIC streams (4 MiB + 16 KiB overhead).
pub const MAX_WIRE_FRAME_SIZE: usize = BLOB_CHUNK_SIZE + 16_384;

/// Loopback bind address used by default for zero-exposure local development.
pub const DEFAULT_BIND_HOST: &str = "127.0.0.1";

pub const DEFAULT_MIX_ROUTER_PORT: u16 = 4430;
pub const DEFAULT_MAILBOX_PORT: u16 = 4431;
pub const DEFAULT_BLOB_EDGE_PORT: u16 = 4432;

/// Default BLAKE3 Proof-of-Work leading zero bits for anonymous BlindToken issuance.
pub const DEFAULT_POW_DIFFICULTY_BITS: u8 = 12;

/// Maximum replay cache entries kept in RAM before rotating.
pub const MAX_REPLAY_CACHE_ENTRIES: usize = 65_536;

/// Maximum queued envelopes held per QueueId in RAM-only mailbox.
pub const MAX_MAILBOX_QUEUE_DEPTH: usize = 256;

/// Maximum total 4 MiB chunks retained in RAM by a single blob-edge node.
pub const DEFAULT_MAX_BLOB_CHUNKS: usize = 64;

/// ALPN identifier negotiated over Syncore QUIC links.
pub const SYNCORE_QUIC_ALPN: &[u8] = b"syncore-quic/1";
