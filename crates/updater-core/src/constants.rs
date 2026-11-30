/// Default M-of-N release signing quorum (2 valid root signatures required out of 3).
pub const DEFAULT_REQUIRED_QUORUM: usize = 2;

/// Domain separation prefix bound into every canonical release manifest payload.
pub const MANIFEST_SIGNING_DOMAIN: &[u8] = b"syncore/v1/tuf-release-manifest";
