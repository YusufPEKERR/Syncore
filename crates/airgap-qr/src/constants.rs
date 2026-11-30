/// RaptorQ symbol size tuned for crisp, fast-scanning animated QR codes.
pub const QR_SYMBOL_SIZE: u16 = 128;

/// Extra RaptorQ fountain repair frames (50%+ redundancy comfortably survives 20%+ frame drops).
pub const DEFAULT_QR_REPAIR_FRAMES: u32 = 8;

/// Minimum quiet-zone pixel scale for reliable optical `rqrr` decoding.
pub const QR_PIXEL_SCALE: u32 = 4;

/// Compact prefix inside each QR frame: magic(2) + total_len(4) + symbol_size(2).
pub const QR_FRAME_HEADER_LEN: usize = 8;
pub const QR_FRAME_MAGIC: [u8; 2] = [0x53, 0x51]; // "SQ"
