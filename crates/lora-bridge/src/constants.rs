/// Hard maximum LoRa PHY micro-frame payload size (SX1262 / Heltec / T-Beam SF9–SF12).
pub const LORA_MAX_FRAME_BYTES: usize = 200;

/// Compact LoRa frame header: magic(2) + message_id(4) + total_len(2) + repair_hint(1) + flags(1).
pub const LORA_HEADER_LEN: usize = 10;

/// Maximum RaptorQ symbol + payload size inside a single 200-byte LoRa frame.
pub const LORA_MAX_SYMBOL_PACKET_LEN: usize = LORA_MAX_FRAME_BYTES - LORA_HEADER_LEN;

/// RaptorQ source symbol size chosen so serialized EncodingPacket fits well under 190 bytes.
pub const LORA_RAPTORQ_SYMBOL_SIZE: u16 = 160;

/// Default FEC repair overhead ratio (35% extra fountain frames to survive >= 10% packet loss).
pub const DEFAULT_FEC_REPAIR_PACKETS: u32 = 4;

/// Magic header bytes identifying a Syncore LoRa disaster radio micro-frame.
pub const LORA_MAGIC: [u8; 2] = [0x53, 0x4C]; // "SL"

/// Default UART baud rate for SX1262 / Heltec / T-Beam USB serial bridges.
pub const DEFAULT_UART_BAUD: u32 = 115_200;

const _: () =
    assert!(LORA_HEADER_LEN + (LORA_RAPTORQ_SYMBOL_SIZE as usize) + 4 <= LORA_MAX_FRAME_BYTES);
