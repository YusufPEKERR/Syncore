use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{Aead, KeyInit},
};
use raptorq::{Decoder, Encoder, EncodingPacket, ObjectTransmissionInformation};
use rkyv::{Archive, Deserialize, Serialize, rancor};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::constants::{
    DEFAULT_FEC_REPAIR_PACKETS, LORA_HEADER_LEN, LORA_MAGIC, LORA_MAX_FRAME_BYTES,
    LORA_RAPTORQ_SYMBOL_SIZE,
};
use crate::error::LoraError;

/// Shared 256-bit disaster channel key scrubbed automatically on drop.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct LoraChannelKey([u8; 32]);

impl LoraChannelKey {
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// Off-grid disaster radio payload carrying either text or an SOS GPS beacon.
#[derive(Archive, Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub enum DisasterPayload {
    Text {
        sender_callsign: String,
        body: String,
    },
    SosBeacon {
        sender_callsign: String,
        /// Latitude * 1e6 (fixed-point integer for deterministic rkyv encoding).
        lat_microdeg: i32,
        /// Longitude * 1e6.
        lon_microdeg: i32,
        battery_pct: u8,
        note: String,
    },
}

/// Hardware abstraction boundary for USB-UART (SX1262/Heltec/T-Beam), Mobile BLE, or Loopback.
pub trait RadioBridge {
    fn transmit_frame(&mut self, frame: &[u8]) -> Result<(), LoraError>;
    fn receive_frame(&mut self) -> Result<Option<Vec<u8>>, LoraError>;
}

/// Mobile-friendly BLE GATT characteristic queue adapter for Android & iOS LoRa transceivers
/// (Heltec V3 / LilyGO T-Beam over Bluetooth Low Energy).
#[derive(Default)]
pub struct BleGattBridge {
    tx_queue: std::collections::VecDeque<Vec<u8>>,
    rx_queue: std::collections::VecDeque<Vec<u8>>,
}

impl BleGattBridge {
    pub fn new() -> Self {
        Self::default()
    }

    /// Called by platform BLE GATT notification callback when a <= 200B LoRa frame arrives.
    pub fn push_inbound_notification(&mut self, frame: Vec<u8>) -> Result<(), LoraError> {
        if frame.is_empty() || frame.len() > LORA_MAX_FRAME_BYTES {
            return Err(LoraError::FrameTooLarge {
                actual: frame.len(),
                max: LORA_MAX_FRAME_BYTES,
            });
        }
        self.rx_queue.push_back(frame);
        Ok(())
    }

    /// Drains the next outbound frame queued for BLE GATT write-without-response.
    pub fn pop_outbound_write(&mut self) -> Option<Vec<u8>> {
        self.tx_queue.pop_front()
    }
}

impl RadioBridge for BleGattBridge {
    fn transmit_frame(&mut self, frame: &[u8]) -> Result<(), LoraError> {
        if frame.len() > LORA_MAX_FRAME_BYTES {
            return Err(LoraError::FrameTooLarge {
                actual: frame.len(),
                max: LORA_MAX_FRAME_BYTES,
            });
        }
        self.tx_queue.push_back(frame.to_vec());
        Ok(())
    }

    fn receive_frame(&mut self) -> Result<Option<Vec<u8>>, LoraError> {
        Ok(self.rx_queue.pop_front())
    }
}

/// USB-UART serial port implementation backed by `serialport` (Windows/macOS/Linux desktop only).
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub struct SerialUartBridge {
    port: Box<dyn serialport::SerialPort>,
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
impl SerialUartBridge {
    pub fn open(port_name: &str, baud_rate: u32) -> Result<Self, LoraError> {
        let port = serialport::new(port_name, baud_rate)
            .open()
            .map_err(|err| LoraError::Serial(err.to_string()))?;
        Ok(Self { port })
    }
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
impl RadioBridge for SerialUartBridge {
    fn transmit_frame(&mut self, frame: &[u8]) -> Result<(), LoraError> {
        if frame.len() > LORA_MAX_FRAME_BYTES {
            return Err(LoraError::FrameTooLarge {
                actual: frame.len(),
                max: LORA_MAX_FRAME_BYTES,
            });
        }
        let len = u8::try_from(frame.len()).map_err(|_| LoraError::FrameTooLarge {
            actual: frame.len(),
            max: LORA_MAX_FRAME_BYTES,
        })?;
        self.port.write_all(&[len])?;
        self.port.write_all(frame)?;
        self.port.flush()?;
        Ok(())
    }

    fn receive_frame(&mut self) -> Result<Option<Vec<u8>>, LoraError> {
        let mut len_buf = [0u8; 1];
        if self.port.read_exact(&mut len_buf).is_err() {
            return Ok(None);
        }
        let len = usize::from(len_buf[0]);
        if len == 0 || len > LORA_MAX_FRAME_BYTES {
            return Err(LoraError::MalformedFrame("invalid UART frame length"));
        }
        let mut frame = vec![0u8; len];
        self.port.read_exact(&mut frame)?;
        Ok(Some(frame))
    }
}

/// In-memory loopback UART byte stream for deterministic loss & reordering tests.
#[derive(Default)]
pub struct LoopbackUartBridge {
    wire_bytes: std::collections::VecDeque<u8>,
}

impl LoopbackUartBridge {
    pub fn new() -> Self {
        Self::default()
    }
}

impl RadioBridge for LoopbackUartBridge {
    fn transmit_frame(&mut self, frame: &[u8]) -> Result<(), LoraError> {
        if frame.len() > LORA_MAX_FRAME_BYTES {
            return Err(LoraError::FrameTooLarge {
                actual: frame.len(),
                max: LORA_MAX_FRAME_BYTES,
            });
        }
        let len = u8::try_from(frame.len()).map_err(|_| LoraError::FrameTooLarge {
            actual: frame.len(),
            max: LORA_MAX_FRAME_BYTES,
        })?;
        self.wire_bytes.push_back(len);
        self.wire_bytes.extend(frame.iter().copied());
        Ok(())
    }

    fn receive_frame(&mut self) -> Result<Option<Vec<u8>>, LoraError> {
        let Some(len_u8) = self.wire_bytes.pop_front() else {
            return Ok(None);
        };
        let len = usize::from(len_u8);
        if len == 0 || len > LORA_MAX_FRAME_BYTES || self.wire_bytes.len() < len {
            return Err(LoraError::MalformedFrame("truncated loopback UART frame"));
        }
        let mut frame = Vec::with_capacity(len);
        for _ in 0..len {
            if let Some(byte) = self.wire_bytes.pop_front() {
                frame.push(byte);
            }
        }
        Ok(Some(frame))
    }
}

/// Compresses (`lz4_flex`), encrypts (`XChaCha20-Poly1305`), and slices `payload` into <= 200B
/// RaptorQ FEC LoRa micro-frames resilient to packet loss and out-of-order delivery.
pub fn encode_lora_frames(
    key: &LoraChannelKey,
    payload: &DisasterPayload,
    repair_packets: u32,
) -> Result<Vec<Vec<u8>>, LoraError> {
    let raw = rkyv::to_bytes::<rancor::Error>(payload)
        .map_err(|err| LoraError::Codec(err.to_string()))?;
    let compressed = lz4_flex::compress_prepend_size(raw.as_slice());

    let mut nonce = [0u8; 24];
    getrandom::fill(&mut nonce).map_err(|_| LoraError::RngFailed)?;
    let cipher = XChaCha20Poly1305::new(key.as_bytes().into());
    let ciphertext = cipher
        .encrypt(&XNonce::from(nonce), compressed.as_slice())
        .map_err(|_| LoraError::CryptoFailed)?;

    let mut blob = Vec::with_capacity(24 + ciphertext.len());
    blob.extend_from_slice(&nonce);
    blob.extend_from_slice(&ciphertext);

    let total_len = u16::try_from(blob.len())
        .map_err(|_| LoraError::MalformedFrame("disaster payload exceeds 64 KiB"))?;
    let msg_id_digest = blake3::hash(&blob);
    let mut msg_id = [0u8; 4];
    msg_id.copy_from_slice(&msg_id_digest.as_bytes()[..4]);

    let encoder = Encoder::with_defaults(&blob, LORA_RAPTORQ_SYMBOL_SIZE);
    let packets = encoder.get_encoded_packets(repair_packets.max(DEFAULT_FEC_REPAIR_PACKETS));

    let mut frames = Vec::with_capacity(packets.len());
    for pkt in packets {
        let pkt_bytes = pkt.serialize();
        let frame_len = LORA_HEADER_LEN + pkt_bytes.len();
        if frame_len > LORA_MAX_FRAME_BYTES {
            return Err(LoraError::FrameTooLarge {
                actual: frame_len,
                max: LORA_MAX_FRAME_BYTES,
            });
        }
        let mut frame = Vec::with_capacity(frame_len);
        frame.extend_from_slice(&LORA_MAGIC);
        frame.extend_from_slice(&msg_id);
        frame.extend_from_slice(&total_len.to_be_bytes());
        frame.extend_from_slice(&LORA_RAPTORQ_SYMBOL_SIZE.to_be_bytes());
        frame.extend_from_slice(&pkt_bytes);
        frames.push(frame);
    }

    Ok(frames)
}

/// Stateful LoRa RaptorQ reassembler recovering encrypted messages despite loss/reordering.
pub struct LoraFrameAssembler {
    expected_msg_id: Option<[u8; 4]>,
    decoder: Option<Decoder>,
}

impl Default for LoraFrameAssembler {
    fn default() -> Self {
        Self::new()
    }
}

impl LoraFrameAssembler {
    pub const fn new() -> Self {
        Self {
            expected_msg_id: None,
            decoder: None,
        }
    }

    /// Feeds one <= 200-byte LoRa micro-frame (in any order). Returns `Some(payload)` once
    /// enough RaptorQ symbols have arrived to reconstruct and authenticate the message.
    pub fn push_frame(
        &mut self,
        key: &LoraChannelKey,
        frame: &[u8],
    ) -> Result<Option<DisasterPayload>, LoraError> {
        if frame.len() <= LORA_HEADER_LEN || frame.len() > LORA_MAX_FRAME_BYTES {
            return Err(LoraError::MalformedFrame("invalid LoRa micro-frame size"));
        }
        if frame[..2] != LORA_MAGIC {
            return Err(LoraError::MalformedFrame("invalid LoRa magic"));
        }

        let mut msg_id = [0u8; 4];
        msg_id.copy_from_slice(&frame[2..6]);
        let total_len = u64::from(u16::from_be_bytes([frame[6], frame[7]]));
        let symbol_size = u16::from_be_bytes([frame[8], frame[9]]);

        if self.expected_msg_id != Some(msg_id) {
            let config = ObjectTransmissionInformation::with_defaults(total_len, symbol_size);
            self.decoder = Some(Decoder::new(config));
            self.expected_msg_id = Some(msg_id);
        }

        let Some(decoder) = self.decoder.as_mut() else {
            return Err(LoraError::MalformedFrame("decoder uninitialized"));
        };
        let packet = EncodingPacket::deserialize(&frame[LORA_HEADER_LEN..]);
        let Some(blob) = decoder.decode(packet) else {
            return Ok(None);
        };

        if blob.len() <= 24 {
            return Err(LoraError::MalformedFrame("truncated decrypted blob"));
        }
        let mut nonce = [0u8; 24];
        nonce.copy_from_slice(&blob[..24]);
        let cipher = XChaCha20Poly1305::new(key.as_bytes().into());
        let compressed = cipher
            .decrypt(&XNonce::from(nonce), &blob[24..])
            .map_err(|_| LoraError::CryptoFailed)?;
        let raw = lz4_flex::decompress_size_prepended(&compressed)
            .map_err(|err| LoraError::Compression(err.to_string()))?;
        let payload = rkyv::from_bytes::<DisasterPayload, rancor::Error>(&raw)
            .map_err(|err| LoraError::Codec(err.to_string()))?;

        self.expected_msg_id = None;
        self.decoder = None;
        Ok(Some(payload))
    }
}
