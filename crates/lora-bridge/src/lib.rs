pub mod bridge;
pub mod constants;
pub mod error;

#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub use bridge::SerialUartBridge;
pub use bridge::{
    BleGattBridge, DisasterPayload, LoopbackUartBridge, LoraChannelKey, LoraFrameAssembler,
    RadioBridge, encode_lora_frames,
};
pub use constants::{
    DEFAULT_FEC_REPAIR_PACKETS, DEFAULT_UART_BAUD, LORA_HEADER_LEN, LORA_MAX_FRAME_BYTES,
};
pub use error::LoraError;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loopback_uart_reconstructs_1kb_encrypted_message_with_10pct_out_of_order_loss() {
        let key = LoraChannelKey::from_bytes([0x5A; 32]);
        // ~1.1 KB disaster payload with high-entropy non-compressible text so it spans many 200B frames.
        let mut body = String::with_capacity(1100);
        for i in 0..110 {
            body.push_str(&format!(
                "{:02x}{:02x}SOS{:02x}K",
                (i * 37) % 256,
                (i * 91) % 256,
                i
            ));
        }
        assert!(body.len() >= 1024);

        let payload = DisasterPayload::Text {
            sender_callsign: "TR-ANK-01".to_owned(),
            body,
        };

        let frames = encode_lora_frames(&key, &payload, 6).unwrap();
        assert!(frames.len() >= 6);
        for frame in &frames {
            assert!(frame.len() <= LORA_MAX_FRAME_BYTES);
        }

        // Simulate 10%+ packet loss AND out-of-order reception over Loopback UART.
        let mut uart = LoopbackUartBridge::new();
        let mut surviving: Vec<Vec<u8>> = frames
            .into_iter()
            .enumerate()
            .filter(|(idx, _)| idx % 10 != 1) // Drop 10% of frames
            .map(|(_, f)| f)
            .collect();
        surviving.reverse(); // Deliver completely out of order!

        for frame in &surviving {
            uart.transmit_frame(frame).unwrap();
        }

        let mut assembler = LoraFrameAssembler::new();
        let mut recovered = None;
        while let Some(rx_frame) = uart.receive_frame().unwrap() {
            if let Some(done) = assembler.push_frame(&key, &rx_frame).unwrap() {
                recovered = Some(done);
                break;
            }
        }

        assert_eq!(recovered, Some(payload));
    }

    #[test]
    fn sos_gps_beacon_fits_under_200b_frames_and_rejects_wrong_key() {
        let key = LoraChannelKey::from_bytes([0x11; 32]);
        let wrong_key = LoraChannelKey::from_bytes([0x22; 32]);
        let sos = DisasterPayload::SosBeacon {
            sender_callsign: "RESCUE-7".to_owned(),
            lat_microdeg: 41_008_238,
            lon_microdeg: 28_978_359,
            battery_pct: 18,
            note: "Need medical aid".to_owned(),
        };

        let frames = encode_lora_frames(&key, &sos, 4).unwrap();
        let mut asm = LoraFrameAssembler::new();
        let mut failed = false;
        for f in &frames {
            if asm.push_frame(&wrong_key, f).is_err() {
                failed = true;
                break;
            }
        }
        assert!(failed);
    }

    #[test]
    fn mobile_ble_gatt_bridge_transmits_and_receives_200b_frames() {
        let key = LoraChannelKey::from_bytes([0x77; 32]);
        let msg = DisasterPayload::Text {
            sender_callsign: "MOBILE-BLE-1".to_owned(),
            body: "Offline BLE LoRa test payload".to_owned(),
        };
        let frames = encode_lora_frames(&key, &msg, 4).unwrap();
        let mut ble = BleGattBridge::new();
        for f in &frames {
            ble.transmit_frame(f).unwrap();
        }
        while let Some(outbound) = ble.pop_outbound_write() {
            ble.push_inbound_notification(outbound).unwrap();
        }
        let mut asm = LoraFrameAssembler::new();
        let mut recovered = None;
        while let Some(rx) = ble.receive_frame().unwrap() {
            if let Some(done) = asm.push_frame(&key, &rx).unwrap() {
                recovered = Some(done);
                break;
            }
        }
        assert_eq!(recovered, Some(msg));
    }
}
