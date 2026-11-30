pub mod constants;
pub mod envelope;
pub mod error;
pub mod messages;

pub use constants::{
    MAX_SPHINX_PLAINTEXT_LEN, PROTOCOL_VERSION, SPHINX_AUTH_TAG_LEN, SPHINX_EPHEMERAL_KEY_LEN,
    SPHINX_HOP_COUNT, SPHINX_HOP_SLOT_LEN, SPHINX_LENGTH_PREFIX_LEN, SPHINX_PACKET_SIZE,
    SPHINX_PAYLOAD_LEN, SPHINX_ROUTING_HEADER_LEN,
};
pub use envelope::SphinxEnvelope;
pub use error::WireError;
pub use messages::{
    PqxdhInitWire, RatchetMessageWire, WireMessage, decode_wire_message, encode_wire_message,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sphinx_envelope_roundtrip_is_exact_16kb() {
        let envelope = SphinxEnvelope {
            version: PROTOCOL_VERSION,
            ephemeral_pubkey: [0x11; SPHINX_EPHEMERAL_KEY_LEN],
            routing_header: [0x22; SPHINX_ROUTING_HEADER_LEN],
            encrypted_payload: [0x33; SPHINX_PAYLOAD_LEN],
            auth_tag: [0x44; SPHINX_AUTH_TAG_LEN],
        };
        let bytes = envelope.to_bytes();
        assert_eq!(bytes.len(), SPHINX_PACKET_SIZE);

        let decoded = SphinxEnvelope::from_bytes(&bytes).unwrap();
        assert_eq!(decoded, envelope);
    }

    #[test]
    fn sphinx_envelope_rejects_wrong_length_and_version() {
        assert!(matches!(
            SphinxEnvelope::from_bytes(&[0u8; 128]),
            Err(WireError::InvalidPacketLength {
                expected: SPHINX_PACKET_SIZE,
                actual: 128
            })
        ));

        let mut bad_version = [0u8; SPHINX_PACKET_SIZE];
        bad_version[0] = 0xFF;
        assert!(matches!(
            SphinxEnvelope::from_bytes(&bad_version),
            Err(WireError::UnsupportedVersion(0xFF))
        ));
    }

    #[test]
    fn wire_message_rkyv_roundtrip() {
        let msg = WireMessage::Ratchet(RatchetMessageWire {
            dh_public: [7u8; 32],
            prev_chain_len: 3,
            message_num: 42,
            pq_kem_ciphertext: Some(vec![9u8; 64]),
            next_pq_kem_pk: None,
            nonce: [5u8; 24],
            ciphertext: vec![1, 2, 3, 4, 5],
        });
        let encoded = encode_wire_message(&msg).unwrap();
        let decoded = decode_wire_message(&encoded).unwrap();
        assert_eq!(decoded, msg);
    }
}
