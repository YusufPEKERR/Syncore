use rkyv::{Archive, Deserialize, Serialize, rancor};

use crate::error::WireError;

/// Serialized PQXDH handshake initialization packet (deniable: no initiator signature).
#[derive(Archive, Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct PqxdhInitWire {
    pub initiator_identity_dh_pk: [u8; 32],
    pub initiator_ephemeral_pk: [u8; 32],
    pub ml_kem_ciphertext: Vec<u8>,
    pub deniable_auth_tag: [u8; 32],
}

/// Serialized Double Ratchet / Triple PQ Ratchet message frame.
#[derive(Archive, Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct RatchetMessageWire {
    pub dh_public: [u8; 32],
    pub prev_chain_len: u32,
    pub message_num: u32,
    pub pq_kem_ciphertext: Option<Vec<u8>>,
    pub next_pq_kem_pk: Option<Vec<u8>>,
    pub nonce: [u8; 24],
    pub ciphertext: Vec<u8>,
}

/// Top-level zero-copy protocol payload carried inside Sphinx envelopes.
#[derive(Archive, Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub enum WireMessage {
    HandshakeInit(PqxdhInitWire),
    Ratchet(RatchetMessageWire),
    QueueAck {
        queue_id: [u8; 32],
        message_id: [u8; 16],
    },
    CoverDummy {
        nonce: [u8; 24],
    },
}

pub fn encode_wire_message(message: &WireMessage) -> Result<Vec<u8>, WireError> {
    rkyv::to_bytes::<rancor::Error>(message)
        .map(|aligned| aligned.into_vec())
        .map_err(|err| WireError::SerializeFailed(err.to_string()))
}

pub fn decode_wire_message(bytes: &[u8]) -> Result<WireMessage, WireError> {
    rkyv::from_bytes::<WireMessage, rancor::Error>(bytes)
        .map_err(|err| WireError::DeserializeFailed(err.to_string()))
}
