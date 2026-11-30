use rkyv::{Archive, Deserialize, Serialize};

use crate::constants::{
    PROTOCOL_VERSION, SPHINX_AUTH_TAG_LEN, SPHINX_EPHEMERAL_KEY_LEN, SPHINX_PACKET_SIZE,
    SPHINX_PAYLOAD_LEN, SPHINX_ROUTING_HEADER_LEN, SPHINX_VERSION_LEN,
};
use crate::error::WireError;

const OFFSET_EPHEMERAL: usize = SPHINX_VERSION_LEN;
const OFFSET_HEADER: usize = OFFSET_EPHEMERAL + SPHINX_EPHEMERAL_KEY_LEN;
const OFFSET_PAYLOAD: usize = OFFSET_HEADER + SPHINX_ROUTING_HEADER_LEN;
const OFFSET_TAG: usize = OFFSET_PAYLOAD + SPHINX_PAYLOAD_LEN;

/// Fixed 16,384-byte Sphinx network envelope.
#[derive(Archive, Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct SphinxEnvelope {
    pub version: u8,
    pub ephemeral_pubkey: [u8; SPHINX_EPHEMERAL_KEY_LEN],
    pub routing_header: [u8; SPHINX_ROUTING_HEADER_LEN],
    pub encrypted_payload: [u8; SPHINX_PAYLOAD_LEN],
    pub auth_tag: [u8; SPHINX_AUTH_TAG_LEN],
}

impl SphinxEnvelope {
    pub fn to_bytes(&self) -> [u8; SPHINX_PACKET_SIZE] {
        let mut out = [0u8; SPHINX_PACKET_SIZE];
        out[0] = self.version;
        out[OFFSET_EPHEMERAL..OFFSET_HEADER].copy_from_slice(&self.ephemeral_pubkey);
        out[OFFSET_HEADER..OFFSET_PAYLOAD].copy_from_slice(&self.routing_header);
        out[OFFSET_PAYLOAD..OFFSET_TAG].copy_from_slice(&self.encrypted_payload);
        out[OFFSET_TAG..SPHINX_PACKET_SIZE].copy_from_slice(&self.auth_tag);
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, WireError> {
        if bytes.len() != SPHINX_PACKET_SIZE {
            return Err(WireError::InvalidPacketLength {
                expected: SPHINX_PACKET_SIZE,
                actual: bytes.len(),
            });
        }
        let version = bytes[0];
        if version != PROTOCOL_VERSION {
            return Err(WireError::UnsupportedVersion(version));
        }

        let mut ephemeral_pubkey = [0u8; SPHINX_EPHEMERAL_KEY_LEN];
        ephemeral_pubkey.copy_from_slice(&bytes[OFFSET_EPHEMERAL..OFFSET_HEADER]);

        let mut routing_header = [0u8; SPHINX_ROUTING_HEADER_LEN];
        routing_header.copy_from_slice(&bytes[OFFSET_HEADER..OFFSET_PAYLOAD]);

        let mut encrypted_payload = [0u8; SPHINX_PAYLOAD_LEN];
        encrypted_payload.copy_from_slice(&bytes[OFFSET_PAYLOAD..OFFSET_TAG]);

        let mut auth_tag = [0u8; SPHINX_AUTH_TAG_LEN];
        auth_tag.copy_from_slice(&bytes[OFFSET_TAG..SPHINX_PACKET_SIZE]);

        Ok(Self {
            version,
            ephemeral_pubkey,
            routing_header,
            encrypted_payload,
            auth_tag,
        })
    }
}
