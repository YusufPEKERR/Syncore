use std::future::Future;
use std::net::SocketAddr;

use common_win::blind_auth::BlindToken;
use crypto_pq::SphinxHopSpec;
use wire_rkyv::{SPHINX_HOP_COUNT, WireMessage};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::TransportError;

/// Address and pinned BLAKE3 TLS certificate hash of a Syncore QUIC node.
#[derive(Debug, Clone, Copy)]
pub struct NodeEndpoint {
    pub addr: SocketAddr,
    pub cert_fingerprint: [u8; 32],
}

/// Decrypted queue item retrieved from `mailbox-ram` awaiting recipient ACK.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PulledMessage {
    pub message_id: [u8; 16],
    pub payload: Vec<u8>,
}

/// Content-addressed reference to a 4 MiB encrypted blob chunk (carried inside E2EE messages).
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct EncryptedBlobRef {
    #[zeroize(skip)]
    pub chunk_id: [u8; 32],
    pub key: [u8; 32],
    #[zeroize(skip)]
    pub nonce: [u8; 24],
}

/// Network boundary trait so higher layers never depend on concrete QUIC/socket internals.
pub trait TransportLayer {
    fn send_via_mixnet(
        &self,
        guard: NodeEndpoint,
        route: &[SphinxHopSpec; SPHINX_HOP_COUNT],
        blind_token: BlindToken,
        message: &WireMessage,
    ) -> impl Future<Output = Result<(), TransportError>> + Send;

    fn pull_mailbox(
        &self,
        mailbox: NodeEndpoint,
        queue_id: [u8; 32],
        blind_token: BlindToken,
    ) -> impl Future<Output = Result<Vec<PulledMessage>, TransportError>> + Send;

    fn ack_mailbox(
        &self,
        mailbox: NodeEndpoint,
        queue_id: [u8; 32],
        message_id: [u8; 16],
    ) -> impl Future<Output = Result<(), TransportError>> + Send;

    fn delete_mailbox_queue(
        &self,
        mailbox: NodeEndpoint,
        queue_id: [u8; 32],
        blind_token: BlindToken,
    ) -> impl Future<Output = Result<(), TransportError>> + Send;
}
