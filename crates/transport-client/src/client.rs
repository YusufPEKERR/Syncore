use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{Aead, KeyInit},
};
use common_win::BLOB_CHUNK_SIZE;
use common_win::blind_auth::BlindToken;
use common_win::protocol::{
    OP_BLOB_GET, OP_BLOB_PUT, OP_MAILBOX_ACK, OP_MAILBOX_DELETE_QUEUE, OP_MAILBOX_PULL,
    OP_SPHINX_FORWARD, STATUS_OK, read_frame, write_frame,
};
use common_win::quic::{build_client_endpoint, connect_pinned};
use crypto_pq::{SphinxHopSpec, pack_sphinx};
use wire_rkyv::{SPHINX_HOP_COUNT, SPHINX_PACKET_SIZE, WireMessage, encode_wire_message};
use zeroize::Zeroize;

use crate::error::TransportError;
use crate::traits::{EncryptedBlobRef, NodeEndpoint, PulledMessage, TransportLayer};

/// Pure-Rust `quinn` QUIC transport client for 3-hop Sphinx Mixnet, Mailbox, and Blob Edge.
pub struct QuicTransportClient {
    endpoint: quinn::Endpoint,
}

impl QuicTransportClient {
    pub fn new() -> Result<Self, TransportError> {
        let endpoint = build_client_endpoint()?;
        Ok(Self { endpoint })
    }

    /// Encrypts a plaintext media chunk (up to 4 MiB - 16 B tag) with a fresh XChaCha20-Poly1305
    /// key and uploads it to `blob-edge` under its BLAKE3 ciphertext digest.
    pub async fn upload_encrypted_blob(
        &self,
        blob_node: NodeEndpoint,
        blind_token: BlindToken,
        plaintext: &[u8],
    ) -> Result<EncryptedBlobRef, TransportError> {
        let mut key = [0u8; 32];
        let mut nonce = [0u8; 24];
        getrandom::fill(&mut key).map_err(|_| TransportError::RngFailed)?;
        getrandom::fill(&mut nonce).map_err(|_| TransportError::RngFailed)?;

        let cipher = XChaCha20Poly1305::new((&key).into());
        let ciphertext = cipher
            .encrypt(&XNonce::from(nonce), plaintext)
            .map_err(|_| TransportError::BlobCryptoFailed)?;

        if ciphertext.len() > BLOB_CHUNK_SIZE {
            key.zeroize();
            return Err(TransportError::BlobTooLarge {
                actual: ciphertext.len(),
                max: BLOB_CHUNK_SIZE,
            });
        }

        let chunk_id = *blake3::hash(&ciphertext).as_bytes();
        let mut frame = Vec::with_capacity(1 + 32 + BlindToken::ENCODED_LEN + ciphertext.len());
        frame.push(OP_BLOB_PUT);
        frame.extend_from_slice(&chunk_id);
        frame.extend_from_slice(&blind_token.to_bytes());
        frame.extend_from_slice(&ciphertext);

        let resp = self.exchange(blob_node, &frame).await?;
        if resp.first().copied() != Some(STATUS_OK) {
            key.zeroize();
            return Err(TransportError::RemoteRejected);
        }

        Ok(EncryptedBlobRef {
            chunk_id,
            key,
            nonce,
        })
    }

    /// Downloads an encrypted blob chunk from `blob-edge`, verifies BLAKE3 digest, and decrypts.
    pub async fn download_encrypted_blob(
        &self,
        blob_node: NodeEndpoint,
        blob_ref: &EncryptedBlobRef,
    ) -> Result<Vec<u8>, TransportError> {
        let mut frame = Vec::with_capacity(1 + 32);
        frame.push(OP_BLOB_GET);
        frame.extend_from_slice(&blob_ref.chunk_id);

        let resp = self.exchange(blob_node, &frame).await?;
        if resp.first().copied() != Some(STATUS_OK) {
            return Err(TransportError::RemoteRejected);
        }
        let ciphertext = &resp[1..];
        let actual_digest = *blake3::hash(ciphertext).as_bytes();
        if actual_digest != blob_ref.chunk_id {
            return Err(TransportError::BlobCryptoFailed);
        }

        let cipher = XChaCha20Poly1305::new((&blob_ref.key).into());
        cipher
            .decrypt(&XNonce::from(blob_ref.nonce), ciphertext)
            .map_err(|_| TransportError::BlobCryptoFailed)
    }

    async fn exchange(
        &self,
        node: NodeEndpoint,
        request: &[u8],
    ) -> Result<Vec<u8>, TransportError> {
        let conn = connect_pinned(&self.endpoint, node.addr, node.cert_fingerprint).await?;
        let (mut send, mut recv) = conn
            .open_bi()
            .await
            .map_err(|err| TransportError::Node(common_win::NodeError::Quic(err.to_string())))?;

        write_frame(&mut send, request).await?;
        send.finish()
            .map_err(|err| TransportError::Node(common_win::NodeError::Quic(err.to_string())))?;

        let response = read_frame(&mut recv).await?;
        Ok(response)
    }
}

impl TransportLayer for QuicTransportClient {
    async fn send_via_mixnet(
        &self,
        guard: NodeEndpoint,
        route: &[SphinxHopSpec; SPHINX_HOP_COUNT],
        blind_token: BlindToken,
        message: &WireMessage,
    ) -> Result<(), TransportError> {
        let wire_bytes = encode_wire_message(message)?;
        let envelope = pack_sphinx(route, &wire_bytes)?;

        let mut frame = Vec::with_capacity(2 + BlindToken::ENCODED_LEN + SPHINX_PACKET_SIZE);
        frame.push(OP_SPHINX_FORWARD);
        frame.push(1); // Guard hop requires anonymous BlindToken
        frame.extend_from_slice(&blind_token.to_bytes());
        frame.extend_from_slice(&envelope.to_bytes());

        let resp = self.exchange(guard, &frame).await?;
        if resp.first().copied() != Some(STATUS_OK) {
            return Err(TransportError::RemoteRejected);
        }
        Ok(())
    }

    async fn pull_mailbox(
        &self,
        mailbox: NodeEndpoint,
        queue_id: [u8; 32],
        blind_token: BlindToken,
    ) -> Result<Vec<PulledMessage>, TransportError> {
        let mut frame = Vec::with_capacity(1 + 32 + BlindToken::ENCODED_LEN);
        frame.push(OP_MAILBOX_PULL);
        frame.extend_from_slice(&queue_id);
        frame.extend_from_slice(&blind_token.to_bytes());

        let resp = self.exchange(mailbox, &frame).await?;
        if resp.first().copied() != Some(STATUS_OK) {
            return Err(TransportError::RemoteRejected);
        }
        parse_pulled_messages(&resp[1..])
    }

    async fn ack_mailbox(
        &self,
        mailbox: NodeEndpoint,
        queue_id: [u8; 32],
        message_id: [u8; 16],
    ) -> Result<(), TransportError> {
        let mut frame = Vec::with_capacity(1 + 32 + 16);
        frame.push(OP_MAILBOX_ACK);
        frame.extend_from_slice(&queue_id);
        frame.extend_from_slice(&message_id);

        let resp = self.exchange(mailbox, &frame).await?;
        if resp.first().copied() != Some(STATUS_OK) {
            return Err(TransportError::RemoteRejected);
        }
        Ok(())
    }

    async fn delete_mailbox_queue(
        &self,
        mailbox: NodeEndpoint,
        queue_id: [u8; 32],
        blind_token: BlindToken,
    ) -> Result<(), TransportError> {
        let mut frame = Vec::with_capacity(1 + 32 + BlindToken::ENCODED_LEN);
        frame.push(OP_MAILBOX_DELETE_QUEUE);
        frame.extend_from_slice(&queue_id);
        frame.extend_from_slice(&blind_token.to_bytes());

        let resp = self.exchange(mailbox, &frame).await?;
        if resp.first().copied() != Some(STATUS_OK) {
            return Err(TransportError::RemoteRejected);
        }
        Ok(())
    }
}

fn parse_pulled_messages(body: &[u8]) -> Result<Vec<PulledMessage>, TransportError> {
    if body.len() < 2 {
        return Err(TransportError::MalformedResponse("missing message count"));
    }
    let count = usize::from(u16::from_be_bytes([body[0], body[1]]));
    let mut cursor = 2;
    let mut out = Vec::with_capacity(count);

    for _ in 0..count {
        if body.len() < cursor + 20 {
            return Err(TransportError::MalformedResponse("truncated item header"));
        }
        let mut message_id = [0u8; 16];
        message_id.copy_from_slice(&body[cursor..cursor + 16]);
        cursor += 16;

        let len = usize::try_from(u32::from_be_bytes([
            body[cursor],
            body[cursor + 1],
            body[cursor + 2],
            body[cursor + 3],
        ]))
        .map_err(|_| TransportError::MalformedResponse("invalid item length"))?;
        cursor += 4;

        if body.len() < cursor + len {
            return Err(TransportError::MalformedResponse("truncated item payload"));
        }
        let payload = body[cursor..cursor + len].to_vec();
        cursor += len;
        out.push(PulledMessage {
            message_id,
            payload,
        });
    }
    Ok(out)
}
