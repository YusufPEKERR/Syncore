use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::constants::MAX_WIRE_FRAME_SIZE;
use crate::error::NodeError;

/// Opcode tags for Zero-PII QUIC bidirectional streams across Syncore nodes.
pub const OP_SPHINX_FORWARD: u8 = 0x01;
pub const OP_MAILBOX_DEPOSIT: u8 = 0x10;
pub const OP_MAILBOX_PULL: u8 = 0x11;
pub const OP_MAILBOX_ACK: u8 = 0x12;
pub const OP_MAILBOX_DELETE_QUEUE: u8 = 0x13;
pub const OP_BLOB_PUT: u8 = 0x20;
pub const OP_BLOB_GET: u8 = 0x21;

pub const STATUS_OK: u8 = 0x00;
pub const STATUS_ERR: u8 = 0x01;

/// Writes a length-prefixed frame (`u32 BE len || payload`) onto a QUIC send stream.
pub async fn write_frame<W: AsyncWriteExt + Unpin>(
    writer: &mut W,
    payload: &[u8],
) -> Result<(), NodeError> {
    if payload.len() > MAX_WIRE_FRAME_SIZE {
        return Err(NodeError::Protocol("outbound frame exceeds max limit"));
    }
    let len = u32::try_from(payload.len())
        .map_err(|_| NodeError::Protocol("outbound frame length overflow"))?;
    writer.write_all(&len.to_be_bytes()).await?;
    writer.write_all(payload).await?;
    Ok(())
}

/// Reads a bounded length-prefixed frame from a QUIC receive stream (prevents OOM DoS).
pub async fn read_frame<R: AsyncReadExt + Unpin>(reader: &mut R) -> Result<Vec<u8>, NodeError> {
    let mut len_buf = [0u8; 4];
    reader.read_exact(&mut len_buf).await?;
    let len = usize::try_from(u32::from_be_bytes(len_buf))
        .map_err(|_| NodeError::Protocol("invalid frame length"))?;
    if len > MAX_WIRE_FRAME_SIZE {
        return Err(NodeError::Protocol("inbound frame exceeds max limit"));
    }
    let mut buf = vec![0u8; len];
    reader.read_exact(&mut buf).await?;
    Ok(buf)
}
