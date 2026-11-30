use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use tokio::net::UdpSocket;
use tokio::sync::watch;
use tokio::task::JoinHandle;

use crate::constants::{MAX_RELAY_DATAGRAM_BYTES, MAX_RELAY_ROOM_PARTICIPANTS};
use crate::error::RtcError;

const OP_JOIN: u8 = 0x01;
const OP_MEDIA: u8 = 0x02;
const ROOM_ID_LEN: usize = 32;
const SENDER_SLOT_LEN: usize = 2;
const PACKET_PREFIX_LEN: usize = 1 + ROOM_ID_LEN + SENDER_SLOT_LEN;

/// Strictly keyless, IP-hiding UDP/TURN-style Media Relay SFU.
/// Forwards opaque SFrame-encrypted RTP datagrams between room participants without ever
/// exposing peer IPs to one another or possessing any media decryption keys.
pub struct MediaRelayHandle {
    pub addr: SocketAddr,
    observed_ciphertexts: Arc<Mutex<Vec<Vec<u8>>>>,
    shutdown_tx: watch::Sender<bool>,
    task: JoinHandle<()>,
}

impl MediaRelayHandle {
    /// Returns raw opaque wire payloads forwarded by this relay (for zero-knowledge verification).
    pub fn observed_forwarded_payloads(&self) -> Vec<Vec<u8>> {
        self.observed_ciphertexts
            .lock()
            .map(|guard| guard.clone())
            .unwrap_or_default()
    }

    pub async fn shutdown(self) {
        let _ = self.shutdown_tx.send(true);
        let _ = self.task.await;
    }
}

/// Spawns an IP-hiding RAM-only Media Relay on `bind_addr`.
pub async fn spawn_media_relay(bind_addr: SocketAddr) -> Result<MediaRelayHandle, RtcError> {
    let socket = UdpSocket::bind(bind_addr).await?;
    let local_addr = socket.local_addr()?;
    let observed_ciphertexts = Arc::new(Mutex::new(Vec::new()));
    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

    let observed_clone = Arc::clone(&observed_ciphertexts);
    let task = tokio::spawn(async move {
        let mut rooms: HashMap<[u8; ROOM_ID_LEN], HashMap<u16, SocketAddr>> = HashMap::new();
        let mut buf = vec![0u8; MAX_RELAY_DATAGRAM_BYTES];

        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => break,
                recv = socket.recv_from(&mut buf) => {
                    let Ok((len, peer_addr)) = recv else { continue; };
                    if len < PACKET_PREFIX_LEN {
                        continue;
                    }
                    let op = buf[0];
                    let mut room_id = [0u8; ROOM_ID_LEN];
                    room_id.copy_from_slice(&buf[1..1 + ROOM_ID_LEN]);
                    let sender_slot = u16::from_be_bytes([buf[33], buf[34]]);
                    let rtp_bytes = &buf[PACKET_PREFIX_LEN..len];

                    match op {
                        OP_JOIN => {
                            let room = rooms.entry(room_id).or_default();
                            if room.len() < MAX_RELAY_ROOM_PARTICIPANTS || room.contains_key(&sender_slot) {
                                room.insert(sender_slot, peer_addr);
                            }
                        }
                        OP_MEDIA => {
                            if let Ok(mut log) = observed_clone.lock() {
                                if log.len() < 64 {
                                    log.push(rtp_bytes.to_vec());
                                }
                            }
                            let Some(room) = rooms.get(&room_id) else { continue; };
                            // Forward ONLY opaque RTP bytes to other room slots; peer IPs are never disclosed.
                            for (&slot, &target_addr) in room {
                                if slot != sender_slot {
                                    let _ = socket.send_to(rtp_bytes, target_addr).await;
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
    });

    Ok(MediaRelayHandle {
        addr: local_addr,
        observed_ciphertexts,
        shutdown_tx,
        task,
    })
}

/// Client socket connected exclusively to the IP-hiding Media Relay (no direct P2P exposure).
pub struct RelayMediaClient {
    socket: UdpSocket,
    relay_addr: SocketAddr,
    room_id: [u8; ROOM_ID_LEN],
    sender_slot: u16,
}

impl RelayMediaClient {
    pub async fn join(
        relay_addr: SocketAddr,
        room_id: [u8; ROOM_ID_LEN],
        sender_slot: u16,
    ) -> Result<Self, RtcError> {
        let bind = SocketAddr::from(([127, 0, 0, 1], 0));
        let socket = UdpSocket::bind(bind).await?;
        let mut join_pkt = [0u8; PACKET_PREFIX_LEN];
        join_pkt[0] = OP_JOIN;
        join_pkt[1..1 + ROOM_ID_LEN].copy_from_slice(&room_id);
        join_pkt[33..35].copy_from_slice(&sender_slot.to_be_bytes());
        socket.send_to(&join_pkt, relay_addr).await?;
        Ok(Self {
            socket,
            relay_addr,
            room_id,
            sender_slot,
        })
    }

    pub async fn send_rtp_bytes(&self, rtp_bytes: &[u8]) -> Result<(), RtcError> {
        if PACKET_PREFIX_LEN + rtp_bytes.len() > MAX_RELAY_DATAGRAM_BYTES {
            return Err(RtcError::FrameTooLarge {
                actual: rtp_bytes.len(),
                max: MAX_RELAY_DATAGRAM_BYTES - PACKET_PREFIX_LEN,
            });
        }
        let mut pkt = Vec::with_capacity(PACKET_PREFIX_LEN + rtp_bytes.len());
        pkt.push(OP_MEDIA);
        pkt.extend_from_slice(&self.room_id);
        pkt.extend_from_slice(&self.sender_slot.to_be_bytes());
        pkt.extend_from_slice(rtp_bytes);
        self.socket.send_to(&pkt, self.relay_addr).await?;
        Ok(())
    }

    pub async fn recv_rtp_bytes(&self) -> Result<Vec<u8>, RtcError> {
        let mut buf = vec![0u8; MAX_RELAY_DATAGRAM_BYTES];
        let (len, _) = self.socket.recv_from(&mut buf).await?;
        buf.truncate(len);
        Ok(buf)
    }
}
