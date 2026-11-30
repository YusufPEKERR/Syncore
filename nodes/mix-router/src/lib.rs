use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common_win::blind_auth::{BlindAuthAuthority, BlindToken};
use common_win::constants::MAX_REPLAY_CACHE_ENTRIES;
use common_win::protocol::{
    OP_MAILBOX_DEPOSIT, OP_SPHINX_FORWARD, STATUS_ERR, STATUS_OK, read_frame, write_frame,
};
use common_win::quic::{
    NodeTlsIdentity, build_client_endpoint, build_server_endpoint, connect_pinned,
};
use common_win::{
    NodeConfig, NodeError, NodeRole, NodeService, SPHINX_PACKET_SIZE, ZeroPiiMetrics,
};
use crypto_pq::{SphinxNodeKeypair, SphinxPeelResult, peel_sphinx_layer};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use wire_rkyv::SphinxEnvelope;

/// Pinned downstream QUIC endpoint for either the next mix hop or the exit mailbox.
#[derive(Debug, Clone, Copy)]
pub struct DownstreamPeer {
    pub addr: SocketAddr,
    pub cert_fingerprint: [u8; 32],
}

/// Static routing configuration for a single RAM-only Sphinx mix router.
pub struct MixRouterRouting {
    pub peers: HashMap<[u8; 32], DownstreamPeer>,
    pub exit_mailbox: Option<DownstreamPeer>,
    /// When set, this node acts as an entry Guard requiring an anonymous BlindToken.
    pub guard_auth: Option<Arc<BlindAuthAuthority>>,
}

pub struct MixRouterNode {
    config: NodeConfig,
}

impl MixRouterNode {
    pub fn new(config: NodeConfig) -> Result<Self, NodeError> {
        config.validate()?;
        Ok(Self { config })
    }
}

impl NodeService for MixRouterNode {
    fn role(&self) -> NodeRole {
        NodeRole::MixRouter
    }

    fn config(&self) -> &NodeConfig {
        &self.config
    }
}

/// Running handle for a Zero-PII RAM-only `mix-router` QUIC node.
pub struct MixRouterHandle {
    pub addr: SocketAddr,
    pub cert_fingerprint: [u8; 32],
    pub sphinx_pubkey: [u8; 32],
    pub metrics: Arc<ZeroPiiMetrics>,
    shutdown_tx: watch::Sender<bool>,
    task: JoinHandle<()>,
}

impl MixRouterHandle {
    pub async fn shutdown(self) {
        let _ = self.shutdown_tx.send(true);
        let _ = self.task.await;
    }
}

struct RouterRuntime {
    keypair: SphinxNodeKeypair,
    routing: MixRouterRouting,
    client_endpoint: quinn::Endpoint,
    replay_filter: Mutex<HashSet<[u8; 32]>>,
    metrics: Arc<ZeroPiiMetrics>,
}

/// Spawns a RAM-only 3-hop Sphinx `mix-router` QUIC node on `bind_addr`.
pub fn spawn_mix_router(
    bind_addr: SocketAddr,
    keypair: SphinxNodeKeypair,
    routing: MixRouterRouting,
) -> Result<MixRouterHandle, NodeError> {
    let sphinx_pubkey = keypair.public_bytes();
    let identity = NodeTlsIdentity::generate_ephemeral()?;
    let cert_fingerprint = identity.cert_fingerprint;
    let server_endpoint = build_server_endpoint(bind_addr, &identity)?;
    let local_addr = server_endpoint
        .local_addr()
        .map_err(|err| NodeError::Quic(err.to_string()))?;
    let client_endpoint = build_client_endpoint()?;

    let metrics = Arc::new(ZeroPiiMetrics::default());
    let runtime = Arc::new(RouterRuntime {
        keypair,
        routing,
        client_endpoint,
        replay_filter: Mutex::new(HashSet::new()),
        metrics: Arc::clone(&metrics),
    });

    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
    let task = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => break,
                incoming = server_endpoint.accept() => {
                    let Some(connecting) = incoming else { break; };
                    let rt = Arc::clone(&runtime);
                    tokio::spawn(async move {
                        if let Ok(conn) = connecting.await {
                            handle_connection(conn, rt).await;
                        }
                    });
                }
            }
        }
        server_endpoint.close(0u32.into(), b"shutdown");
        let _ = tokio::time::timeout(Duration::from_secs(2), server_endpoint.wait_idle()).await;
    });

    Ok(MixRouterHandle {
        addr: local_addr,
        cert_fingerprint,
        sphinx_pubkey,
        metrics,
        shutdown_tx,
        task,
    })
}

async fn handle_connection(conn: quinn::Connection, rt: Arc<RouterRuntime>) {
    while let Ok((mut send, mut recv)) = conn.accept_bi().await {
        let Ok(frame) = read_frame(&mut recv).await else {
            rt.metrics.record_rejected();
            continue;
        };
        let status = match process_sphinx_frame(&frame, &rt).await {
            Ok(()) => {
                rt.metrics.record_processed();
                STATUS_OK
            }
            Err(()) => {
                rt.metrics.record_rejected();
                STATUS_ERR
            }
        };
        let _ = write_frame(&mut send, &[status]).await;
        let _ = send.finish();
    }
}

async fn process_sphinx_frame(frame: &[u8], rt: &RouterRuntime) -> Result<(), ()> {
    if frame.len() < 2 || frame[0] != OP_SPHINX_FORWARD {
        return Err(());
    }
    let has_token = frame[1] == 1;
    let mut offset = 2;

    if let Some(auth) = &rt.routing.guard_auth {
        if !has_token || frame.len() < offset + BlindToken::ENCODED_LEN {
            return Err(());
        }
        let token = BlindToken::from_bytes(&frame[offset..offset + BlindToken::ENCODED_LEN])
            .map_err(|_| ())?;
        auth.verify_and_spend(&token).map_err(|_| ())?;
        offset += BlindToken::ENCODED_LEN;
    } else if has_token {
        offset += BlindToken::ENCODED_LEN;
    }

    let packet_bytes = frame.get(offset..).ok_or(())?;
    if packet_bytes.len() != SPHINX_PACKET_SIZE {
        return Err(());
    }
    let envelope = SphinxEnvelope::from_bytes(packet_bytes).map_err(|_| ())?;

    // Anti-replay: reject any Sphinx packet reusing an ephemeral Ristretto key.
    {
        let mut seen = rt.replay_filter.lock().map_err(|_| ())?;
        if seen.len() >= MAX_REPLAY_CACHE_ENTRIES {
            seen.clear();
        }
        if !seen.insert(envelope.ephemeral_pubkey) {
            return Err(());
        }
    }

    let peeled = peel_sphinx_layer(&rt.keypair, &envelope).map_err(|_| ())?;
    match peeled {
        SphinxPeelResult::Forward {
            routing,
            next_envelope,
        } => {
            if routing.delay_ms > 0 {
                tokio::time::sleep(Duration::from_millis(u64::from(routing.delay_ms))).await;
            }
            let peer = *rt.routing.peers.get(&routing.next_hop_id).ok_or(())?;
            forward_sphinx_to_peer(&rt.client_endpoint, peer, &next_envelope).await
        }
        SphinxPeelResult::Deliver { routing, plaintext } => {
            let mailbox = rt.routing.exit_mailbox.ok_or(())?;
            deposit_to_mailbox(
                &rt.client_endpoint,
                mailbox,
                routing.next_hop_id,
                &plaintext,
            )
            .await
        }
    }
}

async fn forward_sphinx_to_peer(
    client: &quinn::Endpoint,
    peer: DownstreamPeer,
    envelope: &SphinxEnvelope,
) -> Result<(), ()> {
    let conn = connect_pinned(client, peer.addr, peer.cert_fingerprint)
        .await
        .map_err(|_| ())?;
    let (mut send, mut recv) = conn.open_bi().await.map_err(|_| ())?;

    let mut frame = Vec::with_capacity(2 + SPHINX_PACKET_SIZE);
    frame.push(OP_SPHINX_FORWARD);
    frame.push(0); // Intermediate hops authenticate via Sphinx MAC rather than Guard BlindToken.
    frame.extend_from_slice(&envelope.to_bytes());

    write_frame(&mut send, &frame).await.map_err(|_| ())?;
    send.finish().map_err(|_| ())?;

    let resp = read_frame(&mut recv).await.map_err(|_| ())?;
    if resp.first().copied() == Some(STATUS_OK) {
        Ok(())
    } else {
        Err(())
    }
}

async fn deposit_to_mailbox(
    client: &quinn::Endpoint,
    mailbox: DownstreamPeer,
    queue_id: [u8; 32],
    payload: &[u8],
) -> Result<(), ()> {
    let conn = connect_pinned(client, mailbox.addr, mailbox.cert_fingerprint)
        .await
        .map_err(|_| ())?;
    let (mut send, mut recv) = conn.open_bi().await.map_err(|_| ())?;

    let mut frame = Vec::with_capacity(1 + 32 + payload.len());
    frame.push(OP_MAILBOX_DEPOSIT);
    frame.extend_from_slice(&queue_id);
    frame.extend_from_slice(payload);

    write_frame(&mut send, &frame).await.map_err(|_| ())?;
    send.finish().map_err(|_| ())?;

    let resp = read_frame(&mut recv).await.map_err(|_| ())?;
    if resp.first().copied() == Some(STATUS_OK) {
        Ok(())
    } else {
        Err(())
    }
}
