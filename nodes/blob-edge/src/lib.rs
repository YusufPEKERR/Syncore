use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::sync::{Arc, RwLock};

use common_win::blind_auth::{BlindAuthAuthority, BlindToken};
use common_win::protocol::{
    OP_BLOB_GET, OP_BLOB_PUT, STATUS_ERR, STATUS_OK, read_frame, write_frame,
};
use common_win::quic::{NodeTlsIdentity, build_server_endpoint};
use common_win::{
    BLOB_CHUNK_SIZE, DEFAULT_MAX_BLOB_CHUNKS, NodeConfig, NodeError, NodeRole, NodeService,
    ZeroPiiMetrics,
};
use subtle::ConstantTimeEq;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use zeroize::{Zeroize, ZeroizeOnDrop};

#[derive(Zeroize, ZeroizeOnDrop)]
struct StoredChunk(Vec<u8>);

struct BlobState {
    chunks: HashMap<[u8; 32], StoredChunk>,
    fifo_order: VecDeque<[u8; 32]>,
    max_chunks: usize,
}

pub struct BlobEdgeNode {
    config: NodeConfig,
}

impl BlobEdgeNode {
    pub fn new(config: NodeConfig) -> Result<Self, NodeError> {
        config.validate()?;
        Ok(Self { config })
    }
}

impl NodeService for BlobEdgeNode {
    fn role(&self) -> NodeRole {
        NodeRole::BlobEdge
    }

    fn config(&self) -> &NodeConfig {
        &self.config
    }
}

/// Running handle for a Zero-PII RAM-only `blob-edge` 4 MiB encrypted chunk store.
pub struct BlobEdgeServerHandle {
    pub addr: SocketAddr,
    pub cert_fingerprint: [u8; 32],
    pub metrics: Arc<ZeroPiiMetrics>,
    shutdown_tx: watch::Sender<bool>,
    task: JoinHandle<()>,
}

impl BlobEdgeServerHandle {
    pub async fn shutdown(self) {
        let _ = self.shutdown_tx.send(true);
        let _ = self.task.await;
    }
}

/// Spawns a RAM-only `blob-edge` QUIC node storing BLAKE3-addressed 4 MiB encrypted chunks.
pub fn spawn_blob_edge_server(
    bind_addr: SocketAddr,
    auth: Arc<BlindAuthAuthority>,
) -> Result<BlobEdgeServerHandle, NodeError> {
    let identity = NodeTlsIdentity::generate_ephemeral()?;
    let cert_fingerprint = identity.cert_fingerprint;
    let endpoint = build_server_endpoint(bind_addr, &identity)?;
    let local_addr = endpoint
        .local_addr()
        .map_err(|err| NodeError::Quic(err.to_string()))?;

    let state = Arc::new(RwLock::new(BlobState {
        chunks: HashMap::new(),
        fifo_order: VecDeque::new(),
        max_chunks: DEFAULT_MAX_BLOB_CHUNKS,
    }));
    let metrics = Arc::new(ZeroPiiMetrics::default());
    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

    let metrics_clone = Arc::clone(&metrics);
    let task = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => break,
                incoming = endpoint.accept() => {
                    let Some(connecting) = incoming else { break; };
                    let state_c = Arc::clone(&state);
                    let auth_c = Arc::clone(&auth);
                    let metrics_c = Arc::clone(&metrics_clone);
                    tokio::spawn(async move {
                        if let Ok(conn) = connecting.await {
                            handle_connection(conn, state_c, auth_c, metrics_c).await;
                        }
                    });
                }
            }
        }
        endpoint.close(0u32.into(), b"shutdown");
        let _ = tokio::time::timeout(std::time::Duration::from_secs(2), endpoint.wait_idle()).await;
    });

    Ok(BlobEdgeServerHandle {
        addr: local_addr,
        cert_fingerprint,
        metrics,
        shutdown_tx,
        task,
    })
}

async fn handle_connection(
    conn: quinn::Connection,
    state: Arc<RwLock<BlobState>>,
    auth: Arc<BlindAuthAuthority>,
    metrics: Arc<ZeroPiiMetrics>,
) {
    while let Ok((mut send, mut recv)) = conn.accept_bi().await {
        let Ok(frame) = read_frame(&mut recv).await else {
            metrics.record_rejected();
            continue;
        };
        let response = dispatch_frame(&frame, &state, &auth, &metrics);
        let _ = write_frame(&mut send, &response).await;
        let _ = send.finish();
    }
}

fn dispatch_frame(
    frame: &[u8],
    state: &RwLock<BlobState>,
    auth: &BlindAuthAuthority,
    metrics: &ZeroPiiMetrics,
) -> Vec<u8> {
    let Some(&op) = frame.first() else {
        metrics.record_rejected();
        return vec![STATUS_ERR];
    };
    let body = &frame[1..];
    match op {
        OP_BLOB_PUT => handle_put(body, state, auth, metrics),
        OP_BLOB_GET => handle_get(body, state, metrics),
        _ => {
            metrics.record_rejected();
            vec![STATUS_ERR]
        }
    }
}

fn handle_put(
    body: &[u8],
    state: &RwLock<BlobState>,
    auth: &BlindAuthAuthority,
    metrics: &ZeroPiiMetrics,
) -> Vec<u8> {
    let header_len = 32 + BlindToken::ENCODED_LEN;
    if body.len() <= header_len {
        metrics.record_rejected();
        return vec![STATUS_ERR];
    }
    let mut chunk_id = [0u8; 32];
    chunk_id.copy_from_slice(&body[..32]);
    let Ok(token) = BlindToken::from_bytes(&body[32..header_len]) else {
        metrics.record_rejected();
        return vec![STATUS_ERR];
    };
    let data = &body[header_len..];
    if data.len() > BLOB_CHUNK_SIZE {
        metrics.record_rejected();
        return vec![STATUS_ERR];
    }
    if auth.verify_and_spend(&token).is_err() {
        metrics.record_rejected();
        return vec![STATUS_ERR];
    }

    // Content-addressed integrity check: chunk_id MUST equal BLAKE3(encrypted_chunk).
    let actual_digest = *blake3::hash(data).as_bytes();
    if !bool::from(actual_digest.ct_eq(&chunk_id)) {
        metrics.record_rejected();
        return vec![STATUS_ERR];
    }

    let Ok(mut guard) = state.write() else {
        return vec![STATUS_ERR];
    };
    if !guard.chunks.contains_key(&chunk_id) {
        if guard.fifo_order.len() >= guard.max_chunks
            && let Some(oldest) = guard.fifo_order.pop_front()
        {
            guard.chunks.remove(&oldest);
        }
        guard.fifo_order.push_back(chunk_id);
        guard.chunks.insert(chunk_id, StoredChunk(data.to_vec()));
    }
    metrics.set_active_items(guard.chunks.len() as u64);
    metrics.record_processed();
    vec![STATUS_OK]
}

fn handle_get(body: &[u8], state: &RwLock<BlobState>, metrics: &ZeroPiiMetrics) -> Vec<u8> {
    if body.len() != 32 {
        metrics.record_rejected();
        return vec![STATUS_ERR];
    }
    let mut chunk_id = [0u8; 32];
    chunk_id.copy_from_slice(body);

    let Ok(guard) = state.read() else {
        return vec![STATUS_ERR];
    };
    let Some(chunk) = guard.chunks.get(&chunk_id) else {
        metrics.record_rejected();
        return vec![STATUS_ERR];
    };

    let mut out = Vec::with_capacity(1 + chunk.0.len());
    out.push(STATUS_OK);
    out.extend_from_slice(&chunk.0);
    metrics.record_processed();
    out
}
