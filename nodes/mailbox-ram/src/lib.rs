use std::collections::{HashMap, HashSet, VecDeque};
use std::net::SocketAddr;
use std::sync::{Arc, RwLock};

use common_win::blind_auth::{BlindAuthAuthority, BlindToken};
use common_win::protocol::{
    OP_MAILBOX_ACK, OP_MAILBOX_DELETE_QUEUE, OP_MAILBOX_DEPOSIT, OP_MAILBOX_PULL, STATUS_ERR,
    STATUS_OK, read_frame, write_frame,
};
use common_win::quic::{NodeTlsIdentity, build_server_endpoint};
use common_win::{
    MAX_MAILBOX_QUEUE_DEPTH, NodeConfig, NodeError, NodeRole, NodeService, ZeroPiiMetrics,
};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Encrypted queued payload held strictly in physical RAM and zeroized on ACK/drop.
#[derive(Zeroize, ZeroizeOnDrop)]
struct QueuedEnvelope {
    message_id: [u8; 16],
    payload: Vec<u8>,
}

struct MailboxState {
    queues: HashMap<[u8; 32], VecDeque<QueuedEnvelope>>,
    blocked_queues: HashSet<[u8; 32]>,
}

pub struct MailboxRamNode {
    config: NodeConfig,
}

impl MailboxRamNode {
    pub fn new(config: NodeConfig) -> Result<Self, NodeError> {
        config.validate()?;
        Ok(Self { config })
    }
}

impl NodeService for MailboxRamNode {
    fn role(&self) -> NodeRole {
        NodeRole::MailboxRam
    }

    fn config(&self) -> &NodeConfig {
        &self.config
    }
}

/// Running handle for a Zero-PII RAM-only `mailbox-ram` QUIC server.
pub struct MailboxServerHandle {
    pub addr: SocketAddr,
    pub cert_fingerprint: [u8; 32],
    pub metrics: Arc<ZeroPiiMetrics>,
    shutdown_tx: watch::Sender<bool>,
    task: JoinHandle<()>,
}

impl MailboxServerHandle {
    pub async fn shutdown(self) {
        let _ = self.shutdown_tx.send(true);
        let _ = self.task.await;
    }
}

/// Spawns a RAM-only `mailbox-ram` QUIC node on `bind_addr` (zero disk state).
pub fn spawn_mailbox_server(
    bind_addr: SocketAddr,
    auth: Arc<BlindAuthAuthority>,
) -> Result<MailboxServerHandle, NodeError> {
    let identity = NodeTlsIdentity::generate_ephemeral()?;
    let cert_fingerprint = identity.cert_fingerprint;
    let endpoint = build_server_endpoint(bind_addr, &identity)?;
    let local_addr = endpoint
        .local_addr()
        .map_err(|err| NodeError::Quic(err.to_string()))?;

    let state = Arc::new(RwLock::new(MailboxState {
        queues: HashMap::new(),
        blocked_queues: HashSet::new(),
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

    Ok(MailboxServerHandle {
        addr: local_addr,
        cert_fingerprint,
        metrics,
        shutdown_tx,
        task,
    })
}

async fn handle_connection(
    conn: quinn::Connection,
    state: Arc<RwLock<MailboxState>>,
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
    state: &RwLock<MailboxState>,
    auth: &BlindAuthAuthority,
    metrics: &ZeroPiiMetrics,
) -> Vec<u8> {
    let Some(&op) = frame.first() else {
        metrics.record_rejected();
        return vec![STATUS_ERR];
    };
    let body = &frame[1..];
    match op {
        OP_MAILBOX_DEPOSIT => handle_deposit(body, state, metrics),
        OP_MAILBOX_PULL => handle_pull(body, state, auth, metrics),
        OP_MAILBOX_ACK => handle_ack(body, state, metrics),
        OP_MAILBOX_DELETE_QUEUE => handle_delete_queue(body, state, auth, metrics),
        _ => {
            metrics.record_rejected();
            vec![STATUS_ERR]
        }
    }
}

fn handle_deposit(body: &[u8], state: &RwLock<MailboxState>, metrics: &ZeroPiiMetrics) -> Vec<u8> {
    if body.len() <= 32 {
        metrics.record_rejected();
        return vec![STATUS_ERR];
    }
    let mut queue_id = [0u8; 32];
    queue_id.copy_from_slice(&body[..32]);
    let payload = body[32..].to_vec();

    let mut msg_id = [0u8; 16];
    if getrandom::fill(&mut msg_id).is_err() {
        metrics.record_rejected();
        return vec![STATUS_ERR];
    }

    let Ok(mut guard) = state.write() else {
        metrics.record_rejected();
        return vec![STATUS_ERR];
    };
    if guard.blocked_queues.contains(&queue_id) {
        metrics.record_rejected();
        return vec![STATUS_ERR];
    }

    let queue = guard.queues.entry(queue_id).or_default();
    if queue.len() >= MAX_MAILBOX_QUEUE_DEPTH {
        // Ring-buffer eviction: drop oldest entry (auto-zeroized on drop).
        queue.pop_front();
    }
    queue.push_back(QueuedEnvelope {
        message_id: msg_id,
        payload,
    });
    metrics.record_processed();
    metrics.set_active_items(guard.queues.len() as u64);

    let mut out = Vec::with_capacity(1 + 16);
    out.push(STATUS_OK);
    out.extend_from_slice(&msg_id);
    out
}

fn handle_pull(
    body: &[u8],
    state: &RwLock<MailboxState>,
    auth: &BlindAuthAuthority,
    metrics: &ZeroPiiMetrics,
) -> Vec<u8> {
    if body.len() != 32 + BlindToken::ENCODED_LEN {
        metrics.record_rejected();
        return vec![STATUS_ERR];
    }
    let mut queue_id = [0u8; 32];
    queue_id.copy_from_slice(&body[..32]);
    let Ok(token) = BlindToken::from_bytes(&body[32..]) else {
        metrics.record_rejected();
        return vec![STATUS_ERR];
    };
    if auth.verify_and_spend(&token).is_err() {
        metrics.record_rejected();
        return vec![STATUS_ERR];
    }

    let Ok(guard) = state.read() else {
        return vec![STATUS_ERR];
    };
    let mut out = vec![STATUS_OK];
    let Some(queue) = guard.queues.get(&queue_id) else {
        out.extend_from_slice(&0u16.to_be_bytes());
        return out;
    };

    let count = u16::try_from(queue.len()).unwrap_or(u16::MAX);
    out.extend_from_slice(&count.to_be_bytes());
    for item in queue.iter().take(usize::from(count)) {
        out.extend_from_slice(&item.message_id);
        let len = u32::try_from(item.payload.len()).unwrap_or(u32::MAX);
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(&item.payload);
    }
    metrics.record_processed();
    out
}

fn handle_ack(body: &[u8], state: &RwLock<MailboxState>, metrics: &ZeroPiiMetrics) -> Vec<u8> {
    if body.len() != 32 + 16 {
        metrics.record_rejected();
        return vec![STATUS_ERR];
    }
    let mut queue_id = [0u8; 32];
    queue_id.copy_from_slice(&body[..32]);
    let mut msg_id = [0u8; 16];
    msg_id.copy_from_slice(&body[32..48]);

    let Ok(mut guard) = state.write() else {
        return vec![STATUS_ERR];
    };
    if let Some(queue) = guard.queues.get_mut(&queue_id) {
        if let Some(pos) = queue.iter().position(|item| item.message_id == msg_id) {
            // Removing drops QueuedEnvelope and immediately zeroizes its RAM bytes.
            let _ = queue.remove(pos);
        }
        if queue.is_empty() {
            guard.queues.remove(&queue_id);
        }
    }
    metrics.set_active_items(guard.queues.len() as u64);
    metrics.record_processed();
    vec![STATUS_OK]
}

fn handle_delete_queue(
    body: &[u8],
    state: &RwLock<MailboxState>,
    auth: &BlindAuthAuthority,
    metrics: &ZeroPiiMetrics,
) -> Vec<u8> {
    if body.len() != 32 + BlindToken::ENCODED_LEN {
        metrics.record_rejected();
        return vec![STATUS_ERR];
    }
    let mut queue_id = [0u8; 32];
    queue_id.copy_from_slice(&body[..32]);
    let Ok(token) = BlindToken::from_bytes(&body[32..]) else {
        metrics.record_rejected();
        return vec![STATUS_ERR];
    };
    if auth.verify_and_spend(&token).is_err() {
        metrics.record_rejected();
        return vec![STATUS_ERR];
    }

    let Ok(mut guard) = state.write() else {
        return vec![STATUS_ERR];
    };
    // Mathematical blocking: purge queue (zeroizing payloads) and reject all future deposits.
    guard.queues.remove(&queue_id);
    guard.blocked_queues.insert(queue_id);
    metrics.set_active_items(guard.queues.len() as u64);
    metrics.record_processed();
    vec![STATUS_OK]
}
