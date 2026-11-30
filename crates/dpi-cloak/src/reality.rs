use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{Aead, KeyInit},
};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::constants::{
    DOMAIN_REALITY_AUTH, DOMAIN_REALITY_RX, DOMAIN_REALITY_TX, MAX_TLS_RECORD_PAYLOAD,
    REALITY_AUTH_TAG_LEN, REALITY_SHORT_ID_LEN, TLS_LEGACY_VERSION, TLS_RECORD_ALERT,
    TLS_RECORD_APP_DATA, TLS_RECORD_HANDSHAKE,
};
use crate::error::DpiCloakError;

/// Static Reality server identity keypair scrubbed on drop.
#[derive(ZeroizeOnDrop)]
pub struct RealityServerIdentity {
    secret: X25519StaticSecret,
    #[zeroize(skip)]
    pub short_id: [u8; REALITY_SHORT_ID_LEN],
    #[zeroize(skip)]
    pub decoy_sni: String,
}

impl RealityServerIdentity {
    pub fn generate(decoy_sni: impl Into<String>) -> Result<Self, DpiCloakError> {
        let mut sk_bytes = [0u8; 32];
        let mut short_id = [0u8; REALITY_SHORT_ID_LEN];
        getrandom::fill(&mut sk_bytes).map_err(|_| DpiCloakError::RngFailed)?;
        getrandom::fill(&mut short_id).map_err(|_| DpiCloakError::RngFailed)?;
        let secret = X25519StaticSecret::from(sk_bytes);
        sk_bytes.zeroize();
        Ok(Self {
            secret,
            short_id,
            decoy_sni: decoy_sni.into(),
        })
    }

    pub fn public_key(&self) -> [u8; 32] {
        X25519PublicKey::from(&self.secret).to_bytes()
    }

    fn dh(&self, client_eph_pk: &[u8; 32]) -> [u8; 32] {
        self.secret
            .diffie_hellman(&X25519PublicKey::from(*client_eph_pk))
            .to_bytes()
    }
}

/// Public Reality profile distributed to authorized Syncore clients.
#[derive(Debug, Clone)]
pub struct RealityClientConfig {
    pub server_public_key: [u8; 32],
    pub short_id: [u8; REALITY_SHORT_ID_LEN],
    pub decoy_sni: String,
}

#[derive(Zeroize, ZeroizeOnDrop)]
struct TunnelKeys {
    tx_key: [u8; 32],
    rx_key: [u8; 32],
    tx_counter: u64,
    rx_counter: u64,
}

/// Camouflaged TCP 443 encrypted tunnel carrying Syncore payloads inside TLS 1.3 AppData records.
pub struct CloakedTunnel {
    stream: TcpStream,
    keys: TunnelKeys,
}

impl CloakedTunnel {
    /// Connects to a Reality server masquerading as a standard TLS 1.3 ClientHello with `decoy_sni`.
    pub async fn connect(
        addr: SocketAddr,
        cfg: &RealityClientConfig,
    ) -> Result<Self, DpiCloakError> {
        let mut stream = TcpStream::connect(addr).await?;

        let mut eph_bytes = [0u8; 32];
        let mut client_random = [0u8; 32];
        getrandom::fill(&mut eph_bytes).map_err(|_| DpiCloakError::RngFailed)?;
        getrandom::fill(&mut client_random).map_err(|_| DpiCloakError::RngFailed)?;
        let client_eph = X25519StaticSecret::from(eph_bytes);
        eph_bytes.zeroize();
        let client_eph_pk = X25519PublicKey::from(&client_eph).to_bytes();

        let mut shared = client_eph
            .diffie_hellman(&X25519PublicKey::from(cfg.server_public_key))
            .to_bytes();
        let auth_tag = compute_reality_auth_tag(&shared, &client_random, &cfg.short_id);
        let client_hello = build_reality_client_hello(
            &client_random,
            &cfg.short_id,
            &auth_tag,
            &client_eph_pk,
            &cfg.decoy_sni,
        );

        write_tls_record(&mut stream, TLS_RECORD_HANDSHAKE, &client_hello).await?;

        let (rec_type, server_hello) = read_tls_record(&mut stream).await?;
        if rec_type != TLS_RECORD_HANDSHAKE || server_hello.len() < 32 {
            shared.zeroize();
            return Err(DpiCloakError::HandshakeRejected);
        }

        let mut server_random = [0u8; 32];
        server_random.copy_from_slice(&server_hello[..32]);
        let keys = derive_tunnel_keys(&shared, &client_random, &server_random, true);
        shared.zeroize();

        Ok(Self { stream, keys })
    }

    /// Sends plaintext encrypted inside a standard TLS 1.3 Application Data record (0x17 0x03 0x03).
    pub async fn send_encrypted(&mut self, plaintext: &[u8]) -> Result<(), DpiCloakError> {
        if plaintext.len() + 16 > MAX_TLS_RECORD_PAYLOAD {
            return Err(DpiCloakError::RecordTooLarge {
                actual: plaintext.len() + 16,
                max: MAX_TLS_RECORD_PAYLOAD,
            });
        }
        let nonce = counter_to_xnonce(self.keys.tx_counter, &self.keys.tx_key);
        self.keys.tx_counter = self.keys.tx_counter.saturating_add(1);
        let cipher = XChaCha20Poly1305::new((&self.keys.tx_key).into());
        let ciphertext = cipher
            .encrypt(&XNonce::from(nonce), plaintext)
            .map_err(|_| DpiCloakError::CryptoFailed)?;
        write_tls_record(&mut self.stream, TLS_RECORD_APP_DATA, &ciphertext).await
    }

    /// Receives and decrypts one camouflaged TLS 1.3 Application Data record.
    pub async fn recv_encrypted(&mut self) -> Result<Vec<u8>, DpiCloakError> {
        let (rec_type, ciphertext) = read_tls_record(&mut self.stream).await?;
        if rec_type != TLS_RECORD_APP_DATA {
            return Err(DpiCloakError::MalformedRecord(
                "expected TLS AppData record",
            ));
        }
        let nonce = counter_to_xnonce(self.keys.rx_counter, &self.keys.rx_key);
        self.keys.rx_counter = self.keys.rx_counter.saturating_add(1);
        let cipher = XChaCha20Poly1305::new((&self.keys.rx_key).into());
        cipher
            .decrypt(&XNonce::from(nonce), ciphertext.as_slice())
            .map_err(|_| DpiCloakError::CryptoFailed)
    }
}

/// Running handle for a Reality TCP 443 camouflage server with active-probe defense.
pub struct RealityServerHandle {
    pub addr: SocketAddr,
    rejected_probes: Arc<AtomicU64>,
    shutdown_tx: watch::Sender<bool>,
    task: JoinHandle<()>,
}

impl RealityServerHandle {
    pub fn rejected_probe_count(&self) -> u64 {
        self.rejected_probes.load(Ordering::Relaxed)
    }

    pub async fn shutdown(self) {
        let _ = self.shutdown_tx.send(true);
        let _ = self.task.await;
    }
}

/// Spawns a Reality DPI-evasion echo/tunnel server on `bind_addr`.
/// Authorized clients establish an encrypted tunnel; unauthorized active DPI probes receive
/// a standard TLS fatal alert (`handshake_failure`) without revealing Syncore's presence.
pub async fn spawn_reality_echo_server(
    bind_addr: SocketAddr,
    identity: Arc<RealityServerIdentity>,
) -> Result<RealityServerHandle, DpiCloakError> {
    let listener = TcpListener::bind(bind_addr).await?;
    let local_addr = listener.local_addr()?;
    let rejected_probes = Arc::new(AtomicU64::new(0));
    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

    let probes_c = Arc::clone(&rejected_probes);
    let task = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => break,
                accepted = listener.accept() => {
                    let Ok((stream, _peer)) = accepted else { break; };
                    let id_c = Arc::clone(&identity);
                    let probe_counter = Arc::clone(&probes_c);
                    tokio::spawn(async move {
                        handle_server_connection(stream, id_c, probe_counter).await;
                    });
                }
            }
        }
    });

    Ok(RealityServerHandle {
        addr: local_addr,
        rejected_probes,
        shutdown_tx,
        task,
    })
}

async fn handle_server_connection(
    mut stream: TcpStream,
    identity: Arc<RealityServerIdentity>,
    rejected_probes: Arc<AtomicU64>,
) {
    let Ok((rec_type, hello)) = read_tls_record(&mut stream).await else {
        rejected_probes.fetch_add(1, Ordering::Relaxed);
        return;
    };
    if rec_type != TLS_RECORD_HANDSHAKE {
        rejected_probes.fetch_add(1, Ordering::Relaxed);
        let _ = send_decoy_tls_alert(&mut stream).await;
        return;
    }

    let Some((client_random, short_id, auth_tag, client_eph_pk)) =
        parse_reality_client_hello(&hello)
    else {
        rejected_probes.fetch_add(1, Ordering::Relaxed);
        let _ = send_decoy_tls_alert(&mut stream).await;
        return;
    };

    let mut shared = identity.dh(&client_eph_pk);
    let expected_tag = compute_reality_auth_tag(&shared, &client_random, &identity.short_id);
    let short_ok = bool::from(short_id.ct_eq(&identity.short_id));
    let tag_ok = bool::from(auth_tag.ct_eq(&expected_tag));
    if !short_ok || !tag_ok {
        shared.zeroize();
        rejected_probes.fetch_add(1, Ordering::Relaxed);
        // Active probe defense: reply with ordinary TLS handshake_failure alert and close.
        let _ = send_decoy_tls_alert(&mut stream).await;
        return;
    }

    let mut server_random = [0u8; 32];
    if getrandom::fill(&mut server_random).is_err() {
        shared.zeroize();
        return;
    }
    if write_tls_record(&mut stream, TLS_RECORD_HANDSHAKE, &server_random)
        .await
        .is_err()
    {
        shared.zeroize();
        return;
    }

    let keys = derive_tunnel_keys(&shared, &client_random, &server_random, false);
    shared.zeroize();
    let mut tunnel = CloakedTunnel { stream, keys };

    while let Ok(plaintext) = tunnel.recv_encrypted().await {
        if tunnel.send_encrypted(&plaintext).await.is_err() {
            break;
        }
    }
}

async fn send_decoy_tls_alert(stream: &mut TcpStream) -> Result<(), DpiCloakError> {
    // Standard TLS 1.3 fatal alert: level=2 (fatal), desc=40 (handshake_failure).
    write_tls_record(stream, TLS_RECORD_ALERT, &[2, 40]).await
}

fn build_reality_client_hello(
    client_random: &[u8; 32],
    short_id: &[u8; REALITY_SHORT_ID_LEN],
    auth_tag: &[u8; REALITY_AUTH_TAG_LEN],
    client_eph_pk: &[u8; 32],
    decoy_sni: &str,
) -> Vec<u8> {
    let sni_bytes = decoy_sni.as_bytes();
    let mut out = Vec::with_capacity(4 + 32 + 1 + 24 + 32 + 2 + sni_bytes.len());
    out.push(0x01); // HandshakeType::ClientHello
    out.extend_from_slice(&[0x00, 0x00, 0x00]); // Reserved length field
    out.extend_from_slice(client_random);
    out.push(24); // SessionID length (8B short_id + 16B auth_tag)
    out.extend_from_slice(short_id);
    out.extend_from_slice(auth_tag);
    out.extend_from_slice(client_eph_pk); // X25519 key_share public key
    let sni_len = u16::try_from(sni_bytes.len()).unwrap_or(0);
    out.extend_from_slice(&sni_len.to_be_bytes());
    out.extend_from_slice(&sni_bytes[..usize::from(sni_len)]);
    out
}

#[allow(clippy::type_complexity)]
fn parse_reality_client_hello(
    buf: &[u8],
) -> Option<(
    [u8; 32],
    [u8; REALITY_SHORT_ID_LEN],
    [u8; REALITY_AUTH_TAG_LEN],
    [u8; 32],
)> {
    // Minimum: 4 (hdr) + 32 (random) + 1 (sid_len) + 24 (sid) + 32 (key_share) = 93 bytes.
    if buf.len() < 93 || buf[0] != 0x01 || buf[36] != 24 {
        return None;
    }
    let mut client_random = [0u8; 32];
    client_random.copy_from_slice(&buf[4..36]);
    let mut short_id = [0u8; REALITY_SHORT_ID_LEN];
    short_id.copy_from_slice(&buf[37..45]);
    let mut auth_tag = [0u8; REALITY_AUTH_TAG_LEN];
    auth_tag.copy_from_slice(&buf[45..61]);
    let mut client_eph_pk = [0u8; 32];
    client_eph_pk.copy_from_slice(&buf[61..93]);
    Some((client_random, short_id, auth_tag, client_eph_pk))
}

fn compute_reality_auth_tag(
    shared: &[u8; 32],
    client_random: &[u8; 32],
    short_id: &[u8; REALITY_SHORT_ID_LEN],
) -> [u8; REALITY_AUTH_TAG_LEN] {
    let mut hasher = blake3::Hasher::new_keyed(shared);
    hasher.update(DOMAIN_REALITY_AUTH);
    hasher.update(client_random);
    hasher.update(short_id);
    let digest = hasher.finalize();
    let mut tag = [0u8; REALITY_AUTH_TAG_LEN];
    tag.copy_from_slice(&digest.as_bytes()[..REALITY_AUTH_TAG_LEN]);
    tag
}

fn derive_tunnel_keys(
    shared: &[u8; 32],
    client_random: &[u8; 32],
    server_random: &[u8; 32],
    is_client: bool,
) -> TunnelKeys {
    let c2s = derive_dir_key(shared, DOMAIN_REALITY_TX, client_random, server_random);
    let s2c = derive_dir_key(shared, DOMAIN_REALITY_RX, client_random, server_random);
    let (tx_key, rx_key) = if is_client { (c2s, s2c) } else { (s2c, c2s) };
    TunnelKeys {
        tx_key,
        rx_key,
        tx_counter: 0,
        rx_counter: 0,
    }
}

fn derive_dir_key(
    shared: &[u8; 32],
    domain: &[u8],
    client_random: &[u8; 32],
    server_random: &[u8; 32],
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new_keyed(shared);
    hasher.update(domain);
    hasher.update(client_random);
    hasher.update(server_random);
    *hasher.finalize().as_bytes()
}

fn counter_to_xnonce(counter: u64, key: &[u8; 32]) -> [u8; 24] {
    let mut hasher = blake3::Hasher::new_keyed(key);
    hasher.update(&counter.to_be_bytes());
    let mut nonce = [0u8; 24];
    hasher.finalize_xof().fill(&mut nonce);
    nonce
}

async fn write_tls_record(
    stream: &mut TcpStream,
    record_type: u8,
    payload: &[u8],
) -> Result<(), DpiCloakError> {
    let len = u16::try_from(payload.len()).map_err(|_| DpiCloakError::RecordTooLarge {
        actual: payload.len(),
        max: MAX_TLS_RECORD_PAYLOAD,
    })?;
    let mut hdr = [0u8; 5];
    hdr[0] = record_type;
    hdr[1..3].copy_from_slice(&TLS_LEGACY_VERSION);
    hdr[3..5].copy_from_slice(&len.to_be_bytes());
    stream.write_all(&hdr).await?;
    stream.write_all(payload).await?;
    stream.flush().await?;
    Ok(())
}

async fn read_tls_record(stream: &mut TcpStream) -> Result<(u8, Vec<u8>), DpiCloakError> {
    let mut hdr = [0u8; 5];
    stream.read_exact(&mut hdr).await?;
    if hdr[1..3] != TLS_LEGACY_VERSION {
        return Err(DpiCloakError::MalformedRecord("unexpected TLS version"));
    }
    let len = usize::from(u16::from_be_bytes([hdr[3], hdr[4]]));
    if len > MAX_TLS_RECORD_PAYLOAD {
        return Err(DpiCloakError::RecordTooLarge {
            actual: len,
            max: MAX_TLS_RECORD_PAYLOAD,
        });
    }
    let mut body = vec![0u8; len];
    stream.read_exact(&mut body).await?;
    Ok((hdr[0], body))
}
