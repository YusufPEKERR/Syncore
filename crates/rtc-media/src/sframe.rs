use std::collections::{HashMap, HashSet};

use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{Aead, KeyInit, Payload},
};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::constants::{
    MAX_MEDIA_FRAME_BYTES, RTP_PT_AUDIO_OPUS, RTP_PT_SCREEN_SHARE, RTP_PT_VIDEO_VP8,
    SFRAME_HEADER_LEN, SFRAME_KEY_LEN, SFRAME_NONCE_LEN, SFRAME_REPLAY_WINDOW, SFRAME_VERSION,
};
use crate::error::RtcError;

const DOMAIN_SFRAME_KEY: &[u8] = b"syncore/v1/sframe-enc-key";
const DOMAIN_SFRAME_SALT: &[u8] = b"syncore/v1/sframe-base-salt";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum MediaKind {
    Audio = 1,
    Video = 2,
    ScreenShare = 3,
}

impl MediaKind {
    pub const fn from_u8(val: u8) -> Result<Self, RtcError> {
        match val {
            1 => Ok(Self::Audio),
            2 => Ok(Self::Video),
            3 => Ok(Self::ScreenShare),
            _ => Err(RtcError::MalformedFrame("unknown media kind tag")),
        }
    }

    pub const fn rtp_payload_type(self) -> u8 {
        match self {
            Self::Audio => RTP_PT_AUDIO_OPUS,
            Self::Video => RTP_PT_VIDEO_VP8,
            Self::ScreenShare => RTP_PT_SCREEN_SHARE,
        }
    }
}

/// Abstract SFrame E2EE media encryption boundary.
pub trait SFrameCipher {
    fn encrypt_frame(&mut self, kind: MediaKind, plaintext: &[u8]) -> Result<Vec<u8>, RtcError>;
    fn decrypt_frame(&mut self, packet: &[u8]) -> Result<(MediaKind, Vec<u8>), RtcError>;
}

#[derive(Zeroize, ZeroizeOnDrop)]
struct SFrameKeyMaterial {
    enc_key: [u8; SFRAME_KEY_LEN],
    base_salt: [u8; SFRAME_NONCE_LEN],
}

impl SFrameKeyMaterial {
    fn derive(mls_epoch_secret: &[u8], key_id: u64) -> Self {
        let mut key_hasher = blake3::Hasher::new();
        key_hasher.update(DOMAIN_SFRAME_KEY);
        key_hasher.update(&key_id.to_be_bytes());
        key_hasher.update(mls_epoch_secret);
        let enc_key = *key_hasher.finalize().as_bytes();

        let mut salt_hasher = blake3::Hasher::new();
        salt_hasher.update(DOMAIN_SFRAME_SALT);
        salt_hasher.update(&key_id.to_be_bytes());
        salt_hasher.update(mls_epoch_secret);
        let mut base_salt = [0u8; SFRAME_NONCE_LEN];
        salt_hasher.finalize_xof().fill(&mut base_salt);

        Self { enc_key, base_salt }
    }

    fn frame_nonce(&self, counter: u64) -> [u8; SFRAME_NONCE_LEN] {
        let mut nonce = self.base_salt;
        let ctr_bytes = counter.to_be_bytes();
        // XOR 64-bit frame counter into the trailing 8 bytes of the 192-bit base salt.
        for (n, c) in nonce[SFRAME_NONCE_LEN - 8..].iter_mut().zip(ctr_bytes) {
            *n ^= c;
        }
        nonce
    }
}

#[derive(Default)]
struct ReplayTracker {
    highest_counter: u64,
    seen_recent: HashSet<u64>,
    initialized: bool,
}

impl ReplayTracker {
    fn check_and_record(&mut self, counter: u64) -> Result<(), RtcError> {
        if !self.initialized {
            self.initialized = true;
            self.highest_counter = counter;
            self.seen_recent.insert(counter);
            return Ok(());
        }
        if counter + SFRAME_REPLAY_WINDOW < self.highest_counter {
            return Err(RtcError::ReplayDetected(counter));
        }
        if !self.seen_recent.insert(counter) {
            return Err(RtcError::ReplayDetected(counter));
        }
        if counter > self.highest_counter {
            self.highest_counter = counter;
            let min_keep = self.highest_counter.saturating_sub(SFRAME_REPLAY_WINDOW);
            self.seen_recent.retain(|&c| c >= min_keep);
        }
        Ok(())
    }
}

/// MLS-keyed SFrame E2EE media encryption context with monotonic anti-replay & epoch rotation.
pub struct MlsSFrameContext {
    active_key_id: u64,
    send_counter: u64,
    keys: HashMap<u64, SFrameKeyMaterial>,
    replay_trackers: HashMap<u64, ReplayTracker>,
}

impl MlsSFrameContext {
    /// Creates an SFrame E2EE context initialized from an RFC 9420 MLS exported secret.
    pub fn new(initial_key_id: u64, mls_epoch_secret: &[u8]) -> Self {
        let mut keys = HashMap::new();
        keys.insert(
            initial_key_id,
            SFrameKeyMaterial::derive(mls_epoch_secret, initial_key_id),
        );
        Self {
            active_key_id: initial_key_id,
            send_counter: 0,
            keys,
            replay_trackers: HashMap::new(),
        }
    }

    /// Rotates active encryption key to a new MLS epoch (e.g. after member join/remove).
    /// Set `drop_previous_keys = true` on member removal for immediate Forward Secrecy.
    pub fn rotate_epoch_key(
        &mut self,
        new_key_id: u64,
        new_mls_secret: &[u8],
        drop_previous_keys: bool,
    ) {
        if drop_previous_keys {
            self.keys.clear();
            self.replay_trackers.clear();
        }
        self.keys.insert(
            new_key_id,
            SFrameKeyMaterial::derive(new_mls_secret, new_key_id),
        );
        self.active_key_id = new_key_id;
        self.send_counter = 0;
    }

    pub const fn active_key_id(&self) -> u64 {
        self.active_key_id
    }
}

impl SFrameCipher for MlsSFrameContext {
    fn encrypt_frame(&mut self, kind: MediaKind, plaintext: &[u8]) -> Result<Vec<u8>, RtcError> {
        if plaintext.len() > MAX_MEDIA_FRAME_BYTES {
            return Err(RtcError::FrameTooLarge {
                actual: plaintext.len(),
                max: MAX_MEDIA_FRAME_BYTES,
            });
        }
        let material = self
            .keys
            .get(&self.active_key_id)
            .ok_or(RtcError::UnknownKeyId(self.active_key_id))?;

        let counter = self.send_counter;
        self.send_counter = self.send_counter.saturating_add(1);

        let header = encode_header(self.active_key_id, counter, kind);
        let nonce = material.frame_nonce(counter);
        let cipher = XChaCha20Poly1305::new((&material.enc_key).into());
        let ciphertext = cipher
            .encrypt(
                &XNonce::from(nonce),
                Payload {
                    msg: plaintext,
                    aad: &header,
                },
            )
            .map_err(|_| RtcError::SFrameAuthFailed)?;

        let mut out = Vec::with_capacity(SFRAME_HEADER_LEN + ciphertext.len());
        out.extend_from_slice(&header);
        out.extend_from_slice(&ciphertext);
        Ok(out)
    }

    fn decrypt_frame(&mut self, packet: &[u8]) -> Result<(MediaKind, Vec<u8>), RtcError> {
        if packet.len() <= SFRAME_HEADER_LEN {
            return Err(RtcError::MalformedFrame(
                "packet shorter than SFrame header",
            ));
        }
        let header = &packet[..SFRAME_HEADER_LEN];
        let (key_id, counter, kind) = decode_header(header)?;

        let material = self
            .keys
            .get(&key_id)
            .ok_or(RtcError::UnknownKeyId(key_id))?;
        let nonce = material.frame_nonce(counter);
        let cipher = XChaCha20Poly1305::new((&material.enc_key).into());

        let plaintext = cipher
            .decrypt(
                &XNonce::from(nonce),
                Payload {
                    msg: &packet[SFRAME_HEADER_LEN..],
                    aad: header,
                },
            )
            .map_err(|_| RtcError::SFrameAuthFailed)?;

        self.replay_trackers
            .entry(key_id)
            .or_default()
            .check_and_record(counter)?;

        Ok((kind, plaintext))
    }
}

fn encode_header(key_id: u64, counter: u64, kind: MediaKind) -> [u8; SFRAME_HEADER_LEN] {
    let mut header = [0u8; SFRAME_HEADER_LEN];
    header[0] = SFRAME_VERSION;
    header[1..9].copy_from_slice(&key_id.to_be_bytes());
    header[9..17].copy_from_slice(&counter.to_be_bytes());
    header[17] = kind as u8;
    header
}

fn decode_header(header: &[u8]) -> Result<(u64, u64, MediaKind), RtcError> {
    if header.len() != SFRAME_HEADER_LEN || header[0] != SFRAME_VERSION {
        return Err(RtcError::MalformedFrame("invalid SFrame version or length"));
    }
    let mut key_id_bytes = [0u8; 8];
    key_id_bytes.copy_from_slice(&header[1..9]);
    let mut ctr_bytes = [0u8; 8];
    ctr_bytes.copy_from_slice(&header[9..17]);
    let kind = MediaKind::from_u8(header[17])?;
    Ok((
        u64::from_be_bytes(key_id_bytes),
        u64::from_be_bytes(ctr_bytes),
        kind,
    ))
}
