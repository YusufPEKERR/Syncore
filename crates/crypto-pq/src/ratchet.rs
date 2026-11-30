use std::collections::HashMap;

use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{Aead, KeyInit, Payload},
};
use ml_kem::{
    Ciphertext, Decapsulate, Encapsulate, EncapsulationKey, Kem, KeyExport, MlKem1024, TryKeyInit,
    ml_kem_1024,
};
use wire_rkyv::RatchetMessageWire;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::constants::{
    DOMAIN_RATCHET_CHAIN, DOMAIN_RATCHET_MSG, DOMAIN_RATCHET_PQ_ROOT, DOMAIN_RATCHET_ROOT, KEY_LEN,
    MAX_SKIP_KEYS, PQ_RATCHET_INTERVAL, XCHACHA_NONCE_LEN,
};
use crate::error::CryptoError;
use crate::seed::{SecretKey32, hkdf_sha3_512_64};

/// Hybrid Double Ratchet + Periodic ML-KEM-1024 Triple Ratchet (SPQR) session state.
#[derive(ZeroizeOnDrop)]
pub struct RatchetSession {
    root_key: SecretKey32,
    dh_self: X25519StaticSecret,
    #[zeroize(skip)]
    dh_remote: Option<[u8; KEY_LEN]>,
    send_chain_key: Option<SecretKey32>,
    recv_chain_key: Option<SecretKey32>,
    #[zeroize(skip)]
    send_count: u32,
    #[zeroize(skip)]
    recv_count: u32,
    #[zeroize(skip)]
    prev_send_count: u32,
    #[zeroize(skip)]
    msgs_since_pq_ratchet: u32,
    #[zeroize(skip)]
    pq_ratchet_count: u32,
    pq_dk_self: ml_kem_1024::DecapsulationKey,
    #[zeroize(skip)]
    pq_ek_self: Vec<u8>,
    #[zeroize(skip)]
    pq_ek_announced: bool,
    #[zeroize(skip)]
    pq_ek_remote: Option<Vec<u8>>,
    #[zeroize(skip)]
    current_epoch_pq_ct: Option<Vec<u8>>,
    #[zeroize(skip)]
    skipped_keys: HashMap<([u8; KEY_LEN], u32), SecretKey32>,
}

impl RatchetSession {
    /// Initializes the initiator's ratchet state using PQXDH shared secret and peer DH pubkey.
    pub fn init_initiator(
        shared_secret: SecretKey32,
        remote_dh_pk: [u8; KEY_LEN],
    ) -> Result<Self, CryptoError> {
        let dh_self = generate_x25519_secret()?;
        let mut dh_out = dh_self
            .diffie_hellman(&X25519PublicKey::from(remote_dh_pk))
            .to_bytes();
        let (root_bytes, send_chain_bytes) =
            hkdf_sha3_512_64(Some(shared_secret.as_bytes()), &dh_out, DOMAIN_RATCHET_ROOT)?;
        dh_out.zeroize();

        let (pq_dk_self, pq_ek) = MlKem1024::generate_keypair();
        Ok(Self {
            root_key: SecretKey32::from_bytes(root_bytes),
            dh_self,
            dh_remote: Some(remote_dh_pk),
            send_chain_key: Some(SecretKey32::from_bytes(send_chain_bytes)),
            recv_chain_key: None,
            send_count: 0,
            recv_count: 0,
            prev_send_count: 0,
            msgs_since_pq_ratchet: 0,
            pq_ratchet_count: 0,
            pq_dk_self,
            pq_ek_self: pq_ek.to_bytes().to_vec(),
            pq_ek_announced: false,
            pq_ek_remote: None,
            current_epoch_pq_ct: None,
            skipped_keys: HashMap::new(),
        })
    }

    /// Initializes the responder's ratchet state using PQXDH shared secret and its own DH secret.
    pub fn init_responder(shared_secret: SecretKey32, local_dh_secret: X25519StaticSecret) -> Self {
        let (pq_dk_self, pq_ek) = MlKem1024::generate_keypair();
        Self {
            root_key: shared_secret,
            dh_self: local_dh_secret,
            dh_remote: None,
            send_chain_key: None,
            recv_chain_key: None,
            send_count: 0,
            recv_count: 0,
            prev_send_count: 0,
            msgs_since_pq_ratchet: 0,
            pq_ratchet_count: 0,
            pq_dk_self,
            pq_ek_self: pq_ek.to_bytes().to_vec(),
            pq_ek_announced: false,
            pq_ek_remote: None,
            current_epoch_pq_ct: None,
            skipped_keys: HashMap::new(),
        }
    }

    /// Number of periodic post-quantum ML-KEM-1024 root re-keyings completed in this session.
    pub const fn pq_ratchet_count(&self) -> u32 {
        self.pq_ratchet_count
    }

    pub fn encrypt(
        &mut self,
        plaintext: &[u8],
        associated_data: &[u8],
    ) -> Result<RatchetMessageWire, CryptoError> {
        self.maybe_perform_pq_send_ratchet()?;
        let pq_kem_ciphertext = self.current_epoch_pq_ct.clone();
        let chain_key = self
            .send_chain_key
            .as_ref()
            .ok_or(CryptoError::RatchetNotReady)?;

        let (next_chain, msg_key) = kdf_chain_step(chain_key)?;
        self.send_chain_key = Some(next_chain);

        let message_num = self.send_count;
        self.send_count = self.send_count.saturating_add(1);
        self.msgs_since_pq_ratchet = self.msgs_since_pq_ratchet.saturating_add(1);

        let dh_public = X25519PublicKey::from(&self.dh_self).to_bytes();
        let next_pq_kem_pk = if !self.pq_ek_announced {
            self.pq_ek_announced = true;
            Some(self.pq_ek_self.clone())
        } else {
            None
        };

        let mut nonce = [0u8; XCHACHA_NONCE_LEN];
        getrandom::fill(&mut nonce).map_err(|_| CryptoError::RngFailed)?;
        let aad = build_message_aad(
            associated_data,
            &dh_public,
            self.prev_send_count,
            message_num,
            pq_kem_ciphertext.as_deref(),
            next_pq_kem_pk.as_deref(),
        );

        let cipher = XChaCha20Poly1305::new(msg_key.as_bytes().into());
        let ciphertext = cipher
            .encrypt(
                &XNonce::from(nonce),
                Payload {
                    msg: plaintext,
                    aad: &aad,
                },
            )
            .map_err(|_| CryptoError::DecryptionFailed)?;

        Ok(RatchetMessageWire {
            dh_public,
            prev_chain_len: self.prev_send_count,
            message_num,
            pq_kem_ciphertext,
            next_pq_kem_pk,
            nonce,
            ciphertext,
        })
    }

    pub fn decrypt(
        &mut self,
        message: &RatchetMessageWire,
        associated_data: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        let aad = build_message_aad(
            associated_data,
            &message.dh_public,
            message.prev_chain_len,
            message.message_num,
            message.pq_kem_ciphertext.as_deref(),
            message.next_pq_kem_pk.as_deref(),
        );

        if let Some(msg_key) = self
            .skipped_keys
            .remove(&(message.dh_public, message.message_num))
        {
            return decrypt_with_key(&msg_key, &message.nonce, &message.ciphertext, &aad);
        }

        let needs_dh_ratchet = self.dh_remote != Some(message.dh_public);
        if needs_dh_ratchet {
            self.skip_message_keys(message.prev_chain_len)?;
            self.dh_ratchet_receive(message.dh_public, message.pq_kem_ciphertext.as_deref())?;
        }

        if let Some(peer_ek) = &message.next_pq_kem_pk {
            self.pq_ek_remote = Some(peer_ek.clone());
        }

        self.skip_message_keys(message.message_num)?;
        let chain_key = self
            .recv_chain_key
            .as_ref()
            .ok_or(CryptoError::DecryptionFailed)?;
        let (next_chain, msg_key) = kdf_chain_step(chain_key)?;
        self.recv_chain_key = Some(next_chain);
        self.recv_count = self.recv_count.saturating_add(1);

        decrypt_with_key(&msg_key, &message.nonce, &message.ciphertext, &aad)
    }

    /// Performs an ML-KEM-1024 root ratchet on the first message of a new DH sending epoch
    /// and caches the ciphertext for the epoch so out-of-order receivers still synchronize.
    fn maybe_perform_pq_send_ratchet(&mut self) -> Result<(), CryptoError> {
        if self.send_count != 0 || self.msgs_since_pq_ratchet < PQ_RATCHET_INTERVAL {
            return Ok(());
        }
        let Some(remote_ek_bytes) = self.pq_ek_remote.take() else {
            return Ok(());
        };

        let remote_ek = EncapsulationKey::<MlKem1024>::new_from_slice(&remote_ek_bytes)
            .map_err(|_| CryptoError::InvalidKey("invalid peer ML-KEM-1024 key"))?;
        let (ct, mut ss_pq) = remote_ek.encapsulate();
        let (new_root, new_send_chain) = hkdf_sha3_512_64(
            Some(self.root_key.as_bytes()),
            ss_pq.as_slice(),
            DOMAIN_RATCHET_PQ_ROOT,
        )?;
        ss_pq.zeroize();

        self.root_key = SecretKey32::from_bytes(new_root);
        self.send_chain_key = Some(SecretKey32::from_bytes(new_send_chain));
        self.msgs_since_pq_ratchet = 0;
        self.pq_ratchet_count = self.pq_ratchet_count.saturating_add(1);
        self.current_epoch_pq_ct = Some(ct.as_slice().to_vec());
        Ok(())
    }

    fn apply_pq_recv_ratchet(&mut self, pq_ct_bytes: &[u8]) -> Result<(), CryptoError> {
        let ct = Ciphertext::<MlKem1024>::try_from(pq_ct_bytes)
            .map_err(|_| CryptoError::InvalidEncoding("invalid PQ ratchet ciphertext"))?;
        let mut ss_pq = self.pq_dk_self.decapsulate(&ct);
        let (new_root, new_recv_chain) = hkdf_sha3_512_64(
            Some(self.root_key.as_bytes()),
            ss_pq.as_slice(),
            DOMAIN_RATCHET_PQ_ROOT,
        )?;
        ss_pq.zeroize();

        self.root_key = SecretKey32::from_bytes(new_root);
        self.recv_chain_key = Some(SecretKey32::from_bytes(new_recv_chain));
        self.pq_ratchet_count = self.pq_ratchet_count.saturating_add(1);

        // Rotate our local ML-KEM-1024 keypair and mark it for announcement on our next reply.
        let (next_dk, next_ek) = MlKem1024::generate_keypair();
        self.pq_dk_self = next_dk;
        self.pq_ek_self = next_ek.to_bytes().to_vec();
        self.pq_ek_announced = false;
        Ok(())
    }

    fn dh_ratchet_receive(
        &mut self,
        remote_dh_pk: [u8; KEY_LEN],
        pq_ct: Option<&[u8]>,
    ) -> Result<(), CryptoError> {
        self.prev_send_count = self.send_count;
        self.send_count = 0;
        self.recv_count = 0;
        self.dh_remote = Some(remote_dh_pk);
        self.current_epoch_pq_ct = None;

        // 1. Receiving DH step aligns `root_key` with sender's pre-PQ root.
        let mut dh_recv = self
            .dh_self
            .diffie_hellman(&X25519PublicKey::from(remote_dh_pk))
            .to_bytes();
        let (root_after_recv, recv_chain) = hkdf_sha3_512_64(
            Some(self.root_key.as_bytes()),
            &dh_recv,
            DOMAIN_RATCHET_ROOT,
        )?;
        dh_recv.zeroize();
        self.root_key = SecretKey32::from_bytes(root_after_recv);
        self.recv_chain_key = Some(SecretKey32::from_bytes(recv_chain));

        // 2. Optional ML-KEM-1024 root ratchet mixes PQ entropy before advancing our send epoch.
        if let Some(ct_bytes) = pq_ct {
            self.apply_pq_recv_ratchet(ct_bytes)?;
        }

        // 3. Sending DH step prepares our next outgoing chain from the post-PQ root.
        self.dh_self = generate_x25519_secret()?;
        let mut dh_send = self
            .dh_self
            .diffie_hellman(&X25519PublicKey::from(remote_dh_pk))
            .to_bytes();
        let (root_after_send, send_chain) = hkdf_sha3_512_64(
            Some(self.root_key.as_bytes()),
            &dh_send,
            DOMAIN_RATCHET_ROOT,
        )?;
        dh_send.zeroize();
        self.root_key = SecretKey32::from_bytes(root_after_send);
        self.send_chain_key = Some(SecretKey32::from_bytes(send_chain));
        Ok(())
    }

    fn skip_message_keys(&mut self, until: u32) -> Result<(), CryptoError> {
        let Some(remote_dh) = self.dh_remote else {
            return Ok(());
        };
        let to_skip = usize::try_from(until.saturating_sub(self.recv_count)).unwrap_or(usize::MAX);
        if self.skipped_keys.len().saturating_add(to_skip) > MAX_SKIP_KEYS {
            return Err(CryptoError::TooManySkippedMessages {
                actual: self.skipped_keys.len().saturating_add(to_skip),
                max: MAX_SKIP_KEYS,
            });
        }
        while self.recv_count < until {
            let Some(chain_key) = self.recv_chain_key.as_ref() else {
                break;
            };
            let (next_chain, msg_key) = kdf_chain_step(chain_key)?;
            self.recv_chain_key = Some(next_chain);
            self.skipped_keys
                .insert((remote_dh, self.recv_count), msg_key);
            self.recv_count = self.recv_count.saturating_add(1);
        }
        Ok(())
    }
}

pub fn generate_x25519_secret() -> Result<X25519StaticSecret, CryptoError> {
    let mut bytes = [0u8; KEY_LEN];
    getrandom::fill(&mut bytes).map_err(|_| CryptoError::RngFailed)?;
    let secret = X25519StaticSecret::from(bytes);
    bytes.zeroize();
    Ok(secret)
}

fn kdf_chain_step(chain_key: &SecretKey32) -> Result<(SecretKey32, SecretKey32), CryptoError> {
    let mut next_chain_hasher = blake3::Hasher::new_keyed(chain_key.as_bytes());
    next_chain_hasher.update(DOMAIN_RATCHET_CHAIN);
    let next_chain = SecretKey32::from_bytes(*next_chain_hasher.finalize().as_bytes());

    let mut msg_key_hasher = blake3::Hasher::new_keyed(chain_key.as_bytes());
    msg_key_hasher.update(DOMAIN_RATCHET_MSG);
    let msg_key = SecretKey32::from_bytes(*msg_key_hasher.finalize().as_bytes());

    Ok((next_chain, msg_key))
}

fn decrypt_with_key(
    key: &SecretKey32,
    nonce: &[u8; XCHACHA_NONCE_LEN],
    ciphertext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let cipher = XChaCha20Poly1305::new(key.as_bytes().into());
    cipher
        .decrypt(
            &XNonce::from(*nonce),
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| CryptoError::DecryptionFailed)
}

fn build_message_aad(
    associated_data: &[u8],
    dh_public: &[u8; KEY_LEN],
    prev_chain_len: u32,
    message_num: u32,
    pq_ct: Option<&[u8]>,
    next_pq_pk: Option<&[u8]>,
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(associated_data.len() + KEY_LEN + 16);
    aad.extend_from_slice(associated_data);
    aad.extend_from_slice(dh_public);
    aad.extend_from_slice(&prev_chain_len.to_be_bytes());
    aad.extend_from_slice(&message_num.to_be_bytes());
    if let Some(ct) = pq_ct {
        aad.extend_from_slice(blake3::hash(ct).as_bytes());
    }
    if let Some(pk) = next_pq_pk {
        aad.extend_from_slice(blake3::hash(pk).as_bytes());
    }
    aad
}
