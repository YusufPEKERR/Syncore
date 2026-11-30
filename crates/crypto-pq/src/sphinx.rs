use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{AeadInOut, KeyInit},
};
use curve25519_dalek::{
    ristretto::{CompressedRistretto, RistrettoPoint},
    scalar::Scalar,
};
use subtle::ConstantTimeEq;
use wire_rkyv::{
    MAX_SPHINX_PLAINTEXT_LEN, PROTOCOL_VERSION, SPHINX_AUTH_TAG_LEN, SPHINX_EPHEMERAL_KEY_LEN,
    SPHINX_HOP_COUNT, SPHINX_HOP_SLOT_LEN, SPHINX_LENGTH_PREFIX_LEN, SPHINX_PAYLOAD_LEN,
    SPHINX_ROUTING_HEADER_LEN, SphinxEnvelope, WireError,
};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::constants::{
    DOMAIN_SPHINX_BLIND, DOMAIN_SPHINX_EXIT_AEAD, DOMAIN_SPHINX_HOP_KEY, DOMAIN_SPHINX_MAC_KEY,
    DOMAIN_SPHINX_STREAM, KEY_LEN, XCHACHA_NONCE_LEN,
};
use crate::error::CryptoError;

const MAC_LEN: usize = 16;
const FLAG_RELAY: u8 = 0x00;
const FLAG_EXIT: u8 = 0x01;
const EXTENDED_HEADER_LEN: usize = SPHINX_ROUTING_HEADER_LEN + SPHINX_HOP_SLOT_LEN;

/// Mixnet router keypair on the prime-order Ristretto255 group (associative blinding).
#[derive(ZeroizeOnDrop)]
pub struct SphinxNodeKeypair {
    secret: Scalar,
    #[zeroize(skip)]
    public: RistrettoPoint,
}

impl SphinxNodeKeypair {
    pub fn generate() -> Result<Self, CryptoError> {
        let mut wide = [0u8; 64];
        getrandom::fill(&mut wide).map_err(|_| CryptoError::RngFailed)?;
        let secret = Scalar::from_bytes_mod_order_wide(&wide);
        wide.zeroize();
        let public = RistrettoPoint::mul_base(&secret);
        Ok(Self { secret, public })
    }

    pub fn public_bytes(&self) -> [u8; SPHINX_EPHEMERAL_KEY_LEN] {
        self.public.compress().to_bytes()
    }
}

/// Per-hop routing command recovered after peeling one Sphinx layer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HopRoutingInfo {
    pub next_hop_id: [u8; KEY_LEN],
    pub delay_ms: u16,
    pub is_exit: bool,
}

/// Specification of one hop along a 3-hop Sphinx circuit.
#[derive(Debug, Clone)]
pub struct SphinxHopSpec {
    pub node_pubkey: [u8; SPHINX_EPHEMERAL_KEY_LEN],
    pub routing: HopRoutingInfo,
}

/// Output produced by peeling one layer of a 16 KiB Sphinx envelope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SphinxPeelResult {
    Forward {
        routing: HopRoutingInfo,
        next_envelope: Box<SphinxEnvelope>,
    },
    Deliver {
        routing: HopRoutingInfo,
        plaintext: Vec<u8>,
    },
}

struct HopDerivedKeys {
    alpha: [u8; SPHINX_EPHEMERAL_KEY_LEN],
    mac_key: [u8; KEY_LEN],
    header_stream: [u8; EXTENDED_HEADER_LEN],
    payload_stream_key: [u8; KEY_LEN],
    exit_aead_key: [u8; KEY_LEN],
    exit_nonce: [u8; XCHACHA_NONCE_LEN],
}

/// Packs `plaintext` into an exact 16,384-byte 3-hop Sphinx onion envelope.
pub fn pack_sphinx(
    route: &[SphinxHopSpec; SPHINX_HOP_COUNT],
    plaintext: &[u8],
) -> Result<SphinxEnvelope, CryptoError> {
    if plaintext.len() > MAX_SPHINX_PLAINTEXT_LEN {
        return Err(CryptoError::Wire(WireError::PayloadTooLarge {
            actual: plaintext.len(),
            max: MAX_SPHINX_PLAINTEXT_LEN,
        }));
    }
    if !route[SPHINX_HOP_COUNT - 1].routing.is_exit {
        return Err(CryptoError::SphinxFailed(
            "final hop must have is_exit=true",
        ));
    }

    let hop_keys = derive_circuit_keys(route)?;
    let (payloads, auth_tag) = build_layered_payloads(&hop_keys, plaintext)?;
    let routing_header = build_layered_header(route, &hop_keys, &payloads, &auth_tag);

    Ok(SphinxEnvelope {
        version: PROTOCOL_VERSION,
        ephemeral_pubkey: hop_keys[0].alpha,
        routing_header,
        encrypted_payload: payloads[0],
        auth_tag,
    })
}

/// Peels one Sphinx encryption layer using the router's private key.
pub fn peel_sphinx_layer(
    node_key: &SphinxNodeKeypair,
    envelope: &SphinxEnvelope,
) -> Result<SphinxPeelResult, CryptoError> {
    if envelope.version != PROTOCOL_VERSION {
        return Err(CryptoError::Wire(WireError::UnsupportedVersion(
            envelope.version,
        )));
    }

    let alpha_point = CompressedRistretto::from_slice(&envelope.ephemeral_pubkey)
        .map_err(|_| CryptoError::SphinxFailed("invalid ephemeral key length"))?
        .decompress()
        .ok_or(CryptoError::SphinxFailed(
            "invalid ephemeral Ristretto point",
        ))?;

    let shared_point = node_key.secret * alpha_point;
    let mut shared_bytes = shared_point.compress().to_bytes();
    let keys = derive_single_hop_keys(&envelope.ephemeral_pubkey, &shared_bytes);
    let blind = derive_blinding_scalar(&envelope.ephemeral_pubkey, &shared_bytes);
    shared_bytes.zeroize();

    let expected_mac = compute_header_mac(
        &keys.mac_key,
        &envelope.routing_header[MAC_LEN..],
        &envelope.encrypted_payload,
        &envelope.auth_tag,
    );
    if !bool::from(expected_mac.ct_eq(&envelope.routing_header[..MAC_LEN])) {
        return Err(CryptoError::SphinxFailed("header MAC verification failed"));
    }

    let mut extended = [0u8; EXTENDED_HEADER_LEN];
    extended[..SPHINX_ROUTING_HEADER_LEN].copy_from_slice(&envelope.routing_header);
    xor_in_place(&mut extended[MAC_LEN..], &keys.header_stream[MAC_LEN..]);

    let routing = decode_hop_command(&extended[MAC_LEN..SPHINX_HOP_SLOT_LEN])?;
    if routing.is_exit {
        let plaintext = decrypt_exit_payload(
            &keys.exit_aead_key,
            &keys.exit_nonce,
            &envelope.encrypted_payload,
            &envelope.auth_tag,
        )?;
        return Ok(SphinxPeelResult::Deliver { routing, plaintext });
    }

    let mut next_header = [0u8; SPHINX_ROUTING_HEADER_LEN];
    next_header.copy_from_slice(&extended[SPHINX_HOP_SLOT_LEN..]);

    let mut next_payload = envelope.encrypted_payload;
    apply_payload_stream(&keys.payload_stream_key, &mut next_payload);
    let next_alpha = (blind * alpha_point).compress().to_bytes();

    Ok(SphinxPeelResult::Forward {
        routing,
        next_envelope: Box::new(SphinxEnvelope {
            version: envelope.version,
            ephemeral_pubkey: next_alpha,
            routing_header: next_header,
            encrypted_payload: next_payload,
            auth_tag: envelope.auth_tag,
        }),
    })
}

fn derive_circuit_keys(
    route: &[SphinxHopSpec; SPHINX_HOP_COUNT],
) -> Result<[HopDerivedKeys; SPHINX_HOP_COUNT], CryptoError> {
    let mut wide = [0u8; 64];
    getrandom::fill(&mut wide).map_err(|_| CryptoError::RngFailed)?;
    let mut scalar = Scalar::from_bytes_mod_order_wide(&wide);
    wide.zeroize();

    let mut derived = Vec::with_capacity(SPHINX_HOP_COUNT);
    for hop in route {
        let hop_pk = CompressedRistretto::from_slice(&hop.node_pubkey)
            .map_err(|_| CryptoError::InvalidKey("invalid Sphinx hop pubkey length"))?
            .decompress()
            .ok_or(CryptoError::InvalidKey(
                "invalid Sphinx hop Ristretto point",
            ))?;

        let alpha = RistrettoPoint::mul_base(&scalar).compress().to_bytes();
        let mut shared = (scalar * hop_pk).compress().to_bytes();
        let hop_keys = derive_single_hop_keys(&alpha, &shared);
        let blind = derive_blinding_scalar(&alpha, &shared);
        shared.zeroize();

        scalar *= blind;
        derived.push(hop_keys);
    }

    derived
        .try_into()
        .map_err(|_| CryptoError::SphinxFailed("hop count mismatch"))
}

fn build_layered_payloads(
    hop_keys: &[HopDerivedKeys; SPHINX_HOP_COUNT],
    plaintext: &[u8],
) -> Result<
    (
        [[u8; SPHINX_PAYLOAD_LEN]; SPHINX_HOP_COUNT],
        [u8; SPHINX_AUTH_TAG_LEN],
    ),
    CryptoError,
> {
    let mut exit_payload = [0u8; SPHINX_PAYLOAD_LEN];
    getrandom::fill(&mut exit_payload).map_err(|_| CryptoError::RngFailed)?;

    let len_u16 = u16::try_from(plaintext.len()).map_err(|_| {
        CryptoError::Wire(WireError::PayloadTooLarge {
            actual: plaintext.len(),
            max: MAX_SPHINX_PLAINTEXT_LEN,
        })
    })?;
    exit_payload[..SPHINX_LENGTH_PREFIX_LEN].copy_from_slice(&len_u16.to_be_bytes());
    exit_payload[SPHINX_LENGTH_PREFIX_LEN..SPHINX_LENGTH_PREFIX_LEN + plaintext.len()]
        .copy_from_slice(plaintext);

    let exit_keys = &hop_keys[SPHINX_HOP_COUNT - 1];
    let cipher = XChaCha20Poly1305::new((&exit_keys.exit_aead_key).into());
    let tag = cipher
        .encrypt_inout_detached(
            &XNonce::from(exit_keys.exit_nonce),
            b"",
            exit_payload.as_mut_slice().into(),
        )
        .map_err(|_| CryptoError::SphinxFailed("exit payload encryption failed"))?;
    let mut auth_tag = [0u8; SPHINX_AUTH_TAG_LEN];
    auth_tag.copy_from_slice(tag.as_slice());

    let mut payloads = [[0u8; SPHINX_PAYLOAD_LEN]; SPHINX_HOP_COUNT];
    payloads[SPHINX_HOP_COUNT - 1] = exit_payload;
    for hop_idx in (0..SPHINX_HOP_COUNT - 1).rev() {
        let mut layer = payloads[hop_idx + 1];
        apply_payload_stream(&hop_keys[hop_idx].payload_stream_key, &mut layer);
        payloads[hop_idx] = layer;
    }

    Ok((payloads, auth_tag))
}

fn build_layered_header(
    route: &[SphinxHopSpec; SPHINX_HOP_COUNT],
    hop_keys: &[HopDerivedKeys; SPHINX_HOP_COUNT],
    payloads: &[[u8; SPHINX_PAYLOAD_LEN]; SPHINX_HOP_COUNT],
    auth_tag: &[u8; SPHINX_AUTH_TAG_LEN],
) -> [u8; SPHINX_ROUTING_HEADER_LEN] {
    // Classic Danezis-Goldberg filler strings keep every hop's header indistinguishable at 384 B.
    let mut phi1 = [0u8; SPHINX_HOP_SLOT_LEN];
    xor_in_place(
        &mut phi1,
        &hop_keys[0].header_stream[SPHINX_ROUTING_HEADER_LEN..],
    );

    let mut phi2 = [0u8; SPHINX_HOP_SLOT_LEN * 2];
    phi2[..SPHINX_HOP_SLOT_LEN].copy_from_slice(&phi1);
    xor_in_place(
        &mut phi2,
        &hop_keys[1].header_stream[SPHINX_HOP_SLOT_LEN * 2..],
    );

    let mut header = [0u8; SPHINX_ROUTING_HEADER_LEN];
    // Hop 2 (exit)
    let cmd2 = encode_hop_command(&route[2].routing);
    header[MAC_LEN..SPHINX_HOP_SLOT_LEN].copy_from_slice(&cmd2);
    xor_in_place(
        &mut header[MAC_LEN..SPHINX_HOP_SLOT_LEN],
        &hop_keys[2].header_stream[MAC_LEN..SPHINX_HOP_SLOT_LEN],
    );
    header[SPHINX_HOP_SLOT_LEN..].copy_from_slice(&phi2);
    let mac2 = compute_header_mac(
        &hop_keys[2].mac_key,
        &header[MAC_LEN..],
        &payloads[2],
        auth_tag,
    );
    header[..MAC_LEN].copy_from_slice(&mac2);

    // Hop 1 (middle)
    let mut header1 = [0u8; SPHINX_ROUTING_HEADER_LEN];
    let cmd1 = encode_hop_command(&route[1].routing);
    header1[MAC_LEN..SPHINX_HOP_SLOT_LEN].copy_from_slice(&cmd1);
    header1[SPHINX_HOP_SLOT_LEN..SPHINX_HOP_SLOT_LEN * 2]
        .copy_from_slice(&header[..SPHINX_HOP_SLOT_LEN]);
    xor_in_place(
        &mut header1[MAC_LEN..SPHINX_HOP_SLOT_LEN * 2],
        &hop_keys[1].header_stream[MAC_LEN..SPHINX_HOP_SLOT_LEN * 2],
    );
    header1[SPHINX_HOP_SLOT_LEN * 2..].copy_from_slice(&phi1);
    let mac1 = compute_header_mac(
        &hop_keys[1].mac_key,
        &header1[MAC_LEN..],
        &payloads[1],
        auth_tag,
    );
    header1[..MAC_LEN].copy_from_slice(&mac1);

    // Hop 0 (guard)
    let mut header0 = [0u8; SPHINX_ROUTING_HEADER_LEN];
    let cmd0 = encode_hop_command(&route[0].routing);
    header0[MAC_LEN..SPHINX_HOP_SLOT_LEN].copy_from_slice(&cmd0);
    header0[SPHINX_HOP_SLOT_LEN..].copy_from_slice(&header1[..SPHINX_HOP_SLOT_LEN * 2]);
    xor_in_place(
        &mut header0[MAC_LEN..],
        &hop_keys[0].header_stream[MAC_LEN..],
    );
    let mac0 = compute_header_mac(
        &hop_keys[0].mac_key,
        &header0[MAC_LEN..],
        &payloads[0],
        auth_tag,
    );
    header0[..MAC_LEN].copy_from_slice(&mac0);

    header0
}

fn encode_hop_command(routing: &HopRoutingInfo) -> [u8; SPHINX_HOP_SLOT_LEN - MAC_LEN] {
    let mut cmd = [0u8; SPHINX_HOP_SLOT_LEN - MAC_LEN];
    cmd[..KEY_LEN].copy_from_slice(&routing.next_hop_id);
    cmd[KEY_LEN..KEY_LEN + 2].copy_from_slice(&routing.delay_ms.to_be_bytes());
    cmd[KEY_LEN + 2] = if routing.is_exit {
        FLAG_EXIT
    } else {
        FLAG_RELAY
    };
    cmd
}

fn decode_hop_command(slot_body: &[u8]) -> Result<HopRoutingInfo, CryptoError> {
    if slot_body.len() < KEY_LEN + 3 {
        return Err(CryptoError::SphinxFailed("truncated hop routing slot"));
    }
    let mut next_hop_id = [0u8; KEY_LEN];
    next_hop_id.copy_from_slice(&slot_body[..KEY_LEN]);
    let delay_ms = u16::from_be_bytes([slot_body[KEY_LEN], slot_body[KEY_LEN + 1]]);
    let is_exit = match slot_body[KEY_LEN + 2] {
        FLAG_RELAY => false,
        FLAG_EXIT => true,
        _ => return Err(CryptoError::SphinxFailed("invalid hop routing flag")),
    };
    Ok(HopRoutingInfo {
        next_hop_id,
        delay_ms,
        is_exit,
    })
}

fn decrypt_exit_payload(
    key: &[u8; KEY_LEN],
    nonce: &[u8; XCHACHA_NONCE_LEN],
    ciphertext: &[u8; SPHINX_PAYLOAD_LEN],
    auth_tag: &[u8; SPHINX_AUTH_TAG_LEN],
) -> Result<Vec<u8>, CryptoError> {
    let mut buf = *ciphertext;
    let cipher = XChaCha20Poly1305::new(key.into());
    cipher
        .decrypt_inout_detached(
            &XNonce::from(*nonce),
            b"",
            buf.as_mut_slice().into(),
            auth_tag.into(),
        )
        .map_err(|_| CryptoError::SphinxFailed("exit AEAD authentication failed"))?;

    let msg_len = usize::from(u16::from_be_bytes([buf[0], buf[1]]));
    if msg_len > MAX_SPHINX_PLAINTEXT_LEN {
        return Err(CryptoError::SphinxFailed(
            "invalid decrypted payload length",
        ));
    }
    let plaintext = buf[SPHINX_LENGTH_PREFIX_LEN..SPHINX_LENGTH_PREFIX_LEN + msg_len].to_vec();
    buf.zeroize();
    Ok(plaintext)
}

fn derive_single_hop_keys(alpha: &[u8; KEY_LEN], shared: &[u8; KEY_LEN]) -> HopDerivedKeys {
    let mac_key = blake3_domain_key(DOMAIN_SPHINX_MAC_KEY, alpha, shared);
    let payload_stream_key = blake3_domain_key(DOMAIN_SPHINX_STREAM, alpha, shared);
    let exit_aead_key = blake3_domain_key(DOMAIN_SPHINX_EXIT_AEAD, alpha, shared);

    let mut header_stream = [0u8; EXTENDED_HEADER_LEN];
    let mut hdr_hasher = blake3::Hasher::new_keyed(shared);
    hdr_hasher.update(DOMAIN_SPHINX_HOP_KEY);
    hdr_hasher.update(alpha);
    hdr_hasher.finalize_xof().fill(&mut header_stream);

    let mut exit_nonce = [0u8; XCHACHA_NONCE_LEN];
    let mut nonce_hasher = blake3::Hasher::new_keyed(&exit_aead_key);
    nonce_hasher.update(alpha);
    nonce_hasher.finalize_xof().fill(&mut exit_nonce);

    HopDerivedKeys {
        alpha: *alpha,
        mac_key,
        header_stream,
        payload_stream_key,
        exit_aead_key,
        exit_nonce,
    }
}

fn derive_blinding_scalar(alpha: &[u8; KEY_LEN], shared: &[u8; KEY_LEN]) -> Scalar {
    let mut wide = [0u8; 64];
    let mut hasher = blake3::Hasher::new_keyed(shared);
    hasher.update(DOMAIN_SPHINX_BLIND);
    hasher.update(alpha);
    hasher.finalize_xof().fill(&mut wide);
    let scalar = Scalar::from_bytes_mod_order_wide(&wide);
    wide.zeroize();
    scalar
}

fn blake3_domain_key(
    domain: &[u8],
    alpha: &[u8; KEY_LEN],
    shared: &[u8; KEY_LEN],
) -> [u8; KEY_LEN] {
    let mut hasher = blake3::Hasher::new_keyed(shared);
    hasher.update(domain);
    hasher.update(alpha);
    *hasher.finalize().as_bytes()
}

fn compute_header_mac(
    mac_key: &[u8; KEY_LEN],
    header_tail: &[u8],
    payload: &[u8; SPHINX_PAYLOAD_LEN],
    auth_tag: &[u8; SPHINX_AUTH_TAG_LEN],
) -> [u8; MAC_LEN] {
    let mut hasher = blake3::Hasher::new_keyed(mac_key);
    hasher.update(header_tail);
    hasher.update(payload);
    hasher.update(auth_tag);
    let digest = hasher.finalize();
    let mut mac = [0u8; MAC_LEN];
    mac.copy_from_slice(&digest.as_bytes()[..MAC_LEN]);
    mac
}

fn apply_payload_stream(stream_key: &[u8; KEY_LEN], payload: &mut [u8; SPHINX_PAYLOAD_LEN]) {
    let mut mask = [0u8; SPHINX_PAYLOAD_LEN];
    let mut hasher = blake3::Hasher::new_keyed(stream_key);
    hasher.update(DOMAIN_SPHINX_STREAM);
    hasher.finalize_xof().fill(&mut mask);
    xor_in_place(payload, &mask);
    mask.zeroize();
}

fn xor_in_place(dst: &mut [u8], mask: &[u8]) {
    for (byte, &m) in dst.iter_mut().zip(mask.iter()) {
        *byte ^= m;
    }
}
