use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};

use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{Aead, KeyInit, Payload},
};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::constants::{
    DATA_REGION_OFFSET, DESCRIPTOR_LEN, KEY_LEN, NOISE_CHUNK_LEN, NONCE_LEN, SALT_LEN,
    SLOT_HEADER_LEN, TAG_LEN,
};
use crate::error::VaultError;
use crate::secret::VaultKey;

/// Decrypted slot header metadata; `db_key` is zeroized automatically on drop.
#[derive(ZeroizeOnDrop)]
pub(crate) struct SlotDescriptor {
    #[zeroize(skip)]
    pub magic: [u8; 8],
    #[zeroize(skip)]
    pub payload_offset: u64,
    #[zeroize(skip)]
    pub payload_len: u64,
    pub db_key: VaultKey,
}

/// Fills a new container file with uniform OS CSPRNG bytes for plausible deniability.
pub(crate) fn initialize_noise_container(
    file: &mut File,
    container_size: usize,
) -> Result<(), VaultError> {
    file.set_len(u64::try_from(container_size).unwrap_or(u64::MAX))?;
    wipe_range_with_noise(file, 0, container_size)
}

/// Overwrites `[offset .. offset + len]` with fresh OS CSPRNG noise and flushes to disk.
pub(crate) fn wipe_range_with_noise(
    file: &mut File,
    offset: u64,
    len: usize,
) -> Result<(), VaultError> {
    file.seek(SeekFrom::Start(offset))?;
    let mut remaining = len;
    let mut buf = vec![0u8; NOISE_CHUNK_LEN.min(len.max(1))];
    while remaining > 0 {
        let chunk = remaining.min(buf.len());
        getrandom::fill(&mut buf[..chunk]).map_err(|_| VaultError::RngFailed)?;
        file.write_all(&buf[..chunk])?;
        remaining -= chunk;
    }
    buf.zeroize();
    file.sync_all()?;
    Ok(())
}

/// Returns `(slot_0_offset, slot_1_offset, slot_capacity)` for the two disjoint vault halves.
pub(crate) fn compute_slot_regions(container_size: usize) -> Result<(u64, u64, usize), VaultError> {
    if container_size <= DATA_REGION_OFFSET {
        return Err(VaultError::InvalidConfig("container too small"));
    }
    let half = (container_size - DATA_REGION_OFFSET) / 2;
    let real_offset = u64::try_from(DATA_REGION_OFFSET).unwrap_or(0);
    let decoy_offset = u64::try_from(DATA_REGION_OFFSET + half).unwrap_or(0);
    Ok((real_offset, decoy_offset, half))
}

pub(crate) fn read_header_bytes(
    file: &mut File,
    header_offset: usize,
) -> Result<[u8; SLOT_HEADER_LEN], VaultError> {
    file.seek(SeekFrom::Start(u64::try_from(header_offset).unwrap_or(0)))?;
    let mut raw = [0u8; SLOT_HEADER_LEN];
    file.read_exact(&mut raw)?;
    Ok(raw)
}

pub(crate) fn write_header_bytes(
    file: &mut File,
    header_offset: usize,
    raw: &[u8; SLOT_HEADER_LEN],
) -> Result<(), VaultError> {
    file.seek(SeekFrom::Start(u64::try_from(header_offset).unwrap_or(0)))?;
    file.write_all(raw)?;
    file.sync_all()?;
    Ok(())
}

pub(crate) fn extract_header_salt(raw: &[u8; SLOT_HEADER_LEN]) -> [u8; SALT_LEN] {
    let mut salt = [0u8; SALT_LEN];
    salt.copy_from_slice(&raw[..SALT_LEN]);
    salt
}

/// Encrypts a 56-byte `SlotDescriptor` into an indistinguishable 128-byte header block.
pub(crate) fn encode_slot_header(
    salt: &[u8; SALT_LEN],
    slot_key: &VaultKey,
    descriptor: &SlotDescriptor,
) -> Result<[u8; SLOT_HEADER_LEN], VaultError> {
    let mut nonce = [0u8; NONCE_LEN];
    getrandom::fill(&mut nonce).map_err(|_| VaultError::RngFailed)?;

    let mut plain = [0u8; DESCRIPTOR_LEN];
    plain[..8].copy_from_slice(&descriptor.magic);
    plain[8..16].copy_from_slice(&descriptor.payload_offset.to_be_bytes());
    plain[16..24].copy_from_slice(&descriptor.payload_len.to_be_bytes());
    plain[24..DESCRIPTOR_LEN].copy_from_slice(descriptor.db_key.as_bytes());

    let cipher = XChaCha20Poly1305::new(slot_key.as_bytes().into());
    let ct = cipher
        .encrypt(
            &XNonce::from(nonce),
            Payload {
                msg: &plain,
                aad: salt,
            },
        )
        .map_err(|_| VaultError::CryptoFailed)?;
    plain.zeroize();

    if ct.len() != DESCRIPTOR_LEN + TAG_LEN {
        return Err(VaultError::CryptoFailed);
    }

    let mut raw = [0u8; SLOT_HEADER_LEN];
    raw[..SALT_LEN].copy_from_slice(salt);
    raw[SALT_LEN..SALT_LEN + NONCE_LEN].copy_from_slice(&nonce);
    raw[SALT_LEN + NONCE_LEN..].copy_from_slice(&ct);
    Ok(raw)
}

/// Attempts to authenticate and decrypt a 128-byte slot header against `expected_magic`.
pub(crate) fn try_decode_slot_header(
    raw: &[u8; SLOT_HEADER_LEN],
    slot_key: &VaultKey,
    expected_magic: &[u8; 8],
) -> Option<SlotDescriptor> {
    let salt = &raw[..SALT_LEN];
    let mut nonce = [0u8; NONCE_LEN];
    nonce.copy_from_slice(&raw[SALT_LEN..SALT_LEN + NONCE_LEN]);
    let ct = &raw[SALT_LEN + NONCE_LEN..];

    let cipher = XChaCha20Poly1305::new(slot_key.as_bytes().into());
    let mut plain = cipher
        .decrypt(&XNonce::from(nonce), Payload { msg: ct, aad: salt })
        .ok()?;
    if plain.len() != DESCRIPTOR_LEN {
        plain.zeroize();
        return None;
    }

    let mut magic = [0u8; 8];
    magic.copy_from_slice(&plain[..8]);
    if !bool::from(magic.ct_eq(expected_magic)) {
        plain.zeroize();
        return None;
    }

    let mut off_bytes = [0u8; 8];
    off_bytes.copy_from_slice(&plain[8..16]);
    let mut len_bytes = [0u8; 8];
    len_bytes.copy_from_slice(&plain[16..24]);
    let mut key_bytes = [0u8; KEY_LEN];
    key_bytes.copy_from_slice(&plain[24..DESCRIPTOR_LEN]);
    plain.zeroize();

    Some(SlotDescriptor {
        magic,
        payload_offset: u64::from_be_bytes(off_bytes),
        payload_len: u64::from_be_bytes(len_bytes),
        db_key: VaultKey::from_bytes(key_bytes),
    })
}

/// Encrypts serialized SQLite bytes with a fresh nonce and writes into the slot region.
pub(crate) fn write_encrypted_payload(
    file: &mut File,
    slot_offset: u64,
    slot_capacity: usize,
    magic: &[u8; 8],
    db_key: &VaultKey,
    plaintext_db: &[u8],
) -> Result<u64, VaultError> {
    let total_encoded = NONCE_LEN + plaintext_db.len() + TAG_LEN;
    if total_encoded > slot_capacity {
        return Err(VaultError::SlotOverflow {
            actual: total_encoded,
            capacity: slot_capacity,
        });
    }

    let mut nonce = [0u8; NONCE_LEN];
    getrandom::fill(&mut nonce).map_err(|_| VaultError::RngFailed)?;
    let aad = payload_aad(magic, slot_offset);

    let cipher = XChaCha20Poly1305::new(db_key.as_bytes().into());
    let ct = cipher
        .encrypt(
            &XNonce::from(nonce),
            Payload {
                msg: plaintext_db,
                aad: &aad,
            },
        )
        .map_err(|_| VaultError::CryptoFailed)?;

    file.seek(SeekFrom::Start(slot_offset))?;
    file.write_all(&nonce)?;
    file.write_all(&ct)?;
    file.sync_all()?;

    u64::try_from(total_encoded).map_err(|_| VaultError::CorruptedContainer("payload too large"))
}

/// Reads and decrypts a slot's encrypted SQLite bytes from the container.
pub(crate) fn read_encrypted_payload(
    file: &mut File,
    descriptor: &SlotDescriptor,
    slot_capacity: usize,
) -> Result<Vec<u8>, VaultError> {
    let encoded_len = usize::try_from(descriptor.payload_len)
        .map_err(|_| VaultError::CorruptedContainer("invalid payload length"))?;
    if encoded_len < NONCE_LEN + TAG_LEN || encoded_len > slot_capacity {
        return Err(VaultError::CorruptedContainer("payload out of slot bounds"));
    }

    file.seek(SeekFrom::Start(descriptor.payload_offset))?;
    let mut nonce = [0u8; NONCE_LEN];
    file.read_exact(&mut nonce)?;
    let mut ct = vec![0u8; encoded_len - NONCE_LEN];
    file.read_exact(&mut ct)?;

    let aad = payload_aad(&descriptor.magic, descriptor.payload_offset);
    let cipher = XChaCha20Poly1305::new(descriptor.db_key.as_bytes().into());
    cipher
        .decrypt(
            &XNonce::from(nonce),
            Payload {
                msg: &ct,
                aad: &aad,
            },
        )
        .map_err(|_| VaultError::CryptoFailed)
}

fn payload_aad(magic: &[u8; 8], slot_offset: u64) -> [u8; 16] {
    let mut aad = [0u8; 16];
    aad[..8].copy_from_slice(magic);
    aad[8..16].copy_from_slice(&slot_offset.to_be_bytes());
    aad
}
