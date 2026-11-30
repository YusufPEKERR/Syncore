use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{Aead, KeyInit},
};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::constants::MAX_PLAINTEXT_CHUNK_LEN;
use crate::error::MediaError;

/// Per-chunk decryption metadata carried strictly inside an E2EE Sphinx/MLS message.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct EncryptedChunkKey {
    #[zeroize(skip)]
    pub chunk_id: [u8; 32],
    pub key: [u8; 32],
    #[zeroize(skip)]
    pub nonce: [u8; 24],
    #[zeroize(skip)]
    pub ciphertext_len: u32,
}

/// Complete manifest for a 4 MiB chunked E2EE file transfer.
#[derive(Clone)]
pub struct ChunkedFileManifest {
    pub total_plaintext_len: u64,
    pub file_blake3: [u8; 32],
    pub chunks: Vec<EncryptedChunkKey>,
}

/// Encrypted chunk blob ready to upload to `blob-edge`.
#[derive(Clone)]
pub struct EncryptedChunkBlob {
    pub chunk_id: [u8; 32],
    pub ciphertext: Vec<u8>,
}

/// Splits `plaintext` into <= 4 MiB encrypted chunks, each with an independent XChaCha20-Poly1305 key.
pub fn encrypt_into_4mb_chunks(
    plaintext: &[u8],
) -> Result<(ChunkedFileManifest, Vec<EncryptedChunkBlob>), MediaError> {
    let file_blake3 = *blake3::hash(plaintext).as_bytes();
    let total_plaintext_len =
        u64::try_from(plaintext.len()).map_err(|_| MediaError::CryptoFailed)?;

    let slices: Vec<&[u8]> = if plaintext.is_empty() {
        vec![&[]]
    } else {
        plaintext.chunks(MAX_PLAINTEXT_CHUNK_LEN).collect()
    };

    let mut chunk_keys = Vec::with_capacity(slices.len());
    let mut chunk_blobs = Vec::with_capacity(slices.len());

    for slice in slices {
        let mut key = [0u8; 32];
        let mut nonce = [0u8; 24];
        getrandom::fill(&mut key).map_err(|_| MediaError::RngFailed)?;
        getrandom::fill(&mut nonce).map_err(|_| MediaError::RngFailed)?;

        let cipher = XChaCha20Poly1305::new((&key).into());
        let ciphertext = cipher
            .encrypt(&XNonce::from(nonce), slice)
            .map_err(|_| MediaError::CryptoFailed)?;
        let chunk_id = *blake3::hash(&ciphertext).as_bytes();
        let ciphertext_len =
            u32::try_from(ciphertext.len()).map_err(|_| MediaError::CryptoFailed)?;

        chunk_keys.push(EncryptedChunkKey {
            chunk_id,
            key,
            nonce,
            ciphertext_len,
        });
        chunk_blobs.push(EncryptedChunkBlob {
            chunk_id,
            ciphertext,
        });
    }

    Ok((
        ChunkedFileManifest {
            total_plaintext_len,
            file_blake3,
            chunks: chunk_keys,
        },
        chunk_blobs,
    ))
}

/// Verifies every chunk's BLAKE3 digest, decrypts with its per-chunk key, and validates whole-file BLAKE3.
pub fn decrypt_from_4mb_chunks(
    manifest: &ChunkedFileManifest,
    blobs: &[EncryptedChunkBlob],
) -> Result<Vec<u8>, MediaError> {
    if blobs.len() != manifest.chunks.len() {
        return Err(MediaError::MissingChunk {
            index: blobs.len().min(manifest.chunks.len()),
        });
    }

    let capacity = usize::try_from(manifest.total_plaintext_len).unwrap_or(0);
    let mut output = Vec::with_capacity(capacity);

    for (index, (entry, blob)) in manifest.chunks.iter().zip(blobs.iter()).enumerate() {
        let actual_digest = *blake3::hash(&blob.ciphertext).as_bytes();
        if !bool::from(actual_digest.ct_eq(&entry.chunk_id))
            || !bool::from(blob.chunk_id.ct_eq(&entry.chunk_id))
        {
            output.zeroize();
            return Err(MediaError::ChunkDigestMismatch { index });
        }

        let cipher = XChaCha20Poly1305::new((&entry.key).into());
        let mut plain_chunk = cipher
            .decrypt(&XNonce::from(entry.nonce), blob.ciphertext.as_slice())
            .map_err(|_| MediaError::CryptoFailed)?;
        output.extend_from_slice(&plain_chunk);
        plain_chunk.zeroize();
    }

    let final_digest = *blake3::hash(&output).as_bytes();
    if !bool::from(final_digest.ct_eq(&manifest.file_blake3)) {
        output.zeroize();
        return Err(MediaError::FileDigestMismatch);
    }

    Ok(output)
}
