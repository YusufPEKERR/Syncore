pub mod chunker;
pub mod constants;
pub mod error;
pub mod sanitizer;

pub use chunker::{
    ChunkedFileManifest, EncryptedChunkBlob, EncryptedChunkKey, decrypt_from_4mb_chunks,
    encrypt_into_4mb_chunks,
};
pub use constants::{
    BLOB_CHUNK_SIZE, CHUNK_AEAD_TAG_LEN, MAX_IMAGE_DIMENSION, MAX_PLAINTEXT_CHUNK_LEN,
};
pub use error::MediaError;
pub use sanitizer::{
    CleanImageFormat, MediaSanitizer, ZeroExifSanitizer, contains_metadata_markers,
};

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use image::{ImageFormat, Rgb, RgbImage};

    use super::*;

    fn make_jpeg_with_fake_exif() -> Vec<u8> {
        let img = RgbImage::from_pixel(16, 16, Rgb([16, 185, 129]));
        let mut clean_jpg = Vec::new();
        img.write_to(&mut Cursor::new(&mut clean_jpg), ImageFormat::Jpeg)
            .unwrap();

        // Inject a JPEG APP1 EXIF segment containing fake GPS + camera model right after SOI (FF D8).
        let payload = b"Exif\0\0GPS-LAT-41.0082-LON-28.9784-CAMERA-SERIAL-9999";
        let seg_len = u16::try_from(payload.len() + 2).unwrap();
        let mut dirty = Vec::with_capacity(clean_jpg.len() + payload.len() + 4);
        dirty.extend_from_slice(&clean_jpg[..2]);
        dirty.extend_from_slice(&[0xFF, 0xE1]);
        dirty.extend_from_slice(&seg_len.to_be_bytes());
        dirty.extend_from_slice(payload);
        dirty.extend_from_slice(&clean_jpg[2..]);
        dirty
    }

    #[test]
    fn zero_exif_sanitizer_strips_jpeg_exif_and_gps_metadata() {
        let dirty_jpeg = make_jpeg_with_fake_exif();
        assert!(contains_metadata_markers(&dirty_jpeg));
        assert!(
            dirty_jpeg
                .windows(b"GPS-LAT".len())
                .any(|w| w == b"GPS-LAT")
        );

        let sanitizer = ZeroExifSanitizer;
        let clean_jpeg = sanitizer
            .sanitize_image(&dirty_jpeg, CleanImageFormat::Jpeg)
            .unwrap();
        assert!(!contains_metadata_markers(&clean_jpeg));
        assert!(
            !clean_jpeg
                .windows(b"GPS-LAT".len())
                .any(|w| w == b"GPS-LAT")
        );

        let clean_png = sanitizer
            .sanitize_image(&dirty_jpeg, CleanImageFormat::Png)
            .unwrap();
        assert!(!contains_metadata_markers(&clean_png));
        assert!(!clean_png.windows(b"GPS-LAT".len()).any(|w| w == b"GPS-LAT"));

        // Decoded pixel dimensions remain intact.
        let reloaded = image::load_from_memory(&clean_png).unwrap();
        assert_eq!(reloaded.width(), 16);
        assert_eq!(reloaded.height(), 16);
    }

    #[test]
    fn four_mb_chunked_file_encrypt_decrypt_and_tamper_rejection() {
        // 5 MiB payload spans 2 encrypted chunks (4 MiB + 1 MiB).
        let mut original = vec![0u8; 5 * 1024 * 1024 + 123];
        for (i, byte) in original.iter_mut().enumerate() {
            *byte = u8::try_from(i % 251).unwrap();
        }

        let (manifest, mut blobs) = encrypt_into_4mb_chunks(&original).unwrap();
        assert_eq!(manifest.chunks.len(), 2);
        assert!(blobs[0].ciphertext.len() <= BLOB_CHUNK_SIZE);
        assert!(blobs[1].ciphertext.len() <= BLOB_CHUNK_SIZE);

        let recovered = decrypt_from_4mb_chunks(&manifest, &blobs).unwrap();
        assert_eq!(recovered, original);

        // Tampering any ciphertext byte must fail BLAKE3 verification immediately.
        blobs[1].ciphertext[0] ^= 0xFF;
        assert!(matches!(
            decrypt_from_4mb_chunks(&manifest, &blobs),
            Err(MediaError::ChunkDigestMismatch { index: 1 })
        ));
    }
}
