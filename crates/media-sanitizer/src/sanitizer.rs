use std::io::Cursor;

use image::codecs::jpeg::JpegEncoder;
use image::{GenericImageView, ImageFormat};

use crate::constants::{DEFAULT_JPEG_QUALITY, MAX_IMAGE_DIMENSION};
use crate::error::MediaError;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CleanImageFormat {
    Png,
    Jpeg,
}

/// Boundary trait for stripping EXIF, GPS, XMP, ICC, and parser exploits from media.
pub trait MediaSanitizer {
    fn sanitize_image(
        &self,
        raw_input: &[u8],
        output_format: CleanImageFormat,
    ) -> Result<Vec<u8>, MediaError>;
}

/// Pure-Rust Zero-EXIF sanitizer that decodes media to raw pixel buffers and re-encodes fresh.
#[derive(Debug, Default, Clone, Copy)]
pub struct ZeroExifSanitizer;

impl MediaSanitizer for ZeroExifSanitizer {
    fn sanitize_image(
        &self,
        raw_input: &[u8],
        output_format: CleanImageFormat,
    ) -> Result<Vec<u8>, MediaError> {
        let decoded = image::load_from_memory(raw_input)?;
        let (width, height) = decoded.dimensions();
        if width > MAX_IMAGE_DIMENSION || height > MAX_IMAGE_DIMENSION {
            return Err(MediaError::DimensionsExceeded {
                width,
                height,
                max: MAX_IMAGE_DIMENSION,
            });
        }

        let mut output = Vec::new();
        match output_format {
            CleanImageFormat::Png => {
                // Re-encoding strictly from raw RGBA8 pixels drops every ancillary/EXIF/tEXt chunk.
                let rgba = decoded.to_rgba8();
                let mut cursor = Cursor::new(&mut output);
                rgba.write_to(&mut cursor, ImageFormat::Png)?;
            }
            CleanImageFormat::Jpeg => {
                // Re-encoding from raw RGB8 pixels strips APP1 (EXIF/XMP), APP13 (IPTC), and COM.
                let rgb = decoded.to_rgb8();
                let mut encoder = JpegEncoder::new_with_quality(&mut output, DEFAULT_JPEG_QUALITY);
                encoder.encode_image(&rgb)?;
            }
        }
        Ok(output)
    }
}

/// Scans JPEG/PNG byte streams for EXIF, XMP, IPTC, comment, or PNG text metadata markers.
pub fn contains_metadata_markers(bytes: &[u8]) -> bool {
    if bytes.starts_with(&[0xFF, 0xD8]) {
        return jpeg_has_metadata_segments(bytes);
    }
    if bytes.starts_with(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]) {
        return png_has_metadata_chunks(bytes);
    }
    false
}

fn jpeg_has_metadata_segments(bytes: &[u8]) -> bool {
    let mut i = 2;
    while i + 3 < bytes.len() {
        if bytes[i] != 0xFF {
            i += 1;
            continue;
        }
        let marker = bytes[i + 1];
        // Start of Scan (0xDA) or End of Image (0xD9) ends header segments.
        if marker == 0xDA || marker == 0xD9 {
            break;
        }
        // APP1 (EXIF/XMP), APP2 (ICC), APP13 (IPTC), COM (comment)
        if matches!(marker, 0xE1 | 0xE2 | 0xED | 0xFE) {
            return true;
        }
        if (0xD0..=0xD8).contains(&marker) || marker == 0x01 {
            i += 2;
            continue;
        }
        let seg_len = usize::from(u16::from_be_bytes([bytes[i + 2], bytes[i + 3]]));
        if seg_len < 2 {
            break;
        }
        i = i.saturating_add(2 + seg_len);
    }
    false
}

fn png_has_metadata_chunks(bytes: &[u8]) -> bool {
    let mut i = 8;
    while i + 12 <= bytes.len() {
        let len = usize::try_from(u32::from_be_bytes([
            bytes[i],
            bytes[i + 1],
            bytes[i + 2],
            bytes[i + 3],
        ]))
        .unwrap_or(0);
        let chunk_type = &bytes[i + 4..i + 8];
        if matches!(chunk_type, b"eXIf" | b"tEXt" | b"iTXt" | b"zTXt" | b"iCCP") {
            return true;
        }
        i = i.saturating_add(12).saturating_add(len);
    }
    false
}
