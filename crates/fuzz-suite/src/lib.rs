use arbitrary::{Arbitrary, Unstructured};
use common_win::blind_auth::{BlindAuthAuthority, BlindToken};
use crypto_pq::{SecretShare, SphinxNodeKeypair, peel_sphinx_layer, recover_secret};
use lora_bridge::{LoraChannelKey, LoraFrameAssembler};
use media_sanitizer::{
    CleanImageFormat, MediaSanitizer, ZeroExifSanitizer, contains_metadata_markers,
};
use rtc_media::{MlsSFrameContext, RtcCallSession, SFrameCipher};
use wire_rkyv::{SphinxEnvelope, decode_wire_message};

/// Structured fuzz input exercising Shamir SSS recovery without panicking.
#[derive(Debug, Arbitrary)]
pub struct FuzzShamirInput {
    pub shares: Vec<(u8, u8, Vec<u8>)>,
}

/// Runs every untrusted wire parser against `raw` asserting zero `panic!`.
pub fn fuzz_all_protocol_parsers(raw: &[u8]) {
    // 1. rkyv bytecheck wire decoder
    let _ = decode_wire_message(raw);

    // 2. Fixed 16 KiB Sphinx envelope parser & layer peeler
    if let Ok(env) = SphinxEnvelope::from_bytes(raw)
        && let Ok(node) = SphinxNodeKeypair::generate()
    {
        let _ = peel_sphinx_layer(&node, &env);
    }

    // 3. BlindToken parser & verifier
    if let Ok(token) = BlindToken::from_bytes(raw)
        && let Ok(auth) = BlindAuthAuthority::generate(4)
    {
        let _ = auth.verify_and_spend(&token);
    }

    // 4. Zero-EXIF image metadata detector & sanitizer
    let _ = contains_metadata_markers(raw);
    let _ = ZeroExifSanitizer.sanitize_image(raw, CleanImageFormat::Png);

    // 5. SFrame E2EE media decryptor & RTP packet unmarshaler
    let mut sframe = MlsSFrameContext::new(1, &[0x33; 32]);
    let _ = sframe.decrypt_frame(raw);
    let mut rtc = RtcCallSession::new(1, 1, &[0x33; 32]);
    let _ = rtc.open_rtp_frame(raw);

    // 6. LoRa 200B micro-frame RaptorQ assembler
    let mut lora_asm = LoraFrameAssembler::new();
    let lora_key = LoraChannelKey::from_bytes([0x44; 32]);
    let _ = lora_asm.push_frame(&lora_key, raw);

    // 7. Shamir SSS structured Arbitrary fuzzer
    let mut unstructured = Unstructured::new(raw);
    if let Ok(input) = FuzzShamirInput::arbitrary(&mut unstructured) {
        let shares: Vec<SecretShare> = input
            .shares
            .into_iter()
            .take(8)
            .map(|(index, threshold, data)| SecretShare {
                index,
                threshold,
                data,
            })
            .collect();
        let _ = recover_secret(&shares);
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;
    use wire_rkyv::SPHINX_PACKET_SIZE;

    use super::*;

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(128))]

        #[test]
        fn zero_panic_on_arbitrary_untrusted_bytes(bytes in prop::collection::vec(any::<u8>(), 0..1024)) {
            fuzz_all_protocol_parsers(&bytes);
        }

        #[test]
        fn zero_panic_on_malicious_16kb_sphinx_packets(
            version in any::<u8>(),
            fill_byte in any::<u8>(),
            corrupt_idx in 0usize..SPHINX_PACKET_SIZE,
            corrupt_val in any::<u8>(),
        ) {
            let mut pkt = vec![fill_byte; SPHINX_PACKET_SIZE];
            pkt[0] = version;
            pkt[corrupt_idx] = corrupt_val;
            let _ = SphinxEnvelope::from_bytes(&pkt);
            if let Ok(env) = SphinxEnvelope::from_bytes(&pkt) {
                let node = SphinxNodeKeypair::generate().unwrap();
                let _ = peel_sphinx_layer(&node, &env);
            }
        }
    }
}
