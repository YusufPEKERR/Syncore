use std::time::Duration;

use crypto_pq::{CryptoError, SphinxHopSpec, pack_sphinx};
use rand::Rng;
use rand_distr::{Distribution, Exp};
use thiserror::Error;
use wire_rkyv::{SPHINX_HOP_COUNT, SphinxEnvelope, WireError, WireMessage, encode_wire_message};

/// Default mean Poisson cover traffic rate (packets per second) in Maximum Anonymity mode.
pub const DEFAULT_COVER_LAMBDA_PER_SEC: f64 = 2.0;

/// Minimum/maximum inter-arrival bounds preventing degenerate busy loops or stalls.
pub const MIN_COVER_DELAY_MS: u64 = 10;
pub const MAX_COVER_DELAY_MS: u64 = 10_000;

#[derive(Debug, Error)]
pub enum CoverTrafficError {
    #[error("invalid Poisson lambda rate (must be > 0 and finite)")]
    InvalidLambda,

    #[error("OS CSPRNG failure")]
    RngFailed,

    #[error("wire encoding failed: {0}")]
    Wire(#[from] WireError),

    #[error("Sphinx packing failed: {0}")]
    Crypto(#[from] CryptoError),
}

/// Poisson-process scheduler emitting exponentially distributed cover traffic delays.
pub struct PoissonCoverScheduler {
    exp: Exp<f64>,
}

impl PoissonCoverScheduler {
    pub fn new(lambda_per_sec: f64) -> Result<Self, CoverTrafficError> {
        if !lambda_per_sec.is_finite() || lambda_per_sec <= 0.0 {
            return Err(CoverTrafficError::InvalidLambda);
        }
        let exp = Exp::new(lambda_per_sec).map_err(|_| CoverTrafficError::InvalidLambda)?;
        Ok(Self { exp })
    }

    /// Samples the next Poisson inter-arrival delay clamped to safe operational bounds.
    pub fn next_delay<R: Rng + ?Sized>(&self, rng: &mut R) -> Duration {
        let secs = self.exp.sample(rng);
        let millis = (secs * 1_000.0).round() as u64;
        Duration::from_millis(millis.clamp(MIN_COVER_DELAY_MS, MAX_COVER_DELAY_MS))
    }
}

/// Generates an authentic 16,384-byte 3-hop Sphinx cover packet carrying `WireMessage::CoverDummy`,
/// wire-indistinguishable from real user messages to external observers and intermediate hops.
pub fn build_dummy_sphinx_packet(
    route: &[SphinxHopSpec; SPHINX_HOP_COUNT],
) -> Result<SphinxEnvelope, CoverTrafficError> {
    let mut nonce = [0u8; 24];
    getrandom::fill(&mut nonce).map_err(|_| CoverTrafficError::RngFailed)?;
    let dummy = WireMessage::CoverDummy { nonce };
    let wire_bytes = encode_wire_message(&dummy)?;
    let envelope = pack_sphinx(route, &wire_bytes)?;
    Ok(envelope)
}

/// Computes Shannon entropy (bits/byte, max 8.0) of a 16 KiB packet for indistinguishability tests.
pub fn shannon_entropy_bits_per_byte(bytes: &[u8]) -> f64 {
    if bytes.is_empty() {
        return 0.0;
    }
    let mut counts = [0u32; 256];
    for &b in bytes {
        counts[usize::from(b)] += 1;
    }
    let total = bytes.len() as f64;
    let mut entropy = 0.0f64;
    for &count in &counts {
        if count > 0 {
            let p = f64::from(count) / total;
            entropy -= p * p.log2();
        }
    }
    entropy
}

#[cfg(test)]
mod tests {
    use crypto_pq::{HopRoutingInfo, SphinxNodeKeypair, SphinxPeelResult, peel_sphinx_layer};
    use wire_rkyv::{SPHINX_PACKET_SIZE, decode_wire_message};

    use super::*;

    #[test]
    fn dummy_sphinx_is_indistinguishable_16kb_high_entropy_and_poisson_scheduled() {
        let guard = SphinxNodeKeypair::generate().unwrap();
        let mid = SphinxNodeKeypair::generate().unwrap();
        let exit = SphinxNodeKeypair::generate().unwrap();
        let route = [
            SphinxHopSpec {
                node_pubkey: guard.public_bytes(),
                routing: HopRoutingInfo {
                    next_hop_id: [1u8; 32],
                    delay_ms: 10,
                    is_exit: false,
                },
            },
            SphinxHopSpec {
                node_pubkey: mid.public_bytes(),
                routing: HopRoutingInfo {
                    next_hop_id: [2u8; 32],
                    delay_ms: 10,
                    is_exit: false,
                },
            },
            SphinxHopSpec {
                node_pubkey: exit.public_bytes(),
                routing: HopRoutingInfo {
                    next_hop_id: [3u8; 32],
                    delay_ms: 0,
                    is_exit: true,
                },
            },
        ];

        let dummy_env = build_dummy_sphinx_packet(&route).unwrap();
        let raw = dummy_env.to_bytes();
        assert_eq!(raw.len(), SPHINX_PACKET_SIZE);
        // Uniformly encrypted 16 KiB Sphinx envelope exhibits > 7.9 bits/byte Shannon entropy.
        assert!(shannon_entropy_bits_per_byte(&raw) > 7.9);

        // Peels identically to a real message across all 3 mix hops, ending as CoverDummy.
        let SphinxPeelResult::Forward {
            next_envelope: e1, ..
        } = peel_sphinx_layer(&guard, &dummy_env).unwrap()
        else {
            panic!("expected hop 0 forward");
        };
        let SphinxPeelResult::Forward {
            next_envelope: e2, ..
        } = peel_sphinx_layer(&mid, &e1).unwrap()
        else {
            panic!("expected hop 1 forward");
        };
        let SphinxPeelResult::Deliver { plaintext, .. } = peel_sphinx_layer(&exit, &e2).unwrap()
        else {
            panic!("expected hop 2 deliver");
        };
        assert!(matches!(
            decode_wire_message(&plaintext).unwrap(),
            WireMessage::CoverDummy { .. }
        ));

        // Poisson scheduler emits bounded positive delays.
        let sched = PoissonCoverScheduler::new(DEFAULT_COVER_LAMBDA_PER_SEC).unwrap();
        let mut rng = rand::rng();
        for _ in 0..50 {
            let d = sched.next_delay(&mut rng);
            assert!(d >= Duration::from_millis(MIN_COVER_DELAY_MS));
            assert!(d <= Duration::from_millis(MAX_COVER_DELAY_MS));
        }
    }
}
