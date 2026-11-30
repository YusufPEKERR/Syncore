pub mod constants;
pub mod error;
pub mod pqxdh;
pub mod ratchet;
pub mod seed;
pub mod shamir;
pub mod signing;
pub mod sphinx;

pub use constants::{KEY_LEN, MAX_SKIP_KEYS, PQ_RATCHET_INTERVAL, XCHACHA_NONCE_LEN};
pub use error::CryptoError;
pub use pqxdh::{
    IdentityKeypair, PreKeyBundle, PreKeySecrets, compute_deniable_auth_tag, pqxdh_initiate,
    pqxdh_respond,
};
pub use ratchet::{RatchetSession, generate_x25519_secret};
pub use seed::{DeviceSeed, MasterSeed, SecretKey32};
pub use shamir::{SecretShare, recover_secret, split_secret};
pub use signing::{
    HybridSignature, HybridSigner, HybridSigningKeypair, HybridVerifyingKey,
    generate_ml_dsa_65_keypair,
};
pub use sphinx::{
    HopRoutingInfo, SphinxHopSpec, SphinxNodeKeypair, SphinxPeelResult, pack_sphinx,
    peel_sphinx_layer,
};

#[cfg(test)]
mod tests {
    use super::*;
    use wire_rkyv::{SPHINX_PACKET_SIZE, WireMessage, decode_wire_message, encode_wire_message};

    #[test]
    fn master_seed_derives_distinct_device_seeds() {
        let master = MasterSeed::generate().unwrap();
        let dev0 = master.derive_device_seed(0).unwrap();
        let dev1 = master.derive_device_seed(1).unwrap();
        assert_ne!(dev0.as_bytes(), dev1.as_bytes());
        assert_eq!(
            dev0.as_bytes(),
            master.derive_device_seed(0).unwrap().as_bytes()
        );
    }

    #[test]
    fn hybrid_ed25519_ml_dsa_65_sign_verify_and_tamper_reject() {
        let kp = HybridSigningKeypair::generate().unwrap();
        let vk = kp.verifying_key();
        let msg = b"syncore-fips-204-ml-dsa-65-verification";
        let sig = kp.sign(msg);
        assert!(vk.verify(msg, &sig).is_ok());

        let mut tampered_ed = sig.clone();
        tampered_ed.ed25519_sig[0] ^= 0x01;
        assert!(matches!(
            vk.verify(msg, &tampered_ed),
            Err(CryptoError::SignatureInvalid)
        ));

        let mut tampered_pq = sig;
        tampered_pq.ml_dsa_65_sig[0] ^= 0x01;
        assert!(vk.verify(msg, &tampered_pq).is_err());
    }

    #[test]
    fn pqxdh_handshake_and_cryptographic_deniability() {
        let alice = IdentityKeypair::generate().unwrap();
        let bob = IdentityKeypair::generate().unwrap();
        let (bob_prekeys, bob_bundle) = PreKeySecrets::generate(&bob).unwrap();

        let (alice_sk, init_wire) = pqxdh_initiate(&alice, &bob_bundle).unwrap();
        let bob_sk = pqxdh_respond(&bob, &bob_prekeys, &init_wire).unwrap();
        assert_eq!(alice_sk.as_bytes(), bob_sk.as_bytes());

        // Offline deniability proof: Bob can forge an identical transcript MAC using only bob_sk.
        let forged_tag = compute_deniable_auth_tag(
            &bob_sk,
            &alice.dh_public(),
            &bob.dh_public(),
            &init_wire.initiator_ephemeral_pk,
            &init_wire.ml_kem_ciphertext,
        );
        assert_eq!(forged_tag, init_wire.deniable_auth_tag);

        // Tampered prekey bundle signature must be rejected.
        let mut bad_bundle = bob_bundle;
        bad_bundle.signed_prekey_pk[0] ^= 0xFF;
        assert!(pqxdh_initiate(&alice, &bad_bundle).is_err());
    }

    #[test]
    fn double_and_triple_pq_ratchet_1000_messages_fs_pcs() {
        let alice_ik = IdentityKeypair::generate().unwrap();
        let bob_ik = IdentityKeypair::generate().unwrap();
        let (bob_prekeys, bob_bundle) = PreKeySecrets::generate(&bob_ik).unwrap();
        let (alice_sk, init_wire) = pqxdh_initiate(&alice_ik, &bob_bundle).unwrap();
        let bob_sk = pqxdh_respond(&bob_ik, &bob_prekeys, &init_wire).unwrap();

        // Bob establishes a fresh ratchet DH keypair for the session.
        let bob_ratchet_dh = generate_x25519_secret().unwrap();
        let bob_ratchet_pk = x25519_dalek::PublicKey::from(&bob_ratchet_dh).to_bytes();

        let mut alice = RatchetSession::init_initiator(alice_sk, bob_ratchet_pk).unwrap();
        let mut bob = RatchetSession::init_responder(bob_sk, bob_ratchet_dh);
        let aad = b"syncore-session-aad";

        // 1,000 bidirectional messages exercising DH ratchets, out-of-order delivery, and PQ ratchets.
        for i in 0..1_000u32 {
            let payload = format!("msg-{i:04}-quantum-safe").into_bytes();
            if i % 4 < 2 {
                let wire = alice.encrypt(&payload, aad).unwrap();
                let wire_bytes = encode_wire_message(&WireMessage::Ratchet(wire)).unwrap();
                let WireMessage::Ratchet(decoded_wire) = decode_wire_message(&wire_bytes).unwrap()
                else {
                    panic!("expected ratchet message");
                };
                let pt = bob.decrypt(&decoded_wire, aad).unwrap();
                assert_eq!(pt, payload);
            } else {
                let wire = bob.encrypt(&payload, aad).unwrap();
                let pt = alice.decrypt(&wire, aad).unwrap();
                assert_eq!(pt, payload);
            }
        }

        // Verify multiple ML-KEM-1024 PQ ratchets executed across the 1,000-message run.
        assert!(alice.pq_ratchet_count() >= 2);
        assert!(bob.pq_ratchet_count() >= 2);

        // Out-of-order delivery (message #2 arrives before message #1) and replay rejection.
        let m1 = alice.encrypt(b"first-in-flight", aad).unwrap();
        let m2 = alice.encrypt(b"second-arrives-early", aad).unwrap();
        assert_eq!(bob.decrypt(&m2, aad).unwrap(), b"second-arrives-early");
        assert_eq!(bob.decrypt(&m1, aad).unwrap(), b"first-in-flight");
        assert!(bob.decrypt(&m1, aad).is_err());
    }

    #[test]
    fn shamir_3_of_5_recovery_and_threshold_enforcement() {
        let master = MasterSeed::generate().unwrap();
        let shares = split_secret(master.as_bytes(), 3, 5).unwrap();
        assert_eq!(shares.len(), 5);

        // Any 3 shares reconstruct the exact MasterSeed.
        let subset_a = vec![shares[0].clone(), shares[2].clone(), shares[4].clone()];
        let subset_b = vec![shares[1].clone(), shares[3].clone(), shares[4].clone()];
        assert_eq!(recover_secret(&subset_a).unwrap(), master.as_bytes());
        assert_eq!(recover_secret(&subset_b).unwrap(), master.as_bytes());

        // Fewer than 3 shares must be rejected.
        assert!(recover_secret(&shares[..2]).is_err());
    }

    #[test]
    fn sphinx_3_hop_16kb_pack_peel_and_tamper_rejection() {
        let guard = SphinxNodeKeypair::generate().unwrap();
        let middle = SphinxNodeKeypair::generate().unwrap();
        let exit = SphinxNodeKeypair::generate().unwrap();

        let queue_id = [0xAB; KEY_LEN];
        let route = [
            SphinxHopSpec {
                node_pubkey: guard.public_bytes(),
                routing: HopRoutingInfo {
                    next_hop_id: [0x01; KEY_LEN],
                    delay_ms: 15,
                    is_exit: false,
                },
            },
            SphinxHopSpec {
                node_pubkey: middle.public_bytes(),
                routing: HopRoutingInfo {
                    next_hop_id: [0x02; KEY_LEN],
                    delay_ms: 25,
                    is_exit: false,
                },
            },
            SphinxHopSpec {
                node_pubkey: exit.public_bytes(),
                routing: HopRoutingInfo {
                    next_hop_id: queue_id,
                    delay_ms: 0,
                    is_exit: true,
                },
            },
        ];

        let secret_payload = b"top-secret-syncore-pq-payload";
        let env0 = pack_sphinx(&route, secret_payload).unwrap();
        assert_eq!(env0.to_bytes().len(), SPHINX_PACKET_SIZE);

        // Tampering any byte at hop 0 must fail MAC verification immediately.
        let mut tampered = env0.clone();
        tampered.encrypted_payload[100] ^= 0x80;
        assert!(peel_sphinx_layer(&guard, &tampered).is_err());

        // Hop 0 (Guard) -> Hop 1 (Middle)
        let SphinxPeelResult::Forward {
            routing: r0,
            next_envelope: env1,
        } = peel_sphinx_layer(&guard, &env0).unwrap()
        else {
            panic!("expected forward at guard");
        };
        assert_eq!(r0.next_hop_id, [0x01; KEY_LEN]);
        assert_eq!(r0.delay_ms, 15);
        assert_eq!(env1.to_bytes().len(), SPHINX_PACKET_SIZE);

        // Hop 1 (Middle) -> Hop 2 (Exit)
        let SphinxPeelResult::Forward {
            routing: r1,
            next_envelope: env2,
        } = peel_sphinx_layer(&middle, &env1).unwrap()
        else {
            panic!("expected forward at middle");
        };
        assert_eq!(r1.next_hop_id, [0x02; KEY_LEN]);
        assert_eq!(r1.delay_ms, 25);
        assert_eq!(env2.to_bytes().len(), SPHINX_PACKET_SIZE);

        // Hop 2 (Exit) -> Deliver plaintext
        let SphinxPeelResult::Deliver {
            routing: r2,
            plaintext,
        } = peel_sphinx_layer(&exit, &env2).unwrap()
        else {
            panic!("expected deliver at exit");
        };
        assert!(r2.is_exit);
        assert_eq!(r2.next_hop_id, queue_id);
        assert_eq!(plaintext, secret_payload);
    }
}
