pub mod constants;
pub mod error;
pub mod relay;
pub mod session;
pub mod sframe;

pub use constants::{
    MAX_MEDIA_FRAME_BYTES, MLS_SFRAME_EXPORT_LABEL, SFRAME_HEADER_LEN, SFRAME_KEY_LEN,
};
pub use error::RtcError;
pub use relay::{MediaRelayHandle, RelayMediaClient, spawn_media_relay};
#[cfg(not(target_os = "ios"))]
pub use session::create_relay_only_peer_connection;
pub use session::{RtcCallSession, TurnRelayCredentials};
pub use sframe::{MediaKind, MlsSFrameContext, SFrameCipher};

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;
    use std::time::Duration;

    use mls_sync::{GroupCipherEngine, MlsClient};
    use webrtc::peer_connection::policy::ice_transport_policy::RTCIceTransportPolicy;

    use super::*;

    #[tokio::test]
    async fn sframe_encrypted_media_flows_through_relay_and_intermediary_cannot_decrypt() {
        // 1. Establish a 3-party OpenMLS group (Alice, Bob, Charlie) and export SFrame call key.
        let alice_mls = MlsClient::new(b"alice").unwrap();
        let bob_mls = MlsClient::new(b"bob").unwrap();
        let charlie_mls = MlsClient::new(b"charlie").unwrap();

        let mut alice_grp = alice_mls.create_group(b"call-room-01").unwrap();
        let add = alice_grp
            .add_members(
                &alice_mls,
                &[
                    bob_mls.generate_key_package().unwrap(),
                    charlie_mls.generate_key_package().unwrap(),
                ],
            )
            .unwrap();
        let bob_grp = bob_mls.join_from_welcome(&add.welcome_bytes).unwrap();
        let mut charlie_grp = charlie_mls.join_from_welcome(&add.welcome_bytes).unwrap();

        let epoch1 = alice_grp.epoch();
        let alice_secret = alice_grp
            .export_secret(&alice_mls, MLS_SFRAME_EXPORT_LABEL, b"call-1", 32)
            .unwrap();
        let bob_secret = bob_grp
            .export_secret(&bob_mls, MLS_SFRAME_EXPORT_LABEL, b"call-1", 32)
            .unwrap();
        let charlie_secret = charlie_grp
            .export_secret(&charlie_mls, MLS_SFRAME_EXPORT_LABEL, b"call-1", 32)
            .unwrap();

        // 2. Spawn keyless IP-hiding Relay server on loopback UDP.
        let relay = spawn_media_relay(SocketAddr::from(([127, 0, 0, 1], 0)))
            .await
            .unwrap();
        let room_id = [0x77; 32];

        let alice_net = RelayMediaClient::join(relay.addr, room_id, 1)
            .await
            .unwrap();
        let bob_net = RelayMediaClient::join(relay.addr, room_id, 2)
            .await
            .unwrap();
        let charlie_net = RelayMediaClient::join(relay.addr, room_id, 3)
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(30)).await;

        let mut alice_rtc = RtcCallSession::new(1001, epoch1, alice_secret.as_bytes());
        let mut bob_rtc = RtcCallSession::new(1002, epoch1, bob_secret.as_bytes());
        let mut charlie_rtc = RtcCallSession::new(1003, epoch1, charlie_secret.as_bytes());

        // 3. Alice sends Audio, Video, and ScreenShare frames through the Relay.
        let frames = [
            (
                MediaKind::Audio,
                b"OPUS-VOICE-PLAINTEXT-SAMPLE-001".as_slice(),
            ),
            (
                MediaKind::Video,
                b"VP8-VIDEO-KEYFRAME-PLAINTEXT-002".as_slice(),
            ),
            (
                MediaKind::ScreenShare,
                b"SCREEN-SHARE-FRAME-PLAINTEXT-003".as_slice(),
            ),
        ];

        for (kind, plaintext) in frames {
            let rtp_wire = alice_rtc.seal_rtp_frame(kind, plaintext).unwrap();
            alice_net.send_rtp_bytes(&rtp_wire).await.unwrap();

            let bob_rx = tokio::time::timeout(Duration::from_secs(2), bob_net.recv_rtp_bytes())
                .await
                .unwrap()
                .unwrap();
            let charlie_rx =
                tokio::time::timeout(Duration::from_secs(2), charlie_net.recv_rtp_bytes())
                    .await
                    .unwrap()
                    .unwrap();

            assert_eq!(
                bob_rtc.open_rtp_frame(&bob_rx).unwrap(),
                (kind, plaintext.to_vec())
            );
            assert_eq!(
                charlie_rtc.open_rtp_frame(&charlie_rx).unwrap(),
                (kind, plaintext.to_vec())
            );
        }

        // 4. Prove the keyless Relay intermediary NEVER saw plaintext and CANNOT decrypt any frame.
        let intercepted = relay.observed_forwarded_payloads();
        assert_eq!(intercepted.len(), 3);
        let mut keyless_attacker = RtcCallSession::new(9999, epoch1, &[0x00; 32]);
        for raw_rtp in &intercepted {
            assert!(
                !raw_rtp
                    .windows(b"PLAINTEXT".len())
                    .any(|w| w == b"PLAINTEXT")
            );
            assert!(matches!(
                keyless_attacker.open_rtp_frame(raw_rtp),
                Err(RtcError::SFrameAuthFailed)
            ));
        }

        // 5. Remove Bob from MLS group -> rotate SFrame to Epoch 2 -> Bob can no longer decrypt!
        let remove_commit = alice_grp
            .remove_member_by_identity(&alice_mls, b"bob")
            .unwrap();
        charlie_grp
            .process_incoming(&charlie_mls, &remove_commit)
            .unwrap();

        let epoch2 = alice_grp.epoch();
        let alice_s2 = alice_grp
            .export_secret(&alice_mls, MLS_SFRAME_EXPORT_LABEL, b"call-1", 32)
            .unwrap();
        let charlie_s2 = charlie_grp
            .export_secret(&charlie_mls, MLS_SFRAME_EXPORT_LABEL, b"call-1", 32)
            .unwrap();
        alice_rtc.rotate_epoch_key(epoch2, alice_s2.as_bytes(), true);
        charlie_rtc.rotate_epoch_key(epoch2, charlie_s2.as_bytes(), true);

        let post_remove_rtp = alice_rtc
            .seal_rtp_frame(MediaKind::Audio, b"post-kick-audio")
            .unwrap();
        alice_net.send_rtp_bytes(&post_remove_rtp).await.unwrap();

        let charlie_rx2 =
            tokio::time::timeout(Duration::from_secs(2), charlie_net.recv_rtp_bytes())
                .await
                .unwrap()
                .unwrap();
        assert_eq!(
            charlie_rtc.open_rtp_frame(&charlie_rx2).unwrap(),
            (MediaKind::Audio, b"post-kick-audio".to_vec())
        );

        let bob_rx2 = tokio::time::timeout(Duration::from_secs(2), bob_net.recv_rtp_bytes())
            .await
            .unwrap()
            .unwrap();
        assert!(bob_rtc.open_rtp_frame(&bob_rx2).is_err());

        relay.shutdown().await;
    }

    #[tokio::test]
    async fn webrtc_peer_connection_enforces_ip_hiding_relay_only_policy() {
        let pc = create_relay_only_peer_connection(TurnRelayCredentials {
            urls: vec!["turn:relay.syncore.local:3478".into()],
            username: "blind-turn-token".into(),
            credential: "ephemeral-secret".into(),
        })
        .await
        .unwrap();
        assert_eq!(
            pc.get_configuration().await.ice_transport_policy,
            RTCIceTransportPolicy::Relay
        );
        pc.close().await.unwrap();
    }
}
