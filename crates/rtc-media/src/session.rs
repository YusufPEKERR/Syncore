#[cfg(not(target_os = "ios"))]
use std::sync::Arc;

#[cfg(not(target_os = "ios"))]
use webrtc::api::APIBuilder;
#[cfg(not(target_os = "ios"))]
use webrtc::api::media_engine::MediaEngine;
#[cfg(not(target_os = "ios"))]
use webrtc::ice_transport::ice_server::RTCIceServer;
#[cfg(not(target_os = "ios"))]
use webrtc::peer_connection::RTCPeerConnection;
#[cfg(not(target_os = "ios"))]
use webrtc::peer_connection::configuration::RTCConfiguration;
#[cfg(not(target_os = "ios"))]
use webrtc::peer_connection::policy::ice_transport_policy::RTCIceTransportPolicy;
#[cfg(not(target_os = "ios"))]
use webrtc::rtp::header::Header as RtpHeader;
#[cfg(not(target_os = "ios"))]
use webrtc::rtp::packet::Packet as RtpPacket;
#[cfg(not(target_os = "ios"))]
use webrtc::util::marshal::{Marshal, Unmarshal};

use crate::error::RtcError;
use crate::sframe::{MediaKind, MlsSFrameContext, SFrameCipher};

#[cfg(target_os = "ios")]
const RTP_FIXED_HEADER_LEN: usize = 12;

/// E2EE WebRTC/RTP call & screen-share media session wrapping `MlsSFrameContext`.
pub struct RtcCallSession {
    sframe: MlsSFrameContext,
    ssrc: u32,
    sequence_number: u16,
    timestamp: u32,
}

impl RtcCallSession {
    pub fn new(ssrc: u32, initial_key_id: u64, mls_epoch_secret: &[u8]) -> Self {
        Self {
            sframe: MlsSFrameContext::new(initial_key_id, mls_epoch_secret),
            ssrc,
            sequence_number: 0,
            timestamp: 0,
        }
    }

    pub fn rotate_epoch_key(
        &mut self,
        new_key_id: u64,
        new_mls_secret: &[u8],
        drop_previous_keys: bool,
    ) {
        self.sframe
            .rotate_epoch_key(new_key_id, new_mls_secret, drop_previous_keys);
    }

    /// Encrypts raw Audio/Video/ScreenShare bytes with SFrame and wraps into an RTP packet.
    pub fn seal_rtp_frame(
        &mut self,
        kind: MediaKind,
        raw_media_frame: &[u8],
    ) -> Result<Vec<u8>, RtcError> {
        let encrypted_sframe = self.sframe.encrypt_frame(kind, raw_media_frame)?;
        let seq = self.sequence_number;
        self.sequence_number = self.sequence_number.wrapping_add(1);
        self.timestamp = self.timestamp.wrapping_add(960);

        #[cfg(not(target_os = "ios"))]
        {
            let rtp = RtpPacket {
                header: RtpHeader {
                    version: 2,
                    payload_type: kind.rtp_payload_type(),
                    sequence_number: seq,
                    timestamp: self.timestamp,
                    ssrc: self.ssrc,
                    ..Default::default()
                },
                payload: encrypted_sframe.into(),
            };

            let bytes = rtp
                .marshal()
                .map_err(|err| RtcError::RtpCodec(err.to_string()))?;
            Ok(bytes.to_vec())
        }

        #[cfg(target_os = "ios")]
        {
            let mut out = Vec::with_capacity(RTP_FIXED_HEADER_LEN + encrypted_sframe.len());
            out.push(0x80); // RFC 3550 version=2, padding=0, extension=0, csrc_count=0
            out.push(kind.rtp_payload_type() & 0x7F);
            out.extend_from_slice(&seq.to_be_bytes());
            out.extend_from_slice(&self.timestamp.to_be_bytes());
            out.extend_from_slice(&self.ssrc.to_be_bytes());
            out.extend_from_slice(&encrypted_sframe);
            Ok(out)
        }
    }

    /// Unmarshals a received RTP packet and decrypts its SFrame E2EE media payload.
    pub fn open_rtp_frame(
        &mut self,
        #[allow(unused_mut)] mut rtp_wire: &[u8],
    ) -> Result<(MediaKind, Vec<u8>), RtcError> {
        #[cfg(not(target_os = "ios"))]
        {
            let rtp = RtpPacket::unmarshal(&mut rtp_wire)
                .map_err(|err| RtcError::RtpCodec(err.to_string()))?;
            self.sframe.decrypt_frame(&rtp.payload)
        }

        #[cfg(target_os = "ios")]
        {
            if rtp_wire.len() < RTP_FIXED_HEADER_LEN {
                return Err(RtcError::RtpCodec(
                    "RTP packet shorter than 12-byte header".into(),
                ));
            }
            if (rtp_wire[0] >> 6) != 2 {
                return Err(RtcError::RtpCodec("unsupported RTP version".into()));
            }
            let csrc_len = usize::from(rtp_wire[0] & 0x0F) * 4;
            let payload_offset = RTP_FIXED_HEADER_LEN + csrc_len;
            if rtp_wire.len() < payload_offset {
                return Err(RtcError::RtpCodec("truncated RTP CSRC list".into()));
            }
            self.sframe.decrypt_frame(&rtp_wire[payload_offset..])
        }
    }
}

/// Ephemeral TURN/Relay credentials for IP-hiding WebRTC sessions.
#[derive(Debug, Clone)]
pub struct TurnRelayCredentials {
    pub urls: Vec<String>,
    pub username: String,
    pub credential: String,
}

/// Builds a pure-Rust `webrtc-rs` PeerConnection locked to `RTCIceTransportPolicy::Relay`
/// so local/public IP addresses are never leaked directly to call peers.
#[cfg(not(target_os = "ios"))]
pub async fn create_relay_only_peer_connection(
    turn: TurnRelayCredentials,
) -> Result<Arc<RTCPeerConnection>, RtcError> {
    let mut media_engine = MediaEngine::default();
    media_engine
        .register_default_codecs()
        .map_err(|err| RtcError::WebRtc(err.to_string()))?;

    let api = APIBuilder::new().with_media_engine(media_engine).build();
    let config = RTCConfiguration {
        ice_servers: vec![RTCIceServer {
            urls: turn.urls,
            username: turn.username,
            credential: turn.credential,
        }],
        // Privacy lock: force all ICE candidates through Syncore TURN/Relay to mask caller IP.
        ice_transport_policy: RTCIceTransportPolicy::Relay,
        ..Default::default()
    };

    let pc = api
        .new_peer_connection(config)
        .await
        .map_err(|err| RtcError::WebRtc(err.to_string()))?;
    Ok(Arc::new(pc))
}
