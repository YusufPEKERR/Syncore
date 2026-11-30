pub mod blind_auth;
pub mod config;
pub mod constants;
pub mod error;
pub mod metrics;
pub mod protocol;
pub mod quic;
pub mod service;

pub use blind_auth::{
    BlindAuthAuthority, BlindToken, BlindTokenRequest, BlindTokenResponse, ClientBlindingState,
};
pub use config::{NodeConfig, NodeRole};
pub use constants::{
    BLOB_CHUNK_SIZE, DEFAULT_MAX_BLOB_CHUNKS, DEFAULT_POW_DIFFICULTY_BITS, MAX_MAILBOX_QUEUE_DEPTH,
    SPHINX_PACKET_SIZE,
};
pub use error::NodeError;
pub use metrics::{MetricsSnapshot, ZeroPiiMetrics};
pub use service::NodeService;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_role_configs_validate() {
        for role in [
            NodeRole::MixRouter,
            NodeRole::MailboxRam,
            NodeRole::BlobEdge,
        ] {
            let config = NodeConfig::for_role(role);
            assert!(config.ram_only);
            assert_eq!(config.packet_size, SPHINX_PACKET_SIZE);
            assert!(config.validate().is_ok());
        }
    }

    #[test]
    fn invalid_packet_size_is_rejected() {
        let mut config = NodeConfig::for_role(NodeRole::MixRouter);
        config.packet_size = 1024;
        assert!(matches!(
            config.validate(),
            Err(NodeError::InvalidPacketSize {
                expected: SPHINX_PACKET_SIZE,
                actual: 1024
            })
        ));
    }

    #[test]
    fn zero_port_is_rejected() {
        let mut config = NodeConfig::for_role(NodeRole::MailboxRam);
        config.bind_port = 0;
        assert!(matches!(config.validate(), Err(NodeError::InvalidPort(0))));
    }

    #[test]
    fn blind_auth_issues_verifies_and_blocks_replays() {
        let authority = BlindAuthAuthority::generate(8).unwrap();
        let (state, req) = ClientBlindingState::prepare_request(8).unwrap();
        let resp = authority.issue(&req).unwrap();
        let token = state.finalize_token(&resp).unwrap();

        assert!(authority.verify_and_spend(&token).is_ok());
        // Second redemption of the same token must be rejected as replay.
        assert!(authority.verify_and_spend(&token).is_err());

        // Tampered authenticator must fail verification.
        let mut bad = token;
        bad.authenticator[0] ^= 0x01;
        assert!(authority.verify_and_spend(&bad).is_err());
    }
}
