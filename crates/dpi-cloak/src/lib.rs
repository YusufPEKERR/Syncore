pub mod constants;
pub mod error;
pub mod reality;

pub use constants::{
    DEFAULT_DPI_CLOAK_PORT, MAX_TLS_RECORD_PAYLOAD, REALITY_AUTH_TAG_LEN, REALITY_SHORT_ID_LEN,
};
pub use error::DpiCloakError;
pub use reality::{
    CloakedTunnel, RealityClientConfig, RealityServerHandle, RealityServerIdentity,
    spawn_reality_echo_server,
};

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;
    use std::sync::Arc;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    use super::*;

    #[tokio::test]
    async fn reality_tcp_tunnel_succeeds_for_authorized_client_and_rejects_active_dpi_probes() {
        let server_id = Arc::new(RealityServerIdentity::generate("cdn.example.com").unwrap());
        let client_cfg = RealityClientConfig {
            server_public_key: server_id.public_key(),
            short_id: server_id.short_id,
            decoy_sni: "cdn.example.com".to_owned(),
        };

        let server = spawn_reality_echo_server(
            SocketAddr::from(([127, 0, 0, 1], 0)),
            Arc::clone(&server_id),
        )
        .await
        .unwrap();

        // 1. Authorized Syncore client connects via Reality ClientHello and exchanges encrypted frames.
        let mut tunnel = CloakedTunnel::connect(server.addr, &client_cfg)
            .await
            .unwrap();
        let secret = b"syncore-sphinx-16kb-traffic-cloaked-as-https";
        tunnel.send_encrypted(secret).await.unwrap();
        let echoed = tunnel.recv_encrypted().await.unwrap();
        assert_eq!(echoed, secret);
        drop(tunnel);

        // 2. Unauthorized active DPI probe (e.g. censor sending generic HTTP/TLS ClientHello) is rejected
        //    with an ordinary TLS fatal alert (0x15 0x03 0x03 0x00 0x02 0x02 0x28).
        let mut probe = TcpStream::connect(server.addr).await.unwrap();
        probe
            .write_all(&[0x16, 0x03, 0x03, 0x00, 0x05, 0x01, 0x00, 0x00, 0x01, 0x00])
            .await
            .unwrap();
        let mut alert_resp = [0u8; 7];
        probe.read_exact(&mut alert_resp).await.unwrap();
        assert_eq!(alert_resp, [0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28]);

        // 3. Unauthorized client with wrong Reality short_id is also rejected cleanly.
        let mut bad_cfg = client_cfg;
        bad_cfg.short_id[0] ^= 0xFF;
        assert!(matches!(
            CloakedTunnel::connect(server.addr, &bad_cfg).await,
            Err(DpiCloakError::HandshakeRejected)
        ));
        assert!(server.rejected_probe_count() >= 2);

        server.shutdown().await;
    }
}
