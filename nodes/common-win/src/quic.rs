use std::net::SocketAddr;
use std::sync::Arc;

use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use quinn::{ClientConfig, Endpoint, ServerConfig};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use subtle::ConstantTimeEq;

use crate::constants::SYNCORE_QUIC_ALPN;
use crate::error::NodeError;

/// Ephemeral node TLS identity with BLAKE3 certificate fingerprint for strict pinning.
pub struct NodeTlsIdentity {
    pub cert_der: CertificateDer<'static>,
    pub key_der: PrivateKeyDer<'static>,
    pub cert_fingerprint: [u8; 32],
}

impl NodeTlsIdentity {
    pub fn generate_ephemeral() -> Result<Self, NodeError> {
        let certified = rcgen::generate_simple_self_signed(vec!["syncore.node".to_owned()])
            .map_err(|err| NodeError::Quic(err.to_string()))?;
        let cert_der = certified.cert.der().clone();
        let cert_fingerprint = *blake3::hash(cert_der.as_ref()).as_bytes();
        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            certified.signing_key.serialize_der(),
        ));
        Ok(Self {
            cert_der,
            key_der,
            cert_fingerprint,
        })
    }
}

/// Builds a QUIC server endpoint bound to `bind_addr` with Stateless Retry enabled.
pub fn build_server_endpoint(
    bind_addr: SocketAddr,
    identity: &NodeTlsIdentity,
) -> Result<Endpoint, NodeError> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut tls_config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|err| NodeError::Quic(err.to_string()))?
        .with_no_client_auth()
        .with_single_cert(
            vec![identity.cert_der.clone()],
            identity.key_der.clone_key(),
        )
        .map_err(|err| NodeError::Quic(err.to_string()))?;
    tls_config.alpn_protocols = vec![SYNCORE_QUIC_ALPN.to_vec()];

    let quic_crypto =
        QuicServerConfig::try_from(tls_config).map_err(|err| NodeError::Quic(err.to_string()))?;
    let server_config = ServerConfig::with_crypto(Arc::new(quic_crypto));

    Endpoint::server(server_config, bind_addr).map_err(|err| NodeError::Quic(err.to_string()))
}

/// Builds a QUIC client endpoint pinned strictly to `expected_cert_fingerprint`.
pub fn build_pinned_client_config(
    expected_cert_fingerprint: [u8; 32],
) -> Result<ClientConfig, NodeError> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let verifier = Arc::new(PinnedCertVerifier {
        expected_fingerprint: expected_cert_fingerprint,
        provider: Arc::clone(&provider),
    });

    let mut tls_config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|err| NodeError::Quic(err.to_string()))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    tls_config.alpn_protocols = vec![SYNCORE_QUIC_ALPN.to_vec()];

    let quic_crypto =
        QuicClientConfig::try_from(tls_config).map_err(|err| NodeError::Quic(err.to_string()))?;
    Ok(ClientConfig::new(Arc::new(quic_crypto)))
}

/// Opens an ephemeral loopback/client UDP QUIC endpoint for outbound connections.
pub fn build_client_endpoint() -> Result<Endpoint, NodeError> {
    let bind: SocketAddr = "127.0.0.1:0"
        .parse()
        .map_err(|_| NodeError::Quic("invalid client bind addr".to_owned()))?;
    Endpoint::client(bind).map_err(|err| NodeError::Quic(err.to_string()))
}

/// Connects to a pinned Syncore node over QUIC verifying its exact BLAKE3 certificate hash.
pub async fn connect_pinned(
    endpoint: &Endpoint,
    remote_addr: SocketAddr,
    expected_cert_fingerprint: [u8; 32],
) -> Result<quinn::Connection, NodeError> {
    let client_cfg = build_pinned_client_config(expected_cert_fingerprint)?;
    let connecting = endpoint
        .connect_with(client_cfg, remote_addr, "syncore.node")
        .map_err(|err| NodeError::Quic(err.to_string()))?;
    connecting
        .await
        .map_err(|err| NodeError::Quic(err.to_string()))
}

#[derive(Debug)]
struct PinnedCertVerifier {
    expected_fingerprint: [u8; 32],
    provider: Arc<rustls::crypto::CryptoProvider>,
}

impl ServerCertVerifier for PinnedCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let actual = *blake3::hash(end_entity.as_ref()).as_bytes();
        if bool::from(actual.ct_eq(&self.expected_fingerprint)) {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::ApplicationVerificationFailure,
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}
