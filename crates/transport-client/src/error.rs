use common_win::NodeError;
use crypto_pq::CryptoError;
use thiserror::Error;
use wire_rkyv::WireError;

#[derive(Debug, Error)]
pub enum TransportError {
    #[error("node error: {0}")]
    Node(#[from] NodeError),

    #[error("crypto error: {0}")]
    Crypto(#[from] CryptoError),

    #[error("wire error: {0}")]
    Wire(#[from] WireError),

    #[error("OS CSPRNG failure")]
    RngFailed,

    #[error("remote node rejected request")]
    RemoteRejected,

    #[error("malformed response from node: {0}")]
    MalformedResponse(&'static str),

    #[error("blob encryption, decryption, or digest check failed")]
    BlobCryptoFailed,

    #[error("blob chunk exceeds 4 MiB limit: {actual} > {max}")]
    BlobTooLarge { actual: usize, max: usize },
}
