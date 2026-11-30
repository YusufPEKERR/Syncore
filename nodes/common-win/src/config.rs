use crate::constants::{
    DEFAULT_BIND_HOST, DEFAULT_BLOB_EDGE_PORT, DEFAULT_MAILBOX_PORT, DEFAULT_MIX_ROUTER_PORT,
    SPHINX_PACKET_SIZE,
};
use crate::error::NodeError;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodeRole {
    MixRouter,
    MailboxRam,
    BlobEdge,
}

impl NodeRole {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MixRouter => "mix-router",
            Self::MailboxRam => "mailbox-ram",
            Self::BlobEdge => "blob-edge",
        }
    }

    pub const fn default_port(self) -> u16 {
        match self {
            Self::MixRouter => DEFAULT_MIX_ROUTER_PORT,
            Self::MailboxRam => DEFAULT_MAILBOX_PORT,
            Self::BlobEdge => DEFAULT_BLOB_EDGE_PORT,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeConfig {
    pub role: NodeRole,
    pub bind_host: String,
    pub bind_port: u16,
    pub packet_size: usize,
    /// RAM-only operation guarantees zero persistent user data on disk.
    pub ram_only: bool,
}

impl NodeConfig {
    pub fn for_role(role: NodeRole) -> Self {
        Self {
            role,
            bind_host: DEFAULT_BIND_HOST.to_owned(),
            bind_port: role.default_port(),
            packet_size: SPHINX_PACKET_SIZE,
            ram_only: true,
        }
    }

    pub fn validate(&self) -> Result<(), NodeError> {
        if self.bind_port == 0 {
            return Err(NodeError::InvalidPort(self.bind_port));
        }
        if self.packet_size != SPHINX_PACKET_SIZE {
            return Err(NodeError::InvalidPacketSize {
                expected: SPHINX_PACKET_SIZE,
                actual: self.packet_size,
            });
        }
        Ok(())
    }
}
