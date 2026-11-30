use crate::config::{NodeConfig, NodeRole};
use crate::error::NodeError;

/// Boundary trait for all Zero-PII RAM-only Windows server nodes.
pub trait NodeService {
    fn role(&self) -> NodeRole;
    fn config(&self) -> &NodeConfig;

    fn health_check(&self) -> Result<(), NodeError> {
        self.config().validate()
    }
}
