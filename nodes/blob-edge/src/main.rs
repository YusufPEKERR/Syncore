use blob_edge::BlobEdgeNode;
use common_win::{NodeConfig, NodeError, NodeRole, NodeService};

fn main() -> Result<(), NodeError> {
    let node = BlobEdgeNode::new(NodeConfig::for_role(NodeRole::BlobEdge))?;
    node.health_check()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blob_edge_boots_in_ram_only_mode() {
        let node = BlobEdgeNode::new(NodeConfig::for_role(NodeRole::BlobEdge)).unwrap();
        assert_eq!(node.role(), NodeRole::BlobEdge);
        assert!(node.config().ram_only);
        assert!(node.health_check().is_ok());
    }
}
