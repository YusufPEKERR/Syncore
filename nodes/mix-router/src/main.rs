use common_win::{NodeConfig, NodeError, NodeRole, NodeService};
use mix_router::MixRouterNode;

fn main() -> Result<(), NodeError> {
    let node = MixRouterNode::new(NodeConfig::for_role(NodeRole::MixRouter))?;
    node.health_check()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mix_router_boots_in_ram_only_mode() {
        let node = MixRouterNode::new(NodeConfig::for_role(NodeRole::MixRouter)).unwrap();
        assert_eq!(node.role(), NodeRole::MixRouter);
        assert!(node.config().ram_only);
        assert!(node.health_check().is_ok());
    }
}
