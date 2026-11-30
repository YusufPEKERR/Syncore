use common_win::{NodeConfig, NodeError, NodeRole, NodeService};
use mailbox_ram::MailboxRamNode;

fn main() -> Result<(), NodeError> {
    let node = MailboxRamNode::new(NodeConfig::for_role(NodeRole::MailboxRam))?;
    node.health_check()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mailbox_ram_boots_in_ram_only_mode() {
        let node = MailboxRamNode::new(NodeConfig::for_role(NodeRole::MailboxRam)).unwrap();
        assert_eq!(node.role(), NodeRole::MailboxRam);
        assert!(node.config().ram_only);
        assert!(node.health_check().is_ok());
    }
}
