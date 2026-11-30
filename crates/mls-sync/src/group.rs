use openmls::prelude::{
    LeafNodeIndex, MlsGroup, MlsMessageIn, ProcessedMessageContent, ProtocolMessage,
};
use openmls_traits::OpenMlsProvider;
use tls_codec::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::client::MlsClient;
use crate::error::MlsError;

/// TLS-serialized outputs of an MLS `add_members` commit (Commit for existing members + Welcome for new).
#[derive(Debug, Clone)]
pub struct MemberAddBundle {
    pub commit_bytes: Vec<u8>,
    pub welcome_bytes: Vec<u8>,
}

/// Decrypted or state-transition event produced by `MlsGroupSession::process_incoming`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IncomingMlsEvent {
    ApplicationMessage {
        sender_identity: Vec<u8>,
        plaintext: Vec<u8>,
    },
    EpochAdvanced {
        new_epoch: u64,
    },
    RemovedFromGroup,
}

/// RFC 9420 exported group secret (e.g. for SFrame E2EE voice/video), zeroized on drop.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct ExportedMlsSecret(Vec<u8>);

impl ExportedMlsSecret {
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

/// Boundary trait for E2EE group encryption engines.
pub trait GroupCipherEngine {
    fn epoch(&self) -> u64;
    fn member_count(&self) -> usize;
    fn encrypt_application_message(
        &mut self,
        client: &MlsClient,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, MlsError>;
    fn process_incoming(
        &mut self,
        client: &MlsClient,
        wire_bytes: &[u8],
    ) -> Result<IncomingMlsEvent, MlsError>;
}

/// Active RFC 9420 OpenMLS group session supporting 1,000+ members with FS & PCS.
pub struct MlsGroupSession {
    group: MlsGroup,
}

impl MlsGroupSession {
    pub(crate) const fn new(group: MlsGroup) -> Self {
        Self { group }
    }

    /// Adds one or more members by their serialized `KeyPackage`s and immediately commits.
    pub fn add_members(
        &mut self,
        client: &MlsClient,
        key_package_blobs: &[Vec<u8>],
    ) -> Result<MemberAddBundle, MlsError> {
        let mut packages = Vec::with_capacity(key_package_blobs.len());
        for blob in key_package_blobs {
            packages.push(client.parse_key_package(blob)?);
        }

        let (commit_msg, welcome_msg, _group_info) = self
            .group
            .add_members(client.provider(), client.signer(), &packages)
            .map_err(|err| MlsError::GroupOp(err.to_string()))?;

        self.group
            .merge_pending_commit(client.provider())
            .map_err(|err| MlsError::GroupOp(err.to_string()))?;

        let commit_bytes = commit_msg
            .tls_serialize_detached()
            .map_err(|err| MlsError::Codec(err.to_string()))?;
        let welcome_bytes = welcome_msg
            .tls_serialize_detached()
            .map_err(|err| MlsError::Codec(err.to_string()))?;

        Ok(MemberAddBundle {
            commit_bytes,
            welcome_bytes,
        })
    }

    /// Removes a member by identity, advancing the MLS epoch so the removed member cannot
    /// decrypt any future group traffic (Forward Secrecy + Post-Compromise Security).
    pub fn remove_member_by_identity(
        &mut self,
        client: &MlsClient,
        target_identity: &[u8],
    ) -> Result<Vec<u8>, MlsError> {
        let target_leaf = self
            .find_member_leaf_index(target_identity)
            .ok_or(MlsError::MemberNotFound)?;
        self.remove_member_by_leaf(client, target_leaf)
    }

    pub fn remove_member_by_leaf(
        &mut self,
        client: &MlsClient,
        leaf_index: LeafNodeIndex,
    ) -> Result<Vec<u8>, MlsError> {
        let (commit_msg, _welcome_opt, _group_info) = self
            .group
            .remove_members(client.provider(), client.signer(), &[leaf_index])
            .map_err(|err| MlsError::GroupOp(err.to_string()))?;

        self.group
            .merge_pending_commit(client.provider())
            .map_err(|err| MlsError::GroupOp(err.to_string()))?;

        commit_msg
            .tls_serialize_detached()
            .map_err(|err| MlsError::Codec(err.to_string()))
    }

    pub fn find_member_leaf_index(&self, identity: &[u8]) -> Option<LeafNodeIndex> {
        self.group
            .members()
            .find(|member| member.credential.serialized_content() == identity)
            .map(|member| member.index)
    }

    /// Exports an epoch-bound secret via RFC 9420 MLS Exporter (e.g. for SFrame media keys).
    pub fn export_secret(
        &self,
        client: &MlsClient,
        label: &str,
        context: &[u8],
        key_length: usize,
    ) -> Result<ExportedMlsSecret, MlsError> {
        let bytes = self
            .group
            .export_secret(client.provider().crypto(), label, context, key_length)
            .map_err(|err| MlsError::GroupOp(err.to_string()))?;
        Ok(ExportedMlsSecret(bytes))
    }
}

impl GroupCipherEngine for MlsGroupSession {
    fn epoch(&self) -> u64 {
        self.group.epoch().as_u64()
    }

    fn member_count(&self) -> usize {
        self.group.members().count()
    }

    fn encrypt_application_message(
        &mut self,
        client: &MlsClient,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, MlsError> {
        let msg_out = self
            .group
            .create_message(client.provider(), client.signer(), plaintext)
            .map_err(|err| MlsError::GroupOp(err.to_string()))?;

        msg_out
            .tls_serialize_detached()
            .map_err(|err| MlsError::Codec(err.to_string()))
    }

    fn process_incoming(
        &mut self,
        client: &MlsClient,
        wire_bytes: &[u8],
    ) -> Result<IncomingMlsEvent, MlsError> {
        let mut cursor = wire_bytes;
        let mls_in = MlsMessageIn::tls_deserialize(&mut cursor)
            .map_err(|err| MlsError::Codec(err.to_string()))?;
        let protocol_msg: ProtocolMessage = mls_in
            .try_into_protocol_message()
            .map_err(|err| MlsError::GroupOp(err.to_string()))?;

        let processed = self
            .group
            .process_message(client.provider(), protocol_msg)
            .map_err(|err| MlsError::GroupOp(err.to_string()))?;

        let sender_identity = processed.credential().serialized_content().to_vec();
        match processed.into_content() {
            ProcessedMessageContent::ApplicationMessage(app_msg) => {
                Ok(IncomingMlsEvent::ApplicationMessage {
                    sender_identity,
                    plaintext: app_msg.into_bytes(),
                })
            }
            ProcessedMessageContent::StagedCommitMessage(staged_commit) => {
                let removed_self = staged_commit.self_removed();
                self.group
                    .merge_staged_commit(client.provider(), *staged_commit)
                    .map_err(|err| MlsError::GroupOp(err.to_string()))?;
                if removed_self {
                    Ok(IncomingMlsEvent::RemovedFromGroup)
                } else {
                    Ok(IncomingMlsEvent::EpochAdvanced {
                        new_epoch: self.group.epoch().as_u64(),
                    })
                }
            }
            ProcessedMessageContent::ProposalMessage(proposal) => {
                self.group
                    .store_pending_proposal(client.provider().storage(), *proposal)
                    .map_err(|err| MlsError::GroupOp(err.to_string()))?;
                Ok(IncomingMlsEvent::EpochAdvanced {
                    new_epoch: self.group.epoch().as_u64(),
                })
            }
            ProcessedMessageContent::ExternalJoinProposalMessage(proposal) => {
                self.group
                    .store_pending_proposal(client.provider().storage(), *proposal)
                    .map_err(|err| MlsError::GroupOp(err.to_string()))?;
                Ok(IncomingMlsEvent::EpochAdvanced {
                    new_epoch: self.group.epoch().as_u64(),
                })
            }
        }
    }
}
