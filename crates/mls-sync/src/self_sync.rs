use rkyv::{Archive, Deserialize, Serialize, rancor};

use crate::client::MlsClient;
use crate::constants::SELF_MLS_GROUP_PREFIX;
use crate::error::MlsError;
use crate::group::{GroupCipherEngine, IncomingMlsEvent, MemberAddBundle, MlsGroupSession};

/// Accountless multi-device sync payloads exchanged across a user's own Self-MLS group.
#[derive(Archive, Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub enum SelfSyncEvent {
    MessageSync {
        channel_id: String,
        message_id: String,
        body: String,
        timestamp_ms: i64,
    },
    NoteSync {
        note_id: String,
        title: String,
        content: String,
    },
    ReadReceipt {
        channel_id: String,
        last_read_message_id: String,
    },
}

/// Accountless Self-MLS multi-device synchronization controller.
pub struct SelfMlsSync {
    session: MlsGroupSession,
}

impl SelfMlsSync {
    pub fn create(primary_device: &MlsClient, sync_id: &[u8]) -> Result<Self, MlsError> {
        let mut group_id = Vec::with_capacity(SELF_MLS_GROUP_PREFIX.len() + sync_id.len());
        group_id.extend_from_slice(SELF_MLS_GROUP_PREFIX);
        group_id.extend_from_slice(sync_id);
        let session = primary_device.create_group(&group_id)?;
        Ok(Self { session })
    }

    pub fn join_device(
        secondary_device: &MlsClient,
        welcome_bytes: &[u8],
    ) -> Result<Self, MlsError> {
        let session = secondary_device.join_from_welcome(welcome_bytes)?;
        Ok(Self { session })
    }

    pub fn link_device(
        &mut self,
        local_device: &MlsClient,
        new_device_key_package: Vec<u8>,
    ) -> Result<MemberAddBundle, MlsError> {
        self.session
            .add_members(local_device, &[new_device_key_package])
    }

    /// Revokes a lost or compromised device via MLS Remove + Commit (advances epoch immediately).
    pub fn revoke_device(
        &mut self,
        local_device: &MlsClient,
        revoked_device_identity: &[u8],
    ) -> Result<Vec<u8>, MlsError> {
        self.session
            .remove_member_by_identity(local_device, revoked_device_identity)
    }

    pub fn encrypt_event(
        &mut self,
        local_device: &MlsClient,
        event: &SelfSyncEvent,
    ) -> Result<Vec<u8>, MlsError> {
        let encoded = rkyv::to_bytes::<rancor::Error>(event)
            .map_err(|err| MlsError::SyncCodec(err.to_string()))?;
        self.session
            .encrypt_application_message(local_device, encoded.as_slice())
    }

    pub fn process_wire(
        &mut self,
        local_device: &MlsClient,
        wire_bytes: &[u8],
    ) -> Result<Option<SelfSyncEvent>, MlsError> {
        match self.session.process_incoming(local_device, wire_bytes)? {
            IncomingMlsEvent::ApplicationMessage { plaintext, .. } => {
                let event = rkyv::from_bytes::<SelfSyncEvent, rancor::Error>(&plaintext)
                    .map_err(|err| MlsError::SyncCodec(err.to_string()))?;
                Ok(Some(event))
            }
            IncomingMlsEvent::EpochAdvanced { .. } | IncomingMlsEvent::RemovedFromGroup => Ok(None),
        }
    }

    pub fn epoch(&self) -> u64 {
        self.session.epoch()
    }

    pub fn device_count(&self) -> usize {
        self.session.member_count()
    }
}
