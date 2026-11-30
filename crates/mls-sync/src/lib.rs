pub mod client;
pub mod constants;
pub mod error;
pub mod group;
pub mod self_sync;

pub use client::MlsClient;
pub use constants::SYNCORE_MLS_CIPHERSUITE;
pub use error::MlsError;
pub use group::{
    ExportedMlsSecret, GroupCipherEngine, IncomingMlsEvent, MemberAddBundle, MlsGroupSession,
};
pub use self_sync::{SelfMlsSync, SelfSyncEvent};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn group_member_add_and_remove_enforces_forward_secrecy() {
        let alice = MlsClient::new(b"alice").unwrap();
        let bob = MlsClient::new(b"bob").unwrap();
        let charlie = MlsClient::new(b"charlie").unwrap();

        let mut alice_group = alice.create_group(b"syncore-group-01").unwrap();
        let bob_kp = bob.generate_key_package().unwrap();
        let charlie_kp = charlie.generate_key_package().unwrap();

        let add_bundle = alice_group
            .add_members(&alice, &[bob_kp, charlie_kp])
            .unwrap();
        assert_eq!(alice_group.member_count(), 3);
        assert_eq!(alice_group.epoch(), 1);

        let mut bob_group = bob.join_from_welcome(&add_bundle.welcome_bytes).unwrap();
        let mut charlie_group = charlie
            .join_from_welcome(&add_bundle.welcome_bytes)
            .unwrap();

        // Pre-removal message readable by both Bob and Charlie.
        let ct_before = alice_group
            .encrypt_application_message(&alice, b"hello-all-three")
            .unwrap();
        assert_eq!(
            bob_group.process_incoming(&bob, &ct_before).unwrap(),
            IncomingMlsEvent::ApplicationMessage {
                sender_identity: b"alice".to_vec(),
                plaintext: b"hello-all-three".to_vec(),
            }
        );
        assert_eq!(
            charlie_group
                .process_incoming(&charlie, &ct_before)
                .unwrap(),
            IncomingMlsEvent::ApplicationMessage {
                sender_identity: b"alice".to_vec(),
                plaintext: b"hello-all-three".to_vec(),
            }
        );

        // Alice removes Bob; Charlie merges the Commit and advances to epoch 2.
        let remove_commit = alice_group
            .remove_member_by_identity(&alice, b"bob")
            .unwrap();
        assert_eq!(alice_group.member_count(), 2);
        assert_eq!(alice_group.epoch(), 2);

        assert_eq!(
            charlie_group
                .process_incoming(&charlie, &remove_commit)
                .unwrap(),
            IncomingMlsEvent::EpochAdvanced { new_epoch: 2 }
        );

        // Post-removal message MUST be readable by Charlie and UNREADABLE by Bob.
        let ct_after = alice_group
            .encrypt_application_message(&alice, b"secret-after-bob-removed")
            .unwrap();
        assert_eq!(
            charlie_group.process_incoming(&charlie, &ct_after).unwrap(),
            IncomingMlsEvent::ApplicationMessage {
                sender_identity: b"alice".to_vec(),
                plaintext: b"secret-after-bob-removed".to_vec(),
            }
        );
        assert!(bob_group.process_incoming(&bob, &ct_after).is_err());

        // Exported SFrame key matches across remaining members.
        let alice_sframe = alice_group
            .export_secret(&alice, "syncore/sframe/v1", b"call-1", 32)
            .unwrap();
        let charlie_sframe = charlie_group
            .export_secret(&charlie, "syncore/sframe/v1", b"call-1", 32)
            .unwrap();
        assert_eq!(alice_sframe.as_bytes(), charlie_sframe.as_bytes());
    }

    #[test]
    fn self_mls_two_device_sync_and_revocation() {
        let desktop = MlsClient::new(b"device-desktop-win").unwrap();
        let phone = MlsClient::new(b"device-phone-android").unwrap();

        let mut desktop_sync = SelfMlsSync::create(&desktop, b"user-self-sync").unwrap();
        let phone_kp = phone.generate_key_package().unwrap();
        let linked = desktop_sync.link_device(&desktop, phone_kp).unwrap();
        assert_eq!(desktop_sync.device_count(), 2);

        let mut phone_sync = SelfMlsSync::join_device(&phone, &linked.welcome_bytes).unwrap();
        assert_eq!(phone_sync.device_count(), 2);

        // Desktop -> Phone encrypted note sync
        let note_event = SelfSyncEvent::NoteSync {
            note_id: "note-1".to_owned(),
            title: "Recovery Checklist".to_owned(),
            content: "Keep 3-of-5 Shamir QR shares offline".to_owned(),
        };
        let wire_to_phone = desktop_sync.encrypt_event(&desktop, &note_event).unwrap();
        let recv_on_phone = phone_sync.process_wire(&phone, &wire_to_phone).unwrap();
        assert_eq!(recv_on_phone, Some(note_event));

        // Phone -> Desktop encrypted read receipt sync
        let receipt = SelfSyncEvent::ReadReceipt {
            channel_id: "chan-alpha".to_owned(),
            last_read_message_id: "msg-99".to_owned(),
        };
        let wire_to_desktop = phone_sync.encrypt_event(&phone, &receipt).unwrap();
        let recv_on_desktop = desktop_sync
            .process_wire(&desktop, &wire_to_desktop)
            .unwrap();
        assert_eq!(recv_on_desktop, Some(receipt));

        // Desktop revokes lost Phone device; revoked Phone cannot read future sync events.
        let _revoke_commit = desktop_sync
            .revoke_device(&desktop, b"device-phone-android")
            .unwrap();
        assert_eq!(desktop_sync.device_count(), 1);
        let secret_after_revoke = SelfSyncEvent::MessageSync {
            channel_id: "chan-alpha".to_owned(),
            message_id: "msg-100".to_owned(),
            body: "post-revocation-message".to_owned(),
            timestamp_ms: 1_700_000_999,
        };
        let post_revoke_wire = desktop_sync
            .encrypt_event(&desktop, &secret_after_revoke)
            .unwrap();
        assert!(phone_sync.process_wire(&phone, &post_revoke_wire).is_err());
    }
}
