use crate::error::VaultError;
use crate::store::{StoredMessage, VaultStore};

const NOTES_CHANNEL_ID: &str = "__syncore_notes__";

/// Encrypted personal note / clipboard item stored inside the Dual-Vault and synced via Self-MLS.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncoreNote {
    pub id: String,
    pub title: String,
    pub content: String,
    pub updated_at_ms: i64,
}

/// Encrypted Syncore Notes helper operating strictly through the `VaultStore` trait.
pub fn save_encrypted_note<S: VaultStore>(
    store: &mut S,
    note: &SyncoreNote,
) -> Result<(), VaultError> {
    let encoded_body = format!("{}\n{}", note.title, note.content);
    store.insert_message(&StoredMessage {
        id: note.id.clone(),
        channel_id: NOTES_CHANNEL_ID.to_owned(),
        sender_id: "self".to_owned(),
        body: encoded_body,
        timestamp_ms: note.updated_at_ms,
    })
}

pub fn list_encrypted_notes<S: VaultStore>(
    store: &S,
    limit: usize,
) -> Result<Vec<SyncoreNote>, VaultError> {
    let rows = store.list_channel_messages(NOTES_CHANNEL_ID, limit)?;
    Ok(rows
        .into_iter()
        .map(|row| {
            let (title, content) = row
                .body
                .split_once('\n')
                .map_or((row.body.as_str(), ""), |(t, c)| (t, c));
            SyncoreNote {
                id: row.id,
                title: title.to_owned(),
                content: content.to_owned(),
                updated_at_ms: row.timestamp_ms,
            }
        })
        .collect())
}
