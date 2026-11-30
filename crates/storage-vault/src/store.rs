use std::io::Cursor;

use rusqlite::{Connection, MAIN_DB, OptionalExtension, params};

use crate::error::VaultError;

/// Plaintext message record held inside an unlocked encrypted vault slot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredMessage {
    pub id: String,
    pub channel_id: String,
    pub sender_id: String,
    pub body: String,
    pub timestamp_ms: i64,
}

/// Storage boundary trait allowing higher crates to depend on an abstract encrypted store.
pub trait VaultStore {
    fn insert_message(&mut self, message: &StoredMessage) -> Result<(), VaultError>;
    fn search_messages(&self, query: &str, limit: usize) -> Result<Vec<StoredMessage>, VaultError>;
    fn list_channel_messages(
        &self,
        channel_id: &str,
        limit: usize,
    ) -> Result<Vec<StoredMessage>, VaultError>;
    fn put_kv(&mut self, key: &str, value: &[u8]) -> Result<(), VaultError>;
    fn get_kv(&self, key: &str) -> Result<Option<Vec<u8>>, VaultError>;
}

/// In-memory SQLite3 + FTS5 database backed by an encrypted Dual-Vault container slot.
/// Unencrypted SQLite bytes never touch disk.
pub struct SqliteVaultStore {
    conn: Connection,
}

impl SqliteVaultStore {
    pub fn new_in_memory() -> Result<Self, VaultError> {
        let conn = Connection::open_in_memory()?;
        init_schema(&conn)?;
        Ok(Self { conn })
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, VaultError> {
        let mut conn = Connection::open_in_memory()?;
        let mut cursor = Cursor::new(bytes);
        conn.deserialize_read_exact(MAIN_DB, &mut cursor, bytes.len(), false)?;
        init_schema(&conn)?;
        Ok(Self { conn })
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>, VaultError> {
        let data = self.conn.serialize(MAIN_DB)?;
        Ok(data.to_vec())
    }
}

impl VaultStore for SqliteVaultStore {
    fn insert_message(&mut self, message: &StoredMessage) -> Result<(), VaultError> {
        let tx = self.conn.transaction()?;
        tx.execute(
            "INSERT OR REPLACE INTO messages (id, channel_id, sender_id, body, timestamp_ms)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                message.id,
                message.channel_id,
                message.sender_id,
                message.body,
                message.timestamp_ms
            ],
        )?;
        tx.execute(
            "DELETE FROM messages_fts WHERE message_id = ?1",
            params![message.id],
        )?;
        tx.execute(
            "INSERT INTO messages_fts (message_id, channel_id, body) VALUES (?1, ?2, ?3)",
            params![message.id, message.channel_id, message.body],
        )?;
        tx.commit()?;
        Ok(())
    }

    fn search_messages(&self, query: &str, limit: usize) -> Result<Vec<StoredMessage>, VaultError> {
        let limit_i64 = i64::try_from(limit).unwrap_or(i64::MAX);
        let mut stmt = self.conn.prepare(
            "SELECT m.id, m.channel_id, m.sender_id, m.body, m.timestamp_ms
             FROM messages m
             INNER JOIN messages_fts f ON m.id = f.message_id
             WHERE messages_fts MATCH ?1
             ORDER BY m.timestamp_ms DESC
             LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![query, limit_i64], map_message_row)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    fn list_channel_messages(
        &self,
        channel_id: &str,
        limit: usize,
    ) -> Result<Vec<StoredMessage>, VaultError> {
        let limit_i64 = i64::try_from(limit).unwrap_or(i64::MAX);
        let mut stmt = self.conn.prepare(
            "SELECT id, channel_id, sender_id, body, timestamp_ms
             FROM messages
             WHERE channel_id = ?1
             ORDER BY timestamp_ms ASC
             LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![channel_id, limit_i64], map_message_row)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    fn put_kv(&mut self, key: &str, value: &[u8]) -> Result<(), VaultError> {
        self.conn.execute(
            "INSERT OR REPLACE INTO kv_store (key, value) VALUES (?1, ?2)",
            params![key, value],
        )?;
        Ok(())
    }

    fn get_kv(&self, key: &str) -> Result<Option<Vec<u8>>, VaultError> {
        self.conn
            .query_row(
                "SELECT value FROM kv_store WHERE key = ?1",
                params![key],
                |row| row.get::<_, Vec<u8>>(0),
            )
            .optional()
            .map_err(VaultError::from)
    }
}

fn init_schema(conn: &Connection) -> Result<(), VaultError> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS messages (
            id TEXT PRIMARY KEY NOT NULL,
            channel_id TEXT NOT NULL,
            sender_id TEXT NOT NULL,
            body TEXT NOT NULL,
            timestamp_ms INTEGER NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_messages_channel_ts
            ON messages(channel_id, timestamp_ms);
        CREATE VIRTUAL TABLE IF NOT EXISTS messages_fts USING fts5(
            message_id UNINDEXED,
            channel_id UNINDEXED,
            body,
            tokenize='unicode61'
        );
        CREATE TABLE IF NOT EXISTS kv_store (
            key TEXT PRIMARY KEY NOT NULL,
            value BLOB NOT NULL
        );",
    )?;
    Ok(())
}

fn map_message_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<StoredMessage> {
    Ok(StoredMessage {
        id: row.get(0)?,
        channel_id: row.get(1)?,
        sender_id: row.get(2)?,
        body: row.get(3)?,
        timestamp_ms: row.get(4)?,
    })
}
