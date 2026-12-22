use rusqlite::{params, Connection, OptionalExtension};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerRecord {
    pub peer_id: String,
    pub public_key: Vec<u8>,
    pub fingerprint: Vec<u8>,
    pub added_at_utc_ms: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConversationRecord {
    pub conversation_id: String,
    pub kind: String,
    pub title: Option<String>,
    pub created_at_utc_ms: i64,
    pub updated_at_utc_ms: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncryptedMessageRecord {
    pub message_id: String,
    pub conversation_id: String,
    pub sender_peer_id: String,
    pub payload_ciphertext: Vec<u8>,
    pub nonce: Vec<u8>,
    pub crypto_version: i64,
    pub created_at_utc_ms: i64,
    pub edited_at_utc_ms: Option<i64>,
}

pub(super) fn insert_peer(connection: &Connection, peer: &PeerRecord) -> rusqlite::Result<()> {
    connection.execute(
        "INSERT INTO peers
         (peer_id, public_key, fingerprint, added_at_utc_ms)
         VALUES (?1, ?2, ?3, ?4)",
        params![
            peer.peer_id,
            peer.public_key,
            peer.fingerprint,
            peer.added_at_utc_ms
        ],
    )?;

    Ok(())
}

pub(super) fn create_conversation(
    connection: &Connection,
    conversation: &ConversationRecord,
) -> rusqlite::Result<()> {
    connection.execute(
        "INSERT INTO conversations
         (conversation_id, kind, title, created_at_utc_ms, updated_at_utc_ms)
         VALUES (?1, ?2, ?3, ?4, ?5)",
        params![
            conversation.conversation_id,
            conversation.kind,
            conversation.title,
            conversation.created_at_utc_ms,
            conversation.updated_at_utc_ms
        ],
    )?;

    Ok(())
}

pub(super) fn add_conversation_member(
    connection: &Connection,
    conversation_id: &str,
    peer_id: &str,
    role: &str,
    joined_at_utc_ms: i64,
) -> rusqlite::Result<()> {
    connection.execute(
        "INSERT INTO conversation_members
         (conversation_id, peer_id, role, joined_at_utc_ms)
         VALUES (?1, ?2, ?3, ?4)",
        params![conversation_id, peer_id, role, joined_at_utc_ms],
    )?;

    Ok(())
}

pub(super) fn insert_encrypted_message(
    connection: &Connection,
    message: &EncryptedMessageRecord,
) -> rusqlite::Result<()> {
    connection.execute(
        "INSERT INTO messages
         (message_id, conversation_id, sender_peer_id,
          payload_ciphertext, nonce, crypto_version,
          created_at_utc_ms, edited_at_utc_ms)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        params![
            message.message_id,
            message.conversation_id,
            message.sender_peer_id,
            message.payload_ciphertext,
            message.nonce,
            message.crypto_version,
            message.created_at_utc_ms,
            message.edited_at_utc_ms
        ],
    )?;

    Ok(())
}

pub(super) fn get_encrypted_message(
    connection: &Connection,
    message_id: &str,
) -> rusqlite::Result<Option<EncryptedMessageRecord>> {
    connection
        .query_row(
            "SELECT message_id, conversation_id, sender_peer_id,
                payload_ciphertext, nonce, crypto_version,
                created_at_utc_ms, edited_at_utc_ms
         FROM messages
         WHERE message_id = ?1",
            [message_id],
            |row| {
                Ok(EncryptedMessageRecord {
                    message_id: row.get(0)?,
                    conversation_id: row.get(1)?,
                    sender_peer_id: row.get(2)?,
                    payload_ciphertext: row.get(3)?,
                    nonce: row.get(4)?,
                    crypto_version: row.get(5)?,
                    created_at_utc_ms: row.get(6)?,
                    edited_at_utc_ms: row.get(7)?,
                })
            },
        )
        .optional()
}

pub(super) fn list_encrypted_messages(
    connection: &Connection,
    conversation_id: &str,
    limit: i64,
) -> rusqlite::Result<Vec<EncryptedMessageRecord>> {
    let mut statement = connection.prepare(
        "SELECT message_id, conversation_id, sender_peer_id,
                payload_ciphertext, nonce, crypto_version,
                created_at_utc_ms, edited_at_utc_ms
         FROM messages
         WHERE conversation_id = ?1
         ORDER BY created_at_utc_ms ASC, message_id ASC
         LIMIT ?2",
    )?;

    let rows = statement.query_map(params![conversation_id, limit], |row| {
        Ok(EncryptedMessageRecord {
            message_id: row.get(0)?,
            conversation_id: row.get(1)?,
            sender_peer_id: row.get(2)?,
            payload_ciphertext: row.get(3)?,
            nonce: row.get(4)?,
            crypto_version: row.get(5)?,
            created_at_utc_ms: row.get(6)?,
            edited_at_utc_ms: row.get(7)?,
        })
    })?;

    rows.collect()
}
