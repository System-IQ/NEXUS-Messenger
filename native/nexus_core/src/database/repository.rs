use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};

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
    pub lamport_clock: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MessageCursor {
    pub lamport_clock: i64,
    pub sender_peer_id: String,
    pub message_id: String,
}

impl MessageCursor {
    pub fn from_message(message: &EncryptedMessageRecord) -> Self {
        Self {
            lamport_clock: message.lamport_clock,
            sender_peer_id: message.sender_peer_id.clone(),
            message_id: message.message_id.clone(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeliveryRecord {
    pub message_id: String,
    pub recipient_peer_id: String,
    pub state: String,
    pub updated_at_utc_ms: i64,
    pub attempt_count: i64,
    pub last_error: Option<String>,
}

fn read_message(row: &rusqlite::Row<'_>) -> rusqlite::Result<EncryptedMessageRecord> {
    Ok(EncryptedMessageRecord {
        message_id: row.get(0)?,
        conversation_id: row.get(1)?,
        sender_peer_id: row.get(2)?,
        payload_ciphertext: row.get(3)?,
        nonce: row.get(4)?,
        crypto_version: row.get(5)?,
        created_at_utc_ms: row.get(6)?,
        edited_at_utc_ms: row.get(7)?,
        lamport_clock: row.get(8)?,
    })
}

const MESSAGE_COLUMNS: &str = "message_id, conversation_id, sender_peer_id,
     payload_ciphertext, nonce, crypto_version,
     created_at_utc_ms, edited_at_utc_ms, lamport_clock";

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
    if message.lamport_clock < 0 {
        return Err(rusqlite::Error::InvalidQuery);
    }

    connection.execute(
        "INSERT INTO messages
         (message_id, conversation_id, sender_peer_id,
          payload_ciphertext, nonce, crypto_version,
          created_at_utc_ms, edited_at_utc_ms, lamport_clock)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        params![
            message.message_id,
            message.conversation_id,
            message.sender_peer_id,
            message.payload_ciphertext,
            message.nonce,
            message.crypto_version,
            message.created_at_utc_ms,
            message.edited_at_utc_ms,
            message.lamport_clock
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
            &format!("SELECT {MESSAGE_COLUMNS} FROM messages WHERE message_id = ?1"),
            [message_id],
            read_message,
        )
        .optional()
}

pub(super) fn list_encrypted_messages(
    connection: &Connection,
    conversation_id: &str,
    limit: i64,
) -> rusqlite::Result<Vec<EncryptedMessageRecord>> {
    list_encrypted_messages_page(connection, conversation_id, None, limit)
}

pub(super) fn list_encrypted_messages_page(
    connection: &Connection,
    conversation_id: &str,
    after: Option<&MessageCursor>,
    limit: i64,
) -> rusqlite::Result<Vec<EncryptedMessageRecord>> {
    if !(1..=500).contains(&limit) {
        return Err(rusqlite::Error::InvalidQuery);
    }

    if let Some(cursor) = after {
        if cursor.lamport_clock < 0
            || cursor.sender_peer_id.is_empty()
            || cursor.message_id.is_empty()
        {
            return Err(rusqlite::Error::InvalidQuery);
        }
    }

    let sql = format!(
        "SELECT {MESSAGE_COLUMNS}
         FROM messages
         WHERE conversation_id = ?1
           AND (
               ?2 IS NULL
               OR lamport_clock > ?2
               OR (lamport_clock = ?2 AND sender_peer_id > ?3)
               OR (lamport_clock = ?2 AND sender_peer_id = ?3
                   AND message_id > ?4)
           )
         ORDER BY lamport_clock ASC, sender_peer_id ASC, message_id ASC
         LIMIT ?5"
    );

    let mut statement = connection.prepare(&sql)?;

    let rows = statement.query_map(
        params![
            conversation_id,
            after.map(|c| c.lamport_clock),
            after.map(|c| c.sender_peer_id.as_str()),
            after.map(|c| c.message_id.as_str()),
            limit
        ],
        read_message,
    )?;

    rows.collect()
}

pub(super) fn insert_delivery(
    connection: &Connection,
    message_id: &str,
    recipient_peer_id: &str,
    updated_at_utc_ms: i64,
) -> rusqlite::Result<()> {
    connection.execute(
        "INSERT INTO message_deliveries
         (message_id, recipient_peer_id, state, updated_at_utc_ms)
         VALUES (?1, ?2, 'pending', ?3)",
        params![message_id, recipient_peer_id, updated_at_utc_ms],
    )?;
    Ok(())
}

pub(super) fn get_delivery(
    connection: &Connection,
    message_id: &str,
    recipient_peer_id: &str,
) -> rusqlite::Result<Option<DeliveryRecord>> {
    connection
        .query_row(
            "SELECT message_id, recipient_peer_id, state,
                    updated_at_utc_ms, attempt_count, last_error
             FROM message_deliveries
             WHERE message_id = ?1 AND recipient_peer_id = ?2",
            params![message_id, recipient_peer_id],
            |row| {
                Ok(DeliveryRecord {
                    message_id: row.get(0)?,
                    recipient_peer_id: row.get(1)?,
                    state: row.get(2)?,
                    updated_at_utc_ms: row.get(3)?,
                    attempt_count: row.get(4)?,
                    last_error: row.get(5)?,
                })
            },
        )
        .optional()
}

#[cfg(test)]
fn valid_delivery_transition(current: &str, next: &str) -> bool {
    current == next
        || matches!(
            (current, next),
            ("pending", "sent")
                | ("pending", "failed")
                | ("sent", "delivered")
                | ("sent", "failed")
                | ("delivered", "read")
                | ("failed", "pending")
                | ("failed", "sent")
        )
}

pub(super) fn record_delivery_attempt(
    connection: &Connection,
    message_id: &str,
    recipient_peer_id: &str,
    state: &str,
    updated_at_utc_ms: i64,
    last_error: Option<&str>,
) -> rusqlite::Result<()> {
    if !matches!(state, "pending" | "sent" | "delivered" | "read" | "failed") {
        return Err(rusqlite::Error::InvalidQuery);
    }

    if updated_at_utc_ms <= 0 || last_error.is_some_and(|error| error.chars().count() > 1024) {
        return Err(rusqlite::Error::InvalidQuery);
    }

    let changed = connection.execute(
        "UPDATE message_deliveries
         SET state = ?3,
             updated_at_utc_ms = ?4,
             attempt_count = attempt_count + 1,
             last_error = ?5
         WHERE message_id = ?1
           AND recipient_peer_id = ?2
           AND (
                state = ?3
                OR (state = 'pending' AND ?3 IN ('sent', 'failed'))
                OR (state = 'sent' AND ?3 IN ('delivered', 'failed'))
                OR (state = 'delivered' AND ?3 = 'read')
                OR (state = 'failed' AND ?3 IN ('pending', 'sent'))
           )",
        params![
            message_id,
            recipient_peer_id,
            state,
            updated_at_utc_ms,
            last_error
        ],
    )?;

    if changed != 1 {
        return Err(rusqlite::Error::QueryReturnedNoRows);
    }

    Ok(())
}

#[cfg(test)]
mod delivery_transition_tests {
    use super::valid_delivery_transition;

    #[test]
    fn valid_delivery_transitions_are_accepted() {
        for (current, next) in [
            ("pending", "sent"),
            ("pending", "failed"),
            ("sent", "delivered"),
            ("sent", "failed"),
            ("delivered", "read"),
            ("failed", "pending"),
            ("failed", "sent"),
        ] {
            assert!(
                valid_delivery_transition(current, next),
                "{current} -> {next} should be valid"
            );
        }
    }

    #[test]
    fn backward_delivery_transitions_are_rejected() {
        for (current, next) in [
            ("read", "delivered"),
            ("read", "pending"),
            ("delivered", "sent"),
            ("sent", "pending"),
            ("failed", "delivered"),
        ] {
            assert!(
                !valid_delivery_transition(current, next),
                "{current} -> {next} should be rejected"
            );
        }
    }

    #[test]
    fn unchanged_delivery_state_is_accepted() {
        for state in ["pending", "sent", "delivered", "read", "failed"] {
            assert!(valid_delivery_transition(state, state));
        }
    }
}

#[derive(Debug)]
pub enum AcceptIncomingMessageError {
    Duplicate,
    IdentityConflict,
    AuthenticatedSenderMismatch,
    Database(rusqlite::Error),
}

impl std::fmt::Display for AcceptIncomingMessageError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Duplicate => write!(f, "Message was already received"),
            Self::IdentityConflict => {
                write!(f, "Message ID conflicts with stored sender or conversation")
            }
            Self::AuthenticatedSenderMismatch => {
                write!(f, "Authenticated sender does not match message sender")
            }
            Self::Database(error) => write!(f, "Database error: {error}"),
        }
    }
}

impl std::error::Error for AcceptIncomingMessageError {}

impl From<rusqlite::Error> for AcceptIncomingMessageError {
    fn from(error: rusqlite::Error) -> Self {
        Self::Database(error)
    }
}

pub(super) fn accept_incoming_message(
    connection: &mut Connection,
    authenticated_sender_peer_id: &str,
    message: &EncryptedMessageRecord,
    received_at_utc_ms: i64,
) -> Result<(), AcceptIncomingMessageError> {
    if authenticated_sender_peer_id.is_empty()
        || authenticated_sender_peer_id != message.sender_peer_id
        || received_at_utc_ms <= 0
    {
        return Err(AcceptIncomingMessageError::AuthenticatedSenderMismatch);
    }

    let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;

    let existing: Option<(String, String)> = transaction
        .query_row(
            "SELECT conversation_id, sender_peer_id
             FROM received_messages
             WHERE message_id = ?1",
            [&message.message_id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;

    if let Some((conversation_id, sender_peer_id)) = existing {
        if conversation_id != message.conversation_id
            || sender_peer_id != authenticated_sender_peer_id
        {
            return Err(AcceptIncomingMessageError::IdentityConflict);
        }

        return Err(AcceptIncomingMessageError::Duplicate);
    }

    transaction.execute(
        "INSERT INTO received_messages
         (message_id, conversation_id, sender_peer_id, received_at_utc_ms)
         VALUES (?1, ?2, ?3, ?4)",
        params![
            message.message_id,
            message.conversation_id,
            authenticated_sender_peer_id,
            received_at_utc_ms
        ],
    )?;

    insert_encrypted_message(&transaction, message)?;

    transaction.commit()?;
    Ok(())
}
