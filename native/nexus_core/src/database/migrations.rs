use rusqlite::{Connection, Error, TransactionBehavior};

use super::schema::SCHEMA_V1;

pub const CURRENT_SCHEMA_VERSION: i64 = 2;

pub(super) const SCHEMA_V2: &str = r#"
ALTER TABLE messages
ADD COLUMN lamport_clock INTEGER NOT NULL DEFAULT 0
CHECK(lamport_clock >= 0);

CREATE INDEX idx_messages_logical_order
ON messages(
    conversation_id,
    lamport_clock,
    sender_peer_id,
    message_id
);

ALTER TABLE message_deliveries
ADD COLUMN attempt_count INTEGER NOT NULL DEFAULT 0
CHECK(attempt_count >= 0);

ALTER TABLE message_deliveries
ADD COLUMN last_error TEXT;
"#;

pub(super) fn apply_migrations(connection: &mut Connection) -> rusqlite::Result<()> {
    let mut current_version: i64 =
        connection.pragma_query_value(None, "user_version", |row| row.get(0))?;

    if current_version > CURRENT_SCHEMA_VERSION {
        return Err(Error::InvalidQuery);
    }

    if current_version < 1 {
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;

        transaction.execute_batch(SCHEMA_V1)?;

        transaction.pragma_update(None, "user_version", 1)?;

        transaction.commit()?;
        current_version = 1;
    }

    if current_version < 2 {
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;

        transaction.execute_batch(SCHEMA_V2)?;

        transaction.pragma_update(None, "user_version", 2)?;

        transaction.commit()?;
    }

    Ok(())
}
