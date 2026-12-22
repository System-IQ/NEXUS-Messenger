mod migrations;
pub mod repository;
mod schema;

use std::path::Path;
use std::time::Duration;

use rusqlite::Connection;

pub use migrations::CURRENT_SCHEMA_VERSION;

pub struct Database {
    connection: Connection,
}

impl Database {
    pub fn open(path: impl AsRef<Path>) -> rusqlite::Result<Self> {
        let mut connection = Connection::open(path)?;
        Self::initialize(&mut connection)?;

        Ok(Self { connection })
    }

    pub fn open_in_memory() -> rusqlite::Result<Self> {
        let mut connection = Connection::open_in_memory()?;
        Self::initialize(&mut connection)?;

        Ok(Self { connection })
    }

    fn initialize(connection: &mut Connection) -> rusqlite::Result<()> {
        connection.busy_timeout(Duration::from_secs(5))?;

        connection.execute_batch(
            "
            PRAGMA foreign_keys = ON;
            PRAGMA journal_mode = WAL;
            PRAGMA synchronous = FULL;
            ",
        )?;

        migrations::apply_migrations(connection)?;

        Ok(())
    }

    pub fn add_peer(&self, peer: &repository::PeerRecord) -> rusqlite::Result<()> {
        repository::insert_peer(&self.connection, peer)
    }

    pub fn create_conversation(
        &self,
        conversation: &repository::ConversationRecord,
    ) -> rusqlite::Result<()> {
        repository::create_conversation(&self.connection, conversation)
    }

    pub fn add_conversation_member(
        &self,
        conversation_id: &str,
        peer_id: &str,
        role: &str,
        joined_at_utc_ms: i64,
    ) -> rusqlite::Result<()> {
        repository::add_conversation_member(
            &self.connection,
            conversation_id,
            peer_id,
            role,
            joined_at_utc_ms,
        )
    }

    pub fn save_encrypted_message(
        &self,
        message: &repository::EncryptedMessageRecord,
    ) -> rusqlite::Result<()> {
        repository::insert_encrypted_message(&self.connection, message)
    }

    pub fn accept_incoming_message(
        &mut self,
        authenticated_sender_peer_id: &str,
        message: &repository::EncryptedMessageRecord,
        received_at_utc_ms: i64,
    ) -> Result<(), repository::AcceptIncomingMessageError> {
        repository::accept_incoming_message(
            &mut self.connection,
            authenticated_sender_peer_id,
            message,
            received_at_utc_ms,
        )
    }

    pub fn get_encrypted_message(
        &self,
        message_id: &str,
    ) -> rusqlite::Result<Option<repository::EncryptedMessageRecord>> {
        repository::get_encrypted_message(&self.connection, message_id)
    }

    pub fn list_encrypted_messages(
        &self,
        conversation_id: &str,
        limit: i64,
    ) -> rusqlite::Result<Vec<repository::EncryptedMessageRecord>> {
        repository::list_encrypted_messages(&self.connection, conversation_id, limit)
    }

    pub fn list_encrypted_messages_page(
        &self,
        conversation_id: &str,
        after: Option<&repository::MessageCursor>,
        limit: i64,
    ) -> rusqlite::Result<Vec<repository::EncryptedMessageRecord>> {
        repository::list_encrypted_messages_page(&self.connection, conversation_id, after, limit)
    }

    pub fn add_message_delivery(
        &self,
        message_id: &str,
        recipient_peer_id: &str,
        updated_at_utc_ms: i64,
    ) -> rusqlite::Result<()> {
        repository::insert_delivery(
            &self.connection,
            message_id,
            recipient_peer_id,
            updated_at_utc_ms,
        )
    }

    pub fn get_message_delivery(
        &self,
        message_id: &str,
        recipient_peer_id: &str,
    ) -> rusqlite::Result<Option<repository::DeliveryRecord>> {
        repository::get_delivery(&self.connection, message_id, recipient_peer_id)
    }

    pub fn record_delivery_attempt(
        &self,
        message_id: &str,
        recipient_peer_id: &str,
        state: &str,
        updated_at_utc_ms: i64,
        last_error: Option<&str>,
    ) -> rusqlite::Result<()> {
        repository::record_delivery_attempt(
            &self.connection,
            message_id,
            recipient_peer_id,
            state,
            updated_at_utc_ms,
            last_error,
        )
    }

    pub fn schema_version(&self) -> rusqlite::Result<i64> {
        self.connection
            .pragma_query_value(None, "user_version", |row| row.get(0))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rusqlite::Error;

    #[test]
    fn database_creates_all_core_tables() {
        let database = Database::open_in_memory().unwrap();

        let count: i64 = database
            .connection
            .query_row(
                "
            SELECT COUNT(*)
            FROM sqlite_master
            WHERE type = 'table'
              AND name IN (
                'peers',
                'conversations',
                'conversation_members',
                'messages',
                'message_deliveries',
                'received_messages'
              )
            ",
                [],
                |row| row.get(0),
            )
            .unwrap();

        assert_eq!(count, 6);
    }

    #[test]
    fn database_uses_expected_schema_version() {
        let database = Database::open_in_memory().unwrap();

        assert_eq!(database.schema_version().unwrap(), CURRENT_SCHEMA_VERSION);
    }

    #[test]
    fn migrations_are_idempotent() {
        let mut connection = Connection::open_in_memory().unwrap();

        migrations::apply_migrations(&mut connection).unwrap();
        migrations::apply_migrations(&mut connection).unwrap();

        let version: i64 = connection
            .pragma_query_value(None, "user_version", |row| row.get(0))
            .unwrap();

        assert_eq!(version, CURRENT_SCHEMA_VERSION);
    }

    #[test]
    fn foreign_keys_are_enabled() {
        let database = Database::open_in_memory().unwrap();

        let enabled: i64 = database
            .connection
            .pragma_query_value(None, "foreign_keys", |row| row.get(0))
            .unwrap();

        assert_eq!(enabled, 1);
    }

    #[test]
    fn newer_unknown_schema_version_is_rejected() {
        let mut connection = Connection::open_in_memory().unwrap();

        connection.pragma_update(None, "user_version", 999).unwrap();

        let result = migrations::apply_migrations(&mut connection);

        assert!(matches!(result, Err(Error::InvalidQuery)));
    }

    #[test]
    fn database_persists_data_after_reopening() {
        use std::time::{SystemTime, UNIX_EPOCH};

        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();

        let path = std::env::temp_dir().join(format!(
            "nexus-db-test-{}-{unique}.sqlite",
            std::process::id()
        ));

        {
            let database = Database::open(&path).unwrap();

            database
                .connection
                .execute(
                    "INSERT INTO peers
                 (peer_id, public_key, fingerprint, added_at_utc_ms)
                 VALUES (?1, ?2, ?3, ?4)",
                    rusqlite::params![
                        "peer-persistence-test",
                        vec![1u8; 32],
                        vec![2u8; 32],
                        1000i64
                    ],
                )
                .unwrap();
        }

        {
            let database = Database::open(&path).unwrap();

            let count: i64 = database
                .connection
                .query_row(
                    "SELECT COUNT(*) FROM peers WHERE peer_id = ?1",
                    ["peer-persistence-test"],
                    |row| row.get(0),
                )
                .unwrap();

            assert_eq!(count, 1);
        }

        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(format!("{}-wal", path.display()));
        let _ = std::fs::remove_file(format!("{}-shm", path.display()));
    }

    #[test]
    fn database_rejects_invalid_peer_key_length() {
        let database = Database::open_in_memory().unwrap();

        let result = database.connection.execute(
            "INSERT INTO peers
             (peer_id, public_key, fingerprint, added_at_utc_ms)
             VALUES (?1, ?2, ?3, ?4)",
            rusqlite::params!["invalid-peer", vec![1u8; 10], vec![2u8; 32], 1000i64],
        );

        assert!(result.is_err());
    }

    #[test]
    fn database_enforces_foreign_key_relationships() {
        let database = Database::open_in_memory().unwrap();

        let result = database.connection.execute(
            "INSERT INTO conversation_members
             (conversation_id, peer_id, role, joined_at_utc_ms)
             VALUES (?1, ?2, ?3, ?4)",
            rusqlite::params!["missing-conversation", "missing-peer", "member", 1000i64],
        );

        assert!(result.is_err());
    }

    fn setup_repository_test() -> Database {
        let database = Database::open_in_memory().unwrap();

        database
            .add_peer(&repository::PeerRecord {
                peer_id: "peer-test".into(),
                public_key: vec![1u8; 32],
                fingerprint: vec![2u8; 32],
                added_at_utc_ms: 1000,
            })
            .unwrap();

        database
            .create_conversation(&repository::ConversationRecord {
                conversation_id: "conversation-test".into(),
                kind: "direct".into(),
                title: None,
                created_at_utc_ms: 1000,
                updated_at_utc_ms: 1000,
            })
            .unwrap();

        database
            .add_conversation_member("conversation-test", "peer-test", "member", 1000)
            .unwrap();

        database
    }

    fn test_message(id: &str, timestamp: i64) -> repository::EncryptedMessageRecord {
        repository::EncryptedMessageRecord {
            message_id: id.into(),
            conversation_id: "conversation-test".into(),
            sender_peer_id: "peer-test".into(),
            payload_ciphertext: vec![7u8; 32],
            nonce: vec![8u8; 24],
            crypto_version: 1,
            created_at_utc_ms: timestamp,
            edited_at_utc_ms: None,
            lamport_clock: timestamp,
        }
    }

    fn replay_test_file(label: &str) -> std::path::PathBuf {
        use std::time::{SystemTime, UNIX_EPOCH};

        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();

        std::env::temp_dir().join(format!(
            "nexus-{label}-{}-{unique}.sqlite",
            std::process::id()
        ))
    }

    fn initialize_replay_test_file(path: &std::path::Path) {
        let database = Database::open(path).unwrap();

        database
            .add_peer(&repository::PeerRecord {
                peer_id: "peer-test".into(),
                public_key: vec![1u8; 32],
                fingerprint: vec![2u8; 32],
                added_at_utc_ms: 1000,
            })
            .unwrap();

        database
            .create_conversation(&repository::ConversationRecord {
                conversation_id: "conversation-test".into(),
                kind: "direct".into(),
                title: None,
                created_at_utc_ms: 1000,
                updated_at_utc_ms: 1000,
            })
            .unwrap();

        database
            .add_conversation_member("conversation-test", "peer-test", "member", 1000)
            .unwrap();

        drop(database);
    }

    fn remove_replay_test_file(path: &std::path::Path) {
        let _ = std::fs::remove_file(path);
        let _ = std::fs::remove_file(path.with_extension("sqlite-wal"));
        let _ = std::fs::remove_file(path.with_extension("sqlite-shm"));
    }

    #[test]
    fn repository_saves_and_retrieves_encrypted_message() {
        let database = setup_repository_test();
        let message = test_message("message-1", 2000);

        database.save_encrypted_message(&message).unwrap();

        let restored = database
            .get_encrypted_message("message-1")
            .unwrap()
            .unwrap();

        assert_eq!(restored, message);
    }

    #[test]
    fn repository_lists_messages_in_chronological_order() {
        let database = setup_repository_test();

        database
            .save_encrypted_message(&test_message("message-later", 3000))
            .unwrap();

        database
            .save_encrypted_message(&test_message("message-earlier", 2000))
            .unwrap();

        let messages = database
            .list_encrypted_messages("conversation-test", 10)
            .unwrap();

        assert_eq!(messages.len(), 2);
        assert_eq!(messages[0].message_id, "message-earlier");
        assert_eq!(messages[1].message_id, "message-later");
    }

    #[test]
    fn repository_rejects_duplicate_message_id() {
        let database = setup_repository_test();

        database
            .save_encrypted_message(&test_message("duplicate-message", 2000))
            .unwrap();

        let result = database.save_encrypted_message(&test_message("duplicate-message", 3000));

        assert!(result.is_err());
    }

    #[test]
    fn repository_rejects_message_for_missing_conversation() {
        let database = setup_repository_test();

        let mut message = test_message("orphan-message", 2000);
        message.conversation_id = "missing-conversation".into();

        let result = database.save_encrypted_message(&message);

        assert!(result.is_err());
    }

    #[test]
    fn migration_v2_preserves_existing_v1_data() {
        let mut connection = Connection::open_in_memory().unwrap();

        connection
            .execute_batch(crate::database::schema::SCHEMA_V1)
            .unwrap();

        connection.pragma_update(None, "user_version", 1).unwrap();

        connection
            .execute(
                "INSERT INTO peers
                 (peer_id, public_key, fingerprint, added_at_utc_ms)
                 VALUES (?1, ?2, ?3, ?4)",
                rusqlite::params!["legacy-peer", vec![1u8; 32], vec![2u8; 32], 1000i64],
            )
            .unwrap();

        connection
            .execute(
                "INSERT INTO conversations
                 (conversation_id, kind, title,
                  created_at_utc_ms, updated_at_utc_ms)
                 VALUES (?1, 'direct', NULL, 1000, 1000)",
                ["legacy-conversation"],
            )
            .unwrap();

        connection
            .execute(
                "INSERT INTO messages
                 (message_id, conversation_id, sender_peer_id,
                  payload_ciphertext, nonce, crypto_version,
                  created_at_utc_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5, 1, 2000)",
                rusqlite::params![
                    "legacy-message",
                    "legacy-conversation",
                    "legacy-peer",
                    vec![7u8; 32],
                    vec![8u8; 24]
                ],
            )
            .unwrap();

        connection
            .execute(
                "INSERT INTO message_deliveries
                 (message_id, recipient_peer_id, state, updated_at_utc_ms)
                 VALUES (?1, ?2, 'pending', 2000)",
                ["legacy-message", "legacy-peer"],
            )
            .unwrap();

        migrations::apply_migrations(&mut connection).unwrap();

        let version: i64 = connection
            .pragma_query_value(None, "user_version", |row| row.get(0))
            .unwrap();

        assert_eq!(version, 3);

        let received_table_exists: bool = connection
            .query_row(
                "SELECT EXISTS(
                    SELECT 1 FROM sqlite_master
                    WHERE type = 'table'
                    AND name = 'received_messages'
                )",
                [],
                |row| row.get(0),
            )
            .unwrap();

        assert!(received_table_exists);

        let (clock, message_id): (i64, String) = connection
            .query_row(
                "SELECT lamport_clock, message_id
                 FROM messages
                 WHERE message_id = 'legacy-message'",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();

        assert_eq!(clock, 0);
        assert_eq!(message_id, "legacy-message");

        let (attempts, last_error, state): (i64, Option<String>, String) = connection
            .query_row(
                "SELECT attempt_count, last_error, state
                 FROM message_deliveries
                 WHERE message_id = 'legacy-message'
                   AND recipient_peer_id = 'legacy-peer'",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .unwrap();

        assert_eq!(attempts, 0);
        assert_eq!(last_error, None);
        assert_eq!(state, "pending");
    }

    #[test]
    fn failed_v2_migration_rolls_back_all_changes() {
        let mut connection = Connection::open_in_memory().unwrap();

        connection
            .execute_batch(crate::database::schema::SCHEMA_V1)
            .unwrap();

        connection.pragma_update(None, "user_version", 1).unwrap();

        // Force V2 to fail after its first ALTER TABLE statement.
        connection
            .execute_batch(
                "CREATE INDEX idx_messages_logical_order
                 ON messages(message_id);",
            )
            .unwrap();

        let result = migrations::apply_migrations(&mut connection);
        assert!(result.is_err());

        let version: i64 = connection
            .pragma_query_value(None, "user_version", |row| row.get(0))
            .unwrap();

        assert_eq!(version, 1);

        let column_exists: i64 = connection
            .query_row(
                "SELECT COUNT(*)
                 FROM pragma_table_info('messages')
                 WHERE name = 'lamport_clock'",
                [],
                |row| row.get(0),
            )
            .unwrap();

        assert_eq!(column_exists, 0);
    }

    #[test]
    fn repository_paginates_messages_without_duplicates() {
        let database = setup_repository_test();

        for (id, clock) in [("page-a", 10), ("page-b", 20), ("page-c", 30)] {
            let mut message = test_message(id, clock);
            message.lamport_clock = clock;
            database.save_encrypted_message(&message).unwrap();
        }

        let first = database
            .list_encrypted_messages_page("conversation-test", None, 2)
            .unwrap();

        assert_eq!(first.len(), 2);
        assert_eq!(first[0].message_id, "page-a");
        assert_eq!(first[1].message_id, "page-b");

        let cursor = repository::MessageCursor::from_message(&first[1]);

        let second = database
            .list_encrypted_messages_page("conversation-test", Some(&cursor), 2)
            .unwrap();

        assert_eq!(second.len(), 1);
        assert_eq!(second[0].message_id, "page-c");
    }

    #[test]
    fn repository_paginates_equal_lamport_messages_deterministically() {
        let database = setup_repository_test();

        database
            .add_peer(&repository::PeerRecord {
                peer_id: "peer-alpha".into(),
                public_key: vec![3u8; 32],
                fingerprint: vec![4u8; 32],
                added_at_utc_ms: 1000,
            })
            .unwrap();

        database
            .add_conversation_member("conversation-test", "peer-alpha", "member", 1000)
            .unwrap();

        let mut message_z = test_message("message-z", 2000);
        message_z.lamport_clock = 50;
        message_z.sender_peer_id = "peer-test".into();

        let mut message_b = test_message("message-b", 2000);
        message_b.lamport_clock = 50;
        message_b.sender_peer_id = "peer-alpha".into();

        let mut message_a = test_message("message-a", 2000);
        message_a.lamport_clock = 50;
        message_a.sender_peer_id = "peer-test".into();

        database.save_encrypted_message(&message_z).unwrap();
        database.save_encrypted_message(&message_b).unwrap();
        database.save_encrypted_message(&message_a).unwrap();

        let first = database
            .list_encrypted_messages_page("conversation-test", None, 2)
            .unwrap();

        assert_eq!(first.len(), 2);
        assert_eq!(first[0].sender_peer_id, "peer-alpha");
        assert_eq!(first[0].message_id, "message-b");
        assert_eq!(first[1].sender_peer_id, "peer-test");
        assert_eq!(first[1].message_id, "message-a");

        let cursor = repository::MessageCursor::from_message(&first[1]);

        let second = database
            .list_encrypted_messages_page("conversation-test", Some(&cursor), 2)
            .unwrap();

        assert_eq!(second.len(), 1);
        assert_eq!(second[0].sender_peer_id, "peer-test");
        assert_eq!(second[0].message_id, "message-z");
    }

    #[test]
    fn repository_rejects_invalid_message_page_limit() {
        let database = setup_repository_test();

        assert!(database
            .list_encrypted_messages_page("conversation-test", None, 0)
            .is_err());

        assert!(database
            .list_encrypted_messages_page("conversation-test", None, 501)
            .is_err());
    }

    #[test]
    fn repository_rejects_negative_lamport_clock() {
        let database = setup_repository_test();
        let mut message = test_message("negative-clock", 2000);
        message.lamport_clock = -1;

        assert!(database.save_encrypted_message(&message).is_err());
    }

    #[test]
    fn delivery_attempt_updates_retry_metadata() {
        let database = setup_repository_test();
        let message = test_message("delivery-message", 2000);

        database.save_encrypted_message(&message).unwrap();

        database
            .add_message_delivery("delivery-message", "peer-test", 2000)
            .unwrap();

        database
            .record_delivery_attempt(
                "delivery-message",
                "peer-test",
                "failed",
                3000,
                Some("temporary network failure"),
            )
            .unwrap();

        let delivery = database
            .get_message_delivery("delivery-message", "peer-test")
            .unwrap()
            .unwrap();

        assert_eq!(delivery.state, "failed");
        assert_eq!(delivery.attempt_count, 1);
        assert_eq!(
            delivery.last_error.as_deref(),
            Some("temporary network failure")
        );
        assert_eq!(delivery.updated_at_utc_ms, 3000);
    }

    #[test]
    fn delivery_attempt_enforces_last_error_length() {
        let database = setup_repository_test();
        let message = test_message("error-limit-message", 2000);

        database.save_encrypted_message(&message).unwrap();
        database
            .add_message_delivery("error-limit-message", "peer-test", 2000)
            .unwrap();

        let valid_error = "x".repeat(1024);

        database
            .record_delivery_attempt(
                "error-limit-message",
                "peer-test",
                "failed",
                3000,
                Some(&valid_error),
            )
            .unwrap();

        let invalid_error = "x".repeat(1025);

        assert!(database
            .record_delivery_attempt(
                "error-limit-message",
                "peer-test",
                "failed",
                4000,
                Some(&invalid_error),
            )
            .is_err());

        let delivery = database
            .get_message_delivery("error-limit-message", "peer-test")
            .unwrap()
            .unwrap();

        assert_eq!(delivery.last_error.as_deref(), Some(valid_error.as_str()));
        assert_eq!(delivery.attempt_count, 1);
        assert_eq!(delivery.updated_at_utc_ms, 3000);
    }

    #[test]
    fn sql_accepts_valid_delivery_transition_sequence() {
        let database = setup_repository_test();
        let message = test_message("sql-transition-valid", 2000);

        database.save_encrypted_message(&message).unwrap();
        database
            .add_message_delivery("sql-transition-valid", "peer-test", 2000)
            .unwrap();

        for (state, timestamp) in [("sent", 3000), ("delivered", 4000), ("read", 5000)] {
            database
                .record_delivery_attempt(
                    "sql-transition-valid",
                    "peer-test",
                    state,
                    timestamp,
                    None,
                )
                .unwrap();

            let delivery = database
                .get_message_delivery("sql-transition-valid", "peer-test")
                .unwrap()
                .unwrap();

            assert_eq!(delivery.state, state);
            assert_eq!(delivery.updated_at_utc_ms, timestamp);
        }

        let delivery = database
            .get_message_delivery("sql-transition-valid", "peer-test")
            .unwrap()
            .unwrap();

        assert_eq!(delivery.attempt_count, 3);
    }

    #[test]
    fn sql_rejects_backward_delivery_transitions_without_changing_row() {
        let database = setup_repository_test();
        let message = test_message("sql-transition-invalid", 2000);

        database.save_encrypted_message(&message).unwrap();
        database
            .add_message_delivery("sql-transition-invalid", "peer-test", 2000)
            .unwrap();

        database
            .record_delivery_attempt("sql-transition-invalid", "peer-test", "sent", 3000, None)
            .unwrap();

        let before = database
            .get_message_delivery("sql-transition-invalid", "peer-test")
            .unwrap()
            .unwrap();

        for rejected_state in ["pending", "read"] {
            assert!(
                database
                    .record_delivery_attempt(
                        "sql-transition-invalid",
                        "peer-test",
                        rejected_state,
                        9000,
                        Some("must not be saved"),
                    )
                    .is_err(),
                "sent -> {rejected_state} must be rejected"
            );

            let after = database
                .get_message_delivery("sql-transition-invalid", "peer-test")
                .unwrap()
                .unwrap();

            assert_eq!(after.state, before.state);
            assert_eq!(after.updated_at_utc_ms, before.updated_at_utc_ms);
            assert_eq!(after.attempt_count, before.attempt_count);
            assert_eq!(after.last_error, before.last_error);
        }
    }

    #[test]
    fn delivery_attempt_rejects_missing_delivery() {
        let database = setup_repository_test();

        assert!(database
            .record_delivery_attempt(
                "missing-message",
                "peer-test",
                "failed",
                3000,
                Some("not found"),
            )
            .is_err());
    }

    #[test]
    fn incoming_message_is_accepted_once_and_duplicate_is_rejected() {
        let mut database = setup_repository_test();
        let message = test_message("replay-once", 2000);

        database
            .accept_incoming_message("peer-test", &message, 3000)
            .unwrap();

        assert!(matches!(
            database.accept_incoming_message("peer-test", &message, 4000),
            Err(repository::AcceptIncomingMessageError::Duplicate)
        ));

        assert!(database
            .get_encrypted_message("replay-once")
            .unwrap()
            .is_some());
    }

    #[test]
    fn incoming_message_rejects_authenticated_sender_mismatch() {
        let mut database = setup_repository_test();
        let message = test_message("replay-sender-mismatch", 2000);

        assert!(matches!(
            database.accept_incoming_message("another-peer", &message, 3000),
            Err(repository::AcceptIncomingMessageError::AuthenticatedSenderMismatch)
        ));

        let count: i64 = database
            .connection
            .query_row("SELECT COUNT(*) FROM received_messages", [], |row| {
                row.get(0)
            })
            .unwrap();

        assert_eq!(count, 0);
    }

    #[test]
    fn replay_record_survives_message_deletion() {
        let mut database = setup_repository_test();
        let message = test_message("replay-after-delete", 2000);

        database
            .accept_incoming_message("peer-test", &message, 3000)
            .unwrap();

        database
            .connection
            .execute(
                "DELETE FROM messages WHERE message_id = ?1",
                ["replay-after-delete"],
            )
            .unwrap();

        assert!(database
            .get_encrypted_message("replay-after-delete")
            .unwrap()
            .is_none());

        assert!(matches!(
            database.accept_incoming_message("peer-test", &message, 4000),
            Err(repository::AcceptIncomingMessageError::Duplicate)
        ));
    }

    #[test]
    fn failed_message_insert_rolls_back_replay_record() {
        let mut database = setup_repository_test();
        let mut message = test_message("replay-rollback", 2000);
        message.conversation_id = "missing-conversation".into();

        assert!(matches!(
            database.accept_incoming_message("peer-test", &message, 3000),
            Err(repository::AcceptIncomingMessageError::Database(_))
        ));

        let count: i64 = database
            .connection
            .query_row(
                "SELECT COUNT(*) FROM received_messages WHERE message_id = ?1",
                ["replay-rollback"],
                |row| row.get(0),
            )
            .unwrap();

        assert_eq!(count, 0);
    }

    #[test]
    fn replay_record_survives_database_reopen() {
        let path = replay_test_file("persistence");
        initialize_replay_test_file(&path);

        {
            let mut database = Database::open(&path).unwrap();
            let message = test_message("replay-persistent", 2000);

            database
                .accept_incoming_message("peer-test", &message, 3000)
                .unwrap();
        }

        {
            let mut reopened = Database::open(&path).unwrap();
            let message = test_message("replay-persistent", 2000);

            assert!(matches!(
                reopened.accept_incoming_message("peer-test", &message, 4000),
                Err(repository::AcceptIncomingMessageError::Duplicate)
            ));

            assert!(reopened
                .get_encrypted_message("replay-persistent")
                .unwrap()
                .is_some());
        }

        remove_replay_test_file(&path);
    }

    #[test]
    fn concurrent_replay_is_accepted_only_once() {
        use std::sync::{Arc, Barrier};
        use std::thread;

        let path = replay_test_file("concurrency");
        initialize_replay_test_file(&path);

        // Open two independent SQLite connections before starting the race.
        let database_a = Database::open(&path).unwrap();
        let database_b = Database::open(&path).unwrap();

        let barrier = Arc::new(Barrier::new(2));

        let barrier_a = Arc::clone(&barrier);
        let handle_a = thread::spawn(move || {
            let mut database = database_a;
            let message = test_message("replay-concurrent", 2000);

            barrier_a.wait();
            database.accept_incoming_message("peer-test", &message, 3000)
        });

        let barrier_b = Arc::clone(&barrier);
        let handle_b = thread::spawn(move || {
            let mut database = database_b;
            let message = test_message("replay-concurrent", 2000);

            barrier_b.wait();
            database.accept_incoming_message("peer-test", &message, 3001)
        });

        let result_a = handle_a.join().expect("Thread A panicked");
        let result_b = handle_b.join().expect("Thread B panicked");

        assert_ne!(
            result_a.is_ok(),
            result_b.is_ok(),
            "Exactly one concurrent receive must succeed"
        );

        let duplicate_count = [
            matches!(
                result_a,
                Err(repository::AcceptIncomingMessageError::Duplicate)
            ),
            matches!(
                result_b,
                Err(repository::AcceptIncomingMessageError::Duplicate)
            ),
        ]
        .into_iter()
        .filter(|value| *value)
        .count();

        assert_eq!(duplicate_count, 1);

        let database = Database::open(&path).unwrap();
        assert!(database
            .get_encrypted_message("replay-concurrent")
            .unwrap()
            .is_some());

        drop(database);
        remove_replay_test_file(&path);
    }
}
