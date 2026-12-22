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
                'message_deliveries'
              )
            ",
                [],
                |row| row.get(0),
            )
            .unwrap();

        assert_eq!(count, 5);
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
        }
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
}
