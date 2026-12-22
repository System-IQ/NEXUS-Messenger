pub const SCHEMA_V1: &str = r#"
CREATE TABLE peers (
    peer_id TEXT PRIMARY KEY NOT NULL
        CHECK(length(peer_id) BETWEEN 1 AND 128),
    public_key BLOB NOT NULL
        CHECK(length(public_key) = 32),
    fingerprint BLOB NOT NULL UNIQUE
        CHECK(length(fingerprint) = 32),
    added_at_utc_ms INTEGER NOT NULL
        CHECK(added_at_utc_ms > 0)
) STRICT;

CREATE TABLE conversations (
    conversation_id TEXT PRIMARY KEY NOT NULL
        CHECK(length(conversation_id) BETWEEN 1 AND 128),
    kind TEXT NOT NULL
        CHECK(kind IN ('direct', 'group')),
    title TEXT
        CHECK(title IS NULL OR length(title) <= 256),
    created_at_utc_ms INTEGER NOT NULL
        CHECK(created_at_utc_ms > 0),
    updated_at_utc_ms INTEGER NOT NULL
        CHECK(updated_at_utc_ms > 0)
) STRICT;

CREATE TABLE conversation_members (
    conversation_id TEXT NOT NULL,
    peer_id TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'member'
        CHECK(role IN ('member', 'admin')),
    joined_at_utc_ms INTEGER NOT NULL
        CHECK(joined_at_utc_ms > 0),

    PRIMARY KEY (conversation_id, peer_id),

    FOREIGN KEY (conversation_id)
        REFERENCES conversations(conversation_id)
        ON DELETE CASCADE,

    FOREIGN KEY (peer_id)
        REFERENCES peers(peer_id)
        ON DELETE CASCADE
) STRICT;

CREATE TABLE messages (
    message_id TEXT PRIMARY KEY NOT NULL
        CHECK(length(message_id) BETWEEN 1 AND 128),

    conversation_id TEXT NOT NULL,
    sender_peer_id TEXT NOT NULL,

    payload_ciphertext BLOB NOT NULL
        CHECK(length(payload_ciphertext) >= 16),

    nonce BLOB NOT NULL
        CHECK(length(nonce) = 24),

    crypto_version INTEGER NOT NULL
        CHECK(crypto_version >= 1),

    created_at_utc_ms INTEGER NOT NULL
        CHECK(created_at_utc_ms > 0),

    edited_at_utc_ms INTEGER,

    FOREIGN KEY (conversation_id)
        REFERENCES conversations(conversation_id)
        ON DELETE CASCADE,

    FOREIGN KEY (sender_peer_id)
        REFERENCES peers(peer_id)
) STRICT;

CREATE TABLE message_deliveries (
    message_id TEXT NOT NULL,
    recipient_peer_id TEXT NOT NULL,

    state TEXT NOT NULL DEFAULT 'pending'
        CHECK(state IN (
            'pending',
            'sent',
            'delivered',
            'read',
            'failed'
        )),

    updated_at_utc_ms INTEGER NOT NULL
        CHECK(updated_at_utc_ms > 0),

    PRIMARY KEY (message_id, recipient_peer_id),

    FOREIGN KEY (message_id)
        REFERENCES messages(message_id)
        ON DELETE CASCADE,

    FOREIGN KEY (recipient_peer_id)
        REFERENCES peers(peer_id)
) STRICT;

CREATE INDEX idx_messages_conversation_time
ON messages(conversation_id, created_at_utc_ms, message_id);

CREATE INDEX idx_messages_sender
ON messages(sender_peer_id);

CREATE INDEX idx_deliveries_recipient_state
ON message_deliveries(recipient_peer_id, state);
"#;
