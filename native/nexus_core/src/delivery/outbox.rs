use rand::{rngs::OsRng, RngCore};
use rusqlite::{Connection, params};

pub struct OutboxStore { conn: Connection }

pub struct PendingRow {
    pub id: String,
    pub recipient_ed25519: [u8; 32],
    pub recipient_curve: [u8; 32],
    pub recipient_otk: [u8; 32],
    pub bundle_signature: [u8; 64],
    pub plaintext: Vec<u8>,
}

impl OutboxStore {
    pub fn open(path: &std::path::Path) -> rusqlite::Result<Self> {
        let conn = Connection::open(path)?;
        Self::init(&conn)?;
        Ok(Self { conn })
    }

    pub fn open_in_memory() -> rusqlite::Result<Self> {
        let conn = Connection::open_in_memory()?;
        Self::init(&conn)?;
        Ok(Self { conn })
    }

    fn init(conn: &Connection) -> rusqlite::Result<()> {
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS delivery_outbox (
                id TEXT PRIMARY KEY NOT NULL,
                recipient_ed25519 BLOB NOT NULL CHECK(length(recipient_ed25519) = 32),
                recipient_curve BLOB NOT NULL CHECK(length(recipient_curve) = 32),
                recipient_otk BLOB NOT NULL CHECK(length(recipient_otk) = 32),
                bundle_signature BLOB NOT NULL CHECK(length(bundle_signature) = 64),
                plaintext BLOB NOT NULL,
                state TEXT NOT NULL CHECK(state IN ('pending','sent')),
                created_at_ms INTEGER NOT NULL CHECK(created_at_ms > 0)
            ) STRICT;"
        )
    }

    pub fn insert_pending(&self, row: &PendingRow) -> rusqlite::Result<()> {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(1);
        self.conn.execute(
            "INSERT INTO delivery_outbox
             (id, recipient_ed25519, recipient_curve, recipient_otk, bundle_signature, plaintext, state, created_at_ms)
             VALUES (?, ?, ?, ?, ?, ?, 'pending', ?)",
            params![row.id, row.recipient_ed25519.as_slice(), row.recipient_curve.as_slice(),
                    row.recipient_otk.as_slice(), row.bundle_signature.as_slice(),
                    row.plaintext.as_slice(), now],
        )?;
        Ok(())
    }

    pub fn list_pending(&self) -> rusqlite::Result<Vec<PendingRow>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, recipient_ed25519, recipient_curve, recipient_otk, bundle_signature, plaintext
             FROM delivery_outbox WHERE state = 'pending' ORDER BY created_at_ms"
        )?;
        let rows = stmt.query_map([], |r| {
            let mut ed = [0u8; 32]; ed.copy_from_slice(&r.get::<_, Vec<u8>>(1)?);
            let mut cv = [0u8; 32]; cv.copy_from_slice(&r.get::<_, Vec<u8>>(2)?);
            let mut otk = [0u8; 32]; otk.copy_from_slice(&r.get::<_, Vec<u8>>(3)?);
            let mut sig = [0u8; 64]; sig.copy_from_slice(&r.get::<_, Vec<u8>>(4)?);
            Ok(PendingRow {
                id: r.get(0)?, recipient_ed25519: ed, recipient_curve: cv,
                recipient_otk: otk, bundle_signature: sig, plaintext: r.get(5)?,
            })
        })?;
        rows.collect()
    }

    pub fn mark_sent(&self, id: &str) -> rusqlite::Result<()> {
        self.conn.execute("UPDATE delivery_outbox SET state = 'sent' WHERE id = ?", params![id])?;
        Ok(())
    }

    pub fn new_id() -> String {
        let mut b = [0u8; 16];
        OsRng.fill_bytes(&mut b);
        b.iter().map(|x| format!("{:02x}", x)).collect()
    }
}
