use rusqlite::{Connection, params};
use std::path::Path;

pub struct Contact {
    pub fingerprint: String,
    pub name: String,
    pub ed25519_hex: String,
    pub endpoint_id: String,
    pub curve_identity_hex: String,
    pub one_time_key_hex: String,
    pub signature_hex: String,
    pub session_pickle: Option<String>,
}

pub struct ChatRow {
    pub id: String,
    pub peer_fp: String,
    pub direction: String,
    pub body: String,
    pub created_ms: i64,
}

pub fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{:02x}", b)).collect()
}

pub fn from_hex(s: &str) -> Result<Vec<u8>, String> {
    let s = s.trim();
    if s.len() % 2 != 0 { return Err("hex odd".into()); }
    let mut out = Vec::with_capacity(s.len() / 2);
    let b = s.as_bytes();
    for i in (0..b.len()).step_by(2) {
        let hi = (b[i] as char).to_digit(16).ok_or("bad hex")?;
        let lo = (b[i+1] as char).to_digit(16).ok_or("bad hex")?;
        out.push(((hi << 4) | lo) as u8);
    }
    Ok(out)
}

pub fn from_hex_32(s: &str) -> Result<[u8; 32], String> {
    let v = from_hex(s)?;
    if v.len() != 32 { return Err("need 32 bytes".into()); }
    let mut a = [0u8; 32]; a.copy_from_slice(&v); Ok(a)
}

pub fn from_hex_64(s: &str) -> Result<[u8; 64], String> {
    let v = from_hex(s)?;
    if v.len() != 64 { return Err("need 64 bytes".into()); }
    let mut a = [0u8; 64]; a.copy_from_slice(&v); Ok(a)
}

pub struct ContactStore { conn: Connection }

impl ContactStore {
    pub fn open(dir: &Path) -> rusqlite::Result<Self> {
        let conn = Connection::open(dir.join("contacts.db"))?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS nexus_contacts (
                fingerprint TEXT PRIMARY KEY NOT NULL,
                name TEXT NOT NULL,
                ed25519_hex TEXT NOT NULL,
                endpoint_id TEXT NOT NULL,
                curve_identity_hex TEXT NOT NULL,
                one_time_key_hex TEXT NOT NULL,
                signature_hex TEXT NOT NULL,
                session_pickle TEXT
            );
            CREATE TABLE IF NOT EXISTS nexus_messages (
                id TEXT PRIMARY KEY NOT NULL,
                peer_fp TEXT NOT NULL,
                direction TEXT NOT NULL,
                body TEXT NOT NULL,
                created_ms INTEGER NOT NULL
            );"
        )?;
        Ok(Self { conn })
    }

    pub fn upsert_contact(&self, c: &Contact) -> rusqlite::Result<()> {
        self.conn.execute(
            "INSERT INTO nexus_contacts
             (fingerprint, name, ed25519_hex, endpoint_id, curve_identity_hex, one_time_key_hex, signature_hex, session_pickle)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?)
             ON CONFLICT(fingerprint) DO UPDATE SET
               name=excluded.name, ed25519_hex=excluded.ed25519_hex,
               endpoint_id=excluded.endpoint_id, curve_identity_hex=excluded.curve_identity_hex,
               one_time_key_hex=excluded.one_time_key_hex, signature_hex=excluded.signature_hex",
            params![c.fingerprint, c.name, c.ed25519_hex, c.endpoint_id,
                    c.curve_identity_hex, c.one_time_key_hex, c.signature_hex, c.session_pickle],
        )?;
        Ok(())
    }

    pub fn list_contacts(&self) -> rusqlite::Result<Vec<Contact>> {
        let mut stmt = self.conn.prepare(
            "SELECT fingerprint, name, ed25519_hex, endpoint_id, curve_identity_hex,
                    one_time_key_hex, signature_hex, session_pickle
             FROM nexus_contacts ORDER BY name"
        )?;
        let rows = stmt.query_map([], |r| Ok(Contact {
            fingerprint: r.get(0)?, name: r.get(1)?, ed25519_hex: r.get(2)?,
            endpoint_id: r.get(3)?, curve_identity_hex: r.get(4)?,
            one_time_key_hex: r.get(5)?, signature_hex: r.get(6)?,
            session_pickle: r.get(7)?,
        }))?;
        rows.collect()
    }

    pub fn get_contact(&self, fp: &str) -> rusqlite::Result<Option<Contact>> {
        let mut stmt = self.conn.prepare(
            "SELECT fingerprint, name, ed25519_hex, endpoint_id, curve_identity_hex,
                    one_time_key_hex, signature_hex, session_pickle
             FROM nexus_contacts WHERE fingerprint = ?"
        )?;
        let mut rows = stmt.query(params![fp])?;
        if let Some(r) = rows.next()? {
            Ok(Some(Contact {
                fingerprint: r.get(0)?, name: r.get(1)?, ed25519_hex: r.get(2)?,
                endpoint_id: r.get(3)?, curve_identity_hex: r.get(4)?,
                one_time_key_hex: r.get(5)?, signature_hex: r.get(6)?,
                session_pickle: r.get(7)?,
            }))
        } else { Ok(None) }
    }

    pub fn find_by_curve(&self, curve_hex: &str) -> rusqlite::Result<Option<Contact>> {
        let mut stmt = self.conn.prepare(
            "SELECT fingerprint, name, ed25519_hex, endpoint_id, curve_identity_hex,
                    one_time_key_hex, signature_hex, session_pickle
             FROM nexus_contacts WHERE curve_identity_hex = ?"
        )?;
        let mut rows = stmt.query(params![curve_hex])?;
        if let Some(r) = rows.next()? {
            Ok(Some(Contact {
                fingerprint: r.get(0)?, name: r.get(1)?, ed25519_hex: r.get(2)?,
                endpoint_id: r.get(3)?, curve_identity_hex: r.get(4)?,
                one_time_key_hex: r.get(5)?, signature_hex: r.get(6)?,
                session_pickle: r.get(7)?,
            }))
        } else { Ok(None) }
    }

    pub fn update_session(&self, fp: &str, pickle: &str) -> rusqlite::Result<()> {
        self.conn.execute(
            "UPDATE nexus_contacts SET session_pickle = ? WHERE fingerprint = ?",
            params![pickle, fp],
        )?;
        Ok(())
    }

    pub fn save_message(&self, id: &str, peer_fp: &str, direction: &str, body: &str) -> rusqlite::Result<()> {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as i64).unwrap_or(1);
        self.conn.execute(
            "INSERT OR IGNORE INTO nexus_messages (id, peer_fp, direction, body, created_ms)
             VALUES (?, ?, ?, ?, ?)",
            params![id, peer_fp, direction, body, now],
        )?;
        Ok(())
    }

    pub fn list_messages(&self, peer_fp: &str) -> rusqlite::Result<Vec<ChatRow>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, peer_fp, direction, body, created_ms
             FROM nexus_messages WHERE peer_fp = ? ORDER BY created_ms"
        )?;
        let rows = stmt.query_map(params![peer_fp], |r| Ok(ChatRow {
            id: r.get(0)?, peer_fp: r.get(1)?, direction: r.get(2)?,
            body: r.get(3)?, created_ms: r.get(4)?,
        }))?;
        rows.collect()
    }
}
