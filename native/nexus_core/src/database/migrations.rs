use rusqlite::{Connection, Error, TransactionBehavior};

use super::schema::SCHEMA_V1;

pub const CURRENT_SCHEMA_VERSION: i64 = 1;

pub(super) fn apply_migrations(connection: &mut Connection) -> rusqlite::Result<()> {
    let current_version: i64 =
        connection.pragma_query_value(None, "user_version", |row| row.get(0))?;

    if current_version > CURRENT_SCHEMA_VERSION {
        return Err(Error::InvalidQuery);
    }

    if current_version < 1 {
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;

        transaction.execute_batch(SCHEMA_V1)?;

        transaction.pragma_update(None, "user_version", CURRENT_SCHEMA_VERSION)?;

        transaction.commit()?;
    }

    Ok(())
}
