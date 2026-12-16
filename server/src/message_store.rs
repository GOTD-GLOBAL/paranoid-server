//! What the 1:1 message store keeps (issue #405).
//!
//! A message waits in `ss_messages` with its ciphertext until the
//! recipient's phone acknowledges it: a request with `after` says that the
//! phone has stored everything up to that sequence. The ciphertext of what it
//! acknowledged is deleted at once. The row stays as the record that the
//! message was accepted, with the digest and size of the ciphertext, so that
//! an exact retry of the sender is answered with its sequence whenever it
//! comes.
//!
//! Records are not deleted. Nothing the server sees proves that a sender has
//! the answer to a submission, and a retry stored as a new message would give
//! the message a second sequence: the recipient's phone refuses that and
//! nothing after it. A record goes only with the account of its sender or
//! recipient. Records have a bound of their own instead (`SENDER_RECORDS`,
//! `SERVER_RECORDS`), as the acceptance records of group messages have.
//!
//! The storage quotas count only messages that wait. The totals are kept in
//! `ss_message_totals` (one row per sender and the row `SERVER` for the whole
//! server) instead of being summed over the table for every submission. They
//! are counted again from the table at start and after an account deletion.
//!
//! `prepare` takes the `ss_meta` lock itself. Every other function runs in
//! the caller's transaction, which holds it.
use sqlx::{PgConnection, PgPool};

/// The totals row of the whole server. Accounts are 64 hex digits, so it
/// cannot be one.
pub(crate) const SERVER: &str = "server";
/// Messages that wait, per sender and per server, and their ciphertext
/// (docs/protocol/transport.md#limits).
pub(crate) const SENDER_ROWS: i64 = 10_000;
pub(crate) const SENDER_BYTES: i64 = 16 << 20;
pub(crate) const SERVER_ROWS: i64 = 100_000;
pub(crate) const SERVER_BYTES: i64 = 256 << 20;
/// Records, delivered or waiting: a record is a few hundred bytes and
/// outlives its message, so it has a bound of its own, the same as for
/// group messages.
pub(crate) const SENDER_RECORDS: i64 = 200_000;
pub(crate) const SERVER_RECORDS: i64 = 5_000_000;

/// Additive and idempotent, run at every start. A database of an older build
/// gains the digest, size and delivery time of each message, a nullable
/// ciphertext and the totals table.
const SCHEMA: &str = "ALTER TABLE ss_messages ADD COLUMN IF NOT EXISTS digest BYTEA, ADD COLUMN IF NOT EXISTS size INTEGER, ADD COLUMN IF NOT EXISTS delivered BIGINT, ALTER COLUMN ciphertext DROP NOT NULL; UPDATE ss_messages SET digest=sha256(ciphertext),size=octet_length(ciphertext) WHERE digest IS NULL AND ciphertext IS NOT NULL; CREATE INDEX IF NOT EXISTS ss_messages_waiting ON ss_messages(recipient,sequence) WHERE ciphertext IS NOT NULL; CREATE TABLE IF NOT EXISTS ss_message_totals(sender TEXT PRIMARY KEY,rows BIGINT NOT NULL CHECK(rows>=0),bytes BIGINT NOT NULL CHECK(bytes>=0),records BIGINT NOT NULL CHECK(records>=0))";

/// Messages and bytes that wait, and records kept.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Totals {
    pub rows: i64,
    pub bytes: i64,
    pub records: i64,
}

/// Brings the schema up to date and counts the totals, under the `ss_meta`
/// lock so that no submission runs in between.
pub(crate) async fn prepare(pool: &PgPool) -> Result<(), sqlx::Error> {
    let mut tx = pool.begin().await?;
    sqlx::query("SELECT id FROM ss_meta WHERE id=1 FOR UPDATE")
        .execute(&mut *tx)
        .await?;
    sqlx::raw_sql(SCHEMA).execute(&mut *tx).await?;
    recount(&mut tx).await?;
    tx.commit().await
}

/// Counts the totals again from the table.
pub(crate) async fn recount(conn: &mut PgConnection) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM ss_message_totals")
        .execute(&mut *conn)
        .await?;
    sqlx::query("INSERT INTO ss_message_totals SELECT sender,count(*) FILTER(WHERE ciphertext IS NOT NULL),coalesce(sum(size) FILTER(WHERE ciphertext IS NOT NULL),0)::bigint,count(*) FROM ss_messages GROUP BY sender")
        .execute(&mut *conn)
        .await?;
    sqlx::query("INSERT INTO ss_message_totals SELECT $1,count(*) FILTER(WHERE ciphertext IS NOT NULL),coalesce(sum(size) FILTER(WHERE ciphertext IS NOT NULL),0)::bigint,count(*) FROM ss_messages")
        .bind(SERVER)
        .execute(&mut *conn)
        .await?;
    Ok(())
}

/// The totals of the whole server, then of `sender`.
pub(crate) async fn totals(
    conn: &mut PgConnection,
    sender: &str,
) -> Result<(Totals, Totals), sqlx::Error> {
    let found: Vec<(String, i64, i64, i64)> = sqlx::query_as(
        "SELECT sender,rows,bytes,records FROM ss_message_totals WHERE sender=$1 OR sender=$2",
    )
    .bind(SERVER)
    .bind(sender)
    .fetch_all(&mut *conn)
    .await?;
    let of = |name: &str| {
        found
            .iter()
            .find(|row| row.0 == name)
            .map(|row| Totals {
                rows: row.1,
                bytes: row.2,
                records: row.3,
            })
            .unwrap_or_default()
    };
    Ok((of(SERVER), of(sender)))
}

/// Whether one more message of `size` bytes fits: from a sender whose
/// totals are `sent`, on a server whose totals are `server`.
pub(crate) fn fits(server: Totals, sent: Totals, size: i64) -> bool {
    server.rows < SERVER_ROWS
        && sent.rows < SENDER_ROWS
        && size <= SENDER_BYTES.saturating_sub(sent.bytes)
        && size <= SERVER_BYTES.saturating_sub(server.bytes)
        && server.records < SERVER_RECORDS
        && sent.records < SENDER_RECORDS
}

/// A message of `size` bytes from `sender` starts to wait.
pub(crate) async fn stored(
    conn: &mut PgConnection,
    sender: &str,
    size: i64,
) -> Result<(), sqlx::Error> {
    sqlx::query("INSERT INTO ss_message_totals VALUES($1,1,$3,1),($2,1,$3,1) ON CONFLICT(sender) DO UPDATE SET rows=ss_message_totals.rows+1,bytes=ss_message_totals.bytes+EXCLUDED.bytes,records=ss_message_totals.records+1")
        .bind(SERVER)
        .bind(sender)
        .bind(size)
        .execute(&mut *conn)
        .await?;
    Ok(())
}

/// The recipient's phone has stored everything up to `after`: the ciphertext
/// of what waited for it up to there is deleted and stops counting. The
/// records stay.
pub(crate) async fn acknowledge(
    conn: &mut PgConnection,
    recipient: &str,
    after: i64,
) -> Result<(), sqlx::Error> {
    let freed: Vec<(String, i64, i64)> = sqlx::query_as("WITH freed AS (UPDATE ss_messages SET ciphertext=NULL,delivered=extract(epoch FROM clock_timestamp())::bigint WHERE recipient=$1 AND sequence<=$2 AND ciphertext IS NOT NULL RETURNING sender,size) SELECT sender,count(*),coalesce(sum(size),0)::bigint FROM freed GROUP BY sender")
        .bind(recipient)
        .bind(after)
        .fetch_all(&mut *conn)
        .await?;
    if freed.is_empty() {
        return Ok(());
    }
    let (mut rows, mut bytes) = (0i64, 0i64);
    for (sender, count, size) in &freed {
        rows += count;
        bytes += size;
        forget(conn, sender, *count, *size).await?;
    }
    forget(conn, SERVER, rows, bytes).await
}

async fn forget(
    conn: &mut PgConnection,
    sender: &str,
    rows: i64,
    bytes: i64,
) -> Result<(), sqlx::Error> {
    // The totals never go below zero, even if they were counted wrong.
    sqlx::query("UPDATE ss_message_totals SET rows=greatest(rows-$2,0),bytes=greatest(bytes-$3,0) WHERE sender=$1")
        .bind(sender)
        .bind(rows)
        .bind(bytes)
        .execute(&mut *conn)
        .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_message_fits_until_a_waiting_quota_or_the_record_bound_is_reached() {
        let none = Totals::default();
        assert!(fits(none, none, 16384));
        let waiting = |rows, bytes| Totals {
            rows,
            bytes,
            records: rows,
        };
        assert!(!fits(none, waiting(SENDER_ROWS, 0), 1));
        assert!(!fits(waiting(SERVER_ROWS, 0), none, 1));
        assert!(fits(none, waiting(1, SENDER_BYTES - 1), 1));
        assert!(!fits(none, waiting(1, SENDER_BYTES - 1), 2));
        assert!(!fits(waiting(1, SERVER_BYTES), none, 1));
        // Delivered messages take no place among those that wait, but
        // their records are counted.
        let delivered = |records| Totals {
            rows: 0,
            bytes: 0,
            records,
        };
        assert!(fits(
            delivered(SERVER_RECORDS - 1),
            delivered(SENDER_RECORDS - 1),
            1
        ));
        assert!(!fits(none, delivered(SENDER_RECORDS), 1));
        assert!(!fits(delivered(SERVER_RECORDS), none, 1));
    }
}
