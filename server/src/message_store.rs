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
//! What nobody fetched does not wait for good (ADR-0084): its ciphertext goes
//! `WAITING_SECONDS` after the message was accepted, and at once when the
//! recipient's account ends (`discard`). `sweep_unfetched` sees to the first,
//! and to the second where an account was ended by something else than this
//! server.
//!
//! A record goes 30 days after its ciphertext (`sweep_records`, ADR-0077)
//! when its recipient's app passes over a message that comes again, or the
//! recipient serves no more. Nothing the server sees proves that a sender has
//! the answer to a submission, and a retry after that time is stored as a new
//! message under a second sequence: an app that does not pass such a repeat
//! over (#1256) receives nothing after it, so the records of what was sent to
//! it stay until the account of the sender or recipient is deleted. So does
//! the record of a submission for several devices, which says nothing of the
//! other recipients. Records have a bound of their own (`SENDER_RECORDS`,
//! `SERVER_RECORDS`), as the acceptance records of group messages have.
//!
//! `ss_repeat_clients` holds the accounts whose app said in a read
//! (`repeats=1`, ADR-0077 point 3) that it passes such a repeat over. The row
//! goes with the account, and when the account is revoked; no read takes
//! it back, so reads that overlap, or one that only looks for a notification,
//! change nothing.
//!
//! One submission may hold a copy for each of several devices (ADR-0069): a
//! row for each, all with one sequence and one ID. One of them is the record
//! (`record`), one of the sender's own devices if there is one, since it goes
//! only with the sender's account. The others are deleted once their devices have them, so a submission leaves
//! one record however many devices there are. Every row holds the digest of
//! the whole submission (`request`), by which a retry is told apart.
//!
//! The storage quotas count only messages that wait, each copy as one, and
//! all devices of a member together. The totals are kept in
//! `ss_message_totals` (one row per sender and the row `SERVER` for the whole
//! server) instead of being summed over the table for every submission. They
//! are counted again from the table at start and after an account deletion.
//!
//! A message that waits carries in `wake` that its phone is still to be woken
//! for it (ADR-0102, `wake_marks`). The mark goes with the ciphertext.
//!
//! `prepare` takes the `ss_meta` lock itself. Every other function runs in
//! the caller's transaction, which holds it.
use sha2::Digest;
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
/// How long a message waits for its recipient's phone (ADR-0084): longer than
/// a group message (`groups::WAITING_SECONDS`), whose key it may carry. The
/// sender uses a group session for seven days after that; the other eight are
/// for a group message that was long on its way.
const WAITING_SECONDS: i64 = 45 * 24 * 3600;
const _: () = assert!(WAITING_SECONDS >= crate::groups::WAITING_SECONDS + 15 * 24 * 3600);
/// How many messages the sweep frees under the `ss_meta` lock at a time.
const PORTION: usize = 1000;
/// How long a record without ciphertext is kept at the least (ADR-0077).
const RECORD_SECONDS: i64 = 30 * 24 * 3600;
/// How many records are deleted under one hold of the `ss_meta` lock.
const RECORD_PORTION: i64 = 10_000;

/// Additive and idempotent, run at every start. A database of an older build
/// gains the digest, size and delivery time of each message, a nullable
/// ciphertext, the totals table, and keys that let copies share a sequence.
/// Delivered copies that an older build, which does not know them, kept are
/// dropped. The index of `sweep_records` is made here once, in seconds also
/// at the bound of records: made beside the server, its build and the
/// `ALTER TABLE` of a start that meets it would wait for each other.
/// What comes after it is about the time of acceptance: what an older build
/// stores gets it by default, what waits without one gets the time of this
/// start, and what an older build delivered loses it. The claims on group messages (`groups::SCHEMA`) begin their time in the same
/// transaction, so that no key among the 1:1 messages is older than they are.
/// The marks of whom to wake come last (ADR-0102): an older build does not know
/// them and leaves them on what was fetched while it ran.
const SCHEMA: &str = "ALTER TABLE ss_messages ADD COLUMN IF NOT EXISTS digest BYTEA, ADD COLUMN IF NOT EXISTS size INTEGER, ADD COLUMN IF NOT EXISTS delivered BIGINT, ALTER COLUMN ciphertext DROP NOT NULL; UPDATE ss_messages SET digest=sha256(ciphertext),size=octet_length(ciphertext) WHERE digest IS NULL AND ciphertext IS NOT NULL; CREATE INDEX IF NOT EXISTS ss_messages_waiting ON ss_messages(recipient,sequence) WHERE ciphertext IS NOT NULL; CREATE TABLE IF NOT EXISTS ss_message_totals(sender TEXT PRIMARY KEY,rows BIGINT NOT NULL CHECK(rows>=0),bytes BIGINT NOT NULL CHECK(bytes>=0),records BIGINT NOT NULL CHECK(records>=0)); ALTER TABLE ss_messages ADD COLUMN IF NOT EXISTS request BYTEA, ADD COLUMN IF NOT EXISTS record BOOLEAN NOT NULL DEFAULT true; DO $$BEGIN IF EXISTS(SELECT 1 FROM pg_constraint WHERE conrelid='ss_messages'::regclass AND contype='p' AND array_length(conkey,1)=1) THEN ALTER TABLE ss_messages DROP CONSTRAINT ss_messages_pkey, DROP CONSTRAINT ss_messages_sender_message_id_key, ADD PRIMARY KEY(sequence,recipient), ADD UNIQUE(sender,message_id,recipient); END IF; END$$; DELETE FROM ss_messages WHERE NOT record AND ciphertext IS NULL; CREATE TABLE IF NOT EXISTS ss_repeat_clients(account TEXT PRIMARY KEY REFERENCES ss_accounts(account)); CREATE INDEX IF NOT EXISTS ss_messages_delivered ON ss_messages(recipient,delivered,sequence) WHERE ciphertext IS NULL AND request IS NULL; ALTER TABLE ss_messages ADD COLUMN IF NOT EXISTS accepted BIGINT, ALTER COLUMN accepted SET DEFAULT extract(epoch FROM now())::bigint; UPDATE ss_messages SET accepted=CASE WHEN ciphertext IS NOT NULL THEN extract(epoch FROM now())::bigint END WHERE (ciphertext IS NULL)<>(accepted IS NULL); ALTER TABLE IF EXISTS gr_inbox ADD COLUMN IF NOT EXISTS accepted BIGINT NOT NULL DEFAULT extract(epoch FROM now())::bigint; ALTER TABLE ss_messages ADD COLUMN IF NOT EXISTS wake TEXT; CREATE INDEX IF NOT EXISTS ss_messages_wake ON ss_messages(recipient) WHERE wake IS NOT NULL; UPDATE ss_messages SET wake=NULL WHERE wake IS NOT NULL AND ciphertext IS NULL";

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

/// A read of `account` said that its app passes over a 1:1 message that
/// comes again under a new sequence. Only that it said so, not when.
pub(crate) async fn passes_repeats(
    conn: &mut PgConnection,
    account: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query("INSERT INTO ss_repeat_clients(account) VALUES($1) ON CONFLICT DO NOTHING")
        .bind(account)
        .execute(&mut *conn)
        .await?;
    Ok(())
}

/// Deletes what these accounts said about their apps. The table is not there
/// yet when an operator's command runs before the first start of this
/// release.
pub(crate) async fn forget_clients(
    conn: &mut PgConnection,
    accounts: &[String],
) -> Result<(), sqlx::Error> {
    let exists: bool =
        sqlx::query_scalar("SELECT to_regclass('public.ss_repeat_clients') IS NOT NULL")
            .fetch_one(&mut *conn)
            .await?;
    if exists {
        sqlx::query("DELETE FROM ss_repeat_clients WHERE account=ANY($1)")
            .bind(accounts)
            .execute(&mut *conn)
            .await?;
    }
    Ok(())
}

/// At start and hourly: what a revoked account (a replaced phone, a banned
/// member) said about its app is deleted. One that is set aside (`pending`)
/// may serve again and keeps it.
pub(crate) async fn sweep(pool: &PgPool) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM ss_repeat_clients c WHERE NOT EXISTS(SELECT 1 FROM ss_accounts s WHERE s.account=c.account AND s.mode<>'revoked')")
        .execute(pool)
        .await?;
    Ok(())
}

/// Every hour: the records of 1:1 messages delivered at least
/// `RECORD_SECONDS` ago to an account that a message under a second sequence
/// does no harm, because its app passes that over or nobody reads it
/// (ADR-0077, points 1, 3 and 4). A record always has its time: ciphertext
/// and `delivered` change in one statement in every build that frees one.
///
/// They are looked up account by account in `ss_messages_delivered`, so that
/// records that stay are never walked over, and without the `ss_meta` lock:
/// what may go once may go for good, since a revoked account never serves
/// again. One that is only set aside (`pending`) does, so its records stay
/// unless its app passes repeats over. They are
/// deleted in portions under the lock together with their count, by the whole
/// primary key: PostgreSQL knows a sequence alone for no unique one, and
/// without statistics would scan the table for it.
pub(crate) async fn sweep_records(pool: &PgPool) -> Result<u64, sqlx::Error> {
    let (mut swept, mut from) = (0, String::new());
    loop {
        let found: Vec<(i64, String)> = sqlx::query_as("SELECT m.sequence,a.account FROM (SELECT account FROM ss_repeat_clients WHERE account>=$3 UNION SELECT account FROM ss_accounts WHERE mode='revoked' AND account>=$3 ORDER BY account) a CROSS JOIN LATERAL (SELECT sequence FROM ss_messages WHERE recipient=a.account AND ciphertext IS NULL AND request IS NULL AND delivered<=extract(epoch FROM now())::bigint-$1 ORDER BY recipient,delivered,sequence LIMIT $2) m ORDER BY a.account LIMIT $2")
            .bind(RECORD_SECONDS)
            .bind(RECORD_PORTION)
            .bind(&from)
            .fetch_all(pool)
            .await?;
        let last = (found.len() as i64) < RECORD_PORTION;
        if let Some((_, account)) = found.last() {
            // It may have more of them than the portion held.
            from.clone_from(account);
            let (sequences, recipients): (Vec<i64>, Vec<String>) = found.into_iter().unzip();
            let mut tx = crate::groups::locked(pool).await?;
            let gone: i64 = sqlx::query_scalar("WITH gone AS (DELETE FROM ss_messages m USING unnest($1::bigint[],$2::text[]) f(sequence,recipient) WHERE m.sequence=f.sequence AND m.recipient=f.recipient RETURNING m.sender), per AS (SELECT sender,count(*) AS n FROM gone GROUP BY sender UNION ALL SELECT $3,count(*) FROM gone), changed AS (UPDATE ss_message_totals t SET records=greatest(t.records-per.n,0) FROM per WHERE t.sender=per.sender) SELECT count(*) FROM gone")
                .bind(sequences)
                .bind(recipients)
                .bind(SERVER)
                .fetch_one(&mut *tx)
                .await?;
            tx.commit().await?;
            swept += gone as u64;
        }
        if last {
            return Ok(swept);
        }
    }
}

/// Whether the table holds copies. An operator's command may run on a
/// database that no server of this release has opened yet, in which every
/// row is a record.
async fn holds_copies(conn: &mut PgConnection) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM pg_attribute WHERE attrelid='ss_messages'::regclass AND attname='record' AND NOT attisdropped)")
        .fetch_one(&mut *conn)
        .await
}

/// Counts the totals again from the table.
pub(crate) async fn recount(conn: &mut PgConnection) -> Result<(), sqlx::Error> {
    let (each, all) = if holds_copies(conn).await? {
        ("INSERT INTO ss_message_totals SELECT sender,count(*) FILTER(WHERE ciphertext IS NOT NULL),coalesce(sum(size) FILTER(WHERE ciphertext IS NOT NULL),0)::bigint,count(*) FILTER(WHERE record) FROM ss_messages GROUP BY sender",
         "INSERT INTO ss_message_totals SELECT $1,count(*) FILTER(WHERE ciphertext IS NOT NULL),coalesce(sum(size) FILTER(WHERE ciphertext IS NOT NULL),0)::bigint,count(*) FILTER(WHERE record) FROM ss_messages")
    } else {
        ("INSERT INTO ss_message_totals SELECT sender,count(*) FILTER(WHERE ciphertext IS NOT NULL),coalesce(sum(size) FILTER(WHERE ciphertext IS NOT NULL),0)::bigint,count(*) FROM ss_messages GROUP BY sender",
         "INSERT INTO ss_message_totals SELECT $1,count(*) FILTER(WHERE ciphertext IS NOT NULL),coalesce(sum(size) FILTER(WHERE ciphertext IS NOT NULL),0)::bigint,count(*) FROM ss_messages")
    };
    sqlx::query("DELETE FROM ss_message_totals")
        .execute(&mut *conn)
        .await?;
    sqlx::query(each).execute(&mut *conn).await?;
    sqlx::query(all).bind(SERVER).execute(&mut *conn).await?;
    Ok(())
}

/// The totals of the whole server, then of the member whose device `sender`
/// is, all its devices together.
pub(crate) async fn totals(
    conn: &mut PgConnection,
    sender: &str,
) -> Result<(Totals, Totals), sqlx::Error> {
    let member = crate::devices::siblings(&mut *conn, sender).await?;
    let found: Vec<(bool, i64, i64, i64)> = sqlx::query_as(
        "SELECT sender=$1,rows,bytes,records FROM ss_message_totals WHERE sender=$1 OR sender=ANY($2)",
    )
    .bind(SERVER)
    .bind(&member)
    .fetch_all(&mut *conn)
    .await?;
    let of = |server: bool| {
        found
            .iter()
            .filter(|row| row.0 == server)
            .fold(Totals::default(), |sum, row| Totals {
                rows: sum.rows + row.1,
                bytes: sum.bytes + row.2,
                records: sum.records + row.3,
            })
    };
    Ok((of(true), of(false)))
}

/// Whether one more submission of `copies` messages with `size` bytes in all
/// fits: from a member whose totals are `sent`, on a server whose totals are
/// `server`.
pub(crate) fn fits(server: Totals, sent: Totals, copies: i64, size: i64) -> bool {
    copies <= SERVER_ROWS.saturating_sub(server.rows)
        && copies <= SENDER_ROWS.saturating_sub(sent.rows)
        && size <= SENDER_BYTES.saturating_sub(sent.bytes)
        && size <= SERVER_BYTES.saturating_sub(server.bytes)
        && server.records < SERVER_RECORDS
        && sent.records < SENDER_RECORDS
}

/// One submission: the ciphertext for each recipient and the wake it asks
/// for, the record first.
pub(crate) struct Upload<'a> {
    pub sender: &'a str,
    pub id: &'a str,
    pub copies: Vec<(&'a str, &'a [u8], crate::push_relay::WakeKind)>,
    /// The digest of the whole submission when it is one for several
    /// devices; `None` for a plain message to one account.
    pub request: Option<Vec<u8>>,
}

/// Stores every copy under the next sequence, or refuses all of them.
pub(crate) async fn store(
    conn: &mut PgConnection,
    upload: Upload<'_>,
) -> Result<i64, crate::Failure> {
    let Upload {
        sender,
        id,
        copies,
        request,
    } = upload;
    let size: i64 = copies.iter().map(|(_, bytes, _)| bytes.len() as i64).sum();
    // Only messages that wait count against the storage quotas; the
    // records of all messages have a bound of their own (issue #405).
    let (server, sent) = totals(conn, sender).await?;
    if !fits(server, sent, copies.len() as i64, size) {
        return Err(crate::Failure(
            axum::http::StatusCode::INSUFFICIENT_STORAGE,
            "quota_exceeded",
        ));
    }
    // One time for all copies: they also go together (`sweep_unfetched`).
    let (sequence, accepted): (i64, i64) = sqlx::query_as("UPDATE ss_meta SET sequence=sequence+1 WHERE id=1 RETURNING sequence,floor(extract(epoch FROM clock_timestamp()))::bigint")
        .fetch_one(&mut *conn)
        .await?;
    for (index, (recipient, bytes, wake)) in copies.iter().copied().enumerate() {
        let (a, b) = if sender < recipient {
            (sender, recipient)
        } else {
            (recipient, sender)
        };
        sqlx::query("INSERT INTO ss_conversations VALUES($1,$2) ON CONFLICT DO NOTHING")
            .bind(a)
            .bind(b)
            .execute(&mut *conn)
            .await?;
        sqlx::query("INSERT INTO ss_messages(sequence,sender,recipient,message_id,ciphertext,first_account,second_account,digest,size,request,record,accepted,wake) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)")
            .bind(sequence)
            .bind(sender)
            .bind(recipient)
            .bind(id)
            .bind(bytes)
            .bind(a)
            .bind(b)
            .bind(sha2::Sha256::digest(bytes).to_vec())
            .bind(bytes.len() as i32)
            .bind(&request)
            .bind(index == 0)
            .bind(accepted)
            .bind(wake.column())
            .execute(&mut *conn)
            .await?;
    }
    sqlx::query("INSERT INTO ss_message_totals VALUES($1,$3,$4,1),($2,$3,$4,1) ON CONFLICT(sender) DO UPDATE SET rows=ss_message_totals.rows+EXCLUDED.rows,bytes=ss_message_totals.bytes+EXCLUDED.bytes,records=ss_message_totals.records+1")
        .bind(SERVER)
        .bind(sender)
        .bind(copies.len() as i64)
        .bind(size)
        .execute(&mut *conn)
        .await?;
    Ok(sequence)
}

/// What waited loses its ciphertext, and what else `$clear` names: the
/// messages and bytes freed of each sender, and the recipients and sequences of the
/// copies that are not records (`$copies`, from the column `$record`).
macro_rules! freed {
    ($which:literal, $clear:literal, $record:literal, $copies:literal) => {
        concat!("WITH freed AS (UPDATE ss_messages SET ciphertext=NULL,", $clear, "delivered=extract(epoch FROM clock_timestamp())::bigint WHERE ", $which, " AND ciphertext IS NOT NULL RETURNING sender,recipient,size,sequence", $record, ") SELECT sender,count(*),coalesce(sum(size),0)::bigint,", $copies, " FROM freed GROUP BY sender")
    };
    ($which:literal, $clear:literal) => {
        freed!($which, $clear, ",record", "coalesce(array_agg(recipient ORDER BY recipient,sequence) FILTER(WHERE NOT record),'{}'),coalesce(array_agg(sequence ORDER BY recipient,sequence) FILTER(WHERE NOT record),'{}')")
    };
}
/// Everything for a recipient up to a sequence.
const FREE: &str = freed!("recipient=$1 AND sequence<=$2", "accepted=NULL,wake=NULL,");
/// The messages for these recipients with these sequences, in pairs.
const FREE_THESE: &str = freed!(
    "(recipient,sequence) IN (SELECT * FROM unnest($1::text[],$2::bigint[]))",
    "accepted=NULL,wake=NULL,"
);
/// As `FREE`, in a table without marks of whom to wake (before release 62).
const FREE_UNMARKED: &str = freed!("recipient=$1 AND sequence<=$2", "accepted=NULL,");
/// As `FREE`, in a table without times of acceptance (before release 55).
const FREE_UNTIMED: &str = freed!("recipient=$1 AND sequence<=$2", "");
/// As `FREE_UNTIMED`, in a table that holds no copies yet either.
const FREE_WITHOUT_COPIES: &str = freed!(
    "recipient=$1 AND sequence<=$2",
    "",
    "",
    "'{}'::text[],'{}'::bigint[]"
);

/// The recipient's phone has stored everything up to `after`: the ciphertext
/// of what waited for it up to there is deleted and stops counting. The
/// records stay for now; a copy that is not the record goes whole.
pub(crate) async fn acknowledge(
    conn: &mut PgConnection,
    recipient: &str,
    after: i64,
) -> Result<(), sqlx::Error> {
    free(conn, FREE, recipient, after).await
}

/// Nobody will read what waits for `recipient`: all of it is freed, and it
/// gives up its claims on group messages. Also for an operator's command on a
/// database that no server of this release has opened yet. One from before
/// this store has no totals; its first `sweep_unfetched` frees it.
pub(crate) async fn discard(conn: &mut PgConnection, recipient: &str) -> Result<(), sqlx::Error> {
    let (counted, timed, marked): (bool, bool, bool) = sqlx::query_as("SELECT to_regclass('public.ss_message_totals') IS NOT NULL,EXISTS(SELECT 1 FROM pg_attribute WHERE attrelid=to_regclass('public.ss_messages') AND attname='accepted' AND NOT attisdropped),EXISTS(SELECT 1 FROM pg_attribute WHERE attrelid=to_regclass('public.ss_messages') AND attname='wake' AND NOT attisdropped)")
        .fetch_one(&mut *conn)
        .await?;
    crate::groups::discard(conn, recipient).await?;
    if !counted {
        return Ok(());
    }
    let query = if marked {
        FREE
    } else if timed {
        FREE_UNMARKED
    } else if holds_copies(conn).await? {
        FREE_UNTIMED
    } else {
        FREE_WITHOUT_COPIES
    };
    free(conn, query, recipient, i64::MAX).await
}

async fn free(
    conn: &mut PgConnection,
    query: &'static str,
    recipient: &str,
    after: i64,
) -> Result<(), sqlx::Error> {
    let freed = sqlx::query_as(query).bind(recipient).bind(after);
    let freed = freed.fetch_all(&mut *conn).await?;
    settle(conn, freed).await
}

/// Every hour: frees what has waited for `WAITING_SECONDS`, and what waits for
/// an account that ended without `discard`. With `grouped`, group messages past
/// their time go first, by the same moment, and if that fails nothing goes: a
/// key they need may be among the 1:1 messages. Which messages go is looked up
/// without the `ss_meta` lock, and they are freed under it in portions, the
/// oldest first, so that requests go on in between.
pub(crate) async fn sweep_unfetched(pool: &PgPool, grouped: bool) -> Result<(), sqlx::Error> {
    // One moment for every message: two of the same age go together.
    let now: i64 = sqlx::query_scalar("SELECT extract(epoch FROM clock_timestamp())::bigint")
        .fetch_one(pool)
        .await?;
    if grouped {
        crate::groups::sweep_unfetched(pool, now).await?;
    }
    let found: Vec<(String, i64)> = sqlx::query_as("SELECT m.recipient,m.sequence FROM ss_messages m JOIN ss_accounts a ON a.account=m.recipient WHERE m.ciphertext IS NOT NULL AND (a.mode='revoked' OR m.accepted<=$1) ORDER BY m.sequence")
        .bind(now - WAITING_SECONDS)
        .fetch_all(pool)
        .await?;
    for portion in found.chunks(PORTION) {
        let (recipients, sequences): (Vec<&str>, Vec<i64>) =
            portion.iter().map(|(who, at)| (who.as_str(), *at)).unzip();
        let mut tx = pool.begin().await?;
        sqlx::query("SELECT id FROM ss_meta WHERE id=1 FOR UPDATE")
            .execute(&mut *tx)
            .await?;
        let freed = sqlx::query_as(FREE_THESE).bind(recipients).bind(sequences);
        let freed = freed.fetch_all(&mut *tx).await?;
        settle(&mut tx, freed).await?;
        tx.commit().await?;
    }
    Ok(())
}

/// What one sender's freed messages come to (`freed!`).
type Freed = (String, i64, i64, Vec<String>, Vec<i64>);

/// What was freed stops counting, and the copies that are not records go.
async fn settle(conn: &mut PgConnection, freed: Vec<Freed>) -> Result<(), sqlx::Error> {
    if freed.is_empty() {
        return Ok(());
    }
    let (mut senders, mut rows, mut bytes) = (vec![SERVER.to_owned()], vec![0i64], vec![0i64]);
    let (mut recipients, mut copies) = (Vec::new(), Vec::new());
    for (sender, count, size, to, sequences) in freed {
        rows[0] += count;
        bytes[0] += size;
        senders.push(sender);
        rows.push(count);
        bytes.push(size);
        recipients.extend(to);
        copies.extend(sequences);
    }
    if !copies.is_empty() {
        sqlx::query("DELETE FROM ss_messages WHERE (recipient,sequence) IN (SELECT * FROM unnest($1::text[],$2::bigint[]))")
            .bind(recipients)
            .bind(copies)
            .execute(&mut *conn)
            .await?;
    }
    // The totals never go below zero, even if they were counted wrong.
    sqlx::query("UPDATE ss_message_totals t SET rows=greatest(t.rows-f.rows,0),bytes=greatest(t.bytes-f.bytes,0) FROM unnest($1::text[],$2::bigint[],$3::bigint[]) AS f(sender,rows,bytes) WHERE t.sender=f.sender")
        .bind(senders)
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
        assert!(fits(none, none, 1, 16384));
        let waiting = |rows, bytes| Totals {
            rows,
            bytes,
            records: rows,
        };
        assert!(!fits(none, waiting(SENDER_ROWS, 0), 1, 1));
        assert!(!fits(waiting(SERVER_ROWS, 0), none, 1, 1));
        assert!(fits(none, waiting(1, SENDER_BYTES - 1), 1, 1));
        assert!(!fits(none, waiting(1, SENDER_BYTES - 1), 1, 2));
        assert!(!fits(waiting(1, SERVER_BYTES), none, 1, 1));
        // Every copy counts.
        assert!(fits(none, waiting(SENDER_ROWS - 9, 0), 9, 9));
        assert!(!fits(none, waiting(SENDER_ROWS - 8, 0), 9, 9));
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
            1,
            1
        ));
        assert!(!fits(none, delivered(SENDER_RECORDS), 1, 1));
        assert!(!fits(delivered(SERVER_RECORDS), none, 1, 1));
    }
}
