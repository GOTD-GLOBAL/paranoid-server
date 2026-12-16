//! Encrypted attachment objects (ADR-0019, docs/protocol/transport.md).
//!
//! An object is the ciphertext of one file, stored in chunks of at most
//! [`CHUNK`] plaintext bytes plus the 16-byte tag. The server knows only the
//! sender, the recipient and the padded size. It keeps a finished object
//! until the recipient says it has it, at most [`KEEP_SECONDS`], and an
//! unfinished one for [`OPEN_SECONDS`]. Every function runs inside the
//! caller's transaction, which holds the `ss_meta` lock.
use crate::{invalid, Failure};
use axum::http::StatusCode;
use serde_json::{json, Value};
use sqlx::PgConnection;

/// Plaintext bytes in every chunk but the last.
pub(crate) const CHUNK: i64 = 1 << 20;
/// Authentication tag added to every chunk.
pub(crate) const TAG: i64 = 16;
/// Largest padded object: 100 MiB of file plus at most 5 % padding.
pub(crate) const MAX_SIZE: i64 = 110_100_480;
/// A finished object nobody received is deleted after 30 days.
pub(crate) const KEEP_SECONDS: i64 = 30 * 24 * 3600;
/// An unfinished upload is deleted seven days after it started.
pub(crate) const OPEN_SECONDS: i64 = 7 * 24 * 3600;
/// Unfinished uploads one member may have at a time.
pub(crate) const OPEN_PER_MEMBER: i64 = 8;
/// Smallest padded object, and the step every padded size is a multiple
/// of (docs/protocol/messaging.md): nothing is reserved below it, so the
/// byte quota also bounds the number of rows.
pub(crate) const MIN_SIZE: i64 = 4096;
/// Objects one member and the whole server may hold, finished or not.
pub(crate) const OBJECTS_PER_MEMBER: i64 = 1000;
pub(crate) const OBJECTS_PER_SERVER: i64 = 100_000;
/// Request body limit of a chunk upload.
pub(crate) const BODY_LIMIT: usize = (CHUNK + TAG) as usize + 1024;

/// The column `albums` is added only when it is missing: `ALTER TABLE`
/// takes the table's exclusive lock even when the column is there, and a
/// start would then deadlock with work a running instance does on it.
pub(crate) const SCHEMA: &str = "CREATE TABLE IF NOT EXISTS ss_attachments(id TEXT PRIMARY KEY,sender TEXT NOT NULL REFERENCES ss_accounts(account),recipient TEXT NOT NULL REFERENCES ss_accounts(account),size BIGINT NOT NULL CHECK(size BETWEEN 1 AND 110100480),chunks INTEGER NOT NULL CHECK(chunks BETWEEN 1 AND 105),created BIGINT NOT NULL CHECK(created>0),completed BIGINT); CREATE INDEX IF NOT EXISTS ss_attachments_sender ON ss_attachments(sender); CREATE INDEX IF NOT EXISTS ss_attachments_recipient ON ss_attachments(recipient); CREATE TABLE IF NOT EXISTS ss_attachment_chunks(id TEXT NOT NULL REFERENCES ss_attachments(id) ON DELETE CASCADE,chunk INTEGER NOT NULL CHECK(chunk>=0),bytes BYTEA NOT NULL,PRIMARY KEY(id,chunk)); CREATE TABLE IF NOT EXISTS ss_attachment_clients(account TEXT PRIMARY KEY REFERENCES ss_accounts(account),since BIGINT NOT NULL CHECK(since>0)); CREATE TABLE IF NOT EXISTS ss_album_clients(account TEXT PRIMARY KEY REFERENCES ss_accounts(account)); DO $$BEGIN IF NOT EXISTS(SELECT 1 FROM pg_attribute WHERE attrelid='ss_attachments'::regclass AND attname='albums' AND NOT attisdropped) THEN ALTER TABLE ss_attachments ADD COLUMN albums BOOLEAN NOT NULL DEFAULT false; END IF; END$$";

/// Storage limits set by the operator.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// Bytes one member may have stored as sender.
    pub member: i64,
    /// Bytes the whole server may store.
    pub server: i64,
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            member: 1 << 30,
            server: 20 << 30,
        }
    }
}
impl Limits {
    /// From `PARANOID_ATTACHMENT_MEMBER_MB` and `PARANOID_ATTACHMENT_SERVER_MB`;
    /// a missing variable keeps the default, `0` turns attachments off.
    pub fn from_env() -> Result<Self, String> {
        let mut limits = Self::default();
        for (name, field) in [
            ("PARANOID_ATTACHMENT_MEMBER_MB", &mut limits.member),
            ("PARANOID_ATTACHMENT_SERVER_MB", &mut limits.server),
        ] {
            if let Ok(value) = std::env::var(name) {
                let mb: i64 = value
                    .parse()
                    .ok()
                    .filter(|mb| (0..=16 << 20).contains(mb))
                    .ok_or_else(|| format!("{name} must be a whole number of megabytes"))?;
                *field = mb << 20;
            }
        }
        Ok(limits)
    }
}

/// Number of chunks of a padded object.
pub(crate) fn chunks(size: i64) -> i64 {
    (size + CHUNK - 1) / CHUNK
}

/// Ciphertext length of chunk `index` of a padded object of `size` bytes.
pub(crate) fn chunk_len(size: i64, index: i64) -> i64 {
    let last = chunks(size) - 1;
    if index < last {
        CHUNK + TAG
    } else {
        size - last * CHUNK + TAG
    }
}

fn canonical_id(id: &str) -> bool {
    uuid::Uuid::parse_str(id).is_ok_and(|u| u.to_string() == id)
}

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

fn unknown() -> Failure {
    Failure(StatusCode::NOT_FOUND, "attachment_unknown")
}

#[derive(serde::Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
enum Request {
    /// Reserve an object for `recipient`.
    Create {
        id: String,
        recipient: String,
        size: i64,
    },
    /// Every chunk is stored; the recipient may read it from now on.
    Complete { id: String },
    /// The recipient needs the object no more: it goes. `sender`, when
    /// given, must be the object's sender (a release without download,
    /// where the recipient has not checked the file against its message).
    Received {
        id: String,
        #[serde(default)]
        sender: Option<String>,
    },
    /// The sender gives up an object, finished or not.
    Cancel { id: String },
    /// The caller's app takes attachments: objects may be reserved for it.
    Capable,
    /// The caller's app reads albums (ADR-0042): a reservation for it
    /// answers `albums: true`. A struct variant, so that unknown fields
    /// are refused.
    AlbumsCapable {},
}

/// `(sender, recipient, size, chunks, completed)` of an object.
type Row = (String, String, i64, i32, Option<i64>);

async fn row(conn: &mut PgConnection, id: &str) -> Result<Option<Row>, sqlx::Error> {
    sqlx::query_as("SELECT sender,recipient,size,chunks,completed FROM ss_attachments WHERE id=$1")
        .bind(id)
        .fetch_optional(&mut *conn)
        .await
}

async fn active(conn: &mut PgConnection, account: &str) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM ss_accounts WHERE account=$1 AND mode='active')",
    )
    .bind(account)
    .fetch_one(&mut *conn)
    .await
}

/// `POST /v2/attachments`.
pub(crate) async fn control(
    conn: &mut PgConnection,
    limits: Limits,
    caller: &str,
    body: &[u8],
) -> Result<Value, Failure> {
    let request: Request = serde_json::from_slice(body).map_err(|_| invalid())?;
    match request {
        Request::Create {
            id,
            recipient,
            size,
        } => {
            if !canonical_id(&id)
                || !paranoid_key_protocol::hex32(&recipient)
                || recipient == caller
                || !(MIN_SIZE..=MAX_SIZE).contains(&size)
                || size % MIN_SIZE != 0
            {
                return Err(invalid());
            }
            let earlier: Option<(String, String, i64, Option<i64>, bool)> = sqlx::query_as(
                "SELECT sender,recipient,size,completed,albums FROM ss_attachments WHERE id=$1",
            )
            .bind(&id)
            .fetch_optional(&mut *conn)
            .await?;
            if let Some((sender, old_recipient, old_size, completed, albums)) = earlier {
                // An exact retry answers as the first request did; `albums`
                // is the one stored with the reservation (ADR-0042).
                if sender != caller || old_recipient != recipient || old_size != size {
                    return Err(Failure(StatusCode::CONFLICT, "idempotency_conflict"));
                }
                return Ok(
                    json!({"id":id,"chunks":chunks(size),"completed":completed.is_some(),"albums":albums}),
                );
            }
            if limits.member == 0 || limits.server == 0 {
                return Err(Failure(StatusCode::NOT_FOUND, "attachments_disabled"));
            }
            // Only an app that said it takes attachments gets one (ADR-0019):
            // refused before any byte, so no quota is used.
            let capable: bool = sqlx::query_scalar(
                "SELECT EXISTS(SELECT 1 FROM ss_attachment_clients WHERE account=$1)",
            )
            .bind(&recipient)
            .fetch_one(&mut *conn)
            .await?;
            if !active(conn, &recipient).await? {
                let retired: bool = sqlx::query_scalar(
                    "SELECT EXISTS(SELECT 1 FROM id_bindings WHERE account=$1 AND retired)",
                )
                .bind(&recipient)
                .fetch_one(&mut *conn)
                .await?;
                return Err(if retired {
                    Failure(StatusCode::CONFLICT, "recipient_retired")
                } else {
                    Failure(StatusCode::CONFLICT, "recipient_removed")
                });
            }
            if !capable {
                return Err(Failure(StatusCode::CONFLICT, "recipient_unsupported"));
            }
            let (used, mine, open, all, held): (i64, i64, i64, i64, i64) = sqlx::query_as(
                "SELECT coalesce(sum(size),0)::bigint,coalesce(sum(size) FILTER(WHERE sender=$1),0)::bigint,count(*) FILTER(WHERE sender=$1 AND completed IS NULL),count(*),count(*) FILTER(WHERE sender=$1) FROM ss_attachments",
            )
            .bind(caller)
            .fetch_one(&mut *conn)
            .await?;
            if open >= OPEN_PER_MEMBER {
                return Err(Failure(StatusCode::TOO_MANY_REQUESTS, "too_many_uploads"));
            }
            if size > limits.member.saturating_sub(mine)
                || size > limits.server.saturating_sub(used)
                || held >= OBJECTS_PER_MEMBER
                || all >= OBJECTS_PER_SERVER
            {
                return Err(Failure(StatusCode::INSUFFICIENT_STORAGE, "quota_exceeded"));
            }
            // Whether the recipient's app reads albums, decided now and kept
            // with the reservation (ADR-0042), in the same statement.
            let albums: bool = sqlx::query_scalar("INSERT INTO ss_attachments(id,sender,recipient,size,chunks,created,albums) VALUES($1,$2,$3,$4,$5,$6,EXISTS(SELECT 1 FROM ss_album_clients WHERE account=$3)) RETURNING albums")
                .bind(&id)
                .bind(caller)
                .bind(&recipient)
                .bind(size)
                .bind(chunks(size) as i32)
                .bind(now())
                .fetch_one(&mut *conn)
                .await?;
            Ok(json!({"id":id,"chunks":chunks(size),"completed":false,"albums":albums}))
        }
        Request::Complete { id } => {
            let (sender, _, _, count, completed) = row(conn, &id).await?.ok_or_else(unknown)?;
            if sender != caller {
                return Err(unknown());
            }
            if completed.is_none() {
                let stored: i64 =
                    sqlx::query_scalar("SELECT count(*) FROM ss_attachment_chunks WHERE id=$1")
                        .bind(&id)
                        .fetch_one(&mut *conn)
                        .await?;
                if stored != i64::from(count) {
                    return Err(Failure(StatusCode::CONFLICT, "attachment_incomplete"));
                }
                sqlx::query("UPDATE ss_attachments SET completed=$2 WHERE id=$1")
                    .bind(&id)
                    .bind(now())
                    .execute(&mut *conn)
                    .await?;
            }
            Ok(json!({"id":id,"completed":true}))
        }
        Request::Capable => {
            sqlx::query("INSERT INTO ss_attachment_clients(account,since) VALUES($1,$2) ON CONFLICT(account) DO NOTHING")
                .bind(caller)
                .bind(now())
                .execute(&mut *conn)
                .await?;
            Ok(json!({"capable":true}))
        }
        Request::AlbumsCapable {} => {
            // Only that it said so, not when (ADR-0042).
            sqlx::query(
                "INSERT INTO ss_album_clients(account) VALUES($1) ON CONFLICT(account) DO NOTHING",
            )
            .bind(caller)
            .execute(&mut *conn)
            .await?;
            Ok(json!({"albums_capable":true}))
        }
        Request::Received { id, sender } => {
            remove(conn, caller, &id, true, sender.as_deref()).await
        }
        Request::Cancel { id } => remove(conn, caller, &id, false, None).await,
    }
}

/// Delete an object for its recipient (`received`) or its sender. Deleting
/// what is already gone is a success: the request may be a retry of one
/// whose answer was lost.
async fn remove(
    conn: &mut PgConnection,
    caller: &str,
    id: &str,
    received: bool,
    expected_sender: Option<&str>,
) -> Result<Value, Failure> {
    if !canonical_id(id) {
        return Err(invalid());
    }
    if let Some((sender, recipient, _, _, _)) = row(conn, id).await? {
        if !may_remove(caller, received, &sender, &recipient, expected_sender) {
            return Err(unknown());
        }
        sqlx::query("DELETE FROM ss_attachments WHERE id=$1")
            .bind(id)
            .execute(&mut *conn)
            .await?;
    }
    Ok(json!({"id":id,"deleted":true}))
}

/// Whether `caller` may delete an object of `sender` for `recipient`: its
/// recipient (`received`, from `expected_sender` when named) or its sender.
fn may_remove(
    caller: &str,
    received: bool,
    sender: &str,
    recipient: &str,
    expected_sender: Option<&str>,
) -> bool {
    if received {
        recipient == caller && expected_sender.is_none_or(|expected| expected == sender)
    } else {
        sender == caller
    }
}

/// Parse `/v2/attachments/<id>/<index>`.
pub(crate) fn chunk_path(path: &str) -> Option<(String, i64)> {
    let rest = path.strip_prefix("/v2/attachments/")?;
    let (id, index) = rest.split_once('/')?;
    let parsed: i64 = index.parse().ok()?;
    if !canonical_id(id) || parsed.to_string() != index || !(0..105).contains(&parsed) {
        return None;
    }
    Some((id.to_owned(), parsed))
}

/// `PUT /v2/attachments/<id>/<index>`: store one chunk of an unfinished
/// object of the caller. Storing the same bytes again is a success.
pub(crate) async fn put(
    conn: &mut PgConnection,
    caller: &str,
    id: &str,
    index: i64,
    bytes: &[u8],
) -> Result<Value, Failure> {
    let (sender, _, size, count, completed) = row(conn, id).await?.ok_or_else(unknown)?;
    if sender != caller {
        return Err(unknown());
    }
    if index >= i64::from(count) || bytes.len() as i64 != chunk_len(size, index) {
        return Err(invalid());
    }
    let old: Option<Vec<u8>> =
        sqlx::query_scalar("SELECT bytes FROM ss_attachment_chunks WHERE id=$1 AND chunk=$2")
            .bind(id)
            .bind(index as i32)
            .fetch_optional(&mut *conn)
            .await?;
    match old {
        Some(old) if old == bytes => {}
        Some(_) => return Err(Failure(StatusCode::CONFLICT, "idempotency_conflict")),
        None if completed.is_some() => {
            return Err(Failure(StatusCode::CONFLICT, "attachment_complete"))
        }
        None => {
            sqlx::query("INSERT INTO ss_attachment_chunks(id,chunk,bytes) VALUES($1,$2,$3)")
                .bind(id)
                .bind(index as i32)
                .bind(bytes)
                .execute(&mut *conn)
                .await?;
        }
    }
    Ok(json!({"id":id,"index":index}))
}

/// `GET /v2/attachments/<id>/<index>`: one chunk of a finished object, for
/// its recipient or its sender.
pub(crate) async fn get(
    conn: &mut PgConnection,
    caller: &str,
    id: &str,
    index: i64,
) -> Result<Vec<u8>, Failure> {
    let (sender, recipient, _, count, completed) = row(conn, id).await?.ok_or_else(unknown)?;
    if (caller != sender && caller != recipient) || completed.is_none() {
        return Err(unknown());
    }
    if index >= i64::from(count) {
        return Err(invalid());
    }
    sqlx::query_scalar("SELECT bytes FROM ss_attachment_chunks WHERE id=$1 AND chunk=$2")
        .bind(id)
        .bind(index as i32)
        .fetch_optional(&mut *conn)
        .await?
        .ok_or_else(unknown)
}

/// Delete every object `accounts` sent or should receive.
pub(crate) async fn forget(
    conn: &mut PgConnection,
    accounts: &[String],
) -> Result<(), sqlx::Error> {
    let exists: bool =
        sqlx::query_scalar("SELECT to_regclass('public.ss_attachments') IS NOT NULL")
            .fetch_one(&mut *conn)
            .await?;
    if exists {
        sqlx::query("DELETE FROM ss_attachments WHERE sender=ANY($1) OR recipient=ANY($1)")
            .bind(accounts)
            .execute(&mut *conn)
            .await?;
        sqlx::query("DELETE FROM ss_attachment_clients WHERE account=ANY($1)")
            .bind(accounts)
            .execute(&mut *conn)
            .await?;
        // The table of a server that has not started since albums came is
        // not there yet (`account-delete` runs without the start's schema).
        let albums: bool =
            sqlx::query_scalar("SELECT to_regclass('public.ss_album_clients') IS NOT NULL")
                .fetch_one(&mut *conn)
                .await?;
        if albums {
            sqlx::query("DELETE FROM ss_album_clients WHERE account=ANY($1)")
                .bind(accounts)
                .execute(&mut *conn)
                .await?;
        }
    }
    Ok(())
}

/// Delete expired objects and those of accounts that are no longer active
/// (a banned member, a replaced phone), and such accounts' album flags.
/// Runs at start and every hour.
pub(crate) async fn sweep(pool: &sqlx::PgPool) -> Result<u64, sqlx::Error> {
    let now = now();
    let deleted = sqlx::query(
        "DELETE FROM ss_attachments a WHERE (a.completed IS NULL AND a.created<$1) OR (a.completed IS NOT NULL AND a.completed<$2) OR NOT EXISTS(SELECT 1 FROM ss_accounts s WHERE s.account=a.sender AND s.mode='active') OR NOT EXISTS(SELECT 1 FROM ss_accounts r WHERE r.account=a.recipient AND r.mode='active')",
    )
    .bind(now - OPEN_SECONDS)
    .bind(now - KEEP_SECONDS)
    .execute(pool)
    .await?;
    // The album flag of an account that can no longer read (ADR-0042),
    // also one a binary without albums deleted or replaced.
    sqlx::query("DELETE FROM ss_album_clients c WHERE NOT EXISTS(SELECT 1 FROM ss_accounts s WHERE s.account=c.account AND s.mode='active')")
        .execute(pool)
        .await?;
    Ok(deleted.rows_affected())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_release_naming_another_sender_deletes_nothing() {
        assert!(may_remove("bob", true, "alice", "bob", None));
        assert!(may_remove("bob", true, "alice", "bob", Some("alice")));
        assert!(!may_remove("bob", true, "alice", "bob", Some("carol")));
        assert!(!may_remove("carol", true, "alice", "bob", None));
        assert!(may_remove("alice", false, "alice", "bob", None));
        assert!(!may_remove("bob", false, "alice", "bob", None));
        let parsed: Request =
            serde_json::from_str(r#"{"op":"received","id":"x","sender":"alice"}"#).unwrap();
        assert!(matches!(parsed, Request::Received { sender: Some(s), .. } if s == "alice"));
        assert!(serde_json::from_str::<Request>(r#"{"op":"received","id":"x"}"#).is_ok());
    }

    #[test]
    fn chunk_lengths_cover_the_object() {
        assert_eq!(chunks(1), 1);
        assert_eq!(chunks(CHUNK), 1);
        assert_eq!(chunks(CHUNK + 1), 2);
        assert_eq!(chunks(MAX_SIZE), 105);
        assert_eq!(chunk_len(CHUNK + 1, 0), CHUNK + TAG);
        assert_eq!(chunk_len(CHUNK + 1, 1), 1 + TAG);
        assert_eq!(chunk_len(5, 0), 5 + TAG);
        let total: i64 = (0..chunks(MAX_SIZE))
            .map(|i| chunk_len(MAX_SIZE, i) - TAG)
            .sum();
        assert_eq!(total, MAX_SIZE);
    }

    #[test]
    fn chunk_paths_are_strict() {
        let id = "abcdef11-1111-4111-8111-111111111111";
        assert_eq!(
            chunk_path(&format!("/v2/attachments/{id}/0")),
            Some((id.to_owned(), 0))
        );
        assert_eq!(
            chunk_path(&format!("/v2/attachments/{id}/104")),
            Some((id.to_owned(), 104))
        );
        for bad in [
            format!("/v2/attachments/{id}/105"),
            format!("/v2/attachments/{id}/01"),
            format!("/v2/attachments/{id}/-1"),
            format!("/v2/attachments/{id}/"),
            format!("/v2/attachments/{id}"),
            format!("/v2/attachments/{}/0", id.to_uppercase()),
            format!("/v2/attachments/{id}/0/1"),
        ] {
            assert_eq!(chunk_path(&bad), None, "{bad}");
        }
    }

    #[test]
    fn limits_come_from_megabytes() {
        assert_eq!(Limits::default().member, 1 << 30);
        assert_eq!(Limits::default().server, 20 << 30);
    }
}
