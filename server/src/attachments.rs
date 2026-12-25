//! Encrypted attachment objects (ADR-0019, docs/protocol/transport.md).
//!
//! An object is the ciphertext of one file, stored in chunks of at most
//! [`CHUNK`] plaintext bytes plus the 16-byte tag. The server knows only the
//! sender, the recipient, the padded size and whether the phone said the
//! object is `transient` (ADR-0065). It keeps a finished object
//! until the recipient says it has it, at most the time stored with it
//! ([`KEEP_SECONDS`] or [`KEEP_LONG_SECONDS`]), and an
//! unfinished one for [`OPEN_SECONDS`].
//!
//! An object of a group (ADR-0029, Delivery 5) has a group in place of the
//! recipient. The group message whose ID is the object's ID announces it:
//! the phones that message goes to are the object's readers, each reads it
//! while its nickname is in the group, and the object goes when the last of
//! them says it has it, or by the same times.
//!
//! Every function runs inside the caller's transaction, which holds the
//! `ss_meta` lock; the cleanups take it themselves, for each portion
//! they delete. So an object and its readings are deleted only under it.
use crate::{invalid, Failure};
use axum::http::StatusCode;
use serde_json::{json, Value};
use sqlx::PgConnection;

/// Plaintext bytes in every chunk but the last.
pub(crate) const CHUNK: i64 = 1 << 20;
/// Authentication tag added to every chunk.
pub(crate) const TAG: i64 = 16;
/// Largest padded object: 1 GiB, the padding of a file of at most 1 GiB
/// included (ADR-0050).
pub(crate) const MAX_SIZE: i64 = 1 << 30;
/// Chunks of the largest object.
pub(crate) const MAX_CHUNKS: i64 = MAX_SIZE / CHUNK;
/// Largest padded object of a file of at most 100 MiB, which every app
/// that takes attachments reads: 100 MiB is a multiple of the padding step
/// there, and a larger file pads to at least 104 MiB. A larger object is
/// *large* and goes only to an app that said `large_capable` (ADR-0050).
pub(crate) const ORDINARY_SIZE: i64 = 100 << 20;
/// A finished object nobody received is deleted this long after its upload
/// finished when its sender's current phone said `large_capable`, whose app
/// tells the person so (ADR-0050); [`KEEP_LONG_SECONDS`] otherwise. Stored
/// with each reservation (`keep`).
pub(crate) const KEEP_SECONDS: i64 = 7 * 24 * 3600;
/// What an older app tells the person, and what an object reserved before
/// ADR-0050 keeps (the column's default).
pub(crate) const KEEP_LONG_SECONDS: i64 = 30 * 24 * 3600;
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

/// The columns `albums`, `keep` (seconds a finished object is kept,
/// 30 days for one reserved before ADR-0050), `transient` (the fact of
/// ADR-0065, false for one reserved before it) and those of a group's
/// object (`group_id` in place of `recipient`, and `sent` once its message
/// was accepted) are added only when missing: `ALTER TABLE`
/// takes the table's exclusive lock even when the column is there, and a
/// start would then deadlock with work a running instance does on it. The
/// checks of `size` and `chunks` of a table made before ADR-0050 are
/// replaced the same way, only when they differ ([`LIFT`]).
pub(crate) const SCHEMA: &str = "CREATE TABLE IF NOT EXISTS ss_attachments(id TEXT PRIMARY KEY,sender TEXT NOT NULL REFERENCES ss_accounts(account),recipient TEXT NOT NULL REFERENCES ss_accounts(account),size BIGINT NOT NULL CHECK(size BETWEEN 1 AND 1073741824),chunks INTEGER NOT NULL CHECK(chunks BETWEEN 1 AND 1024),created BIGINT NOT NULL CHECK(created>0),completed BIGINT); CREATE INDEX IF NOT EXISTS ss_attachments_sender ON ss_attachments(sender); CREATE INDEX IF NOT EXISTS ss_attachments_recipient ON ss_attachments(recipient); CREATE TABLE IF NOT EXISTS ss_attachment_chunks(id TEXT NOT NULL REFERENCES ss_attachments(id) ON DELETE CASCADE,chunk INTEGER NOT NULL CHECK(chunk>=0),bytes BYTEA NOT NULL,PRIMARY KEY(id,chunk)); CREATE TABLE IF NOT EXISTS ss_attachment_clients(account TEXT PRIMARY KEY REFERENCES ss_accounts(account),since BIGINT NOT NULL CHECK(since>0)); CREATE TABLE IF NOT EXISTS ss_album_clients(account TEXT PRIMARY KEY REFERENCES ss_accounts(account)); CREATE TABLE IF NOT EXISTS ss_large_clients(account TEXT PRIMARY KEY REFERENCES ss_accounts(account)); CREATE TABLE IF NOT EXISTS ss_transient_clients(account TEXT PRIMARY KEY REFERENCES ss_accounts(account)); CREATE TABLE IF NOT EXISTS ss_group_attachment_clients(account TEXT PRIMARY KEY REFERENCES ss_accounts(account)); CREATE TABLE IF NOT EXISTS ss_attachment_readers(id TEXT NOT NULL REFERENCES ss_attachments(id) ON DELETE CASCADE,account TEXT NOT NULL,change INTEGER NOT NULL,PRIMARY KEY(id,account)); CREATE INDEX IF NOT EXISTS ss_attachment_readers_account ON ss_attachment_readers(account); DO $$BEGIN IF NOT EXISTS(SELECT 1 FROM pg_attribute WHERE attrelid='ss_attachments'::regclass AND attname='albums' AND NOT attisdropped) THEN ALTER TABLE ss_attachments ADD COLUMN albums BOOLEAN NOT NULL DEFAULT false; END IF; IF NOT EXISTS(SELECT 1 FROM pg_attribute WHERE attrelid='ss_attachments'::regclass AND attname='keep' AND NOT attisdropped) THEN ALTER TABLE ss_attachments ADD COLUMN keep BIGINT NOT NULL DEFAULT 2592000 CHECK(keep>0); END IF; IF NOT EXISTS(SELECT 1 FROM pg_attribute WHERE attrelid='ss_attachments'::regclass AND attname='transient' AND NOT attisdropped) THEN ALTER TABLE ss_attachments ADD COLUMN transient BOOLEAN NOT NULL DEFAULT false; END IF; IF NOT EXISTS(SELECT 1 FROM pg_attribute WHERE attrelid='ss_attachments'::regclass AND attname='group_id' AND NOT attisdropped) THEN ALTER TABLE ss_attachments ADD COLUMN group_id TEXT, ADD COLUMN sent BOOLEAN NOT NULL DEFAULT false, ALTER COLUMN recipient DROP NOT NULL, ADD CONSTRAINT ss_attachments_to_check CHECK((recipient IS NULL)<>(group_id IS NULL)); END IF; END$$";

/// Replaces the checks of `size` and `chunks` that a table made before
/// ADR-0050 has (100 MiB, 105 chunks) with those of [`SCHEMA`], each only
/// when its definition differs, so that a start takes no lock on a table
/// that already has them. Runs after [`SCHEMA`], in its own statement.
pub(crate) const LIFT: &str = "DO $$BEGIN IF NOT EXISTS(SELECT 1 FROM pg_constraint WHERE conrelid='ss_attachments'::regclass AND conname='ss_attachments_size_check' AND pg_get_constraintdef(oid)='CHECK (((size >= 1) AND (size <= 1073741824)))') THEN ALTER TABLE ss_attachments DROP CONSTRAINT IF EXISTS ss_attachments_size_check, ADD CONSTRAINT ss_attachments_size_check CHECK(size BETWEEN 1 AND 1073741824); END IF; IF NOT EXISTS(SELECT 1 FROM pg_constraint WHERE conrelid='ss_attachments'::regclass AND conname='ss_attachments_chunks_check' AND pg_get_constraintdef(oid)='CHECK (((chunks >= 1) AND (chunks <= 1024)))') THEN ALTER TABLE ss_attachments DROP CONSTRAINT IF EXISTS ss_attachments_chunks_check, ADD CONSTRAINT ss_attachments_chunks_check CHECK(chunks BETWEEN 1 AND 1024); END IF; END$$";

/// Storage limits set by the operator.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// Bytes one member may have stored as sender, from all its devices.
    pub member: i64,
    /// Bytes the whole server may store.
    pub server: i64,
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            member: 3 << 30,
            server: 8 << 30,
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
    /// Reserve an object for `recipient`, an account, or for `group`:
    /// exactly one of the two.
    Create {
        id: String,
        #[serde(default, deserialize_with = "present")]
        recipient: Option<String>,
        /// An older server refuses the field, so a phone sends it only
        /// where `GET /health` announces group attachments.
        #[serde(default, deserialize_with = "present")]
        group: Option<String>,
        size: i64,
        /// Present, and true, exactly for a large object (ADR-0050): an
        /// older server refuses the field, so it never reserves one. Absent
        /// is `None`; `null` is refused.
        #[serde(default, deserialize_with = "present")]
        large: Option<bool>,
        /// The one fact the phone tells about the object (ADR-0065 point
        /// 1): `transient` says that it is never kept beyond delivery,
        /// whatever this server keeps. An older server refuses the field,
        /// so a phone sends it only where `GET /health` names the fact.
        /// Absent is `None`; `null` and any other value are refused.
        #[serde(default, deserialize_with = "present")]
        fact: Option<Fact>,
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
    /// The caller's app reads large objects (ADR-0050): a large object may
    /// be reserved for it.
    LargeCapable {},
    /// The caller's app reads the attachments of a group: a group message
    /// that announces an object is given to it.
    GroupCapable {},
    /// The caller's app takes objects only as `transient` (ADR-0065 point
    /// 1): every object reserved for it from now on is stored so, whatever
    /// the sender's phone told.
    TransientOnly {},
}

/// A fact told about an object when it is reserved.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Fact {
    /// Not kept beyond delivery (ADR-0065): it goes when it is received or
    /// its delivery time ends.
    Transient,
}

/// Only the string `"transient"`: serde's derived form of a unit variant
/// would also take `{"transient":null}`.
impl<'de> serde::Deserialize<'de> for Fact {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        match String::deserialize(d)?.as_str() {
            "transient" => Ok(Self::Transient),
            other => Err(serde::de::Error::unknown_variant(other, &FACTS)),
        }
    }
}

/// The facts this server takes, as `GET /health` announces them.
pub(crate) const FACTS: [&str; 1] = ["transient"];

/// What `GET /health` announces while an object may be reserved for a
/// group.
pub(crate) const GROUPS: &str = "group-attachment-v1";

/// A field that may be absent (`#[serde(default)]` gives `None`) but, when
/// present, has a value of its type: `null` is refused.
fn present<'de, D: serde::Deserializer<'de>, T: serde::Deserialize<'de>>(
    d: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(d).map(Some)
}

/// Whom an object is for.
#[derive(Clone, Debug, PartialEq, Eq)]
enum To {
    /// One account, in a 1:1 conversation.
    Account(String),
    /// The readers of a group's message.
    Group(String),
}

/// An object as stored.
struct Row {
    sender: String,
    to: To,
    size: i64,
    chunks: i32,
    completed: Option<i64>,
}

/// The reading `r` of a group object `a` that still reads it: of a phone
/// whose nickname is in the group and has been since before the object's
/// message was taken (`change`, the group's count of changes then, against
/// `gr_members.joined`). So a nickname that leaves reads no more from that
/// moment, also when it comes back, and no row is touched for it: the
/// readings left behind are ended by the cleanup ([`sweep_readers`]), and
/// until then the object waits for them. Only for a server with groups.
macro_rules! reading {
    () => {
        "ss_attachments a JOIN id_memberships m ON m.account=r.account AND m.state='active' JOIN gr_members g ON g.identity=m.identity AND g.group_id=a.group_id AND g.joined<r.change WHERE a.id=r.id"
    };
}

/// An object that is gone for every request, by the columns of
/// `ss_attachments a`: one past its time (an unfinished one by `$1`, now
/// less [`OPEN_SECONDS`]; a finished one by `$2`, now, and the time kept
/// with it), and a group's whose message went and that no reader waits for.
/// A request only judges this; the rows are deleted by the cleanup, in
/// portions ([`sweep`]), and by a new reservation of the ID.
macro_rules! gone {
    () => {
        "((a.completed IS NULL AND a.created<$1) OR (a.completed IS NOT NULL AND a.completed<$2-a.keep) OR (a.group_id IS NOT NULL AND a.sent AND NOT EXISTS(SELECT 1 FROM ss_attachment_readers r WHERE r.id=a.id)))"
    };
}

/// The object `id`, unless it is gone ([`gone`]).
async fn row(conn: &mut PgConnection, id: &str) -> Result<Option<Row>, sqlx::Error> {
    type Stored = (
        String,
        Option<String>,
        Option<String>,
        i64,
        i32,
        Option<i64>,
    );
    let now = now();
    let stored: Option<Stored> = sqlx::query_as(concat!(
        "SELECT a.sender,a.recipient,a.group_id,a.size,a.chunks,a.completed FROM ss_attachments a WHERE a.id=$3 AND NOT ",
        gone!()
    ))
    .bind(now - OPEN_SECONDS)
    .bind(now)
    .bind(id)
    .fetch_optional(&mut *conn)
    .await?;
    Ok(
        stored.and_then(|(sender, recipient, group, size, chunks, completed)| {
            // The table's check leaves exactly one of the two.
            let to = recipient.map(To::Account).or(group.map(To::Group))?;
            Some(Row {
                sender,
                to,
                size,
                chunks,
                completed,
            })
        }),
    )
}

/// Whether `account` reads the group object `id` ([`reading`]): a removed
/// member reads nothing more.
async fn reads(conn: &mut PgConnection, id: &str, account: &str) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(concat!(
        "SELECT EXISTS(SELECT 1 FROM ss_attachment_readers r WHERE r.id=$1 AND r.account=$2 AND EXISTS(SELECT 1 FROM ",
        reading!(),
        "))"
    ))
    .bind(id)
    .bind(account)
    .fetch_one(&mut *conn)
    .await
}

/// Ends the reading `account` has of the object `id` and deletes the
/// object if it waited only for that one, in one statement.
async fn end_reading(conn: &mut PgConnection, id: &str, account: &str) -> Result<(), sqlx::Error> {
    sqlx::query("WITH ended AS (DELETE FROM ss_attachment_readers r WHERE r.id=$1 AND r.account=$2) DELETE FROM ss_attachments a WHERE a.id=$1 AND a.sent AND NOT EXISTS(SELECT 1 FROM ss_attachment_readers r WHERE r.id=a.id AND r.account<>$2)")
        .bind(id)
        .bind(account)
        .execute(&mut *conn)
        .await?;
    Ok(())
}

/// Whether the group message `id` of the phone `sender` may be taken:
/// it announces an object (`says`) exactly when that phone has one reserved
/// for `group` under the message's ID (docs/protocol/groups.md), and that
/// object is finished.
pub(crate) async fn announced(
    conn: &mut PgConnection,
    group: &str,
    sender: &str,
    id: &str,
    says: bool,
) -> Result<(), Failure> {
    let object = row(conn, id)
        .await?
        .filter(|object| object.sender == sender && object.to == To::Group(group.to_owned()));
    match (object, says) {
        (None, false) => Ok(()),
        (None, true) => Err(unknown()),
        // The object could never be announced after it.
        (Some(_), false) => Err(Failure(StatusCode::CONFLICT, "attachment_expected")),
        (Some(object), true) if object.completed.is_none() => {
            Err(Failure(StatusCode::CONFLICT, "attachment_incomplete"))
        }
        (Some(_), true) => Ok(()),
    }
}

/// Those of `accounts` whose app reads the attachments of a group.
pub(crate) async fn reading_groups(
    conn: &mut PgConnection,
    accounts: &[String],
) -> Result<Vec<String>, sqlx::Error> {
    sqlx::query_scalar("SELECT account FROM ss_group_attachment_clients WHERE account=ANY($1)")
        .bind(accounts)
        .fetch_all(&mut *conn)
        .await
}

/// The message that announces the group object `id` was accepted for the
/// phones `readers`. With none, nobody will read it and it goes at once.
pub(crate) async fn sent(
    conn: &mut PgConnection,
    id: &str,
    readers: &[String],
) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE ss_attachments SET sent=true WHERE id=$1")
        .bind(id)
        .execute(&mut *conn)
        .await?;
    sqlx::query("INSERT INTO ss_attachment_readers(id,account,change) SELECT $1,unnest($2::text[]),(SELECT g.changes FROM gr_groups g JOIN ss_attachments a ON a.group_id=g.id WHERE a.id=$1)")
        .bind(id)
        .bind(readers)
        .execute(&mut *conn)
        .await?;
    // With no reader nobody will read it: it goes at once.
    sqlx::query("DELETE FROM ss_attachments a WHERE a.id=$1 AND NOT EXISTS(SELECT 1 FROM ss_attachment_readers r WHERE r.id=a.id)")
        .bind(id)
        .execute(&mut *conn)
        .await?;
    Ok(())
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
            group,
            size,
            large,
            fact,
        } => {
            let told = fact == Some(Fact::Transient);
            let to = match (recipient, group) {
                (Some(account), None)
                    if paranoid_key_protocol::hex32(&account) && account != caller =>
                {
                    To::Account(account)
                }
                // A group's object takes no fact: it is kept as its
                // readers need it, like every object today.
                // Its ID is its message's, which a group takes only as a
                // UUID of version 4.
                (None, Some(group))
                    if paranoid_key_protocol::hex32(&group)
                        && fact.is_none()
                        && paranoid_key_protocol::group_v1::canonical_id(&id) =>
                {
                    To::Group(group)
                }
                _ => return Err(invalid()),
            };
            if !canonical_id(&id)
                || !(MIN_SIZE..=MAX_SIZE).contains(&size)
                || size % MIN_SIZE != 0
                || large != (size > ORDINARY_SIZE).then_some(true)
            {
                return Err(invalid());
            }
            type Earlier = (
                String,
                Option<String>,
                Option<String>,
                i64,
                Option<i64>,
                bool,
                bool,
            );
            // What is gone is deleted for the new reservation of its ID.
            let now = now();
            sqlx::query(concat!(
                "DELETE FROM ss_attachments a WHERE a.id=$3 AND ",
                gone!()
            ))
            .bind(now - OPEN_SECONDS)
            .bind(now)
            .bind(&id)
            .execute(&mut *conn)
            .await?;
            let earlier: Option<Earlier> = sqlx::query_as(
                "SELECT sender,recipient,group_id,size,completed,albums,transient FROM ss_attachments WHERE id=$1",
            )
            .bind(&id)
            .fetch_optional(&mut *conn)
            .await?;
            if let Some((
                sender,
                old_recipient,
                old_group,
                old_size,
                completed,
                albums,
                old_transient,
            )) = earlier
            {
                let old = old_recipient.map(To::Account).or(old_group.map(To::Group));
                // An exact retry answers as the first request did; `albums`
                // is the one stored with the reservation (ADR-0042). The
                // stored fact is never changed (ADR-0065): a retry may
                // leave out a fact the reservation has, which the server
                // may have added (ADR-0068) and whose reason may be gone
                // since, but never adds one it lacks.
                if sender != caller
                    || old.as_ref() != Some(&to)
                    || old_size != size
                    || told && !old_transient
                {
                    return Err(Failure(StatusCode::CONFLICT, "idempotency_conflict"));
                }
                return Ok(
                    json!({"id":id,"chunks":chunks(size),"completed":completed.is_some(),"albums":albums}),
                );
            }
            if limits.member == 0 || limits.server == 0 {
                return Err(Failure(StatusCode::NOT_FOUND, "attachments_disabled"));
            }
            let recipient = match &to {
                To::Account(account) => account.clone(),
                To::Group(group) => {
                    // Only for a group whose messages the phone may send;
                    // which phones read the object is decided with its
                    // message. An app that reads a group's attachments
                    // reads albums and large objects.
                    crate::groups::attachable(conn, caller, group, &id).await?;
                    return reserve(conn, limits, caller, &id, &to, size, false)
                        .await
                        .map(|_| json!({"id":id,"chunks":chunks(size),"completed":false,"albums":true}));
                }
            };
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
                let removed = crate::devices::of_a_removed_member(conn, &recipient).await?;
                return Err(if retired && !removed {
                    Failure(StatusCode::CONFLICT, "recipient_retired")
                } else {
                    Failure(StatusCode::CONFLICT, "recipient_removed")
                });
            }
            // Nor for whom the message with its descriptor would be refused.
            if !capable || !crate::devices::may_write(conn, caller, &recipient).await? {
                return Err(Failure(StatusCode::CONFLICT, "recipient_unsupported"));
            }
            // A large object only for an app that reads one (ADR-0050),
            // also refused before any quota is used.
            if size > ORDINARY_SIZE {
                let large: bool = sqlx::query_scalar(
                    "SELECT EXISTS(SELECT 1 FROM ss_large_clients WHERE account=$1)",
                )
                .bind(&recipient)
                .fetch_one(&mut *conn)
                .await?;
                if !large {
                    return Err(Failure(StatusCode::CONFLICT, "recipient_large_unsupported"));
                }
            }
            let albums = reserve(conn, limits, caller, &id, &to, size, told).await?;
            Ok(json!({"id":id,"chunks":chunks(size),"completed":false,"albums":albums}))
        }
        Request::Complete { id } => {
            let object = row(conn, &id).await?.ok_or_else(unknown)?;
            if object.sender != caller {
                return Err(unknown());
            }
            let count = object.chunks;
            if object.completed.is_none() {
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
        Request::LargeCapable {} => {
            sqlx::query(
                "INSERT INTO ss_large_clients(account) VALUES($1) ON CONFLICT(account) DO NOTHING",
            )
            .bind(caller)
            .execute(&mut *conn)
            .await?;
            Ok(json!({"large_capable":true}))
        }
        Request::GroupCapable {} => {
            sqlx::query(
                "INSERT INTO ss_group_attachment_clients(account) VALUES($1) ON CONFLICT(account) DO NOTHING",
            )
            .bind(caller)
            .execute(&mut *conn)
            .await?;
            Ok(json!({"group_capable":true}))
        }
        Request::TransientOnly {} => {
            sqlx::query(
                "INSERT INTO ss_transient_clients(account) VALUES($1) ON CONFLICT(account) DO NOTHING",
            )
            .bind(caller)
            .execute(&mut *conn)
            .await?;
            Ok(json!({"transient_only":true}))
        }
        Request::Received { id, sender } => {
            remove(conn, caller, &id, true, sender.as_deref()).await
        }
        Request::Cancel { id } => remove(conn, caller, &id, false, None).await,
    }
}

/// Stores the reservation of `id` within the caller's limits; the answer
/// is whether the recipient's app reads albums.
async fn reserve(
    conn: &mut PgConnection,
    limits: Limits,
    caller: &str,
    id: &str,
    to: &To,
    size: i64,
    told: bool,
) -> Result<bool, Failure> {
    // The devices of a member share its limits (ADR-0069).
    let member = crate::devices::siblings(conn, caller).await?;
    // What the database holds is counted, also of objects that are gone
    // and that the cleanup has not deleted yet.
    let (used, mine, open, all, held): (i64, i64, i64, i64, i64) = sqlx::query_as(
        "SELECT coalesce(sum(size),0)::bigint,coalesce(sum(size) FILTER(WHERE sender=ANY($1)),0)::bigint,count(*) FILTER(WHERE sender=ANY($1) AND completed IS NULL),count(*),count(*) FILTER(WHERE sender=ANY($1)) FROM ss_attachments",
    )
    .bind(&member)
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
    let (recipient, group) = match to {
        To::Account(account) => (Some(account), None),
        To::Group(group) => (None, Some(group)),
    };
    // Whether the recipient's app reads albums, decided now and kept
    // with the reservation (ADR-0042), in the same statement, and
    // how long it is kept, from the sender's app (ADR-0050), and
    // the fact (ADR-0065): also without it for a recipient whose app
    // takes objects only as `transient` (ADR-0068).
    let albums: bool = sqlx::query_scalar("INSERT INTO ss_attachments(id,sender,recipient,group_id,size,chunks,created,albums,keep,transient) VALUES($1,$2,$3,$10,$4,$5,$6,$10::text IS NOT NULL OR EXISTS(SELECT 1 FROM ss_album_clients WHERE account=$3),CASE WHEN EXISTS(SELECT 1 FROM ss_large_clients WHERE account=$2) THEN $7 ELSE $8 END,$9 OR EXISTS(SELECT 1 FROM ss_transient_clients WHERE account=$3)) RETURNING albums")
        .bind(id)
        .bind(caller)
        .bind(recipient)
        .bind(size)
        .bind(chunks(size) as i32)
        .bind(now())
        .bind(KEEP_SECONDS)
        .bind(KEEP_LONG_SECONDS)
        .bind(told)
        .bind(group)
        .fetch_one(&mut *conn)
        .await?;
    Ok(albums)
}

/// Delete an object for its recipient (`received`) or its sender. Deleting
/// what is already gone is a success: the request may be a retry of one
/// whose answer was lost. A reader of a group's object gives up its own
/// reading; the object goes with the last one.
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
    if let Some(object) = row(conn, id).await? {
        let allowed = match &object.to {
            To::Account(recipient) => {
                may_remove(caller, received, &object.sender, recipient, expected_sender)
            }
            To::Group(_) if received => {
                // As for an object that is gone, whoever asks: a reader
                // that asks again has no reading left to tell it by.
                if caller == object.sender
                    || expected_sender.is_some_and(|expected| expected != object.sender)
                {
                    return Err(unknown());
                }
                end_reading(conn, id, caller).await?;
                return Ok(json!({"id":id,"deleted":true}));
            }
            // Its sender's cancel: the readers are not asked.
            To::Group(_) => caller == object.sender,
        };
        if !allowed {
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
    if !canonical_id(id) || parsed.to_string() != index || !(0..MAX_CHUNKS).contains(&parsed) {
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
    let Row {
        sender,
        size,
        chunks: count,
        completed,
        ..
    } = row(conn, id).await?.ok_or_else(unknown)?;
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
/// its recipient or its sender; of a group's object, for its sender and for
/// each of its readers while that one's nickname is in the group.
pub(crate) async fn get(
    conn: &mut PgConnection,
    caller: &str,
    id: &str,
    index: i64,
) -> Result<Vec<u8>, Failure> {
    let object = row(conn, id).await?.ok_or_else(unknown)?;
    let allowed = caller == object.sender
        || match &object.to {
            To::Account(recipient) => caller == recipient,
            To::Group(_) => reads(conn, id, caller).await?,
        };
    if !allowed || object.completed.is_none() {
        return Err(unknown());
    }
    let count = object.chunks;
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
        let large: bool =
            sqlx::query_scalar("SELECT to_regclass('public.ss_large_clients') IS NOT NULL")
                .fetch_one(&mut *conn)
                .await?;
        if large {
            sqlx::query("DELETE FROM ss_large_clients WHERE account=ANY($1)")
                .bind(accounts)
                .execute(&mut *conn)
                .await?;
        }
        let transient: bool =
            sqlx::query_scalar("SELECT to_regclass('public.ss_transient_clients') IS NOT NULL")
                .fetch_one(&mut *conn)
                .await?;
        if transient {
            sqlx::query("DELETE FROM ss_transient_clients WHERE account=ANY($1)")
                .bind(accounts)
                .execute(&mut *conn)
                .await?;
        }
        // What the deleted phones would have read of a group's objects.
        let groups: bool =
            sqlx::query_scalar("SELECT to_regclass('public.ss_attachment_readers') IS NOT NULL")
                .fetch_one(&mut *conn)
                .await?;
        if groups {
            sqlx::query("DELETE FROM ss_group_attachment_clients WHERE account=ANY($1)")
                .bind(accounts)
                .execute(&mut *conn)
                .await?;
            // With the objects that waited only for them, in one
            // statement: the account's deletion leaves none of them.
            sqlx::query("WITH ended AS (DELETE FROM ss_attachment_readers r WHERE r.account=ANY($1) RETURNING r.id) DELETE FROM ss_attachments a WHERE a.id IN (SELECT id FROM ended) AND a.sent AND NOT EXISTS(SELECT 1 FROM ss_attachment_readers r WHERE r.id=a.id AND r.account<>ALL($1))")
                .bind(accounts)
                .execute(&mut *conn)
                .await?;
        }
    }
    Ok(())
}

/// Objects looked at, and deleted, under one hold of the `ss_meta` lock,
/// and the chunks they may have together: those of one largest object,
/// which a `received` deletes under one hold too. One object is always
/// taken.
const OBJECT_PORTION: i64 = 100;
const CHUNK_PORTION: i64 = MAX_CHUNKS;

/// Delete expired objects and those of accounts that are no longer active
/// (a banned member, a replaced phone), and such accounts' album,
/// large-file and transient-only flags.
/// Runs at start and, after [`sweep_readers`], every hour, and deletes
/// also a group's object whose last reading that ended. The objects are
/// found without the `ss_meta` lock, in portions, and each portion is
/// checked again and deleted under it: an object and its readings are
/// deleted only under that lock, here as in every request, so no two
/// deletions wait for each other's rows.
pub(crate) async fn sweep(pool: &sqlx::PgPool) -> Result<u64, sqlx::Error> {
    let deleted = clear(pool).await?;
    // The album flag of an account that can no longer read (ADR-0042),
    // also one a binary without albums deleted or replaced.
    sqlx::query("DELETE FROM ss_album_clients c WHERE NOT EXISTS(SELECT 1 FROM ss_accounts s WHERE s.account=c.account AND s.mode='active')")
        .execute(pool)
        .await?;
    sqlx::query("DELETE FROM ss_large_clients c WHERE NOT EXISTS(SELECT 1 FROM ss_accounts s WHERE s.account=c.account AND s.mode='active')")
        .execute(pool)
        .await?;
    sqlx::query("DELETE FROM ss_transient_clients c WHERE NOT EXISTS(SELECT 1 FROM ss_accounts s WHERE s.account=c.account AND s.mode='active')")
        .execute(pool)
        .await?;
    sqlx::query("DELETE FROM ss_group_attachment_clients c WHERE NOT EXISTS(SELECT 1 FROM ss_accounts s WHERE s.account=c.account AND s.mode='active')")
        .execute(pool)
        .await?;
    Ok(deleted)
}

/// The cleanup of objects: deletes those that are gone and those of
/// accounts no longer active, as [`sweep`] says, and answers how many.
async fn clear(pool: &sqlx::PgPool) -> Result<u64, sqlx::Error> {
    const GONE: &str = concat!("(", gone!(), " OR NOT EXISTS(SELECT 1 FROM ss_accounts s WHERE s.account=a.sender AND s.mode='active') OR (a.recipient IS NOT NULL AND NOT EXISTS(SELECT 1 FROM ss_accounts r WHERE r.account=a.recipient AND r.mode='active')))");
    let now = now();
    let mut deleted = 0;
    let mut after = String::new();
    loop {
        let listed: Vec<(String, i32)> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "SELECT a.id,a.chunks FROM ss_attachments a WHERE a.id>$3 AND {GONE} ORDER BY a.id LIMIT $4"
        )))
        .bind(now - OPEN_SECONDS)
        .bind(now)
        .bind(&after)
        .bind(OBJECT_PORTION)
        .fetch_all(pool)
        .await?;
        let found = portion(&listed);
        let Some(last) = found.last() else {
            break;
        };
        after = last.clone();
        let mut tx = pool.begin().await?;
        sqlx::query("SELECT id FROM ss_meta WHERE id=1 FOR UPDATE")
            .execute(&mut *tx)
            .await?;
        deleted += sqlx::query(sqlx::AssertSqlSafe(format!(
            "DELETE FROM ss_attachments a WHERE a.id=ANY($3) AND {GONE}"
        )))
        .bind(now - OPEN_SECONDS)
        .bind(now)
        .bind(&found)
        .execute(&mut *tx)
        .await?
        .rows_affected();
        tx.commit().await?;
        if (listed.len() as i64) < OBJECT_PORTION && found.len() == listed.len() {
            break;
        }
    }
    Ok(deleted)
}

/// The first of `listed` (`(id, chunks)`) whose chunks together stay within
/// [`CHUNK_PORTION`], at least one.
fn portion(listed: &[(String, i32)]) -> Vec<String> {
    let mut chunks = 0;
    listed
        .iter()
        .take_while(|(_, count)| {
            let first = chunks == 0;
            chunks += i64::from(*count);
            first || chunks <= CHUNK_PORTION
        })
        .map(|(id, _)| id.clone())
        .collect()
}

/// Readings looked at, and ended, under one hold of the `ss_meta` lock.
const READER_PORTION: i64 = 1000;

/// Ends the readings of phones the server serves no more (a replaced
/// phone, a banned member) and of nicknames that left their group
/// ([`reading`]); [`sweep`], which runs after it
/// every hour, deletes the objects that waited only for them. The table is read
/// without the lock, in portions; each portion is checked again and
/// deleted under it, so that the requests of the phones wait for no more
/// than one portion.
/// It reads every reading, so it runs in the hourly pass only, never
/// before the server answers.
pub(crate) async fn sweep_readers(pool: &sqlx::PgPool) -> Result<u64, sqlx::Error> {
    const GONE: &str = concat!(
        "(NOT EXISTS(SELECT 1 FROM ss_accounts s WHERE s.account=r.account AND s.mode='active') OR NOT EXISTS(SELECT 1 FROM ",
        reading!(),
        "))"
    );
    // A reading is of a group's object: none without the groups' tables.
    let groups: bool = sqlx::query_scalar("SELECT to_regclass('public.gr_members') IS NOT NULL")
        .fetch_one(pool)
        .await?;
    if !groups {
        return Ok(0);
    }
    let mut swept = 0;
    let mut after = (String::new(), String::new());
    loop {
        let found: Vec<(String, String)> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "SELECT r.id,r.account FROM ss_attachment_readers r WHERE (r.id,r.account)>($1,$2) AND {GONE} ORDER BY r.id,r.account LIMIT $3"
        )))
        .bind(&after.0)
        .bind(&after.1)
        .bind(READER_PORTION)
        .fetch_all(pool)
        .await?;
        let Some(last) = found.last() else {
            return Ok(swept);
        };
        after = last.clone();
        let (ids, accounts): (Vec<String>, Vec<String>) = found.iter().cloned().unzip();
        let mut tx = pool.begin().await?;
        sqlx::query("SELECT id FROM ss_meta WHERE id=1 FOR UPDATE")
            .execute(&mut *tx)
            .await?;
        let ended: Vec<String> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
            "DELETE FROM ss_attachment_readers r USING unnest($1::text[],$2::text[]) AS k(id,account) WHERE r.id=k.id AND r.account=k.account AND {GONE} RETURNING r.id"
        )))
        .bind(&ids)
        .bind(&accounts)
        .fetch_all(&mut *tx)
        .await?;
        tx.commit().await?;
        swept += ended.len() as u64;
        if (found.len() as i64) < READER_PORTION {
            return Ok(swept);
        }
    }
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
    fn a_cleanup_portion_is_bounded_by_its_chunks() {
        let listed = |chunks: &[i32]| -> Vec<(String, i32)> {
            chunks
                .iter()
                .enumerate()
                .map(|(i, c)| (i.to_string(), *c))
                .collect()
        };
        assert_eq!(portion(&listed(&[])).len(), 0);
        // One object is always taken, also the largest.
        assert_eq!(portion(&listed(&[1024, 1])).len(), 1);
        assert_eq!(portion(&listed(&[1000, 24, 1])).len(), 2);
        assert_eq!(portion(&listed(&[1, 1024])).len(), 1);
        assert_eq!(portion(&listed(&[1; 100])).len(), 100);
    }

    #[test]
    fn chunk_lengths_cover_the_object() {
        assert_eq!(chunks(1), 1);
        assert_eq!(chunks(CHUNK), 1);
        assert_eq!(chunks(CHUNK + 1), 2);
        assert_eq!(chunks(ORDINARY_SIZE), 100);
        assert_eq!(chunks(MAX_SIZE), MAX_CHUNKS);
        assert_eq!(MAX_CHUNKS, 1024);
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
            chunk_path(&format!("/v2/attachments/{id}/1023")),
            Some((id.to_owned(), 1023))
        );
        for bad in [
            format!("/v2/attachments/{id}/1024"),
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
    fn a_large_size_needs_the_large_field() {
        let id = "abcdef11-1111-4111-8111-111111111111";
        for (body, large) in [
            (
                format!(r#"{{"op":"create","id":"{id}","recipient":"r","size":4096}}"#),
                None,
            ),
            (
                format!(
                    r#"{{"op":"create","id":"{id}","recipient":"r","size":4096,"large":true}}"#
                ),
                Some(true),
            ),
        ] {
            let parsed: Request = serde_json::from_str(&body).unwrap();
            assert!(matches!(parsed, Request::Create { large: l, .. } if l == large));
        }
        let null =
            format!(r#"{{"op":"create","id":"{id}","recipient":"r","size":4096,"large":null}}"#);
        assert!(serde_json::from_str::<Request>(&null).is_err());
    }

    #[test]
    fn the_fact_is_transient_or_absent() {
        let id = "abcdef11-1111-4111-8111-111111111111";
        let body = |fact: &str| {
            format!(r#"{{"op":"create","id":"{id}","recipient":"r","size":4096{fact}}}"#)
        };
        let parsed: Request = serde_json::from_str(&body("")).unwrap();
        assert!(matches!(parsed, Request::Create { fact: None, .. }));
        let parsed: Request = serde_json::from_str(&body(r#","fact":"transient""#)).unwrap();
        assert!(matches!(
            parsed,
            Request::Create {
                fact: Some(Fact::Transient),
                ..
            }
        ));
        // ADR-0051's `media` and `file` are not taken (yet), nor anything else.
        for bad in [
            r#","fact":null"#,
            r#","fact":"media""#,
            r#","fact":"file""#,
            r#","fact":"Transient""#,
            r#","fact":true"#,
            r#","fact":["transient"]"#,
            r#","fact":{"transient":null}"#,
            r#","transient":true"#,
        ] {
            assert!(
                serde_json::from_str::<Request>(&body(bad)).is_err(),
                "{bad}"
            );
        }
    }

    #[test]
    fn limits_come_from_megabytes() {
        assert_eq!(Limits::default().member, 3 << 30);
        assert_eq!(Limits::default().server, 8 << 30);
    }
}
