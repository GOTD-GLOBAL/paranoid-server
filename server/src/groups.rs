//! Group chats on the server (ADR-0029, docs/protocol/groups.md,
//! docs/protocol/transport.md#groups).
//!
//! The server keeps each group's membership chain, accepts only a signed
//! change that follows the latest one, stores a group message once and puts
//! a reference to it into the inbox of every current member. It never sees a
//! key or a plaintext: the group's name, its picture and every message are
//! encrypted on the phones. Every function runs inside the caller's
//! transaction, which holds the `ss_meta` lock.
use crate::call_media::Forwarder;
use crate::{group_calls, invalid, Failure};
use axum::http::StatusCode;
use base64::{engine::general_purpose::STANDARD, Engine};
use paranoid_key_protocol::group_v1::{
    canonical_id, frame_bytes, roster_digest, transition, Change, GroupState, History, Op,
    FRAME_DOMAIN, MAX_CALL_GROUPS, MAX_FRAME, MAX_GROUPS,
};
use paranoid_key_protocol::{digest, verify, Credential};
use serde_json::{json, Value};
use sqlx::PgConnection;

/// Request body limit of `POST /v2/groups`: a change with 100 members and
/// its signer's directory entry, or a frame of 16 KiB in base64. Only a
/// message with records of the sender's archive may be longer, by
/// `archive::BODY_LIMIT`.
pub(crate) const BODY_LIMIT: usize = 65536;
/// A page of `get`: at most this many changes and about this many bytes of
/// them, so that a long chain is read in bounded answers.
const PAGE_CHANGES: i32 = 32;
const PAGE_BYTES: usize = 256 * 1024;
/// Changes one group's chain may hold.
const MAX_CHANGES: i32 = 10_000;
/// Stored group messages (those whose ciphertext is still kept): per sender
/// and per server, rows and bytes, as for 1:1 messages
/// (docs/protocol/transport.md#limits).
const SENDER_ROWS: i64 = 10_000;
const SENDER_BYTES: i64 = 16 << 20;
const SERVER_ROWS: i64 = 100_000;
const SERVER_BYTES: i64 = 256 << 20;
/// Acceptance records, with or without ciphertext: a record is about 250
/// bytes and outlives its message, so it has a bound of its own.
const SENDER_RECORDS: i64 = 200_000;
const SERVER_RECORDS: i64 = 5_000_000;
/// How long a record without ciphertext is kept at the least (ADR-0077).
const RECORD_SECONDS: i64 = 30 * 24 * 3600;
/// How long a message waits for a member's phone (ADR-0084).
pub(crate) const WAITING_SECONDS: i64 = 30 * 24 * 3600;
/// Messages whose claims go under one hold of the `ss_meta` lock: each may
/// have one for every member of its group.
const CLAIM_PORTION: usize = 200;
/// Records stamped or deleted under one hold of the `ss_meta` lock.
const RECORD_PORTION: i64 = 10_000;
/// After this no request sent before is taken any more: over the five minutes
/// of a session, which `checked_transaction` looks at last.
const SETTLED_SECONDS: i64 = 600;
/// What `sweep_records` looks by. On a server near its bound of records they
/// take long to build, so the sweep does it while the server serves, not the
/// start.
const RECORD_INDEXES: [(&str, &str, &str); 2] = [
    (
        "gr_messages_freed",
        "DROP INDEX CONCURRENTLY IF EXISTS gr_messages_freed",
        "CREATE INDEX CONCURRENTLY IF NOT EXISTS gr_messages_freed ON gr_messages(freed,sequence) WHERE ciphertext IS NULL",
    ),
    (
        "gr_messages_account",
        "DROP INDEX CONCURRENTLY IF EXISTS gr_messages_account",
        "CREATE INDEX CONCURRENTLY IF NOT EXISTS gr_messages_account ON gr_messages(group_id,account,sequence)",
    ),
];
/// Held by the one that builds them.
const RECORD_INDEX_LOCK: i64 = 0x7061_7261_6772_6978;

// The last statement holds what a server before holding (release 5) left in
// the inbox of a phone that has not acknowledged its welcome. From this
// build on a reference that is not held belongs to a phone that had
// acknowledged when the message was sent, so running it again changes
// nothing.
// The claims already there get the time of the first start with `accepted`,
// without a rewrite of the table, since the default is the same for all of
// them; what an older build stores after a rollback gets its own.
pub(crate) const SCHEMA: &str = "CREATE TABLE IF NOT EXISTS gr_groups(id TEXT PRIMARY KEY,head TEXT NOT NULL,admin TEXT NOT NULL,history TEXT NOT NULL CHECK(history IN('shown','hidden')),changes INTEGER NOT NULL CHECK(changes>0),state TEXT NOT NULL,created BIGINT NOT NULL CHECK(created>0)); CREATE TABLE IF NOT EXISTS gr_changes(group_id TEXT NOT NULL REFERENCES gr_groups(id) ON DELETE CASCADE,position INTEGER NOT NULL CHECK(position>=0),hash TEXT NOT NULL,change TEXT NOT NULL,PRIMARY KEY(group_id,position),UNIQUE(group_id,hash)); CREATE TABLE IF NOT EXISTS gr_members(group_id TEXT NOT NULL REFERENCES gr_groups(id) ON DELETE CASCADE,identity TEXT NOT NULL,PRIMARY KEY(group_id,identity)); CREATE INDEX IF NOT EXISTS gr_members_identity ON gr_members(identity); CREATE TABLE IF NOT EXISTS gr_welcomed(group_id TEXT NOT NULL REFERENCES gr_groups(id) ON DELETE CASCADE,account TEXT NOT NULL,PRIMARY KEY(group_id,account)); CREATE TABLE IF NOT EXISTS gr_messages(sequence BIGINT PRIMARY KEY CHECK(sequence>0),group_id TEXT NOT NULL REFERENCES gr_groups(id) ON DELETE CASCADE,sender TEXT NOT NULL,account TEXT NOT NULL,message_id TEXT NOT NULL,digest TEXT NOT NULL,size INTEGER NOT NULL CHECK(size BETWEEN 1 AND 16384),ciphertext BYTEA,UNIQUE(group_id,sender,message_id)); CREATE INDEX IF NOT EXISTS gr_messages_group ON gr_messages(group_id,sequence); CREATE TABLE IF NOT EXISTS gr_inbox(account TEXT NOT NULL,sequence BIGINT NOT NULL REFERENCES gr_messages(sequence) ON DELETE CASCADE,PRIMARY KEY(account,sequence)); CREATE TABLE IF NOT EXISTS gr_clients(account TEXT PRIMARY KEY,since BIGINT NOT NULL CHECK(since>0)); CREATE INDEX IF NOT EXISTS gr_messages_sender ON gr_messages(sender); CREATE INDEX IF NOT EXISTS gr_messages_kept ON gr_messages(sender) WHERE ciphertext IS NOT NULL; CREATE TABLE IF NOT EXISTS gr_meta(id SMALLINT PRIMARY KEY CHECK(id=1),records BIGINT NOT NULL CHECK(records>=0)); INSERT INTO gr_meta VALUES(1,0) ON CONFLICT DO NOTHING; ALTER TABLE gr_inbox ADD COLUMN IF NOT EXISTS held BOOLEAN NOT NULL DEFAULT false; UPDATE gr_inbox i SET held=true FROM gr_messages m WHERE m.sequence=i.sequence AND NOT i.held AND NOT EXISTS(SELECT 1 FROM gr_welcomed w WHERE w.group_id=m.group_id AND w.account=i.account); ALTER TABLE gr_groups ADD COLUMN IF NOT EXISTS for_call BOOLEAN NOT NULL DEFAULT false; CREATE INDEX IF NOT EXISTS gr_groups_for_call ON gr_groups(created) WHERE for_call; CREATE INDEX IF NOT EXISTS gr_inbox_sequence ON gr_inbox(sequence); ALTER TABLE gr_inbox ADD COLUMN IF NOT EXISTS accepted BIGINT NOT NULL DEFAULT extract(epoch FROM now())::bigint; ALTER TABLE gr_messages ADD COLUMN IF NOT EXISTS freed BIGINT; ALTER TABLE gr_meta ADD COLUMN IF NOT EXISTS mark BIGINT NOT NULL DEFAULT 0; ALTER TABLE gr_meta ADD COLUMN IF NOT EXISTS marked BIGINT NOT NULL DEFAULT 0; ALTER TABLE gr_messages ADD COLUMN IF NOT EXISTS attachment BOOLEAN NOT NULL DEFAULT false; ALTER TABLE gr_members ADD COLUMN IF NOT EXISTS joined INTEGER NOT NULL DEFAULT 0; ALTER TABLE gr_inbox ADD COLUMN IF NOT EXISTS wake TEXT; CREATE INDEX IF NOT EXISTS gr_inbox_wake ON gr_inbox(account) WHERE wake IS NOT NULL";

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

fn unknown() -> Failure {
    Failure(StatusCode::NOT_FOUND, "group_unknown")
}
pub(crate) fn conflict(code: &'static str) -> Failure {
    Failure(StatusCode::CONFLICT, code)
}

#[derive(serde::Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
enum Request {
    /// The caller's app takes group messages: it may be made a member.
    Capable,
    /// A signed `create` change: a new group.
    Create { change: Box<Change> },
    /// The next signed change of a group's chain.
    Change { change: Box<Change> },
    /// The chain from `from`, the members and their directory entries.
    Get {
        group: String,
        #[serde(default)]
        from: i32,
        limit: Option<i32>,
    },
    /// The caller's groups with their heads.
    List,
    /// The caller's phone accepted its welcome.
    Ack { group: String },
    /// One group message; with `call`, the one that starts a group call.
    Send {
        group: String,
        id: String,
        ciphertext: String,
        #[serde(default)]
        wake: crate::push_relay::WakeKind,
        call: Option<crate::group_calls::Start>,
        /// The message announces the attachment object with its ID
        /// (`attachments`). An older server refuses the field, so a phone
        /// sends it only where `GET /health` announces group attachments.
        #[serde(default)]
        attachment: bool,
        /// Records of the sender's archive that are stored with the message
        /// (ADR-0099).
        #[serde(default, deserialize_with = "crate::archive::strict")]
        archive: Option<crate::archive::Rider>,
    },
    /// The caller's app takes group calls.
    CallCapable,
    /// The caller's app takes call groups (ADR-0046).
    CallGroupCapable,
    /// The caller's phone joins an open call of its group.
    CallJoin {
        group: String,
        call: String,
        offer: String,
    },
    /// The caller's phone closes one of its connections to a call.
    CallLeave {
        group: String,
        call: String,
        connection: u64,
    },
    /// The open call of a group and who is in it.
    CallView { group: String },
    /// The starter ends its call while nobody is connected to it.
    CallEnd { group: String, call: String },
    /// Stored messages of a group that shows its history.
    History {
        group: String,
        #[serde(default)]
        after: i64,
        limit: Option<i64>,
    },
    /// What was held for the caller's phone while it had not acknowledged
    /// its welcome; `after` says that it has everything up to there.
    Held {
        group: String,
        #[serde(default)]
        after: i64,
        limit: Option<i64>,
    },
}

/// The directory entry of the phone `account` of the nickname `identity`,
/// as the directory gives it; null while the phone has published no card.
async fn entry_of(
    conn: &mut PgConnection,
    account: &str,
    identity: &str,
) -> Result<Value, Failure> {
    let row: Option<(String, String, Option<String>, String)> =
        sqlx::query_as("SELECT name,owner,card,proof FROM id_memberships WHERE account=$1")
            .bind(account)
            .fetch_optional(&mut *conn)
            .await?;
    let Some((name, owner, Some(card), proof)) = row else {
        return Ok(Value::Null);
    };
    let contact: Value = serde_json::from_str(&card).map_err(|_| invalid())?;
    let proof: Value = serde_json::from_str(&proof).map_err(|_| invalid())?;
    Ok(json!({"name":name,"owner":owner,"identity":identity,"contact":contact,"proof":proof}))
}

/// The frame of a group upload, as far as the server reads it.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Frame {
    #[serde(rename = "type")]
    kind: String,
    group: String,
    head: String,
    roster: String,
    sender: String,
    id: String,
    session: String,
    ciphertext: String,
    signature: String,
}

/// What a request did besides its answer.
#[derive(Default)]
pub(crate) struct Outcome {
    pub answer: Value,
    /// Accounts with something new in their inbox, and the wake they get.
    pub wake: Vec<String>,
    pub wake_kind: crate::push_relay::WakeKind,
    /// The connections that the members a change took out of a group have
    /// in the group's call: closed once the change is committed.
    pub expelled: Vec<u64>,
    /// The connection a `call_join` made, to keep once it is committed.
    pub entered: Option<group_calls::Entered>,
    /// The request is refused with this once what it found is committed:
    /// a call it found over, and with it a call group that is done.
    pub refused: Option<Failure>,
}
impl Outcome {
    fn of(answer: Value) -> Self {
        Self {
            answer,
            ..Default::default()
        }
    }
}

/// A refusal of a call operation after a look at the call (`call_join`,
/// `call_view`, `call_end`) is answered once the look is committed: a
/// call it found over, and a call group that went with it, stay so. Such a
/// refusal has written nothing else.
fn kept(result: Result<Outcome, Failure>) -> Result<Outcome, Failure> {
    match result {
        Err(refused)
            if matches!(
                refused.1,
                "call_ended" | "call_unknown" | "group_unknown" | "call_refused"
            ) =>
        {
            Ok(Outcome {
                refused: Some(refused),
                ..Outcome::default()
            })
        }
        other => other,
    }
}

/// The nickname identity of the caller: its transport account is the current
/// account of an active membership.
async fn caller(conn: &mut PgConnection, credential: &Credential) -> Result<String, Failure> {
    identity_of(conn, &credential.account)
        .await?
        .ok_or(Failure(StatusCode::UNAUTHORIZED, "unauthorized"))
}

/// The nickname identity whose current phone `account` is.
async fn identity_of(conn: &mut PgConnection, account: &str) -> Result<Option<String>, Failure> {
    Ok(sqlx::query_scalar("SELECT m.identity FROM id_memberships m JOIN id_bindings b ON b.account=m.account AND b.membership=m.membership WHERE m.account=$1 AND m.state='active' AND NOT b.retired")
        .bind(account)
        .fetch_optional(&mut *conn)
        .await?)
}

/// Whether the phone `account` may reserve an attachment object for
/// `group` (`attachments::control`): as for a message, its nickname is a
/// member and the phone acknowledged its welcome. A call group takes
/// nothing but its call (ADR-0046). Anything else is an unknown group,
/// also on a server without groups. The object's ID `id` is its message's:
/// none is reserved under the ID of a message the group already took from
/// that nickname, which nothing could announce any more.
pub(crate) async fn attachable(
    conn: &mut PgConnection,
    account: &str,
    group: &str,
    id: &str,
) -> Result<(), Failure> {
    let tables: bool = sqlx::query_scalar("SELECT to_regclass('public.gr_groups') IS NOT NULL")
        .fetch_one(&mut *conn)
        .await?;
    if !tables {
        return Err(unknown());
    }
    let identity = identity_of(conn, account).await?.ok_or_else(unknown)?;
    let g = member_group(conn, group, &identity).await?;
    if g.state.call {
        return Err(conflict("call_group_refused"));
    }
    let welcomed: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM gr_welcomed WHERE group_id=$1 AND account=$2)",
    )
    .bind(group)
    .bind(account)
    .fetch_one(&mut *conn)
    .await?;
    if !welcomed {
        return Err(conflict("group_unwelcomed"));
    }
    let taken: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM gr_messages WHERE group_id=$1 AND sender=$2 AND message_id=$3)",
    )
    .bind(group)
    .bind(&identity)
    .bind(id)
    .fetch_one(&mut *conn)
    .await?;
    if taken {
        return Err(conflict("idempotency_conflict"));
    }
    Ok(())
}

/// `(identity, current active account)` of every member, by identity; the
/// account is `None` when the server ended the membership or the member has
/// no working phone here.
pub(crate) async fn roster(
    conn: &mut PgConnection,
    group: &str,
) -> Result<Vec<(String, Option<String>)>, sqlx::Error> {
    sqlx::query_as("SELECT g.identity,(SELECT m.account FROM id_memberships m JOIN ss_accounts a ON a.account=m.account JOIN id_bindings b ON b.account=m.account AND b.membership=m.membership WHERE m.identity=g.identity AND m.state='active' AND a.mode='active' AND NOT b.retired) FROM gr_members g WHERE g.group_id=$1 ORDER BY g.identity COLLATE \"C\"")
        .bind(group)
        .fetch_all(&mut *conn)
        .await
}

pub(crate) struct Group {
    head: String,
    changes: i32,
    pub(crate) state: GroupState,
}

/// The group `id`; a call group that is done (`group_calls::DONE`) is
/// unknown, whether or not it is deleted yet.
async fn group(conn: &mut PgConnection, id: &str) -> Result<Option<Group>, Failure> {
    let query = format!(
        "SELECT head,changes,state FROM gr_groups g WHERE id=$1 AND NOT {}",
        group_calls::DONE.replace("$EXPIRY", "$2")
    );
    let row: Option<(String, i32, String)> = sqlx::query_as(sqlx::AssertSqlSafe(query))
        .bind(id)
        .bind(group_calls::expiry())
        .fetch_optional(&mut *conn)
        .await?;
    row.map(|(head, changes, state)| {
        Ok(Group {
            head,
            changes,
            state: serde_json::from_str(&state).map_err(|_| invalid())?,
        })
    })
    .transpose()
}

/// The group `id`; for a call group whose call is open, after looking
/// whether the call is over, so that `list` and `get`, which succeed and
/// commit what they found, never show a call group that is done.
async fn fresh_group(
    conn: &mut PgConnection,
    calls: Option<&Forwarder>,
    id: &str,
) -> Result<Option<Group>, Failure> {
    let Some(g) = group(conn, id).await? else {
        return Ok(None);
    };
    if !g.state.call {
        return Ok(Some(g));
    }
    group_calls::look(conn, calls, id).await?;
    group(conn, id).await
}

/// The group, if the caller is one of its members.
pub(crate) async fn member_group(
    conn: &mut PgConnection,
    id: &str,
    identity: &str,
) -> Result<Group, Failure> {
    if !paranoid_key_protocol::hex32(id) {
        return Err(invalid());
    }
    let group = group(conn, id).await?.ok_or_else(unknown)?;
    if !group.state.is_member(identity) {
        return Err(unknown());
    }
    Ok(group)
}

/// A change is signed by the caller's own phone, in the caller's own name.
fn signed_by_caller(
    change: &Change,
    identity: &str,
    credential: &Credential,
) -> Result<(), Failure> {
    if change.signer != identity || change.auth != credential.auth {
        return Err(conflict("group_change_refused"));
    }
    change
        .check_signature()
        .map_err(|_| conflict("group_change_refused"))
}

/// Whether `change` is, byte for byte and signature included, the change
/// stored under `hash`, and the caller is its signer.
async fn accepted_before(
    conn: &mut PgConnection,
    group: &str,
    hash: &str,
    change: &Change,
    identity: &str,
) -> Result<bool, Failure> {
    let stored: Option<String> =
        sqlx::query_scalar("SELECT change FROM gr_changes WHERE group_id=$1 AND hash=$2")
            .bind(group)
            .bind(hash)
            .fetch_optional(&mut *conn)
            .await?;
    let Some(stored) = stored else {
        return Ok(false);
    };
    let stored: Change = serde_json::from_str(&stored).map_err(|_| invalid())?;
    Ok(change.signer == identity && stored == *change && change.check_signature().is_ok())
}

/// Every identity in `added` is a member of this server whose app takes
/// groups, with room for one more group. Call groups (`for_call`) are
/// counted apart from other groups, and take only a member whose app takes
/// group calls and call groups (ADR-0046, A call group 2 and 5).
async fn admissible(
    conn: &mut PgConnection,
    added: &[&str],
    for_call: bool,
) -> Result<(), Failure> {
    for identity in added {
        let account: Option<String> = sqlx::query_scalar("SELECT m.account FROM id_memberships m JOIN ss_accounts a ON a.account=m.account JOIN id_bindings b ON b.account=m.account AND b.membership=m.membership WHERE m.identity=$1 AND m.state='active' AND a.mode='active' AND NOT b.retired")
            .bind(identity)
            .fetch_optional(&mut *conn)
            .await?;
        let Some(account) = account else {
            return Err(conflict("member_unknown"));
        };
        let capable: bool =
            sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM gr_clients WHERE account=$1)")
                .bind(&account)
                .fetch_one(&mut *conn)
                .await?;
        if !capable
            || (for_call
                && !(group_calls::takes(conn, &account).await?
                    && group_calls::takes_call_groups(conn, &account).await?))
        {
            return Err(conflict("member_unsupported"));
        }
        let query = format!(
            "SELECT count(*) FROM gr_members m JOIN gr_groups g ON g.id=m.group_id WHERE m.identity=$1 AND g.for_call=$2 AND NOT {}",
            group_calls::DONE.replace("$EXPIRY", "$3")
        );
        let groups: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(query))
            .bind(identity)
            .bind(for_call)
            .bind(group_calls::expiry())
            .fetch_one(&mut *conn)
            .await?;
        let most = if for_call {
            MAX_CALL_GROUPS
        } else {
            MAX_GROUPS
        };
        if groups >= most as i64 {
            return Err(conflict("group_limit"));
        }
    }
    Ok(())
}

/// The current phone of every identity in `members` takes group calls and
/// call groups (`409 member_unsupported` otherwise, also for a member
/// without a working phone here).
async fn call_group_phones(conn: &mut PgConnection, members: &[&str]) -> Result<(), Failure> {
    for identity in members {
        let account: Option<String> = sqlx::query_scalar("SELECT m.account FROM id_memberships m JOIN ss_accounts a ON a.account=m.account JOIN id_bindings b ON b.account=m.account AND b.membership=m.membership WHERE m.identity=$1 AND m.state='active' AND a.mode='active' AND NOT b.retired")
            .bind(identity)
            .fetch_optional(&mut *conn)
            .await?;
        // A member without a working phone here has none that said so.
        let Some(account) = account else {
            return Err(conflict("member_unsupported"));
        };
        if !(group_calls::takes(conn, &account).await?
            && group_calls::takes_call_groups(conn, &account).await?)
        {
            return Err(conflict("member_unsupported"));
        }
    }
    Ok(())
}

/// Drops the ciphertext of messages nobody is waiting for in groups that
/// hide their history. The acceptance record stays for `RECORD_SECONDS`
/// (ADR-0029, Delivery 2; `sweep_records`).
async fn drop_fetched(conn: &mut PgConnection, group: Option<&str>) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE gr_messages m SET ciphertext=NULL,freed=$2 FROM gr_groups g WHERE g.id=m.group_id AND g.history='hidden' AND m.ciphertext IS NOT NULL AND ($1::text IS NULL OR g.id=$1) AND NOT EXISTS(SELECT 1 FROM gr_inbox i WHERE i.sequence=m.sequence)")
        .bind(group)
        .bind(now())
        .execute(&mut *conn)
        .await?;
    Ok(())
}

/// `POST /v2/groups`. `calls` is the forwarder of a server that holds
/// group calls; `disk` says that the disk is too full for an archive to keep
/// more.
pub(crate) async fn control(
    conn: &mut PgConnection,
    realm: &str,
    credential: &Credential,
    calls: Option<&Forwarder>,
    disk: crate::archive::DiskFull<'_>,
    body: &[u8],
) -> Result<Outcome, Failure> {
    let request: Request = serde_json::from_slice(body).map_err(|_| invalid())?;
    let rides = matches!(
        request,
        Request::Send {
            archive: Some(_),
            ..
        }
    );
    if rides {
        crate::archive::object(body)?;
    } else if body.len() > BODY_LIMIT {
        return Err(invalid());
    }
    let identity = caller(conn, credential).await?;
    match request {
        Request::Capable => {
            sqlx::query("INSERT INTO gr_clients VALUES($1,$2) ON CONFLICT DO NOTHING")
                .bind(&credential.account)
                .bind(now())
                .execute(&mut *conn)
                .await?;
            Ok(Outcome::of(json!({"capable": true})))
        }
        Request::Create { change } => {
            create(conn, realm, credential, &identity, calls, &change).await
        }
        Request::Change { change } => apply(conn, credential, &identity, calls, &change).await,
        Request::Get { group, from, limit } => {
            get(conn, &identity, calls, &group, from, limit).await
        }
        Request::List => {
            let ids: Vec<String> = sqlx::query_scalar(
                "SELECT group_id FROM gr_members WHERE identity=$1 ORDER BY group_id",
            )
            .bind(&identity)
            .fetch_all(&mut *conn)
            .await?;
            // A phone whose app does not take call groups (a member's
            // replacement phone) is not told of one.
            let call_groups = group_calls::takes_call_groups(conn, &credential.account).await?;
            let mut groups = Vec::new();
            for id in ids {
                let Some(g) = fresh_group(conn, calls, &id).await? else {
                    continue;
                };
                if g.state.call && !call_groups {
                    continue;
                }
                let roster = roster(conn, &id).await?;
                let held: i64 = sqlx::query_scalar("SELECT count(*) FROM gr_inbox i JOIN gr_messages m ON m.sequence=i.sequence WHERE i.account=$1 AND i.held AND m.group_id=$2")
                    .bind(&credential.account)
                    .bind(&id)
                    .fetch_one(&mut *conn)
                    .await?;
                groups.push(
                    json!({"group": id, "head": g.head, "roster": roster_digest(&g.head, &roster), "held": held}),
                );
            }
            // The caller's own directory entry: who its phone is in a
            // group, also when it hides from search.
            let me = entry_of(conn, &credential.account, &identity).await?;
            Ok(Outcome::of(json!({ "groups": groups, "me": me })))
        }
        Request::Ack { group } => {
            member_group(conn, &group, &identity).await?;
            sqlx::query("INSERT INTO gr_welcomed VALUES($1,$2) ON CONFLICT DO NOTHING")
                .bind(&group)
                .bind(&credential.account)
                .execute(&mut *conn)
                .await?;
            Ok(Outcome::of(json!({"group": group, "welcomed": true})))
        }
        Request::Send {
            group,
            id,
            ciphertext,
            wake,
            call,
            attachment,
            archive,
        } => {
            let riding = archive.map(crate::archive::Rider::checked).transpose()?;
            let upload = Upload {
                group: &group,
                id: &id,
                ciphertext: &ciphertext,
                wake,
                call,
                attachment,
            };
            let mut done = send(conn, credential, &identity, calls, upload).await?;
            // The message and its record, or neither.
            if let Some(riding) = riding {
                let message = crate::archive::Sent {
                    group: Some(&group),
                    id: &id,
                    sequence: done.answer["sequence"].as_i64().ok_or_else(invalid)?,
                };
                done.answer["archive"] =
                    crate::archive::ride(conn, disk, credential, riding, message).await?;
            }
            Ok(done)
        }
        Request::CallCapable => Ok(Outcome::of(
            group_calls::capable(conn, &credential.account).await?,
        )),
        Request::CallGroupCapable => Ok(Outcome::of(
            group_calls::call_group_capable(conn, &credential.account).await?,
        )),
        Request::CallJoin { group, call, offer } => {
            let asked = (group.as_str(), call.as_str(), offer.as_str());
            match group_calls::join(conn, calls, credential, &identity, asked).await {
                Ok((answer, entered)) => Ok(Outcome {
                    entered: Some(entered),
                    ..Outcome::of(answer)
                }),
                Err(refused) => kept(Err(refused)),
            }
        }
        Request::CallLeave {
            group,
            call,
            connection,
        } => Ok(Outcome::of(
            group_calls::leave(conn, calls, credential, (&group, &call, connection)).await?,
        )),
        Request::CallView { group } => kept(
            group_calls::view(conn, calls, credential, &identity, &group)
                .await
                .map(Outcome::of),
        ),
        Request::CallEnd { group, call } => kept(
            group_calls::end(conn, calls, &identity, (&group, &call))
                .await
                .map(Outcome::of),
        ),
        Request::Held {
            group,
            after,
            limit,
        } => {
            let limit = limit.unwrap_or(50);
            if after < 0 || !(1..=100).contains(&limit) {
                return Err(invalid());
            }
            member_group(conn, &group, &identity).await?;
            let welcomed: bool = sqlx::query_scalar(
                "SELECT EXISTS(SELECT 1 FROM gr_welcomed WHERE group_id=$1 AND account=$2)",
            )
            .bind(&group)
            .bind(&credential.account)
            .fetch_one(&mut *conn)
            .await?;
            if !welcomed {
                return Err(conflict("group_unwelcomed"));
            }
            // What the phone says it has is no longer held for it.
            release(conn, &credential.account, &group, after).await?;
            let rows: Vec<(String, i64, String, Vec<u8>, i64)> = sqlx::query_as("SELECT m.message_id,m.sequence,m.account,m.ciphertext,greatest(floor(extract(epoch FROM now()))::bigint-i.accepted,0) FROM gr_inbox i JOIN gr_messages m ON m.sequence=i.sequence WHERE i.account=$1 AND i.held AND m.group_id=$2 AND i.sequence>$3 AND m.ciphertext IS NOT NULL ORDER BY i.sequence LIMIT $4")
                .bind(&credential.account)
                .bind(&group)
                .bind(after)
                .bind(limit)
                .fetch_all(&mut *conn)
                .await?;
            let cursor = rows.last().map_or(after, |r| r.1);
            let (waited, messages): (Vec<i64>, Vec<Value>) = rows
                .into_iter()
                .map(|(id, sequence, sender, bytes, waited)| (waited, json!({"id":id,"sequence":sequence,"sender":sender,"group":group,"ciphertext":STANDARD.encode(bytes)})))
                .unzip();
            Ok(Outcome::of(
                json!({"messages": messages, "waited": waited, "cursor": cursor}),
            ))
        }
        Request::History {
            group,
            after,
            limit,
        } => {
            let limit = limit.unwrap_or(50);
            if after < 0 || !(1..=100).contains(&limit) {
                return Err(invalid());
            }
            let g = member_group(conn, &group, &identity).await?;
            let welcomed: bool = sqlx::query_scalar(
                "SELECT EXISTS(SELECT 1 FROM gr_welcomed WHERE group_id=$1 AND account=$2)",
            )
            .bind(&group)
            .bind(&credential.account)
            .fetch_one(&mut *conn)
            .await?;
            if !welcomed {
                return Err(conflict("group_unwelcomed"));
            }
            let rows: Vec<(String, i64, String, Vec<u8>)> = if g.state.history == History::Shown {
                // What starts a call is for the phones whose app takes
                // group calls, here as in the inbox (ADR-0038).
                let calls = group_calls::takes(conn, &credential.account).await?;
                // And what announces an attachment object for the phones
                // whose app reads a group's attachments (ADR-0088).
                let objects = !crate::attachments::reading_groups(
                    conn,
                    std::slice::from_ref(&credential.account),
                )
                .await?
                .is_empty();
                sqlx::query_as("SELECT message_id,sequence,account,ciphertext FROM gr_messages WHERE group_id=$1 AND sequence>$2 AND ciphertext IS NOT NULL AND ($4 OR call_start IS NULL) AND ($5 OR NOT attachment) ORDER BY sequence LIMIT $3")
                    .bind(&group)
                    .bind(after)
                    .bind(limit)
                    .bind(calls)
                    .bind(objects)
                    .fetch_all(&mut *conn)
                    .await?
            } else {
                Vec::new()
            };
            let cursor = rows.last().map_or(after, |r| r.1);
            let messages: Vec<Value> = rows
                .into_iter()
                .map(|(id, sequence, sender, bytes)| json!({"id":id,"sequence":sequence,"sender":sender,"group":group,"ciphertext":STANDARD.encode(bytes)}))
                .collect();
            Ok(Outcome::of(json!({"messages": messages, "cursor": cursor})))
        }
    }
}

async fn store_change(
    conn: &mut PgConnection,
    id: &str,
    position: i32,
    hash: &str,
    change: &Change,
) -> Result<(), Failure> {
    let state = serde_json::to_string(&change.state).map_err(|_| invalid())?;
    if position == 0 {
        sqlx::query("INSERT INTO gr_groups(id,head,admin,history,changes,state,created,for_call) VALUES($1,$2,$3,$4,1,$5,$6,$7)")
            .bind(id)
            .bind(hash)
            .bind(&change.state.admin)
            .bind(history(change.state.history))
            .bind(&state)
            .bind(now())
            .bind(change.state.call)
            .execute(&mut *conn)
            .await?;
    } else {
        sqlx::query(
            "UPDATE gr_groups SET head=$2,admin=$3,history=$4,changes=$5,state=$6 WHERE id=$1",
        )
        .bind(id)
        .bind(hash)
        .bind(&change.state.admin)
        .bind(history(change.state.history))
        .bind(position + 1)
        .bind(&state)
        .execute(&mut *conn)
        .await?;
    }
    sqlx::query("INSERT INTO gr_changes VALUES($1,$2,$3,$4)")
        .bind(id)
        .bind(position)
        .bind(hash)
        .bind(serde_json::to_string(change).map_err(|_| invalid())?)
        .execute(&mut *conn)
        .await?;
    Ok(())
}

fn history(h: History) -> &'static str {
    match h {
        History::Shown => "shown",
        History::Hidden => "hidden",
    }
}

async fn create(
    conn: &mut PgConnection,
    realm: &str,
    credential: &Credential,
    identity: &str,
    calls: Option<&Forwarder>,
    change: &Change,
) -> Result<Outcome, Failure> {
    change.shape().map_err(|_| invalid())?;
    if change.op != Op::Create {
        return Err(invalid());
    }
    let id = change.hash().map_err(|_| invalid())?;
    // A call group is created once: a late retry of its creation does not
    // make it again once it is gone or waited too long for its call.
    let known = group(conn, &id).await?.is_some();
    if change.state.call && !known && group_calls::created_before(conn, &id).await? {
        return Err(unknown());
    }
    if known {
        // Only the exact retry of the stored change by its signer is
        // answered: the hash does not cover the signature. It gets the
        // answer of the creation, whatever the chain holds by now.
        if !accepted_before(conn, &id, &id, change, identity).await? {
            return Err(conflict("group_change_refused"));
        }
        return Ok(Outcome::of(json!({"group": id, "head": id})));
    }
    signed_by_caller(change, identity, credential)?;
    if change.state.realm() != realm {
        return Err(conflict("group_change_refused"));
    }
    let members: Vec<&str> = change
        .state
        .members
        .iter()
        .map(|m| m.identity.as_str())
        .collect();
    if change.state.call {
        // A call group lives only where group calls are held, and its
        // creation counts as the start of a call (ADR-0046, A call group 5).
        if calls.is_none() {
            return Err(conflict("group_calls_off"));
        }
        group_calls::count_start(conn, identity, &id).await?;
    }
    admissible(conn, &members, change.state.call).await?;
    store_change(conn, &id, 0, &id, change).await?;
    for member in &members {
        sqlx::query("INSERT INTO gr_members(group_id,identity) VALUES($1,$2)")
            .bind(&id)
            .bind(member)
            .execute(&mut *conn)
            .await?;
    }
    // The creator's phone signed the state: it needs no welcome.
    sqlx::query("INSERT INTO gr_welcomed VALUES($1,$2)")
        .bind(&id)
        .bind(&credential.account)
        .execute(&mut *conn)
        .await?;
    Ok(Outcome::of(json!({"group": id, "head": id})))
}

async fn apply(
    conn: &mut PgConnection,
    credential: &Credential,
    identity: &str,
    calls: Option<&Forwarder>,
    change: &Change,
) -> Result<Outcome, Failure> {
    change.shape().map_err(|_| invalid())?;
    if change.op == Op::Create {
        return Err(invalid());
    }
    let id = change.group.clone();
    if !paranoid_key_protocol::hex32(&id) {
        return Err(invalid());
    }
    let hash = change.hash().map_err(|_| invalid())?;
    // An exact retry of a change that is already in the chain, by its
    // signer: also of a leave, after which the caller is no member.
    if accepted_before(conn, &id, &hash, change, identity).await? {
        // A call group that is done is unknown here too.
        let head = group(conn, &id).await?.ok_or_else(unknown)?.head;
        return Ok(Outcome::of(json!({"group": id, "head": head})));
    }
    let g = member_group(conn, &id, identity).await?;
    let known: bool =
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM gr_changes WHERE group_id=$1 AND hash=$2)")
            .bind(&id)
            .bind(&hash)
            .fetch_one(&mut *conn)
            .await?;
    if known {
        // The change is in the chain, but this is not its signer's exact
        // retry: another caller, or another signature.
        return Err(conflict("group_change_refused"));
    }
    if change.prev != g.head {
        return Err(conflict("group_stale"));
    }
    transition(&g.state, change).map_err(|_| conflict("group_change_refused"))?;
    signed_by_caller(change, identity, credential)?;
    if g.changes >= MAX_CHANGES {
        return Err(Failure(StatusCode::INSUFFICIENT_STORAGE, "quota_exceeded"));
    }
    let (before, after) = (g.state.identities(), change.state.identities());
    let added: Vec<&str> = after.difference(&before).copied().collect();
    let removed: Vec<&str> = before.difference(&after).copied().collect();
    if g.state.call && change.op == Op::Add {
        // Only an administrator who is in the call adds people to it, and
        // every member's phone of the moment takes call groups (ADR-0046,
        // Moving the call 7, A call group 2).
        if !group_calls::admin_in_call(conn, calls, &id, &g.state.admin).await? {
            // The look may have found the call over: that stays.
            return Ok(Outcome {
                refused: Some(conflict("group_change_refused")),
                ..Outcome::default()
            });
        }
        let kept: Vec<&str> = before.intersection(&after).copied().collect();
        call_group_phones(conn, &kept).await?;
    }
    admissible(conn, &added, g.state.call).await?;
    store_change(conn, &id, g.changes, &hash, change).await?;
    for member in &added {
        // `joined`: an attachment object announced before this change is
        // not read by who comes with it, also a member that comes back
        // (`attachments`).
        sqlx::query("INSERT INTO gr_members(group_id,identity,joined) VALUES($1,$2,$3)")
            .bind(&id)
            .bind(member)
            .bind(g.changes)
            .execute(&mut *conn)
            .await?;
    }
    // Members who left or were removed are out of the group's call when
    // this is committed: with the connections they have now.
    let expelled = match calls {
        Some(calls) => group_calls::held(conn, calls, &id, &removed).await?,
        None => Vec::new(),
    };
    for member in &removed {
        // Nothing more reaches a member who left or was removed, also what
        // was accepted before and not fetched yet.
        sqlx::query("DELETE FROM gr_inbox i USING gr_messages m WHERE m.sequence=i.sequence AND m.group_id=$1 AND i.account IN (SELECT b.account FROM id_bindings b JOIN id_memberships s ON s.membership=b.membership WHERE s.identity=$2)")
            .bind(&id)
            .bind(member)
            .execute(&mut *conn)
            .await?;
        sqlx::query("DELETE FROM gr_welcomed w WHERE w.group_id=$1 AND w.account IN (SELECT b.account FROM id_bindings b JOIN id_memberships s ON s.membership=b.membership WHERE s.identity=$2)")
            .bind(&id)
            .bind(member)
            .execute(&mut *conn)
            .await?;
        sqlx::query("DELETE FROM gr_members WHERE group_id=$1 AND identity=$2")
            .bind(&id)
            .bind(member)
            .execute(&mut *conn)
            .await?;
    }
    if change.op == Op::Checkpoint {
        // The administrator's new phone restated the state: that is its
        // welcome and its acknowledgement (ADR-0029, Membership 6).
        sqlx::query("INSERT INTO gr_welcomed VALUES($1,$2) ON CONFLICT DO NOTHING")
            .bind(&id)
            .bind(&credential.account)
            .execute(&mut *conn)
            .await?;
    }
    drop_fetched(conn, Some(&id)).await?;
    Ok(Outcome {
        expelled,
        ..Outcome::of(json!({"group": id, "head": hash}))
    })
}

async fn get(
    conn: &mut PgConnection,
    identity: &str,
    calls: Option<&Forwarder>,
    id: &str,
    from: i32,
    limit: Option<i32>,
) -> Result<Outcome, Failure> {
    let limit = limit.unwrap_or(PAGE_CHANGES);
    if from < 0 || !(1..=PAGE_CHANGES).contains(&limit) {
        return Err(invalid());
    }
    member_group(conn, id, identity).await?;
    let Some(g) = fresh_group(conn, calls, id).await? else {
        // The look found the call group done: that stays.
        return Ok(Outcome {
            refused: Some(unknown()),
            ..Outcome::default()
        });
    };
    let rows: Vec<String> = sqlx::query_scalar(
        "SELECT change FROM gr_changes WHERE group_id=$1 AND position>=$2 ORDER BY position LIMIT $3",
    )
    .bind(id)
    .bind(from)
    .bind(limit as i64)
    .fetch_all(&mut *conn)
    .await?;
    // A page holds at most `limit` changes and about PAGE_BYTES, and always
    // at least one change.
    let mut changes = Vec::new();
    let mut bytes = 0;
    for row in &rows {
        if !changes.is_empty() && bytes + row.len() > PAGE_BYTES {
            break;
        }
        bytes += row.len();
        changes.push(serde_json::from_str::<Value>(row).map_err(|_| invalid())?);
    }
    let reached = from.saturating_add(changes.len() as i32);
    let roster = roster(conn, id).await?;
    let digest = roster_digest(&g.head, &roster);
    if reached < g.changes {
        // More of the chain follows: the members come with the last page.
        return Ok(Outcome::of(
            json!({"group":id,"head":g.head,"count":g.changes,"from":from,
            "changes":changes,"next":reached,"members":Value::Null,"roster":digest}),
        ));
    }
    let mut members = Vec::new();
    for (member, account) in &roster {
        let mut entry = Value::Null;
        let mut welcomed = false;
        if let Some(account) = account {
            // The directory entry of a co-member, also of one hidden from
            // search: its phone needs the keys (ADR-0029, Encryption 2).
            entry = entry_of(conn, account, member).await?;
            welcomed = sqlx::query_scalar(
                "SELECT EXISTS(SELECT 1 FROM gr_welcomed WHERE group_id=$1 AND account=$2)",
            )
            .bind(id)
            .bind(account)
            .fetch_one(&mut *conn)
            .await?;
        }
        members
            .push(json!({"identity":member,"account":account,"welcomed":welcomed,"entry":entry}));
    }
    Ok(Outcome::of(
        json!({"group":id,"head":g.head,"count":g.changes,"from":from,
        "changes":changes,"next":Value::Null,"members":members,"roster":digest,
        "drops_unfetched":true}),
    ))
}

#[allow(clippy::too_many_arguments)]
/// One upload of a group message.
struct Upload<'a> {
    group: &'a str,
    id: &'a str,
    ciphertext: &'a str,
    wake: crate::push_relay::WakeKind,
    call: Option<group_calls::Start>,
    attachment: bool,
}

async fn send(
    conn: &mut PgConnection,
    credential: &Credential,
    identity: &str,
    calls: Option<&Forwarder>,
    upload: Upload<'_>,
) -> Result<Outcome, Failure> {
    let Upload {
        group: id,
        id: message,
        ciphertext,
        wake,
        call,
        attachment: object,
    } = upload;
    // Only the message that starts a call asks for the wake of a call, and
    // it asks for no other: the server chooses what its recipients get.
    if !canonical_id(message)
        || (wake == crate::push_relay::WakeKind::Call) != call.is_some()
        || call.as_ref().is_some_and(|call| !call.shaped())
        || (object && call.is_some())
    {
        return Err(invalid());
    }
    let bytes = STANDARD.decode(ciphertext).map_err(|_| invalid())?;
    if bytes.len() < 2
        || bytes.len() > MAX_FRAME
        || bytes[0] != 3
        || STANDARD.encode(&bytes) != ciphertext
    {
        return Err(invalid());
    }
    if !paranoid_key_protocol::hex32(id) {
        return Err(invalid());
    }
    let stored = digest(&bytes);
    // An exact retry of an accepted message gets the original acceptance and
    // no second fan-out, whatever changed since, also when the sender has
    // left or was removed meanwhile (ADR-0029, Delivery 2).
    let old: Option<(i64, String, Option<String>, bool)> = sqlx::query_as(
        "SELECT sequence,digest,call_start,attachment FROM gr_messages WHERE group_id=$1 AND sender=$2 AND message_id=$3",
    )
    .bind(id)
    .bind(identity)
    .bind(message)
    .fetch_optional(&mut *conn)
    .await?;
    if let Some((sequence, old, started, announced)) = old {
        // The retry says of a call and of an attachment what the first
        // upload said, or nothing as the first did.
        if old != stored
            || started != call.as_ref().map(group_calls::Start::kept)
            || announced != object
        {
            return Err(conflict("idempotency_conflict"));
        }
        return Ok(Outcome::of(json!({"id": message, "sequence": sequence})));
    }
    let g = member_group(conn, id, identity).await?;
    let frame: Frame = serde_json::from_slice(&bytes[1..]).map_err(|_| invalid())?;
    let inner = STANDARD.decode(&frame.ciphertext).map_err(|_| invalid())?;
    if frame.kind != FRAME_DOMAIN
        || frame.group != id
        || frame.id != message
        || frame.sender != identity
        || verify(
            &credential.auth,
            &frame_bytes(
                &frame.group,
                &frame.head,
                &frame.roster,
                &frame.sender,
                &frame.id,
                &frame.session,
                &inner,
            ),
            &frame.signature,
        )
        .is_err()
    {
        return Err(invalid());
    }
    let welcomed: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM gr_welcomed WHERE group_id=$1 AND account=$2)",
    )
    .bind(id)
    .bind(&credential.account)
    .fetch_one(&mut *conn)
    .await?;
    if !welcomed {
        return Err(conflict("group_unwelcomed"));
    }
    // A first upload must name, under the sender's signature, the latest
    // change and the roster whose phones it shared its key with. If either
    // moved on, it is stale and not stored: reading the group again does not
    // make a frame that was encrypted for other phones acceptable.
    let roster = roster(conn, id).await?;
    if frame.head != g.head || frame.roster != roster_digest(&g.head, &roster) {
        return Err(conflict("group_stale"));
    }
    // A call group takes the message by which its administrator, whose
    // creation of it counted as the start, starts its one call, and nothing
    // else (ADR-0046, A call group 3, Moving the call 1).
    if g.state.call
        && (call.is_none() || identity != g.state.admin || group_calls::had_call(conn, id).await?)
    {
        return Err(conflict("call_group_refused"));
    }
    // A message announces the object this phone reserved for the group
    // under the message's ID, whole and within its time, and says so.
    crate::attachments::announced(conn, id, &credential.account, message, object).await?;
    // The call opens with the message that starts it, or neither is kept.
    if let Some(call) = &call {
        group_calls::start(conn, calls, id, identity, g.state.call, call).await?;
    }
    // The storage quota counts only messages whose ciphertext is kept: in a
    // group that hides its history a delivered message frees its place.
    let (rows, used, sent_rows, sent_bytes): (i64, i64, i64, i64) = sqlx::query_as("SELECT count(*),coalesce(sum(size),0)::bigint,count(*) FILTER(WHERE sender=$1),coalesce(sum(size) FILTER(WHERE sender=$1),0)::bigint FROM gr_messages WHERE ciphertext IS NOT NULL")
        .bind(identity)
        .fetch_one(&mut *conn)
        .await?;
    let sent_records: i64 = sqlx::query_scalar("SELECT count(*) FROM gr_messages WHERE sender=$1")
        .bind(identity)
        .fetch_one(&mut *conn)
        .await?;
    let records: i64 = sqlx::query_scalar("SELECT records FROM gr_meta WHERE id=1")
        .fetch_one(&mut *conn)
        .await?;
    let size = bytes.len() as i64;
    if records >= SERVER_RECORDS
        || sent_records >= SENDER_RECORDS
        || rows >= SERVER_ROWS
        || sent_rows >= SENDER_ROWS
        || size > SENDER_BYTES.saturating_sub(sent_bytes)
        || size > SERVER_BYTES.saturating_sub(used)
    {
        return Err(Failure(StatusCode::INSUFFICIENT_STORAGE, "quota_exceeded"));
    }
    // One time for every member's claim: they also go together
    // (`sweep_unfetched`).
    let (sequence, accepted): (i64, i64) = sqlx::query_as("UPDATE ss_meta SET sequence=sequence+1 WHERE id=1 RETURNING sequence,floor(extract(epoch FROM clock_timestamp()))::bigint")
        .fetch_one(&mut *conn)
        .await?;
    sqlx::query("UPDATE gr_meta SET records=records+1 WHERE id=1")
        .execute(&mut *conn)
        .await?;
    sqlx::query("INSERT INTO gr_messages(sequence,group_id,sender,account,message_id,digest,size,ciphertext,attachment) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)")
        .bind(sequence)
        .bind(id)
        .bind(identity)
        .bind(&credential.account)
        .bind(message)
        .bind(&stored)
        .bind(bytes.len() as i32)
        .bind(&bytes)
        .bind(object)
        .execute(&mut *conn)
        .await?;
    if let Some(call) = &call {
        group_calls::mark(conn, sequence, call).await?;
    }
    let mut recipients = Vec::new();
    let mut readers = Vec::new();
    let wake = if call.is_some() {
        group_calls::wake(roster.len())
    } else {
        wake
    };
    // The phones whose app reads a group's attachments, asked once.
    let reading = if object {
        let phones: Vec<String> = roster.iter().filter_map(|(_, a)| a.clone()).collect();
        crate::attachments::reading_groups(conn, &phones).await?
    } else {
        Vec::new()
    };
    for (member, account) in roster {
        let Some(account) = account else { continue };
        if member == identity {
            continue;
        }
        // Only a phone whose app takes groups gets the entry: a member's
        // replacement phone with an older app must not find a field in its
        // inbox that it cannot read.
        let capable: bool =
            sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM gr_clients WHERE account=$1)")
                .bind(&account)
                .fetch_one(&mut *conn)
                .await?;
        if !capable {
            continue;
        }
        // The message that starts a call goes only to a phone whose app
        // takes group calls (ADR-0038).
        if call.is_some() && !group_calls::takes(conn, &account).await? {
            continue;
        }
        // Nor does the call of a call group reach a phone whose app does
        // not take call groups (ADR-0046).
        if g.state.call && !group_calls::takes_call_groups(conn, &account).await? {
            continue;
        }
        // A message that announces an object goes only to a phone whose
        // app reads a group's attachments: an older app refuses it. Each
        // phone it goes to is a reader of the object.
        if object {
            if !reading.contains(&account) {
                continue;
            }
            readers.push(account.clone());
        }
        // A phone that has not acknowledged its welcome does not know the
        // group yet: the message is held for it here, outside its inbox,
        // and the phone asks for what was held once it is in (`held`), at
        // its own pace, so that nothing reaches it before it can keep it.
        let welcomed: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM gr_welcomed WHERE group_id=$1 AND account=$2)",
        )
        .bind(id)
        .bind(&account)
        .fetch_one(&mut *conn)
        .await?;
        sqlx::query(
            "INSERT INTO gr_inbox(account,sequence,held,accepted,wake) VALUES($1,$2,$3,$4,$5)",
        )
        .bind(&account)
        .bind(sequence)
        .bind(!welcomed)
        .bind(accepted)
        // What is held wakes nobody (ADR-0102 point 1).
        .bind(wake.column().filter(|_| welcomed))
        .execute(&mut *conn)
        .await?;
        if welcomed {
            recipients.push(account);
        }
    }
    if object {
        crate::attachments::sent(conn, message, &readers).await?;
    }
    drop_fetched(conn, Some(id)).await?;
    Ok(Outcome {
        answer: json!({"id": message, "sequence": sequence}),
        wake: recipients,
        wake_kind: wake,
        ..Outcome::default()
    })
}

/// The phone `account` has what was held for it in `group` up to `after`:
/// that is held no longer. Nothing of a group whose welcome the phone has not
/// acknowledged: it cannot have received any of it.
pub(crate) async fn release(
    conn: &mut PgConnection,
    account: &str,
    group: &str,
    after: i64,
) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM gr_inbox i USING gr_messages m WHERE m.sequence=i.sequence AND i.account=$1 AND i.held AND m.group_id=$2 AND i.sequence<=$3 AND EXISTS(SELECT 1 FROM gr_welcomed w WHERE w.group_id=$2 AND w.account=$1)")
        .bind(account)
        .bind(group)
        .bind(after)
        .execute(&mut *conn)
        .await?;
    drop_fetched(conn, Some(group)).await
}

/// The phone `account` has stored its inbox up to `after`: the references of
/// the group messages in it go, and with them the ciphertext nobody else
/// waits for in a group that hides its history.
pub(crate) async fn acknowledge(
    conn: &mut PgConnection,
    account: &str,
    after: i64,
) -> Result<(), sqlx::Error> {
    let fetched =
        sqlx::query("DELETE FROM gr_inbox WHERE account=$1 AND NOT held AND sequence<=$2")
            .bind(account)
            .bind(after)
            .execute(&mut *conn)
            .await?
            .rows_affected();
    if fetched > 0 {
        drop_fetched(conn, None).await?;
    }
    Ok(())
}

/// Group messages waiting for `account` after `after`, for the inbox page of
/// `GET /v2/messages`, which acknowledges everything up to there; last, for
/// how many seconds each has waited.
pub(crate) async fn inbox(
    conn: &mut PgConnection,
    account: &str,
    after: i64,
    limit: i64,
) -> Result<Vec<(String, i64, String, Vec<u8>, String, i64)>, sqlx::Error> {
    acknowledge(conn, account, after).await?;
    sqlx::query_as("SELECT m.message_id,m.sequence,m.account,m.ciphertext,m.group_id,greatest(floor(extract(epoch FROM now()))::bigint-i.accepted,0) FROM gr_inbox i JOIN gr_messages m ON m.sequence=i.sequence WHERE i.account=$1 AND NOT i.held AND i.sequence>$2 AND m.ciphertext IS NOT NULL ORDER BY i.sequence LIMIT $3")
        .bind(account)
        .bind(after)
        .bind(limit)
        .fetch_all(&mut *conn)
        .await
}

/// Whether a group message waits for `account` after `after`.
pub(crate) async fn waiting(
    pool: &sqlx::PgPool,
    account: &str,
    after: i64,
) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM gr_inbox WHERE account=$1 AND NOT held AND sequence>$2)",
    )
    .bind(account)
    .bind(after)
    .fetch_one(pool)
    .await
}

/// A deleted account (issue #162): what waited for its phones, their
/// welcomes and the content of what the member sent go. The acceptance
/// records stay without content until `sweep_records` takes them, and the
/// chain keeps naming the nickname's registry address until the group's
/// administrator signs the removal.
pub(crate) async fn forget(
    conn: &mut PgConnection,
    accounts: &[String],
    identity: &str,
) -> Result<(), sqlx::Error> {
    let exists: bool = sqlx::query_scalar("SELECT to_regclass('public.gr_messages') IS NOT NULL")
        .fetch_one(&mut *conn)
        .await?;
    if !exists {
        return Ok(());
    }
    for statement in [
        "DELETE FROM gr_inbox WHERE account=ANY($1)",
        "DELETE FROM gr_welcomed WHERE account=ANY($1)",
        "DELETE FROM gr_clients WHERE account=ANY($1)",
    ] {
        sqlx::query(statement)
            .bind(accounts)
            .execute(&mut *conn)
            .await?;
    }
    // The table of a server that has not started since group calls came
    // is not there yet.
    let calls: bool =
        sqlx::query_scalar("SELECT to_regclass('public.gr_call_clients') IS NOT NULL")
            .fetch_one(&mut *conn)
            .await?;
    if calls {
        sqlx::query("DELETE FROM gr_call_clients WHERE account=ANY($1)")
            .bind(accounts)
            .execute(&mut *conn)
            .await?;
    }
    let call_groups: bool =
        sqlx::query_scalar("SELECT to_regclass('public.gr_call_group_clients') IS NOT NULL")
            .fetch_one(&mut *conn)
            .await?;
    if call_groups {
        sqlx::query("DELETE FROM gr_call_group_clients WHERE account=ANY($1)")
            .bind(accounts)
            .execute(&mut *conn)
            .await?;
    }
    sqlx::query(
        "DELETE FROM gr_inbox i USING gr_messages m WHERE m.sequence=i.sequence AND m.sender=$1",
    )
    .bind(identity)
    .execute(&mut *conn)
    .await?;
    // This also runs at start before `SCHEMA`.
    note_freed(conn).await?;
    sqlx::query("UPDATE gr_messages SET ciphertext=NULL,freed=$2 WHERE sender=$1 AND ciphertext IS NOT NULL")
        .bind(identity)
        .bind(now())
        .execute(&mut *conn)
        .await?;
    // What waited only for the deleted member in a group that hides its
    // history goes now, not with the next sweep.
    drop_fetched(conn, None).await
}

/// At start and every hour: references of phones that will never fetch (a
/// replaced phone, a banned member), then the ciphertext they held back.
pub(crate) async fn sweep(pool: &sqlx::PgPool) -> Result<(), sqlx::Error> {
    let mut tx = pool.begin().await?;
    sqlx::query("SELECT id FROM ss_meta WHERE id=1 FOR UPDATE")
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM gr_inbox i WHERE NOT EXISTS(SELECT 1 FROM ss_accounts a WHERE a.account=i.account AND a.mode='active')")
        .execute(&mut *tx)
        .await?;
    drop_fetched(&mut tx, None).await?;
    tx.commit().await
}

/// The column `freed` of `gr_messages`, where an operator's command meets the
/// tables of a build from before it.
async fn note_freed(conn: &mut PgConnection) -> Result<(), sqlx::Error> {
    let noted: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM pg_attribute WHERE attrelid=to_regclass('public.gr_messages') AND attname='freed' AND NOT attisdropped)")
        .fetch_one(&mut *conn)
        .await?;
    if !noted {
        sqlx::query("ALTER TABLE gr_messages ADD COLUMN IF NOT EXISTS freed BIGINT")
            .execute(&mut *conn)
            .await?;
    }
    Ok(())
}

/// As `drop_fetched`, only among the messages with these sequences.
async fn drop_unclaimed(conn: &mut PgConnection, sequences: &[i64]) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE gr_messages m SET ciphertext=NULL,freed=$2 FROM gr_groups g WHERE m.sequence=ANY($1) AND g.id=m.group_id AND g.history='hidden' AND m.ciphertext IS NOT NULL AND NOT EXISTS(SELECT 1 FROM gr_inbox i WHERE i.sequence=m.sequence)")
        .bind(sequences)
        .bind(now())
        .execute(&mut *conn)
        .await?;
    Ok(())
}

/// The account ended: no group message waits for it any more. Also on the
/// tables of an older build, or without any.
pub(crate) async fn discard(conn: &mut PgConnection, account: &str) -> Result<(), sqlx::Error> {
    let exists: bool = sqlx::query_scalar("SELECT to_regclass('public.gr_inbox') IS NOT NULL")
        .fetch_one(&mut *conn)
        .await?;
    if !exists {
        return Ok(());
    }
    let claimed: Vec<i64> =
        sqlx::query_scalar("DELETE FROM gr_inbox WHERE account=$1 RETURNING sequence")
            .bind(account)
            .fetch_all(&mut *conn)
            .await?;
    if claimed.is_empty() {
        return Ok(());
    }
    note_freed(conn).await?;
    drop_unclaimed(conn, &claimed).await
}

/// Every hour (`message_store::sweep_unfetched`): what by `at` waited for a
/// member's phone for `WAITING_SECONDS` waits for it no longer, and what nobody else waits for loses its ciphertext in a
/// group that hides its history. Looked up without the `ss_meta` lock and
/// done under it in portions, the oldest first.
pub(crate) async fn sweep_unfetched(pool: &sqlx::PgPool, at: i64) -> Result<(), sqlx::Error> {
    let cut = at - WAITING_SECONDS;
    let found: Vec<i64> = sqlx::query_scalar(
        "SELECT DISTINCT sequence FROM gr_inbox WHERE accepted<=$1 ORDER BY sequence",
    )
    .bind(cut)
    .fetch_all(pool)
    .await?;
    for portion in found.chunks(CLAIM_PORTION) {
        let mut tx = locked(pool).await?;
        sqlx::query("DELETE FROM gr_inbox WHERE sequence=ANY($1) AND accepted<=$2")
            .bind(portion)
            .bind(cut)
            .execute(&mut *tx)
            .await?;
        drop_unclaimed(&mut tx, portion).await?;
        tx.commit().await?;
    }
    Ok(())
}

/// A record that may go (ADR-0077): its ciphertext went by `$1`, and no
/// request that uploads it can come any more. A phone has one upload of a
/// group under way at a time and starts the next only once the server
/// answered it. One later message does not show that yet: a request that was
/// held up on its way may be taken after what the phone sent later. Sixteen
/// do, since a phone has nowhere near as many such requests, and once they
/// were all taken by `$2` (`settled`), what it sent before is refused. The
/// newest sixteen stay while the phone serves: a retry of an accepted message
/// must never be judged as a first upload, which could be stale and be
/// encrypted anew for members who came later.
///
/// The sixteenth row back is looked up by the whole key of
/// `gr_messages_account`, the only index in that order. With `group_id=… AND
/// account=…` PostgreSQL chose by its statistics: without them it sorted all
/// messages of the phone, with them it could walk the primary key through
/// everybody else's, and did so again for every record.
macro_rules! past {
    () => {
        "m.ciphertext IS NULL AND m.freed<=$1 AND (coalesce((SELECT CASE WHEN later.group_id=m.group_id AND later.account=m.account THEN later.sequence END FROM gr_messages later WHERE (later.group_id,later.account,later.sequence)<=(m.group_id,m.account,$2) ORDER BY later.group_id DESC,later.account DESC,later.sequence DESC OFFSET 15 LIMIT 1)>m.sequence,false) OR NOT EXISTS(SELECT 1 FROM ss_accounts a WHERE a.account=m.account AND a.mode='active'))"
    };
}

/// The latest sequence that the server gave out at least `SETTLED_SECONDS`
/// ago, 0 if it does not know one yet. Each look that uses the mark sets the
/// next, so that no message needs a time of its own.
async fn settled(pool: &sqlx::PgPool) -> Result<i64, sqlx::Error> {
    let mut tx = locked(pool).await?;
    let (mark, marked): (i64, i64) = sqlx::query_as("SELECT mark,marked FROM gr_meta WHERE id=1")
        .fetch_one(&mut *tx)
        .await?;
    let now = now();
    if (0..SETTLED_SECONDS).contains(&(now - marked)) {
        return Ok(0);
    }
    sqlx::query(
        "UPDATE gr_meta SET mark=(SELECT sequence FROM ss_meta WHERE id=1),marked=$1 WHERE id=1",
    )
    .bind(now)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    // A clock that was set back says nothing about how old the mark is.
    Ok(if now < marked { 0 } else { mark })
}

/// Builds the indexes of the sweep where they are not there yet. A build that
/// was broken off leaves an index that is not used: it goes first.
async fn index_records(pool: &sqlx::PgPool) -> Result<(), sqlx::Error> {
    let mut conn = pool.acquire().await?;
    let alone: bool = sqlx::query_scalar("SELECT pg_try_advisory_lock($1)")
        .bind(RECORD_INDEX_LOCK)
        .fetch_one(&mut *conn)
        .await?;
    if !alone {
        return Ok(());
    }
    let mut built = Ok(());
    for (name, drop, create) in RECORD_INDEXES {
        built = index_record(&mut conn, name, drop, create).await;
        if built.is_err() {
            break;
        }
    }
    sqlx::query("SELECT pg_advisory_unlock($1)")
        .bind(RECORD_INDEX_LOCK)
        .execute(&mut *conn)
        .await?;
    built
}

async fn index_record(
    conn: &mut PgConnection,
    name: &str,
    drop: &'static str,
    create: &'static str,
) -> Result<(), sqlx::Error> {
    let valid: Option<bool> = sqlx::query_scalar(
        "SELECT indisvalid FROM pg_index WHERE indexrelid=to_regclass('public.'||$1)",
    )
    .bind(name)
    .fetch_optional(&mut *conn)
    .await?;
    match valid {
        Some(true) => return Ok(()),
        Some(false) => {
            sqlx::raw_sql(drop).execute(&mut *conn).await?;
        }
        None => {}
    }
    sqlx::raw_sql(create).execute(&mut *conn).await?;
    Ok(())
}

/// Every hour: the acceptance records that may go. Records of an older build,
/// which noted no time, get theirs first. All are found without the `ss_meta`
/// lock, walking an index once, and changed in portions under it, so that
/// nobody waits for a scan.
pub(crate) async fn sweep_records(pool: &sqlx::PgPool) -> Result<u64, sqlx::Error> {
    index_records(pool).await?;
    let mut after = 0i64;
    loop {
        let found: Vec<i64> = sqlx::query_scalar("SELECT sequence FROM gr_messages WHERE ciphertext IS NULL AND freed IS NULL AND sequence>$1 ORDER BY freed,sequence LIMIT $2")
            .bind(after)
            .bind(RECORD_PORTION)
            .fetch_all(pool)
            .await?;
        let Some(last) = found.last() else {
            break;
        };
        after = *last;
        let mut tx = locked(pool).await?;
        sqlx::query("UPDATE gr_messages SET freed=$1 WHERE sequence=ANY($2) AND ciphertext IS NULL AND freed IS NULL")
            .bind(now())
            .bind(&found)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
    }
    let settled = settled(pool).await?;
    let cut = now() - RECORD_SECONDS;
    let (mut swept, mut after) = (0, (0i64, 0i64));
    loop {
        // The page is cut before a record is judged, so that a run of
        // records that stay is no longer than one either.
        let page: Vec<(i64, i64, bool)> = sqlx::query_as(concat!(
            "SELECT m.freed,m.sequence,",
            past!(),
            " FROM (SELECT * FROM gr_messages WHERE ciphertext IS NULL AND freed<=$1 AND (freed,sequence)>($3,$4) ORDER BY freed,sequence LIMIT $5) m ORDER BY m.freed,m.sequence"
        ))
        .bind(cut)
        .bind(settled)
        .bind(after.0)
        .bind(after.1)
        .bind(RECORD_PORTION)
        .fetch_all(pool)
        .await?;
        let Some(last) = page.last() else {
            return Ok(swept);
        };
        after = (last.0, last.1);
        let past: Vec<i64> = page.iter().filter(|row| row.2).map(|row| row.1).collect();
        if !past.is_empty() {
            let mut tx = locked(pool).await?;
            let gone = sqlx::query(concat!(
                "DELETE FROM gr_messages m WHERE m.sequence=ANY($3) AND ",
                past!()
            ))
            .bind(cut)
            .bind(settled)
            .bind(&past)
            .execute(&mut *tx)
            .await?
            .rows_affected();
            sqlx::query("UPDATE gr_meta SET records=greatest(records-$1,0) WHERE id=1")
                .bind(gone as i64)
                .execute(&mut *tx)
                .await?;
            tx.commit().await?;
            swept += gone;
        }
        if (page.len() as i64) < RECORD_PORTION {
            return Ok(swept);
        }
    }
}

/// What went wrong without the values a database error may name.
pub(crate) fn failure(error: &sqlx::Error) -> String {
    match error.as_database_error().and_then(|e| e.code()) {
        Some(code) => format!("database error {code}"),
        None => "the database cannot be reached".into(),
    }
}

/// A transaction that holds the `ss_meta` lock.
pub(crate) async fn locked(
    pool: &sqlx::PgPool,
) -> Result<sqlx::Transaction<'static, sqlx::Postgres>, sqlx::Error> {
    let mut tx = pool.begin().await?;
    sqlx::query("SELECT id FROM ss_meta WHERE id=1 FOR UPDATE")
        .execute(&mut *tx)
        .await?;
    Ok(tx)
}
