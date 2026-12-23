//! Group calls on the server (ADR-0038,
//! docs/protocol/transport.md#group-calls).
//!
//! A call belongs to a group and is opened by the group message that starts
//! it. The server keeps one row for a call and lets the group's members
//! into the media forwarder (`call_media`) under the call's name; it never
//! sees a key or the sound. Whether a call is still open is read from the
//! forwarder whenever somebody asks and every few seconds (`sweep`): a call
//! is over when nobody is in it after somebody was connected, or when
//! nobody connected while it rang. Every function that takes a connection
//! runs inside the caller's transaction, which holds the `ss_meta` lock, so
//! a join and what ends a membership never pass each other.
use crate::call_media::{Forwarder, JoinError, Status};
use crate::groups::{conflict, member_group, roster};
use crate::{invalid, Failure};
use axum::http::StatusCode;
use paranoid_key_protocol::group_v1::canonical_id;
use paranoid_key_protocol::Credential;
use serde_json::{json, Value};
use sqlx::PgConnection;
use std::time::Duration;

/// How long a call rings, and how far two clocks may differ: as for a 1:1
/// call (docs/protocol/calls.md).
const RING_MS: i64 = 45_000;
const TOLERANCE_MS: i64 = 5_000;
/// Calls one member may start or cancel in an hour, on the whole server.
const STARTS_PER_HOUR: i64 = 20;
/// A call whose forwarder holds nobody in it (a row a lost answer of the
/// forwarder left open) is ended this long after it opened. A call with
/// somebody in it has no time limit.
const MAX_LENGTH_MS: i64 = 12 * 3600 * 1000;
/// The row of a call is kept this long after the call was over: a start
/// that comes after its cancel finds it, a late join learns that the call
/// ended, and the starts of the last hour are counted.
const KEPT_MS: i64 = 24 * 3600 * 1000;
/// A group with more members is woken for a call as for a message.
const RINGING_MEMBERS: usize = crate::call_media::MAX_PARTICIPANTS;
/// A call group in which no call opened is deleted this long after it was
/// created (ADR-0046, A call group 5); it is unknown from then on, also
/// before the server has deleted it.
pub(crate) const CALL_GROUP_WAIT_S: i64 = 120;
/// What makes a row `g` of `gr_groups` a call group that is done, which
/// is unknown whether or not `purge` has deleted it yet: one that waited
/// too long for its call, and one whose call is over or cancelled.
/// `$EXPIRY` is replaced by the bind of the earliest creation time that is
/// still in time (`expiry`).
pub(crate) const DONE: &str = "(g.for_call AND NOT EXISTS(SELECT 1 FROM gr_calls c WHERE c.group_id=g.id AND c.state='open') AND (g.created<$EXPIRY OR EXISTS(SELECT 1 FROM gr_calls c WHERE c.group_id=g.id)))";

/// The earliest creation time, in seconds, of a call group still in time.
pub(crate) fn expiry() -> i64 {
    now_ms() / 1000 - CALL_GROUP_WAIT_S
}

/// `joined` is added to a table that has none with every row saying
/// that a phone joined, since the row does not tell: the calls still open
/// in it end with this start (`prepare`).
pub(crate) const SCHEMA: &str = "CREATE TABLE IF NOT EXISTS gr_call_clients(account TEXT PRIMARY KEY,since BIGINT NOT NULL CHECK(since>0)); CREATE TABLE IF NOT EXISTS gr_calls(group_id TEXT NOT NULL REFERENCES gr_groups(id) ON DELETE CASCADE,call_id TEXT NOT NULL,starter TEXT NOT NULL,opened BIGINT NOT NULL CHECK(opened>0),ring_end BIGINT NOT NULL,ended BIGINT,state TEXT NOT NULL CHECK(state IN('open','ended','cancelled')),joined BOOLEAN NOT NULL DEFAULT false,PRIMARY KEY(group_id,call_id),CHECK((state='open')=(ended IS NULL))); ALTER TABLE gr_calls ADD COLUMN IF NOT EXISTS joined BOOLEAN NOT NULL DEFAULT true; ALTER TABLE gr_calls ALTER COLUMN joined SET DEFAULT false; CREATE INDEX IF NOT EXISTS gr_calls_open ON gr_calls(group_id) WHERE state='open'; CREATE INDEX IF NOT EXISTS gr_calls_ended ON gr_calls(ended) WHERE state<>'open'; CREATE INDEX IF NOT EXISTS gr_calls_starter ON gr_calls(starter,opened); ALTER TABLE gr_messages ADD COLUMN IF NOT EXISTS call_start TEXT; CREATE INDEX IF NOT EXISTS gr_messages_call ON gr_messages(group_id,split_part(call_start,' ',1)) WHERE call_start IS NOT NULL; CREATE TABLE IF NOT EXISTS gr_call_group_clients(account TEXT PRIMARY KEY,since BIGINT NOT NULL CHECK(since>0)); CREATE TABLE IF NOT EXISTS gr_call_group_starts(group_id TEXT PRIMARY KEY,identity TEXT NOT NULL,at BIGINT NOT NULL CHECK(at>0)); CREATE INDEX IF NOT EXISTS gr_call_group_starts_identity ON gr_call_group_starts(identity,at); CREATE INDEX IF NOT EXISTS gr_call_group_starts_at ON gr_call_group_starts(at)";

/// What the upload of a `call` message says in the clear.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Start {
    id: String,
    ring_end_ms: i64,
}

impl Start {
    pub(crate) fn shaped(&self) -> bool {
        canonical_id(&self.id) && self.ring_end_ms > 0
    }

    /// What is kept with the message of this start: an exact retry of the
    /// upload says the same again.
    pub(crate) fn kept(&self) -> String {
        format!("{} {}", self.id, self.ring_end_ms)
    }
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as i64)
}

fn off() -> Failure {
    conflict("group_calls_off")
}

/// The forwarder's name of a call: both parts are of a fixed alphabet
/// without a colon.
fn name(group: &str, call: &str) -> String {
    format!("{group}:{call}")
}

/// At start: a call that a phone had joined does not survive the
/// forwarder it was in, whether or not the phone had connected. One that
/// nobody joined rings on until its ring ends.
pub(crate) async fn prepare(pool: &sqlx::PgPool) -> Result<(), sqlx::Error> {
    sqlx::raw_sql(SCHEMA).execute(pool).await?;
    sqlx::query("UPDATE gr_calls SET state='ended',ended=$1 WHERE state='open' AND joined")
        .bind(now_ms())
        .execute(pool)
        .await?;
    // What a binary without group calls left behind when it deleted an
    // account (`groups::forget`).
    for statement in [
        "DELETE FROM gr_call_clients c WHERE NOT EXISTS(SELECT 1 FROM id_bindings b WHERE b.account=c.account AND b.membership IS NOT NULL)",
        "DELETE FROM gr_call_group_clients c WHERE NOT EXISTS(SELECT 1 FROM id_bindings b WHERE b.account=c.account AND b.membership IS NOT NULL)",
    ] {
        sqlx::query(statement).execute(pool).await?;
    }
    // The call groups whose calls the lines above ended, in one
    // transaction with their count of records.
    let mut tx = pool.begin().await?;
    sqlx::query("SELECT id FROM ss_meta WHERE id=1 FOR UPDATE")
        .execute(&mut *tx)
        .await?;
    purge(&mut tx, None).await?;
    tx.commit().await
}

/// Whether the app of `account` takes call groups (ADR-0046).
pub(crate) async fn takes_call_groups(
    conn: &mut PgConnection,
    account: &str,
) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM gr_call_group_clients WHERE account=$1)")
        .bind(account)
        .fetch_one(&mut *conn)
        .await
}

/// `call_group_capable`: the caller's app takes call groups.
pub(crate) async fn call_group_capable(
    conn: &mut PgConnection,
    account: &str,
) -> Result<Value, Failure> {
    sqlx::query("INSERT INTO gr_call_group_clients VALUES($1,$2) ON CONFLICT DO NOTHING")
        .bind(account)
        .bind(now_ms() / 1000)
        .execute(&mut *conn)
        .await?;
    Ok(json!({"call_group_capable": true}))
}

/// The creation of call group `group` by `identity` counts as the start
/// of a group call (ADR-0046, A call group 5); the call it then holds does
/// not count again. Its record outlives the group as long as the row of a
/// call: for the hour it counts, and so that the group is not made again
/// by a late retry of its creation (`created_before`).
pub(crate) async fn count_start(
    conn: &mut PgConnection,
    identity: &str,
    group: &str,
) -> Result<(), Failure> {
    let now = now_ms();
    if started(conn, identity, now).await? >= STARTS_PER_HOUR {
        return Err(Failure(StatusCode::TOO_MANY_REQUESTS, "call_rate"));
    }
    sqlx::query("INSERT INTO gr_call_group_starts VALUES($1,$2,$3)")
        .bind(group)
        .bind(identity)
        .bind(now)
        .execute(&mut *conn)
        .await?;
    Ok(())
}

/// Whether call group `group` was created here before, also when it is
/// gone by now.
pub(crate) async fn created_before(
    conn: &mut PgConnection,
    group: &str,
) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM gr_call_group_starts WHERE group_id=$1) OR EXISTS(SELECT 1 FROM gr_groups WHERE id=$1)")
        .bind(group)
        .fetch_one(&mut *conn)
        .await
}

/// Whether the administrator `admin` of call group `group` has a phone in
/// its open call: only then may it add people (ADR-0046, Moving the call
/// 7). Read in the request's transaction, which holds the lock that every
/// join and leave takes.
pub(crate) async fn admin_in_call(
    conn: &mut PgConnection,
    calls: Option<&Forwarder>,
    group: &str,
    admin: &str,
) -> Result<bool, Failure> {
    let Some(calls) = calls else {
        return Ok(false);
    };
    settle(conn, Some(calls), Some(group)).await?;
    let open: Option<String> =
        sqlx::query_scalar("SELECT call_id FROM gr_calls WHERE group_id=$1 AND state='open'")
            .bind(group)
            .fetch_optional(&mut *conn)
            .await?;
    let Some(call) = open else {
        return Ok(false);
    };
    let accounts: Vec<String> = roster(conn, group)
        .await?
        .into_iter()
        .filter(|(identity, _)| identity == admin)
        .filter_map(|(_, account)| account)
        .collect();
    Ok(match calls.status(&name(group, &call)).await {
        Status::Live(roll) => roll.participants.iter().any(|p| accounts.contains(&p.name)),
        _ => false,
    })
}

/// Look whether the open call of `group` is over, and delete the group
/// if it is a call group that is done.
pub(crate) async fn look(
    conn: &mut PgConnection,
    calls: Option<&Forwarder>,
    group: &str,
) -> Result<(), sqlx::Error> {
    settle(conn, calls, Some(group)).await
}

/// Whether `group` is no longer kept: a call group `settle` deleted.
async fn gone(conn: &mut PgConnection, group: &str) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar("SELECT NOT EXISTS(SELECT 1 FROM gr_groups WHERE id=$1)")
        .bind(group)
        .fetch_one(&mut *conn)
        .await
}

/// Whether `group` has had a call, open, over or cancelled.
pub(crate) async fn had_call(conn: &mut PgConnection, group: &str) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM gr_calls WHERE group_id=$1)")
        .bind(group)
        .fetch_one(&mut *conn)
        .await
}

/// Delete the call groups (`group`, or every one) whose call is over or
/// was cancelled, and those in which no call opened within their wait:
/// their chain, members, welcomes, stored messages with their references
/// and acceptance records, and their call (ADR-0046, A call group 5).
pub(crate) async fn purge(conn: &mut PgConnection, group: Option<&str>) -> Result<(), sqlx::Error> {
    let gone: Vec<String> = sqlx::query_scalar("SELECT g.id FROM gr_groups g WHERE g.for_call AND ($1::text IS NULL OR g.id=$1) AND NOT EXISTS(SELECT 1 FROM gr_calls c WHERE c.group_id=g.id AND c.state='open') AND (EXISTS(SELECT 1 FROM gr_calls c WHERE c.group_id=g.id) OR g.created<$2)")
        .bind(group)
        .bind(expiry())
        .fetch_all(&mut *conn)
        .await?;
    if gone.is_empty() {
        return Ok(());
    }
    sqlx::query("UPDATE gr_meta SET records=GREATEST(0,records-(SELECT count(*) FROM gr_messages WHERE group_id=ANY($1))) WHERE id=1")
        .bind(&gone)
        .execute(&mut *conn)
        .await?;
    sqlx::query("DELETE FROM gr_groups WHERE id=ANY($1)")
        .bind(&gone)
        .execute(&mut *conn)
        .await?;
    Ok(())
}

/// Whether the app of `account` takes group calls.
pub(crate) async fn takes(conn: &mut PgConnection, account: &str) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM gr_call_clients WHERE account=$1)")
        .bind(account)
        .fetch_one(&mut *conn)
        .await
}

/// `call_capable`: the caller's app takes group calls.
pub(crate) async fn capable(conn: &mut PgConnection, account: &str) -> Result<Value, Failure> {
    sqlx::query("INSERT INTO gr_call_clients VALUES($1,$2) ON CONFLICT DO NOTHING")
        .bind(account)
        .bind(now_ms() / 1000)
        .execute(&mut *conn)
        .await?;
    Ok(json!({"call_capable": true}))
}

/// Call `call` of `group` is over since `at`; a call group goes with it.
async fn close(
    conn: &mut PgConnection,
    (group, call): (&str, &str),
    state: &str,
    at: i64,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE gr_calls SET state=$3,ended=$4 WHERE group_id=$1 AND call_id=$2 AND state='open'",
    )
    .bind(group)
    .bind(call)
    .bind(state)
    .bind(at)
    .execute(&mut *conn)
    .await?;
    purge(conn, Some(group)).await
}

/// End the open calls (of `group`, or of every group) that are over: one
/// the forwarder counts over, one no phone connected to before its ring
/// ended, one that lasted too long. A server without a forwarder holds no
/// call: there the ring alone keeps one open. The call groups that are
/// done go with them (`purge`): a caller that writes for `group` after
/// this asks `gone` first.
async fn settle(
    conn: &mut PgConnection,
    calls: Option<&Forwarder>,
    group: Option<&str>,
) -> Result<(), sqlx::Error> {
    let open: Vec<(String, String, i64, i64, bool)> = sqlx::query_as("SELECT group_id,call_id,opened,ring_end,joined FROM gr_calls WHERE state='open' AND ($1::text IS NULL OR group_id=$1)")
        .bind(group)
        .fetch_all(&mut *conn)
        .await?;
    for (group, call, opened, ring_end, joined) in open {
        let status = match calls {
            Some(calls) => calls.status(&name(&group, &call)).await,
            None => Status::Unknown,
        };
        let now = now_ms();
        let limit = ring_end.saturating_add(TOLERANCE_MS);
        // A phone connected while the call rang, which the forwarder saw
        // to (`join`), or none has and the call still rings.
        let met = matches!(&status, Status::Live(roll) if roll.met);
        let over = status == Status::Over
            || (!matches!(&status, Status::Live(_)) && now.saturating_sub(opened) > MAX_LENGTH_MS);
        if !over && (met || now <= limit) {
            continue;
        }
        match calls {
            // The ring has ended with nobody connected: one command of
            // the forwarder ends the call unless a phone has connected
            // in time since it was asked.
            Some(calls) if !over => {
                if !calls.expire(&name(&group, &call)).await {
                    continue;
                }
            }
            Some(calls) => calls.end(&name(&group, &call)).await,
            None => {}
        }
        // A call somebody joined has no time limit, so it ended not
        // before it is found over (also once the forwarder has forgotten
        // its `Over`): its row is kept from now. One nobody joined ended
        // not later than such a call can last (an `Over` the forwarder
        // remembers from an end whose transaction was rolled back extends
        // no old row). The row is kept for a time counted from the end.
        let at = if joined {
            now
        } else {
            now.min(opened.saturating_add(MAX_LENGTH_MS))
        };
        close(conn, (&group, &call), "ended", at).await?;
    }
    // Also a call group in which no call opened in time.
    purge(conn, group).await
}

/// Calls `identity` started or cancelled in the last hour, a call group
/// it created counting for its call.
async fn started(conn: &mut PgConnection, identity: &str, now: i64) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar("SELECT (SELECT count(*) FROM gr_calls c WHERE c.starter=$1 AND c.opened>$2 AND NOT EXISTS(SELECT 1 FROM gr_groups g WHERE g.id=c.group_id AND g.for_call))+(SELECT count(*) FROM gr_call_group_starts WHERE identity=$1 AND at>$2)")
        .bind(identity)
        .bind(now - 3_600_000)
        .fetch_one(&mut *conn)
        .await
}

/// Open the call that a first upload of a `call` message starts; the
/// caller stores the message in the same transaction, or nothing. The call
/// of a call group (`for_call`) was counted when the group was created.
pub(crate) async fn start(
    conn: &mut PgConnection,
    calls: Option<&Forwarder>,
    group: &str,
    identity: &str,
    for_call: bool,
    start: &Start,
) -> Result<(), Failure> {
    let calls = calls.ok_or_else(off)?;
    let now = now_ms();
    if start.ring_end_ms.saturating_add(TOLERANCE_MS) < now
        || start.ring_end_ms > now + RING_MS + TOLERANCE_MS
    {
        return Err(conflict("call_expired"));
    }
    settle(conn, Some(calls), Some(group)).await?;
    if gone(conn, group).await? {
        return Err(Failure(StatusCode::NOT_FOUND, "group_unknown"));
    }
    let known: Option<String> =
        sqlx::query_scalar("SELECT state FROM gr_calls WHERE group_id=$1 AND call_id=$2")
            .bind(group)
            .bind(&start.id)
            .fetch_optional(&mut *conn)
            .await?;
    match known.as_deref() {
        None => {}
        Some("cancelled") => return Err(conflict("call_cancelled")),
        // Another message names a call the group already had.
        Some(_) => return Err(conflict("idempotency_conflict")),
    }
    // Also a call whose row is no longer kept: the message that started
    // it still names it, as long as its record is kept.
    let named: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM gr_messages WHERE group_id=$1 AND call_start IS NOT NULL AND split_part(call_start,' ',1)=$2)",
    )
    .bind(group)
    .bind(&start.id)
    .fetch_one(&mut *conn)
    .await?;
    if named {
        return Err(conflict("idempotency_conflict"));
    }
    let open: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM gr_calls WHERE group_id=$1 AND state='open')",
    )
    .bind(group)
    .fetch_one(&mut *conn)
    .await?;
    if open {
        return Err(conflict("call_open"));
    }
    if !for_call && started(conn, identity, now).await? >= STARTS_PER_HOUR {
        return Err(Failure(StatusCode::TOO_MANY_REQUESTS, "call_rate"));
    }
    sqlx::query("INSERT INTO gr_calls(group_id,call_id,starter,opened,ring_end,state) VALUES($1,$2,$3,$4,$5,'open')")
        .bind(group)
        .bind(&start.id)
        .bind(identity)
        .bind(now)
        .bind(start.ring_end_ms)
        .execute(&mut *conn)
        .await?;
    Ok(())
}

/// Message `sequence` starts the call of `start`: no phone whose app does
/// not take group calls is given it, from the group's history either.
pub(crate) async fn mark(
    conn: &mut PgConnection,
    sequence: i64,
    start: &Start,
) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE gr_messages SET call_start=$2 WHERE sequence=$1")
        .bind(sequence)
        .bind(start.kept())
        .execute(&mut *conn)
        .await?;
    Ok(())
}

/// The wake of a `call` message in a group of `members`.
pub(crate) fn wake(members: usize) -> crate::push_relay::WakeKind {
    if members <= RINGING_MEMBERS {
        crate::push_relay::WakeKind::Call
    } else {
        crate::push_relay::WakeKind::Message
    }
}

/// The state of call `call` of `group` after `settle`.
async fn state(
    conn: &mut PgConnection,
    calls: &Forwarder,
    group: &str,
    call: &str,
) -> Result<Option<(String, String)>, Failure> {
    if !canonical_id(call) {
        return Err(invalid());
    }
    settle(conn, Some(calls), Some(group)).await?;
    Ok(
        sqlx::query_as("SELECT state,starter FROM gr_calls WHERE group_id=$1 AND call_id=$2")
            .bind(group)
            .bind(call)
            .fetch_optional(&mut *conn)
            .await?,
    )
}

/// `call_join`: let the caller's phone into an open call of its group.
pub(crate) async fn join(
    conn: &mut PgConnection,
    calls: Option<&Forwarder>,
    credential: &Credential,
    identity: &str,
    (group, call, offer): (&str, &str, &str),
) -> Result<(Value, Entered), Failure> {
    let calls = calls.ok_or_else(off)?;
    member_group(conn, group, identity).await?;
    let welcomed: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM gr_welcomed WHERE group_id=$1 AND account=$2)",
    )
    .bind(group)
    .bind(&credential.account)
    .fetch_one(&mut *conn)
    .await?;
    if !welcomed {
        return Err(conflict("group_unwelcomed"));
    }
    let found = state(conn, calls, group, call).await?;
    // A call group the look found done is gone, with its call.
    if gone(conn, group).await? {
        return Err(Failure(StatusCode::NOT_FOUND, "group_unknown"));
    }
    match found {
        None => return Err(Failure(StatusCode::NOT_FOUND, "call_unknown")),
        Some((state, _)) if state != "open" => return Err(conflict("call_ended")),
        Some(_) => {}
    }
    // The row says that a phone joined before the forwarder has it: a
    // restart ends such a call (`prepare`).
    let ring_end: i64 = sqlx::query_scalar(
        "UPDATE gr_calls SET joined=true WHERE group_id=$1 AND call_id=$2 RETURNING ring_end",
    )
    .bind(group)
    .bind(call)
    .fetch_one(&mut *conn)
    .await?;
    // One command of the forwarder looks whether the call is over and
    // lets the phone in: a call everybody has left meanwhile is not made
    // anew. Its row says so at the next look. The forwarder also ends the
    // call when the first phone connects later than the call rings.
    let first = ring_end.saturating_add(TOLERANCE_MS).max(0) as u64;
    let first = std::time::UNIX_EPOCH + Duration::from_millis(first);
    let joined = match calls
        .join_by(&name(group, call), &credential.account, offer, first)
        .await
    {
        Ok(joined) => joined,
        // The call is over since the look above: its row says so now, and
        // a call group goes with it.
        Err(JoinError::Over) => {
            close(conn, (group, call), "ended", now_ms()).await?;
            return Err(conflict("call_ended"));
        }
        Err(refused) => {
            return Err(match refused {
                JoinError::BadOffer => invalid(),
                JoinError::Full => conflict("call_full"),
                JoinError::Busy => Failure(StatusCode::TOO_MANY_REQUESTS, "call_busy"),
                JoinError::Over => conflict("call_ended"),
                JoinError::Stopped => Failure(StatusCode::SERVICE_UNAVAILABLE, "call_unavailable"),
            })
        }
    };
    // Nothing waits between the forwarder's answer and this.
    let entered = Entered {
        calls: Some(calls.clone()),
        call: name(group, call),
        name: credential.account.clone(),
        connection: joined.connection,
    };
    let answer = json!({"call": call, "answer": joined.answer, "lines": joined.lines,
        "connection": joined.connection});
    Ok((answer, entered))
}

/// A connection the forwarder made for a `call_join` that is not
/// answered yet. Dropped before it is kept (the request was given up, or
/// what it wrote was not committed), it closes that connection and no
/// other: the phone never got the answer.
pub(crate) struct Entered {
    calls: Option<Forwarder>,
    call: String,
    name: String,
    connection: u64,
}

impl Entered {
    /// The request's transaction is committed: the connection stays.
    pub(crate) fn keep(mut self) {
        self.calls = None;
    }
}

impl Drop for Entered {
    fn drop(&mut self) {
        let Some(calls) = self.calls.take() else {
            return;
        };
        let (call, name) = (
            std::mem::take(&mut self.call),
            std::mem::take(&mut self.name),
        );
        let connection = self.connection;
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            runtime.spawn(async move { calls.leave(&call, &name, connection).await });
        }
    }
}

/// `call_leave`: close one connection of the caller's phone. A call that
/// is over with it is over in its row before the answer.
pub(crate) async fn leave(
    conn: &mut PgConnection,
    calls: Option<&Forwarder>,
    credential: &Credential,
    (group, call, connection): (&str, &str, u64),
) -> Result<Value, Failure> {
    let calls = calls.ok_or_else(off)?;
    if !paranoid_key_protocol::hex32(group) || !canonical_id(call) {
        return Err(invalid());
    }
    calls
        .leave(&name(group, call), &credential.account, connection)
        .await;
    settle(conn, Some(calls), Some(group)).await?;
    Ok(json!({"call": call, "left": true}))
}

/// `call_view`: the open call of the caller's group, if it has one.
pub(crate) async fn view(
    conn: &mut PgConnection,
    calls: Option<&Forwarder>,
    credential: &Credential,
    identity: &str,
    group: &str,
) -> Result<Value, Failure> {
    let calls = calls.ok_or_else(off)?;
    member_group(conn, group, identity).await?;
    settle(conn, Some(calls), Some(group)).await?;
    if gone(conn, group).await? {
        return Err(Failure(StatusCode::NOT_FOUND, "group_unknown"));
    }
    let open: Option<(String, String, i64, i64)> = sqlx::query_as(
        "SELECT call_id,starter,opened,ring_end FROM gr_calls WHERE group_id=$1 AND state='open'",
    )
    .bind(group)
    .fetch_optional(&mut *conn)
    .await?;
    let Some((call, starter, opened, ring_end)) = open else {
        return Ok(json!({"group": group, "call": null}));
    };
    let held = name(group, &call);
    let shown = |participants: &[crate::call_media::Participant]| -> Vec<Value> {
        let all = participants.iter();
        all.map(|p| json!({"account": p.name, "connected": p.connected}))
            .collect()
    };
    // Each answer is one moment of the forwarder: for a phone that is in
    // the call its own connection's, with the participants it names.
    let (participants, version, connection, lines) =
        match calls.view(&held, &credential.account).await {
            Some(view) => {
                let lines: Vec<Value> = view
                    .lines
                    .iter()
                    .map(|(mid, who)| json!({"mid": mid, "account": who}))
                    .collect();
                (
                    shown(&view.participants),
                    view.version,
                    json!(view.connection),
                    json!(lines),
                )
            }
            None => match calls.status(&held).await {
                Status::Live(roll) => (
                    shown(&roll.participants),
                    roll.version,
                    Value::Null,
                    Value::Null,
                ),
                // Nobody has joined it yet.
                Status::Unknown => (Vec::new(), 0, Value::Null, Value::Null),
                // Its last phone has gone since the look above.
                Status::Over => {
                    close(conn, (group, &call), "ended", now_ms()).await?;
                    return Ok(json!({"group": group, "call": null}));
                }
            },
        };
    Ok(
        json!({"group": group, "call": {"id": call, "starter": starter, "opened_ms": opened,
        "ring_end_ms": ring_end, "participants": participants, "version": version,
        "connection": connection, "lines": lines}}),
    )
}

/// `call_end`: the starter ends its call while nobody is connected to it,
/// also before the server has the upload that starts it. In a call group
/// only the administrator cancels a call before it starts, which deletes
/// the group; its creation counted already as the start.
pub(crate) async fn end(
    conn: &mut PgConnection,
    calls: Option<&Forwarder>,
    identity: &str,
    (group, call): (&str, &str),
) -> Result<Value, Failure> {
    let calls = calls.ok_or_else(off)?;
    let g = member_group(conn, group, identity).await?;
    let for_call = g.state.call;
    let done = json!({"call": call, "ended": true});
    match state(conn, calls, group, call).await? {
        // In a call group only the administrator cancels, and only while
        // the group has had no call: it holds one.
        None if for_call && (g.state.admin != identity || had_call(conn, group).await?) => {
            Err(conflict("call_refused"))
        }
        // A call group that ended with this look is gone already.
        None if gone(conn, group).await? => Ok(done),
        None => {
            let now = now_ms();
            if !for_call && started(conn, identity, now).await? >= STARTS_PER_HOUR {
                return Err(Failure(StatusCode::TOO_MANY_REQUESTS, "call_rate"));
            }
            sqlx::query("INSERT INTO gr_calls(group_id,call_id,starter,opened,ring_end,ended,state) VALUES($1,$2,$3,$4,0,$4,'cancelled')")
                .bind(group)
                .bind(call)
                .bind(identity)
                .bind(now)
                .execute(&mut *conn)
                .await?;
            purge(conn, Some(group)).await?;
            Ok(done)
        }
        Some((_, starter)) if starter != identity => Err(conflict("call_refused")),
        Some((state, _)) if state != "open" => Ok(done),
        Some(_) => {
            // One command of the forwarder decides and closes: no phone
            // connects between the two.
            if !calls.cancel(&name(group, call)).await {
                return Err(conflict("call_active"));
            }
            close(conn, (group, call), "ended", now_ms()).await?;
            Ok(done)
        }
    }
}

/// Members leave `group` or are removed from it: the connections their
/// phones have in the group's call at this moment, to close when the
/// change is committed (`Forwarder::close_held`). Read in the request's
/// transaction, in which no other request lets a phone into the call;
/// the forwarder is asked once for a call.
pub(crate) async fn held(
    conn: &mut PgConnection,
    calls: &Forwarder,
    group: &str,
    identities: &[&str],
) -> Result<Vec<u64>, sqlx::Error> {
    if identities.is_empty() {
        return Ok(Vec::new());
    }
    let open: Vec<String> =
        sqlx::query_scalar("SELECT call_id FROM gr_calls WHERE group_id=$1 AND state='open'")
            .bind(group)
            .fetch_all(&mut *conn)
            .await?;
    if open.is_empty() {
        return Ok(Vec::new());
    }
    let accounts: Vec<String> = sqlx::query_scalar("SELECT b.account FROM id_bindings b JOIN id_memberships s ON s.membership=b.membership WHERE s.identity=ANY($1)")
        .bind(identities)
        .fetch_all(&mut *conn)
        .await?;
    let mut held = Vec::new();
    for call in &open {
        held.extend(calls.held(&name(group, call), accounts.clone()).await);
    }
    Ok(held)
}

/// Every few seconds: end the calls that are over, close what the
/// forwarder holds for a call that is not open and for a phone that is not
/// the working phone of a member of the call's group (a ban from the
/// command line reaches a call here), and forget the rows of calls long
/// over. Without a forwarder only the rows are looked after.
pub(crate) async fn sweep(
    pool: &sqlx::PgPool,
    calls: Option<&Forwarder>,
) -> Result<(), sqlx::Error> {
    let mut tx = pool.begin().await?;
    sqlx::query("SELECT id FROM ss_meta WHERE id=1 FOR UPDATE")
        .execute(&mut *tx)
        .await?;
    settle(&mut tx, calls, None).await?;
    let everyone = match calls {
        Some(calls) => calls.everyone().await,
        None => Vec::new(),
    };
    for (held, names) in everyone {
        let Some(calls) = calls else { break };
        let Some((group, call)) = held.split_once(':') else {
            calls.end(&held).await;
            continue;
        };
        let open: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM gr_calls WHERE group_id=$1 AND call_id=$2 AND state='open')",
        )
        .bind(group)
        .bind(call)
        .fetch_one(&mut *tx)
        .await?;
        if !open {
            calls.end(&held).await;
            continue;
        }
        let members = roster(&mut tx, group).await?;
        for name in names {
            let member = |(_, account): &(String, Option<String>)| account.as_ref() == Some(&name);
            if !members.iter().any(member) {
                calls.expel(&held, &name).await;
            }
        }
    }
    sqlx::query("DELETE FROM gr_calls WHERE state<>'open' AND ended<$1")
        .bind(now_ms() - KEPT_MS)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM gr_call_group_starts WHERE at<$1")
        .bind(now_ms() - KEPT_MS)
        .execute(&mut *tx)
        .await?;
    tx.commit().await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::push_relay::WakeKind;

    #[test]
    fn a_group_larger_than_a_call_is_woken_as_for_a_message() {
        assert_eq!(RINGING_MEMBERS, 16);
        assert!(matches!(wake(2), WakeKind::Call));
        assert!(matches!(wake(16), WakeKind::Call));
        assert!(matches!(wake(17), WakeKind::Message));
    }
}
