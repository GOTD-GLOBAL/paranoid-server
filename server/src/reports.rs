//! ADR-0017 abuse reports: a member sends the operator a report about another
//! member of this server, with plain text the reporter chose to disclose.
//! The server stores it for 90 days; the operator reads it and bans with the
//! `reports` and `ban` commands, or, as the administrator of a server
//! installed from the app, in the app (ADR-0028).
use crate::{invalid, Failure};
use axum::http::StatusCode;
use serde_json::{json, Value};
use sqlx::{PgConnection, PgPool, Postgres, Transaction};
use std::time::{SystemTime, UNIX_EPOCH};

pub(crate) const REASONS: [&str; 5] = ["spam", "harassment", "threat", "illegal", "other"];
pub(crate) const KEEP_SECONDS: i64 = 90 * 24 * 3600;
const DAILY: i64 = 20;
/// Most reports the server keeps at once (at most about 1 GB).
const KEPT: i64 = 10000;
const MESSAGES: usize = 10;
const TEXT_BYTES: usize = 4096;
const COMMENT_CHARS: usize = 1000;
/// Largest accepted body: ten full messages whose every byte JSON escapes
/// to two, the comment and the envelope.
pub(crate) const BODY_LIMIT: usize = 98304;

/// `seq` numbers the reports in the order the server stored them: the
/// administrator's list and unread count go by it. A report the
/// administrator closed stays as a receipt: `dismissed` is when, `digest` is
/// the SHA-256 of what was sent, and the text itself is gone (`body` is
/// `{}`). The receipt lets a repeated submission be recognised and counts
/// towards the reporter's day; it is deleted with the reports of its age.
pub(crate) const SCHEMA: &str = "CREATE TABLE IF NOT EXISTS ss_reports(reporter TEXT NOT NULL REFERENCES ss_accounts(account),report_id TEXT NOT NULL,reported TEXT NOT NULL REFERENCES ss_accounts(account),created BIGINT NOT NULL CHECK(created>0),body TEXT NOT NULL CHECK(octet_length(body) BETWEEN 2 AND 98304),PRIMARY KEY(reporter,report_id)); CREATE INDEX IF NOT EXISTS ss_reports_created ON ss_reports(created); CREATE TABLE IF NOT EXISTS ss_report_subjects(account TEXT PRIMARY KEY REFERENCES ss_accounts(account),name TEXT NOT NULL,until BIGINT NOT NULL); CREATE SEQUENCE IF NOT EXISTS ss_reports_seq; ALTER TABLE ss_reports ADD COLUMN IF NOT EXISTS seq BIGINT NOT NULL DEFAULT nextval('ss_reports_seq'); ALTER TABLE ss_reports ADD COLUMN IF NOT EXISTS dismissed BIGINT, ADD COLUMN IF NOT EXISTS digest TEXT";

#[derive(serde::Deserialize, serde::Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct Quote {
    /// `reporter` or `reported`: who wrote the message.
    from: String,
    /// Unix seconds when the reporter's phone wrote (`reporter`) or
    /// received (`reported`) the message, by its own clock; 0 if unknown.
    /// Not the time the other phone sent it.
    phone_time: i64,
    text: String,
}

#[derive(serde::Deserialize, serde::Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct Report {
    id: String,
    account: String,
    reason: String,
    #[serde(default)]
    comment: String,
    #[serde(default)]
    messages: Vec<Quote>,
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

/// Text without control characters other than line breaks and tabs, which
/// keeps JSON escaping to at most two bytes per byte.
fn plain(text: &str) -> bool {
    text.chars()
        .all(|c| !c.is_control() || c == '\n' || c == '\t')
}

fn parse(reporter: &str, body: &[u8]) -> Result<Report, Failure> {
    let r: Report = serde_json::from_slice(body).map_err(|_| invalid())?;
    let uuid_ok = uuid::Uuid::parse_str(&r.id)
        .map(|u| u.to_string() == r.id)
        .unwrap_or(false);
    let quotes_ok = r.messages.len() <= MESSAGES
        && r.messages.iter().all(|q| {
            (q.from == "reporter" || q.from == "reported")
                && q.phone_time >= 0
                && !q.text.is_empty()
                && q.text.len() <= TEXT_BYTES
                && plain(&q.text)
        });
    if !uuid_ok
        || !paranoid_key_protocol::hex32(&r.account)
        || r.account == reporter
        || !REASONS.contains(&r.reason.as_str())
        || r.comment.chars().count() > COMMENT_CHARS
        || !plain(&r.comment)
        || !quotes_ok
    {
        return Err(invalid());
    }
    Ok(r)
}

/// `POST /v2/report` for the authenticated `reporter`, inside the caller's
/// `ss_meta` lock.
pub(crate) async fn handle(
    tx: &mut Transaction<'_, Postgres>,
    reporter: &str,
    body: &[u8],
) -> Result<Value, Failure> {
    let mut r = parse(reporter, body)?;
    // A report is by a member about a member, whichever of their devices
    // sent it or is named in it (ADR-0069).
    let reporter = crate::devices::main_of(tx, reporter).await?;
    let reporter = reporter.as_str();
    // Kept as it was sent, so that a repeat is known when the reported
    // member and its devices are gone.
    let stored = serde_json::to_string(&r).map_err(|_| invalid())?;
    r.account = crate::devices::main_of(tx, &r.account).await?;
    // Of oneself, also under a phone one had before.
    let own: bool = sqlx::query_scalar("SELECT $1=$2 OR EXISTS(SELECT 1 FROM id_bindings a JOIN id_bindings b ON b.membership=a.membership WHERE a.account=$1 AND b.account=$2)")
        .bind(reporter)
        .bind(&r.account)
        .fetch_one(&mut **tx)
        .await?;
    if own {
        return Err(invalid());
    }
    let at = now();
    sqlx::query("DELETE FROM ss_reports WHERE created<=$1")
        .bind(at - KEEP_SECONDS)
        .execute(&mut **tx)
        .await?;
    // A deleted member's name goes with the last report about it.
    sqlx::query("DELETE FROM ss_report_subjects s WHERE until<=$1 OR NOT EXISTS(SELECT 1 FROM ss_reports r WHERE r.reported=s.account AND r.dismissed IS NULL)")
        .bind(at)
        .execute(&mut **tx)
        .await?;
    let old: Option<(String, Option<String>)> =
        sqlx::query_as("SELECT body,digest FROM ss_reports WHERE reporter=$1 AND report_id=$2")
            .bind(reporter)
            .bind(&r.id)
            .fetch_optional(&mut **tx)
            .await?;
    if let Some((old, closed)) = old {
        // A report the administrator closed is known by the digest of what
        // was sent: the same submission again (its answer was lost) gets the
        // same answer and stays closed; anything else under that id is a
        // conflict, as for a report that is still open.
        let same = match closed {
            Some(digest) => digest == paranoid_key_protocol::digest(stored.as_bytes()),
            None => old == stored,
        };
        if !same {
            return Err(Failure(StatusCode::CONFLICT, "idempotency_conflict"));
        }
        return Ok(json!({"id": r.id}));
    }
    let member: bool =
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM ss_accounts WHERE account=$1)")
            .bind(&r.account)
            .fetch_one(&mut **tx)
            .await?;
    if !member {
        return Err(Failure(StatusCode::NOT_FOUND, "unknown_account"));
    }
    // A deleted account (issue #162) keeps only key tombstones: there is no
    // member left to moderate, so a report about it is refused, and no
    // nickname is kept longer for it.
    let deleted: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM id_bindings WHERE account=$1 AND membership IS NULL)",
    )
    .bind(&r.account)
    .fetch_one(&mut **tx)
    .await?;
    if deleted {
        return Err(Failure(StatusCode::GONE, "account_deleted"));
    }
    let today: i64 =
        // Counted per member, over every phone it ever had here: replacing
        // the phone does not start a new day's quota.
        sqlx::query_scalar("SELECT count(*) FROM ss_reports WHERE created>$2 AND (reporter=$1 OR reporter IN (SELECT o.account FROM id_bindings b JOIN id_bindings o ON o.membership=b.membership WHERE b.account=$1))")
            .bind(reporter)
            .bind(at - 24 * 3600)
            .fetch_one(&mut **tx)
            .await?;
    if today >= DAILY {
        return Err(Failure(StatusCode::TOO_MANY_REQUESTS, "report_limit"));
    }
    let kept: i64 = sqlx::query_scalar("SELECT count(*) FROM ss_reports")
        .fetch_one(&mut **tx)
        .await?;
    if kept >= KEPT {
        return Err(Failure(StatusCode::INSUFFICIENT_STORAGE, "quota_exceeded"));
    }
    sqlx::query(
        "INSERT INTO ss_reports(reporter,report_id,reported,created,body) VALUES($1,$2,$3,$4,$5)",
    )
    .bind(reporter)
    .bind(&r.id)
    .bind(&r.account)
    .bind(at)
    .bind(&stored)
    .execute(&mut **tx)
    .await?;
    Ok(json!({"id": r.id}))
}

/// Delete the reports older than 90 days.
pub(crate) async fn expire(pool: &PgPool) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM ss_reports WHERE created<=$1")
        .bind(now() - KEEP_SECONDS)
        .execute(pool)
        .await?;
    // The nickname of a deleted member stays with the reports about it,
    // and no longer.
    sqlx::query("DELETE FROM ss_report_subjects s WHERE until<=$1 OR NOT EXISTS(SELECT 1 FROM ss_reports r WHERE r.reported=s.account AND r.dismissed IS NULL)")
        .bind(now())
        .execute(pool)
        .await
        .map(|_| ())
}

/// The nickname behind a transport account, current or retired, or of a
/// deleted member while reports about it are kept (`ss_report_subjects`).
/// The nickname of an account: the member's, or the one kept for a deleted
/// member while a report about it lasts, or the account itself.
const NAME: &str = "SELECT coalesce((SELECT m.name FROM id_memberships m LEFT JOIN id_bindings b ON b.membership=m.membership WHERE m.account=$1 OR b.account=$1 LIMIT 1),(SELECT name FROM ss_report_subjects WHERE account=$1 AND until>floor(extract(epoch FROM clock_timestamp()))::bigint),$1)";

/// The nickname of `account` as `name` gives it, inside a transaction.
async fn name_in(conn: &mut PgConnection, account: &str) -> Result<String, sqlx::Error> {
    sqlx::query_scalar(NAME)
        .bind(account)
        .fetch_one(&mut *conn)
        .await
}

async fn name(pool: &PgPool, account: &str) -> Result<String, sqlx::Error> {
    sqlx::query_scalar(NAME).bind(account).fetch_one(pool).await
}

/// Reports on a page of the administrator's list.
const PAGE: i64 = 20;

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Listing {
    /// `next` of the page before; absent for the newest reports.
    #[serde(default)]
    after: Option<String>,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Named {
    report: String,
}

/// A report as the administrator's routes name it: the reporter's account
/// and the report's id, `<64 hex>.<uuid>`.
fn key(text: &str) -> Option<(&str, &str)> {
    let (reporter, id) = text.split_once('.')?;
    let uuid = uuid::Uuid::parse_str(id).is_ok_and(|u| u.to_string() == id);
    (paranoid_key_protocol::hex32(reporter) && uuid).then_some((reporter, id))
}

/// The membership of an account, also when that member has replaced the
/// phone since.
const SUBJECT: &str = "SELECT m.membership,m.identity,m.account,m.name,m.state FROM id_memberships m LEFT JOIN id_bindings b ON b.membership=m.membership WHERE m.account=$1 OR b.account=$1 LIMIT 1";

/// A membership: its id, the record address of its nickname, its current
/// account, its nickname and its state.
type Subject = (String, String, String, String, String);

/// Whose membership a report about the account `reported` concerns now, and
/// what can be done to it. It is the membership of that account. A member
/// who deleted the account and enrolled again is the same person under the
/// same nickname (a nickname is not handed from one person to another), so
/// for a deleted account it is the membership that holds the nickname the
/// server kept for the report.
async fn subject(conn: &mut PgConnection, reported: &str) -> Result<Option<Subject>, sqlx::Error> {
    let own: Option<Subject> = sqlx::query_as(SUBJECT)
        .bind(reported)
        .fetch_optional(&mut *conn)
        .await?;
    if own.is_some() {
        return Ok(own);
    }
    sqlx::query_as("SELECT m.membership,m.identity,m.account,m.name,m.state FROM ss_report_subjects s JOIN id_memberships m ON m.name=s.name WHERE s.account=$1 AND s.until>floor(extract(epoch FROM clock_timestamp()))::bigint ORDER BY (m.state='active') DESC LIMIT 1")
        .bind(reported)
        .fetch_optional(&mut *conn)
        .await
}

/// `POST /v3/admin/server/reports` (ADR-0028): the reports kept on this
/// server for its administrator, newest first, a page at a time. Each is
/// what `paranoid-server reports` prints, with `report` to name it,
/// `removed` in place of `banned`, and `removable`: whether the member it is
/// about (see `subject`) is a member whom the administrator `admin` can
/// remove.
/// `next` continues the list; it is absent after the last page.
///
/// Reports are listed in the order of their recorded time and, within a
/// second, in the order the server stored them, so the last to arrive is
/// first also when a page ends inside a second.
///
/// With the newest page comes the number of the report that had arrived
/// last when the page was read: the administrator has seen the list up to
/// there. It is taken before the page, so a report that arrives between the
/// two is counted as unread rather than as seen.
pub(crate) async fn admin_list(
    conn: &mut PgConnection,
    admin: &str,
    body: &[u8],
) -> Result<(Value, Option<Mark>), Failure> {
    let request: Listing = serde_json::from_slice(body).map_err(|_| invalid())?;
    let since = now() - KEEP_SECONDS;
    // The cursor is the last report of the page before: its time and its
    // number.
    let after = match request.after.as_deref() {
        None => None,
        Some(cursor) => {
            let (created, seq) = cursor.split_once('.').ok_or_else(invalid)?;
            let canonical = |text: &str| {
                text.parse::<i64>()
                    .ok()
                    .filter(|number| *number >= 0 && number.to_string() == text)
            };
            Some((
                canonical(created).ok_or_else(invalid)?,
                canonical(seq).ok_or_else(invalid)?,
            ))
        }
    };
    let seen: Option<Mark> = match after {
        None => Some(sqlx::query_scalar(NEWEST).fetch_one(&mut *conn).await?),
        Some(_) => None,
    };
    let (at, seq) = after.unwrap_or((i64::MAX, i64::MAX));
    let mut rows: Vec<(String, String, String, i64, String, i64)> = sqlx::query_as(
        "SELECT r.reporter,r.report_id,r.reported,r.created,r.body,r.seq FROM ss_reports r WHERE r.dismissed IS NULL AND r.created>$1 AND (r.created,r.seq)<($2,$3) ORDER BY r.created DESC,r.seq DESC LIMIT $4",
    )
    .bind(since)
    .bind(at)
    .bind(seq)
    .bind(PAGE + 1)
    .fetch_all(&mut *conn)
    .await?;
    let more = rows.len() as i64 > PAGE;
    rows.truncate(PAGE as usize);
    let next = rows
        .last()
        .filter(|_| more)
        .map(|(_, _, _, created, _, seq)| format!("{created}.{seq}"));
    let mut reports = Vec::with_capacity(rows.len());
    for (reporter, id, reported, created, body, _) in rows {
        let body: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
        let subject = subject(conn, &reported).await?;
        let (removed, removable) = match &subject {
            Some((_, identity, _, _, state)) => {
                (state == "banned", state == "active" && identity != admin)
            }
            None => (false, false),
        };
        reports.push(json!({
            "report": format!("{reporter}.{id}"),
            "created": created,
            "reporter": name_in(conn, &reporter).await?,
            "reported": name_in(conn, &reported).await?,
            "removed": removed,
            "removable": removable,
            "reason": body["reason"],
            "comment": body["comment"],
            "messages": body["messages"],
        }));
    }
    Ok((json!({"reports": reports, "next": next}), seen))
}

/// `POST /v3/admin/server/report/dismiss`: the administrator has dealt with
/// a report; it is closed. What the reporter disclosed is erased; a receipt
/// stays (see `SCHEMA`). Removing the member it is about is
/// `/v3/admin/server/report/remove` and does not close the report.
pub(crate) async fn admin_dismiss(conn: &mut PgConnection, body: &[u8]) -> Result<Value, Failure> {
    let request: Named = serde_json::from_slice(body).map_err(|_| invalid())?;
    let (reporter, id) = key(&request.report).ok_or_else(invalid)?;
    // Only a report the list would show: one past its 90 days is gone for
    // the administrator, also before the cleanup has deleted its row.
    let open: Option<String> = sqlx::query_scalar(
        "SELECT body FROM ss_reports WHERE reporter=$1 AND report_id=$2 AND dismissed IS NULL AND created>$3 FOR UPDATE",
    )
    .bind(reporter)
    .bind(id)
    .bind(now() - KEEP_SECONDS)
    .fetch_optional(&mut *conn)
    .await?;
    let Some(sent) = open else {
        return Err(Failure(StatusCode::NOT_FOUND, "report_unknown"));
    };
    sqlx::query(
        "UPDATE ss_reports SET dismissed=$3,digest=$4,body='{}' WHERE reporter=$1 AND report_id=$2",
    )
    .bind(reporter)
    .bind(id)
    .bind(now())
    .bind(paranoid_key_protocol::digest(sent.as_bytes()))
    .execute(&mut *conn)
    .await?;
    // A deleted member's kept name goes with the last open report about it.
    sqlx::query("DELETE FROM ss_report_subjects s WHERE NOT EXISTS(SELECT 1 FROM ss_reports r WHERE r.reported=s.account AND r.dismissed IS NULL)")
        .execute(&mut *conn)
        .await?;
    Ok(json!({"report": request.report, "state": "dismissed"}))
}

/// `POST /v3/admin/server/report/remove`: remove from the server, for good,
/// the member the report `report` is about: the membership of the reported
/// account, found here in the same transaction that bans it; for a member
/// who deleted the account and enrolled again, the membership under the
/// same nickname (see `subject`). Returns the answer and the accounts whose
/// sessions end.
///
/// `409 member_gone` when that member is no longer one (removed already, or
/// the account was deleted and nobody holds the nickname);
/// `409 member_is_administrator` for a report
/// about the administrator `admin`.
pub(crate) async fn admin_remove(
    conn: &mut PgConnection,
    admin: &str,
    body: &[u8],
) -> Result<(Value, Vec<String>), Failure> {
    let request: Named = serde_json::from_slice(body).map_err(|_| invalid())?;
    let (reporter, id) = key(&request.report).ok_or_else(invalid)?;
    // Only a report the list would show: an id kept by the app from before
    // the report's 90 days ended removes nobody.
    let reported: Option<String> = sqlx::query_scalar(
        "SELECT reported FROM ss_reports WHERE reporter=$1 AND report_id=$2 AND dismissed IS NULL AND created>$3",
    )
    .bind(reporter)
    .bind(id)
    .bind(now() - KEEP_SECONDS)
    .fetch_optional(&mut *conn)
    .await?;
    let Some(reported) = reported else {
        return Err(Failure(StatusCode::NOT_FOUND, "report_unknown"));
    };
    let Some((membership, identity, _, name, _)) = subject(conn, &reported).await? else {
        return Err(Failure(StatusCode::CONFLICT, "member_gone"));
    };
    if identity == admin {
        return Err(Failure(StatusCode::CONFLICT, "member_is_administrator"));
    }
    // The state is read again under the row's lock: the member may be
    // removed, or may have replaced the phone, at this very moment.
    let current: Option<(String, String)> =
        sqlx::query_as("SELECT account,state FROM id_memberships WHERE membership=$1 FOR UPDATE")
            .bind(&membership)
            .fetch_optional(&mut *conn)
            .await?;
    let Some((account, state)) = current else {
        return Err(Failure(StatusCode::CONFLICT, "member_gone"));
    };
    if state != "active" {
        return Err(Failure(StatusCode::CONFLICT, "member_gone"));
    }
    let mut retired = crate::devices::cut(conn, &account).await?;
    crate::message_store::discard(conn, &account).await?;
    // The removal is the ban of identity-v3, as `/v3/admin/member/remove`
    // does it: its trigger revokes the member's transport account in this
    // transaction, and there is no way back.
    sqlx::query("UPDATE id_memberships SET state='banned' WHERE membership=$1")
        .bind(&membership)
        .execute(&mut *conn)
        .await?;
    let push: bool = sqlx::query_scalar("SELECT to_regclass('public.ss_push_tokens') IS NOT NULL")
        .fetch_one(&mut *conn)
        .await?;
    if push {
        sqlx::query("DELETE FROM ss_push_tokens WHERE account=$1")
            .bind(&account)
            .execute(&mut *conn)
            .await?;
    }
    retired.push(account);
    Ok((
        json!({"report": request.report, "name": name, "state": "removed"}),
        retired,
    ))
}

/// A report's place in the order of arrival: the number the server gave
/// it when it stored it (`seq`). Times are whole seconds and accounts and
/// ids say nothing of arrival, so neither tells two reports of one second
/// apart.
pub(crate) type Mark = i64;

/// Counts the reports that arrived after the one numbered `$1`.
pub(crate) const UNREAD: &str =
    "SELECT count(*) FROM ss_reports WHERE seq>$1 AND dismissed IS NULL";

/// Counts the reports that are open: kept, and not closed.
pub(crate) const OPEN: &str = "SELECT count(*) FROM ss_reports WHERE dismissed IS NULL";

/// The number of the report that arrived last, whether or not it is still
/// kept; 0 when there never was one. It is read from the sequence and not
/// from the rows: a report that was announced and then deleted (its
/// reporter deleted the account, or it expired) has still arrived, and
/// opening the list must move the mark past it.
const NEWEST: &str = "SELECT CASE WHEN is_called THEN last_value ELSE 0 END FROM ss_reports_seq";

/// The report that arrived last, for a server that starts: what is there
/// already is not news.
pub(crate) async fn newest(pool: &PgPool) -> Result<Mark, sqlx::Error> {
    sqlx::query_scalar(NEWEST).fetch_one(pool).await
}

/// Reports that arrived after `seen`: what the administrator has not seen in
/// the list yet.
pub(crate) async fn unread(pool: &PgPool, seen: Mark) -> i64 {
    sqlx::query_scalar(UNREAD)
        .bind(seen)
        .fetch_one(pool)
        .await
        .unwrap_or(0)
}

/// Reports kept on this server, oldest first, handed to `out` one at a
/// time. They are read `page` at a time, so a full queue is never held in
/// memory at once.
pub async fn each(pool: &PgPool, page: i64, mut out: impl FnMut(Value)) -> Result<(), sqlx::Error> {
    let since = now() - KEEP_SECONDS;
    let mut after: (i64, String, String) = (since, String::new(), String::new());
    loop {
        // Banned is the membership's state: a replaced phone's account is
        // revoked too, while the member stays active on the new one.
        let rows: Vec<(String, String, String, i64, String, bool)> = sqlx::query_as(
            "SELECT r.reporter,r.report_id,r.reported,r.created,r.body,EXISTS(SELECT 1 FROM id_memberships m LEFT JOIN id_bindings b ON b.membership=m.membership WHERE (m.account=r.reported OR b.account=r.reported) AND m.state='banned') FROM ss_reports r WHERE r.dismissed IS NULL AND r.created>$1 AND (r.created,r.reporter,r.report_id)>($2,$3,$4) ORDER BY r.created,r.reporter,r.report_id LIMIT $5",
        )
        .bind(since)
        .bind(after.0)
        .bind(&after.1)
        .bind(&after.2)
        .bind(page)
        .fetch_all(pool)
        .await?;
        let Some(last) = rows.last() else {
            return Ok(());
        };
        after = (last.3, last.0.clone(), last.1.clone());
        let full = rows.len() as i64 == page;
        for (reporter, id, reported, created, body, banned) in rows {
            let body: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
            out(json!({
                "id": id,
                "created": created,
                "reporter": name(pool, &reporter).await?,
                "reported": name(pool, &reported).await?,
                "banned": banned,
                "reason": body["reason"],
                "comment": body["comment"],
                "messages": body["messages"],
            }));
        }
        if !full {
            return Ok(());
        }
    }
}

/// All reports kept on this server, oldest first (tests and small queues).
pub async fn list(pool: &PgPool) -> Result<Vec<Value>, sqlx::Error> {
    let mut all = Vec::new();
    each(pool, 100, |report| all.push(report)).await?;
    Ok(all)
}

/// Ban the member `name` (identity-v3); `false` if there is no such member.
/// There is no unban. Takes `ss_meta` first, in the same order as enrollment.
pub async fn ban(pool: &PgPool, name: &str) -> Result<bool, sqlx::Error> {
    let mut tx = pool.begin().await?;
    sqlx::query("SELECT id FROM ss_meta WHERE id=1 FOR UPDATE")
        .execute(&mut *tx)
        .await?;
    // The devices it linked end with it (ADR-0069).
    let account: Option<String> =
        sqlx::query_scalar("SELECT account FROM id_memberships WHERE name=$1 AND state='active'")
            .bind(name)
            .fetch_optional(&mut *tx)
            .await?;
    if let Some(account) = account {
        crate::devices::cut(&mut tx, &account).await?;
        crate::message_store::discard(&mut tx, &account).await?;
    }
    sqlx::query("UPDATE id_memberships SET state='banned' WHERE name=$1 AND state='active'")
        .bind(name)
        .execute(&mut *tx)
        .await?;
    let exists: bool =
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM id_memberships WHERE name=$1)")
            .bind(name)
            .fetch_one(&mut *tx)
            .await?;
    tx.commit().await?;
    Ok(exists)
}

#[cfg(test)]
mod tests {
    use super::*;
    const ME: &str = "1111111111111111111111111111111111111111111111111111111111111111";
    const THEM: &str = "2222222222222222222222222222222222222222222222222222222222222222";

    fn body(v: Value) -> Vec<u8> {
        serde_json::to_vec(&v).unwrap()
    }

    #[test]
    fn accepts_a_full_report_and_refuses_bad_ones() {
        let id = "11111111-1111-4111-8111-111111111111";
        let good = json!({"id":id,"account":THEM,"reason":"spam","comment":"x",
            "messages":[{"from":"reported","phone_time":1,"text":"buy"}]});
        assert!(parse(ME, &body(good.clone())).is_ok());
        assert!(parse(ME, &body(json!({"id":id,"account":THEM,"reason":"other"}))).is_ok());
        let mut cases = vec![];
        for (k, v) in [
            ("id", json!("not-a-uuid")),
            ("account", json!(ME)),
            ("account", json!("zz")),
            ("reason", json!("dislike")),
            ("comment", json!("c".repeat(1001))),
            ("extra", json!(1)),
            (
                "messages",
                json!([{"from":"someone","phone_time":1,"text":"a"}]),
            ),
            (
                "messages",
                json!([{"from":"reported","phone_time":-1,"text":"a"}]),
            ),
            (
                "messages",
                json!([{"from":"reported","phone_time":1,"text":""}]),
            ),
            (
                "messages",
                json!([{"from":"reported","phone_time":1,"text":"a".repeat(4097)}]),
            ),
            (
                "messages",
                json!([{"from":"reported","phone_time":1,"text":"a\u{1}"}]),
            ),
            ("comment", json!("a\u{0}")),
            (
                "messages",
                json!(vec![
                    json!({"from":"reported","phone_time":1,"text":"a"});
                    11
                ]),
            ),
        ] {
            let mut b = good.clone();
            b[k] = v;
            cases.push(b);
        }
        for b in cases {
            assert!(parse(ME, &body(b.clone())).is_err(), "{b}");
        }
    }

    #[test]
    fn largest_report_fits_the_body_limit() {
        let messages = vec![
            json!({"from":"reported","phone_time":i64::MAX,"text":"\n".repeat(TEXT_BYTES)});
            MESSAGES
        ];
        let b = body(
            json!({"id":"11111111-1111-4111-8111-111111111111","account":THEM,
            "reason":"harassment","comment":"\u{10ffff}".repeat(COMMENT_CHARS),"messages":messages}),
        );
        assert!(b.len() <= BODY_LIMIT, "{}", b.len());
    }
}
