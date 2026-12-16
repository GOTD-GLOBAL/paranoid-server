//! Profile photos (ADR-0034, docs/protocol/profile.md).
//!
//! A member's phone brings the photo of its nickname: the manifest and the
//! two files it names. The server keeps one photo per membership, checks it
//! as every receiver does (`paranoid_key_protocol::avatar_v1`) and gives it
//! to other members only while its owner is visible in search. It never
//! reads the chain for a photo; whether the photo is the one the nickname's
//! profile names is for the phone that shows it to check.
//!
//! Every function runs inside the caller's transaction, which holds the
//! `ss_meta` lock, after the session proof and the active-binding check.
use crate::{invalid, Failure};
use axum::http::StatusCode;
use base64::{engine::general_purpose::STANDARD, Engine};
use paranoid_key_protocol::avatar_v1::{Kind, Manifest, MANIFEST_SIZE};
use paranoid_key_protocol::{digest, hex32, Credential};
use serde_json::{json, Value};
use sqlx::PgConnection;

/// Largest body of an upload: the manifest and both files at their limits.
pub(crate) const BODY_LIMIT: usize =
    MANIFEST_SIZE + Kind::Small.max_bytes() + Kind::Large.max_bytes();
/// Photo requests and file downloads one member may make in an hour: an
/// hourly look at each of several hundred people.
pub(crate) const READS: i64 = 600;
const READ_WINDOW: i64 = 3600;
/// Uploads and drops one member may make in a day.
pub(crate) const WRITES: i64 = 20;
const WRITE_WINDOW: i64 = 24 * 3600;

/// One row per membership that ever brought a photo. `manifest`, `small`
/// and `large` are NULL together after a drop; `serial` stays, so that a
/// request that arrives late cannot bring back what a later one removed.
/// `writer` is the transport account of the last upload or drop: the serial
/// binds the phone that told it, not the next phone of the same person.
/// `id_avatar_total`
/// holds the bytes of all files together, kept with every change, so that
/// the limit is checked without reading every row.
pub(crate) const SCHEMA: &str = "CREATE TABLE IF NOT EXISTS id_avatars(membership TEXT PRIMARY KEY REFERENCES id_memberships(membership) ON DELETE CASCADE,serial BIGINT NOT NULL CHECK(serial>0),manifest BYTEA CHECK(manifest IS NULL OR octet_length(manifest)=122),small BYTEA CHECK(small IS NULL OR octet_length(small) BETWEEN 1 AND 32768),large BYTEA CHECK(large IS NULL OR octet_length(large) BETWEEN 1 AND 524288),writer TEXT,updated BIGINT NOT NULL CHECK(updated>0),CHECK((manifest IS NULL)=(small IS NULL) AND (manifest IS NULL)=(large IS NULL))); CREATE TABLE IF NOT EXISTS id_avatar_budget(membership TEXT PRIMARY KEY REFERENCES id_memberships(membership) ON DELETE CASCADE,read_window BIGINT NOT NULL DEFAULT 0,read_count BIGINT NOT NULL DEFAULT 0,write_window BIGINT NOT NULL DEFAULT 0,write_count BIGINT NOT NULL DEFAULT 0); CREATE TABLE IF NOT EXISTS id_avatar_total(id SMALLINT PRIMARY KEY CHECK(id=1),bytes BIGINT NOT NULL CHECK(bytes>=0)); INSERT INTO id_avatar_total(id,bytes) VALUES(1,0) ON CONFLICT(id) DO NOTHING";

/// Storage limit set by the operator.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// Bytes of photo files the whole server may store.
    pub server: i64,
}
impl Limits {
    /// `bytes` (the host's `Timing::avatar_bytes`, 1 GiB) unless
    /// `PARANOID_AVATAR_SERVER_MB` is set; `0` there turns photos off.
    pub fn from_env(bytes: i64) -> Result<Self, String> {
        let mut limits = Self { server: bytes };
        let name = "PARANOID_AVATAR_SERVER_MB";
        if let Ok(value) = std::env::var(name) {
            let mb: i64 = value
                .parse()
                .ok()
                .filter(|mb| (0..=16 << 20).contains(mb))
                .ok_or_else(|| format!("{name} must be a whole number of megabytes"))?;
            limits.server = mb << 20;
        }
        Ok(limits)
    }
}

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(1, |d| d.as_secs().max(1) as i64)
}

fn denied() -> Failure {
    Failure(StatusCode::UNAUTHORIZED, "unauthorized")
}

fn stale() -> Failure {
    Failure(StatusCode::CONFLICT, "avatar_stale")
}

/// A serial as a path segment or a JSON number: 1 to the largest the
/// database holds.
fn valid_serial(serial: i64) -> bool {
    serial > 0
}

/// Parse `/v3/avatar/<serial>`: the canonical decimal of a valid serial.
pub(crate) fn upload_path(path: &str) -> Option<i64> {
    let text = path.strip_prefix("/v3/avatar/")?;
    let serial: i64 = text.parse().ok()?;
    (valid_serial(serial) && serial.to_string() == text).then_some(serial)
}

/// Parse `/v3/avatar/<account>/small` and `.../large`.
pub(crate) fn file_path(path: &str) -> Option<(String, Kind)> {
    let rest = path.strip_prefix("/v3/avatar/")?;
    let (account, kind) = rest.split_once('/')?;
    let kind = match kind {
        "small" => Kind::Small,
        "large" => Kind::Large,
        _ => return None,
    };
    hex32(account).then(|| (account.to_owned(), kind))
}

/// The membership the caller's transport account is the current account of,
/// while it is active. A replaced or banned member is refused even if a
/// session of it survived.
async fn caller(conn: &mut PgConnection, credential: &Credential) -> Result<String, Failure> {
    sqlx::query_scalar("SELECT m.membership FROM id_memberships m JOIN id_bindings b ON b.account=m.account AND b.membership=m.membership WHERE m.account=$1 AND m.state='active' AND NOT b.retired")
        .bind(&credential.account)
        .fetch_optional(&mut *conn)
        .await?
        .ok_or_else(denied)
}

/// Take one request from the member's window of reads or of writes; refuse
/// without taking. A wall clock that went back refuses.
async fn take(conn: &mut PgConnection, membership: &str, write: bool) -> Result<(), Failure> {
    sqlx::query(
        "INSERT INTO id_avatar_budget(membership) VALUES($1) ON CONFLICT(membership) DO NOTHING",
    )
    .bind(membership)
    .execute(&mut *conn)
    .await?;
    let (sql, window, most) = if write {
        ("UPDATE id_avatar_budget SET write_count=CASE WHEN t.n-write_window>=$2 THEN 1 ELSE write_count+1 END, write_window=CASE WHEN t.n-write_window>=$2 THEN t.n ELSE write_window END FROM (SELECT floor(extract(epoch FROM clock_timestamp()))::bigint AS n) t WHERE membership=$1 AND t.n>=write_window AND (write_count<$3 OR t.n-write_window>=$2) RETURNING write_count", WRITE_WINDOW, WRITES)
    } else {
        ("UPDATE id_avatar_budget SET read_count=CASE WHEN t.n-read_window>=$2 THEN 1 ELSE read_count+1 END, read_window=CASE WHEN t.n-read_window>=$2 THEN t.n ELSE read_window END FROM (SELECT floor(extract(epoch FROM clock_timestamp()))::bigint AS n) t WHERE membership=$1 AND t.n>=read_window AND (read_count<$3 OR t.n-read_window>=$2) RETURNING read_count", READ_WINDOW, READS)
    };
    let taken: Option<i64> = sqlx::query_scalar(sql)
        .bind(membership)
        .bind(window)
        .bind(most)
        .fetch_optional(&mut *conn)
        .await?;
    taken
        .map(|_| ())
        .ok_or(Failure(StatusCode::TOO_MANY_REQUESTS, "avatar_rate"))
}

/// `(serial, manifest, writer, bytes of both files)` of a membership's
/// row, locked.
type Row = (i64, Option<Vec<u8>>, Option<String>, i64);

async fn row(conn: &mut PgConnection, membership: &str) -> Result<Option<Row>, sqlx::Error> {
    sqlx::query_as(
        "SELECT serial,manifest,writer,coalesce(octet_length(small)+octet_length(large),0)::bigint FROM id_avatars WHERE membership=$1 FOR UPDATE",
    )
    .bind(membership)
    .fetch_optional(&mut *conn)
    .await
}

/// The parts of an upload's body, checked.
pub(crate) struct Upload<'a> {
    manifest: &'a [u8],
    small: &'a [u8],
    large: &'a [u8],
}

/// Takes the body of an upload apart and checks it as every receiver of a
/// photo does, whatever the manifest claims. Needs no database, so the
/// caller does it before it takes the lock every request waits for and
/// hands the verdict to [`upload`], which gives it only to a member.
pub(crate) fn inspect(limits: Limits, body: &[u8]) -> Result<Upload<'_>, Failure> {
    if limits.server == 0 {
        return Err(Failure(StatusCode::NOT_FOUND, "avatars_disabled"));
    }
    if body.len() < MANIFEST_SIZE || body.len() > BODY_LIMIT {
        return Err(invalid());
    }
    let (head, files) = body.split_at(MANIFEST_SIZE);
    let manifest = Manifest::parse(head).map_err(|_| invalid())?;
    let small_size = manifest.small.size as usize;
    if files.len() != small_size + manifest.large.size as usize {
        return Err(invalid());
    }
    let (small, large) = files.split_at(small_size);
    for (kind, bytes) in [(Kind::Small, small), (Kind::Large, large)] {
        manifest
            .check(kind, bytes)
            .map_err(|code| Failure(StatusCode::BAD_REQUEST, code))?;
    }
    Ok(Upload {
        manifest: head,
        small,
        large,
    })
}

/// `PUT /v3/avatar/<serial>`: the caller's photo at that serial of its
/// profile. The body is the manifest followed by `small` and by `large`,
/// each of the length the manifest names ([`inspect`]).
///
/// With photos turned off (`limits.server == 0`) nothing is accepted and
/// nothing is served, to anybody; a drop still works.
///
/// The serial orders the requests of one phone. From the transport account
/// that made the last upload or drop, a lower serial is refused, the same
/// serial with the same manifest is a success (a retry) and with anything
/// else is refused, also after a drop: that request was sent before the
/// drop. A higher serial replaces what the server had. Another transport
/// account of the same membership is the person's next phone: the old
/// one's sessions are gone and nothing of it can arrive late, so what the
/// new phone brings is taken at whatever serial it names. That also lets a
/// person whose earlier phone told a wrong serial put it right. A request
/// that is refused takes nothing from the member's budget.
pub(crate) async fn upload(
    conn: &mut PgConnection,
    limits: Limits,
    credential: &Credential,
    serial: i64,
    photo: Result<Upload<'_>, Failure>,
) -> Result<Value, Failure> {
    // Who may not be here at all is told so before anything about the body.
    let membership = caller(conn, credential).await?;
    let photo = photo?;
    if !valid_serial(serial) {
        return Err(invalid());
    }
    let (head, small, large) = (photo.manifest, photo.small, photo.large);
    let files = small.len() + large.len();
    let answer = json!({"serial": serial, "manifest": digest(head)});
    let had = match row(conn, &membership).await? {
        None => 0,
        Some((stored, old, writer, bytes)) => {
            let same = old.as_deref() == Some(head);
            let own = writer.as_deref() == Some(credential.account.as_str());
            if own && (serial < stored || (serial == stored && !same)) {
                return Err(stale());
            }
            if serial == stored && same {
                // The photo is here already. When another phone brought it,
                // this one is from now on the phone held to this serial.
                if !own {
                    sqlx::query("UPDATE id_avatars SET writer=$2 WHERE membership=$1")
                        .bind(&membership)
                        .bind(&credential.account)
                        .execute(&mut *conn)
                        .await?;
                }
                return Ok(answer);
            }
            if serial == stored && same {
                return Ok(answer);
            }
            bytes
        }
    };
    take(conn, &membership, true).await?;
    // What the member had does not count against what it brings.
    let others = total(conn).await?.saturating_sub(had);
    if files as i64 > limits.server.saturating_sub(others) {
        return Err(Failure(StatusCode::INSUFFICIENT_STORAGE, "quota_exceeded"));
    }
    set_total(conn, others + files as i64).await?;
    sqlx::query("INSERT INTO id_avatars(membership,serial,manifest,small,large,writer,updated) VALUES($1,$2,$3,$4,$5,$6,$7) ON CONFLICT(membership) DO UPDATE SET serial=excluded.serial,manifest=excluded.manifest,small=excluded.small,large=excluded.large,writer=excluded.writer,updated=excluded.updated")
        .bind(&membership)
        .bind(serial)
        .bind(head)
        .bind(small)
        .bind(large)
        .bind(&credential.account)
        .bind(now())
        .execute(&mut *conn)
        .await?;
    Ok(answer)
}

#[derive(serde::Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
enum Request {
    /// The caller's photo goes; `serial` is that of its profile now.
    Drop { serial: i64 },
    /// The photo of the member whose transport account is `account`.
    /// `have` is the digest of the manifest the caller already holds.
    Photo {
        account: String,
        have: Option<String>,
    },
}

/// `POST /v3/avatar`.
pub(crate) async fn control(
    conn: &mut PgConnection,
    limits: Limits,
    credential: &Credential,
    body: &[u8],
) -> Result<Value, Failure> {
    let membership = caller(conn, credential).await?;
    match serde_json::from_slice(body).map_err(|_| invalid())? {
        Request::Drop { serial } => {
            if !valid_serial(serial) {
                return Err(invalid());
            }
            let answer = json!({"serial": serial, "dropped": true});
            let had = match row(conn, &membership).await? {
                None => 0,
                Some((stored, old, writer, bytes)) => {
                    // The rule of an upload: only the phone that wrote last
                    // is held to its serial.
                    if writer.as_deref() == Some(credential.account.as_str()) {
                        if serial < stored {
                            return Err(stale());
                        }
                        if serial == stored && old.is_none() {
                            return Ok(answer);
                        }
                    }
                    bytes
                }
            };
            take(conn, &membership, true).await?;
            let rest = total(conn).await?.saturating_sub(had);
            set_total(conn, rest).await?;
            sqlx::query("INSERT INTO id_avatars(membership,serial,writer,updated) VALUES($1,$2,$3,$4) ON CONFLICT(membership) DO UPDATE SET serial=excluded.serial,manifest=NULL,small=NULL,large=NULL,writer=excluded.writer,updated=excluded.updated")
                .bind(&membership)
                .bind(serial)
                .bind(&credential.account)
                .bind(now())
                .execute(&mut *conn)
                .await?;
            Ok(answer)
        }
        Request::Photo { account, have } => {
            if !hex32(&account) || have.as_deref().is_some_and(|h| !hex32(h)) {
                return Err(invalid());
            }
            take(conn, &membership, false).await?;
            if limits.server == 0 {
                return Ok(json!({ "photo": null }));
            }
            let photo = match shown(conn, &membership, &account, Part::Manifest).await? {
                None => Value::Null,
                Some(manifest) if have.as_deref() == Some(digest(&manifest).as_str()) => {
                    json!({"same": true})
                }
                Some(manifest) => json!({"manifest": STANDARD.encode(manifest)}),
            };
            Ok(json!({ "photo": photo }))
        }
    }
}

/// The query of [`shown`] for one column, as a literal.
macro_rules! shown_sql {
    ($column:literal) => {
        concat!(
            "SELECT v.",
            $column,
            " FROM id_avatars v JOIN id_memberships m ON m.membership=v.membership JOIN ss_accounts a ON a.account=m.account JOIN id_bindings b ON b.account=m.account AND b.membership=m.membership WHERE m.account=$2 AND m.state='active' AND a.mode='active' AND NOT b.retired AND v.manifest IS NOT NULL AND (m.membership=$1 OR (m.visible AND m.card IS NOT NULL))"
        )
    };
}

/// What [`shown`] reads of a photo.
#[derive(Clone, Copy)]
enum Part {
    Manifest,
    File(Kind),
}

/// One part of the photo of the member whose current account is `account`,
/// when the caller may have it: its own always, another member's only while
/// that member is active and listed in search, exactly as the directory
/// lists. A photo that is absent and one the caller may not see are the
/// same `None`, found by the same query.
async fn shown(
    conn: &mut PgConnection,
    membership: &str,
    account: &str,
    part: Part,
) -> Result<Option<Vec<u8>>, sqlx::Error> {
    let sql = match part {
        Part::Manifest => shown_sql!("manifest"),
        Part::File(Kind::Small) => shown_sql!("small"),
        Part::File(Kind::Large) => shown_sql!("large"),
    };
    sqlx::query_scalar(sql)
        .bind(membership)
        .bind(account)
        .fetch_optional(&mut *conn)
        .await
}

/// `GET /v3/avatar/<account>/<small|large>`: one file, under the rule of
/// the photo request; `None` when there is none for this caller. The
/// request counts against the caller's reads either way, so the caller
/// commits before it answers.
pub(crate) async fn file(
    conn: &mut PgConnection,
    limits: Limits,
    credential: &Credential,
    account: &str,
    kind: Kind,
) -> Result<Option<Vec<u8>>, Failure> {
    let membership = caller(conn, credential).await?;
    take(conn, &membership, false).await?;
    if limits.server == 0 {
        return Ok(None);
    }
    Ok(shown(conn, &membership, account, Part::File(kind)).await?)
}

/// The bytes of all files together, as kept.
async fn total(conn: &mut PgConnection) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar("SELECT bytes FROM id_avatar_total WHERE id=1 FOR UPDATE")
        .fetch_one(&mut *conn)
        .await
}

async fn set_total(conn: &mut PgConnection, bytes: i64) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE id_avatar_total SET bytes=$1 WHERE id=1")
        .bind(bytes.max(0))
        .execute(&mut *conn)
        .await
        .map(|_| ())
}

/// Delete the photo, the serial and the budget of a membership that is
/// being erased, inside the caller's transaction. A server that never had
/// photos has no such tables.
pub(crate) async fn forget(conn: &mut PgConnection, membership: &str) -> Result<(), sqlx::Error> {
    let exists: bool = sqlx::query_scalar("SELECT to_regclass('public.id_avatars') IS NOT NULL")
        .fetch_one(&mut *conn)
        .await?;
    if !exists {
        return Ok(());
    }
    if let Some((.., bytes)) = row(conn, membership).await? {
        let rest = total(conn).await?.saturating_sub(bytes);
        set_total(conn, rest).await?;
    }
    sqlx::query("DELETE FROM id_avatars WHERE membership=$1")
        .bind(membership)
        .execute(&mut *conn)
        .await?;
    sqlx::query("DELETE FROM id_avatar_budget WHERE membership=$1")
        .bind(membership)
        .execute(&mut *conn)
        .await?;
    Ok(())
}

/// Remove the files of memberships that are no longer active (a member the
/// operator removed), then count the total again from the table. Their
/// serial stays. Runs at start and every hour; such a photo is not served
/// in between either.
pub(crate) async fn sweep(pool: &sqlx::PgPool) -> Result<u64, sqlx::Error> {
    let mut tx = pool.begin().await?;
    sqlx::query("SELECT id FROM ss_meta WHERE id=1 FOR UPDATE")
        .execute(&mut *tx)
        .await?;
    let swept = sqlx::query("UPDATE id_avatars v SET manifest=NULL,small=NULL,large=NULL,writer=NULL,updated=$1 WHERE v.manifest IS NOT NULL AND NOT EXISTS(SELECT 1 FROM id_memberships m WHERE m.membership=v.membership AND m.state='active')")
        .bind(now())
        .execute(&mut *tx)
        .await?;
    sqlx::query("UPDATE id_avatar_total SET bytes=(SELECT coalesce(sum(octet_length(small)+octet_length(large)),0)::bigint FROM id_avatars) WHERE id=1")
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(swept.rows_affected())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_are_strict() {
        assert_eq!(upload_path("/v3/avatar/1"), Some(1));
        assert_eq!(
            upload_path("/v3/avatar/9223372036854775807"),
            Some(i64::MAX)
        );
        for bad in [
            "/v3/avatar/",
            "/v3/avatar/0",
            "/v3/avatar/-1",
            "/v3/avatar/01",
            "/v3/avatar/+1",
            "/v3/avatar/1/",
            "/v3/avatar/9223372036854775808",
            "/v3/avatar/one",
            "/v3/avatars/1",
        ] {
            assert_eq!(upload_path(bad), None, "{bad}");
        }
        let account = "ab".repeat(32);
        assert_eq!(
            file_path(&format!("/v3/avatar/{account}/small")),
            Some((account.clone(), Kind::Small))
        );
        assert_eq!(
            file_path(&format!("/v3/avatar/{account}/large")),
            Some((account.clone(), Kind::Large))
        );
        for bad in [
            format!("/v3/avatar/{account}/medium"),
            format!("/v3/avatar/{account}/small/"),
            format!("/v3/avatar/{account}"),
            format!("/v3/avatar/{}/small", account.to_uppercase()),
            format!("/v3/avatar/{}/small", &account[1..]),
            "/v3/avatar/1/small".to_owned(),
        ] {
            assert_eq!(file_path(&bad), None, "{bad}");
        }
        // No path is both an upload and a file.
        assert_eq!(upload_path(&format!("/v3/avatar/{account}/small")), None);
    }

    #[test]
    fn the_body_limit_is_the_manifest_and_both_files() {
        assert_eq!(BODY_LIMIT, 122 + 32 * 1024 + 512 * 1024);
    }
}
