//! ADR-0018, ADR-0030: a closed server and its invitations (identity-v3 mode only).
//!
//! A server started with an administrator (`PARANOID_ADMIN_OWNER`, the address of the
//! registry record of the nickname of the person who installed it) is closed: `enroll` succeeds only for the
//! administrator or with an open invitation, of which that enrollment takes a place:
//! the only one of an invitation for one person, one of many otherwise. A server
//! without an administrator is open and has no invitations. `replace` never needs
//! admission: a member returns with the same recovery words.
//!
//! The administrator's routes are reached only through the signed session path, like
//! the directory, after the session proof, the `ss_meta FOR UPDATE` lock and the exact
//! active-binding check.
use crate::Failure;
use axum::http::StatusCode;
use paranoid_key_protocol::{digest, Credential};
use rand::RngCore;
use serde_json::{json, Value};
use sqlx::PgConnection;

/// How long an invitation can be used when its creation names no days.
const LIFETIME: i64 = 7 * 24 * 3600;
/// The most people one invitation admits, and the most days it can be used.
const MOST_PLACES: i64 = 100_000;
const MOST_DAYS: i64 = 365;
/// Invitations that can wait at one time.
const OPEN_LIMIT: i64 = 100;
/// Invitations that can no longer be used which one listing shows, newest first.
/// Those that can still be used are all listed.
const LISTED: i64 = 100;
/// Members one page of the listing shows.
const MEMBERS_PAGE: i64 = 100;
/// Closed invitations nobody used are forgotten this long after they expire.
const KEPT: i64 = 30 * 24 * 3600;
/// ADR-0089: what `GET /health` says of a server that knows stays.
pub(crate) const STAYS: &str = "stay-v1";

pub(crate) const SCHEMA: &str = include_str!("../identity-admission-schema.sql");

fn not_admitted() -> Failure {
    Failure(StatusCode::FORBIDDEN, "not_admitted")
}

/// An invitation code is 32 lowercase hex digits (128 random bits).
pub(crate) fn valid_code(code: &str) -> bool {
    code.len() == 32
        && code
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// The configured administrator: the canonical base58 address of the registry
/// record of the administrator's nickname. A nickname keeps its record through
/// every change of its keys, so the administrator stays the administrator after
/// moving to another phone or recovering with the words.
pub fn administrator(configured: &str) -> Result<String, &'static str> {
    let owner = paranoid_key_protocol::identity_v3::base58_decode32(configured)
        .map_err(|_| "invalid administrator address")?;
    let canonical = paranoid_key_protocol::identity_v3::base58_encode(&owner);
    if canonical != configured {
        return Err("invalid administrator address");
    }
    Ok(canonical)
}

async fn clock(conn: &mut PgConnection) -> Result<i64, Failure> {
    Ok(
        sqlx::query_scalar("SELECT floor(extract(epoch FROM clock_timestamp()))::bigint")
            .fetch_one(&mut *conn)
            .await?,
    )
}

/// Revoke the invitations of every administrator but `admin` that could still be
/// used. Run when the server starts: an invitation of a former administrator admits
/// nobody. One that had already expired stays as it was, and is listed as expired.
/// ADR-0089: the administrator's membership has no end; one it has is taken
/// off, for good, before the server takes a request.
pub(crate) async fn retire_others(pool: &sqlx::PgPool, admin: &str) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE public.id_memberships SET leaves=NULL WHERE identity=$1 AND leaves IS NOT NULL",
    )
    .bind(admin)
    .execute(pool)
    .await?;
    sqlx::query(
        "UPDATE public.id_invitations SET state='revoked' WHERE state='open' AND issuer<>$1 AND expires > floor(extract(epoch FROM clock_timestamp()))::bigint",
    )
    .bind(admin)
    .execute(pool)
    .await?;
    Ok(())
}

/// The open invitation of `admin` that `code` belongs to, if it can still be
/// used, and the days of its stay.
async fn open_invitation(
    conn: &mut PgConnection,
    admin: &str,
    code: &str,
    lock: bool,
) -> Result<Option<(String, Option<i64>)>, Failure> {
    if !valid_code(code) {
        return Ok(None);
    }
    let sql = if lock {
        "SELECT invitation,stay FROM id_invitations WHERE code=$1 AND issuer=$2 AND state='open' AND taken < places AND expires > floor(extract(epoch FROM clock_timestamp()))::bigint FOR UPDATE"
    } else {
        "SELECT invitation,stay FROM id_invitations WHERE code=$1 AND issuer=$2 AND state='open' AND taken < places AND expires > floor(extract(epoch FROM clock_timestamp()))::bigint"
    };
    Ok(sqlx::query_as(sql)
        .bind(digest(code.as_bytes()))
        .bind(admin)
        .fetch_optional(&mut *conn)
        .await?)
}

/// What lets a proven nickname enroll.
pub(crate) enum Admitted {
    /// The server is open, or the nickname is its administrator's.
    Freely,
    /// By this invitation, which the enrollment must use up (`spend`).
    Invited(String),
}

/// Whether the nickname with the record `identity`, which has no membership here,
/// may enroll. Without `lock` this is
/// a hint that saves the registry call; with it, inside the commit transaction, it is
/// the decision, and the invitation row stays locked until `spend`.
/// ADR-0089: `shown` is the stay the person was shown, when the app says
/// it; an invitation that says otherwise admits nobody by it.
pub(crate) async fn admit(
    conn: &mut PgConnection,
    admin: Option<&str>,
    identity: &str,
    code: Option<&str>,
    shown: Option<Option<i64>>,
    lock: bool,
) -> Result<Admitted, Failure> {
    // ADR-0089: a nickname whose membership with an end was deleted gets
    // none again. The table of memberships refuses it by itself; this is
    // the answer a person gets, before the registry is asked.
    let spent: bool =
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM public.id_stays_spent WHERE identity=$1)")
            .bind(identity)
            .fetch_one(&mut *conn)
            .await?;
    if spent {
        return Err(not_admitted());
    }
    let Some(admin) = admin else {
        // An open server has no invitations. A login that brings one was told to
        // join a closed server here, and joining an open one is another choice.
        return match code {
            None => Ok(Admitted::Freely),
            Some(_) => Err(not_admitted()),
        };
    };
    if identity == admin {
        return Ok(Admitted::Freely);
    }
    let Some(code) = code else {
        return Err(not_admitted());
    };
    let Some((invitation, stay)) = open_invitation(conn, admin, code, lock).await? else {
        return Err(not_admitted());
    };
    if shown.is_some_and(|shown| shown != stay) {
        return Err(Failure(StatusCode::CONFLICT, "stay_differs"));
    }
    Ok(Admitted::Invited(invitation))
}

/// Take a place of the invitation for the membership created in the same
/// transaction. An invitation for one person is used up and names the membership; one
/// for many (ADR-0030) only counts, and is used up, naming nobody, by the enrollment
/// that takes its last place. The membership of an invitation with a stay
/// (ADR-0089) gets its end: this moment and the days of the stay.
pub(crate) async fn spend(
    conn: &mut PgConnection,
    invitation: &str,
    membership: &str,
) -> Result<(), Failure> {
    // An invitation with a stay gives its places only to a build that says
    // it writes the end (the table's trigger): one from before stays would
    // admit a member without one.
    sqlx::query("SELECT set_config('paranoid.stays', 'on', true)")
        .execute(&mut *conn)
        .await?;
    take_place(conn, invitation, membership).await?;
    sqlx::query("UPDATE id_memberships m SET leaves=floor(extract(epoch FROM clock_timestamp()))::bigint + i.stay * 86400 FROM id_invitations i WHERE i.invitation=$1 AND i.stay IS NOT NULL AND m.membership=$2")
        .bind(invitation)
        .bind(membership)
        .execute(&mut *conn)
        .await?;
    Ok(())
}

async fn take_place(
    conn: &mut PgConnection,
    invitation: &str,
    membership: &str,
) -> Result<(), Failure> {
    let single = sqlx::query("UPDATE id_invitations SET state='used', taken=1, membership=$2, used=floor(extract(epoch FROM clock_timestamp()))::bigint WHERE invitation=$1 AND state='open' AND places=1 AND taken=0")
        .bind(invitation)
        .bind(membership)
        .execute(&mut *conn)
        .await?;
    if single.rows_affected() == 1 {
        return Ok(());
    }
    let shared = sqlx::query("UPDATE id_invitations SET taken=taken+1, state=CASE WHEN taken+1>=places THEN 'used' ELSE 'open' END, used=CASE WHEN taken+1>=places THEN floor(extract(epoch FROM clock_timestamp()))::bigint END WHERE invitation=$1 AND state='open' AND places>1 AND taken<places")
        .bind(invitation)
        .execute(&mut *conn)
        .await?;
    if shared.rows_affected() != 1 {
        return Err(not_admitted());
    }
    Ok(())
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Code {
    code: String,
}

/// `POST /v3/invitation/inspect`: what a person holding an invitation may know before
/// creating a nickname for it: that it can still be used, until when, who invites and,
/// when it names one, for how many days it lets a person stay (ADR-0089).
/// Every other case is the same `not_admitted`.
pub(crate) async fn inspect(
    conn: &mut PgConnection,
    admin: Option<&str>,
    body: &[u8],
) -> Result<Value, Failure> {
    let request: Code = serde_json::from_slice(body).map_err(|_| crate::invalid())?;
    let Some(admin) = admin else {
        return Err(not_admitted());
    };
    if !valid_code(&request.code) {
        return Err(not_admitted());
    }
    let found: Option<(i64, Option<i64>)> = sqlx::query_as("SELECT expires,stay FROM id_invitations WHERE code=$1 AND issuer=$2 AND state='open' AND taken < places AND expires > floor(extract(epoch FROM clock_timestamp()))::bigint")
        .bind(digest(request.code.as_bytes()))
        .bind(admin)
        .fetch_optional(&mut *conn)
        .await?;
    let Some((expires, stay)) = found else {
        return Err(not_admitted());
    };
    let name: Option<String> =
        sqlx::query_scalar("SELECT name FROM id_memberships WHERE identity=$1 AND state='active'")
            .bind(admin)
            .fetch_optional(&mut *conn)
            .await?;
    Ok(json!({"expires":expires,"administrator":name,"stay":stay}))
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Empty {}

/// ADR-0030: how many people the invitation admits and for how many days;
/// one person and seven days when not named. ADR-0089: `stay`, for how many
/// days a person it admits is a member; no end when not named. The body is
/// an object with any of `people`, `days` and `stay`, each a whole number
/// and each at most once: no other field, no `null`, no array in the
/// object's place.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Create {
    #[serde(default, deserialize_with = "named")]
    people: Option<i64>,
    #[serde(default, deserialize_with = "named")]
    days: Option<i64>,
    #[serde(default, deserialize_with = "named")]
    stay: Option<i64>,
}

/// A field that is there is a whole number; `null` is not an absent field.
fn named<'de, D: serde::Deserializer<'de>>(value: D) -> Result<Option<i64>, D::Error> {
    serde::Deserialize::deserialize(value).map(Some)
}

impl Create {
    fn parse(body: &[u8]) -> Option<Self> {
        // The derived reader would also take the fields by position, as an array.
        if body.trim_ascii_start().first() != Some(&b'{') {
            return None;
        }
        serde_json::from_slice(body).ok()
    }
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Members {
    /// The last nickname of the previous page, or null for the first page.
    after: Option<String>,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Remove {
    name: String,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Revoke {
    invitation: String,
}

type Listed = (
    String,
    i64,
    i64,
    String,
    Option<i64>,
    Option<String>,
    i64,
    i64,
    Option<i64>,
);

/// What an administrator's request did.
pub(crate) struct Handled {
    pub(crate) answer: Value,
    /// The transport accounts of a member that was removed: their live sessions end
    /// once the transaction is committed.
    pub(crate) retired: Vec<String>,
}

/// The record address of the caller's nickname, if the request comes from the current phone
/// of the server's administrator; nobody else passes.
pub(crate) async fn caller(
    conn: &mut PgConnection,
    admin: Option<&str>,
    credential: &Credential,
) -> Result<String, Failure> {
    let caller: Option<String> = sqlx::query_scalar("SELECT m.identity FROM id_memberships m JOIN id_bindings b ON b.account=m.account AND b.membership=m.membership WHERE m.account=$1 AND m.state='active' AND NOT b.retired")
        .bind(&credential.account)
        .fetch_optional(&mut *conn)
        .await?;
    let Some(caller) = caller else {
        return Err(Failure(StatusCode::UNAUTHORIZED, "unauthorized"));
    };
    if admin != Some(caller.as_str()) {
        return Err(Failure(StatusCode::FORBIDDEN, "not_administrator"));
    }
    Ok(caller)
}

/// The administrator's routes. Runs inside the caller's locked transaction; the
/// caller commits on `Ok`.
pub(crate) async fn handle(
    conn: &mut PgConnection,
    admin: Option<&str>,
    credential: &Credential,
    route: &str,
    body: &[u8],
) -> Result<Handled, Failure> {
    let caller = caller(conn, admin, credential).await?;
    let mut retired = Vec::new();
    let answer = match route {
        "/v3/admin/invitation/create" => {
            let request = Create::parse(body).ok_or_else(crate::invalid)?;
            let places = request.people.unwrap_or(1);
            if !(1..=MOST_PLACES).contains(&places)
                || request.days.is_some_and(|d| !(1..=MOST_DAYS).contains(&d))
                || request.stay.is_some_and(|d| !(1..=MOST_DAYS).contains(&d))
            {
                return Err(crate::invalid());
            }
            let lifetime = request.days.map_or(LIFETIME, |days| days * 24 * 3600);
            let now = clock(conn).await?;
            // A trial server (#439) invites nobody after its end, and no
            // invitation lasts beyond it.
            let trial = crate::trial::current(conn).await?;
            if trial.is_some_and(|until| now >= until) {
                return Err(Failure(StatusCode::FORBIDDEN, "trial_over"));
            }
            // Only what nobody used is forgotten: an invitation for many that
            // admitted somebody keeps its count.
            sqlx::query(
                "DELETE FROM id_invitations WHERE state<>'used' AND taken=0 AND expires < $1",
            )
            .bind(now - KEPT)
            .execute(&mut *conn)
            .await?;
            let open: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM id_invitations WHERE state='open' AND taken < places AND expires > $1",
            )
            .bind(now)
            .fetch_one(&mut *conn)
            .await?;
            if open >= OPEN_LIMIT {
                return Err(Failure(
                    StatusCode::TOO_MANY_REQUESTS,
                    "invitation_capacity",
                ));
            }
            let mut random = [0u8; 16];
            rand::rngs::OsRng.fill_bytes(&mut random);
            let code: String = random.iter().map(|b| format!("{b:02x}")).collect();
            let invitation = uuid::Uuid::new_v4().to_string();
            let expires = trial.map_or(now + lifetime, |until| until.min(now + lifetime));
            // `now < until` here, so `expires > now` as the table wants.
            sqlx::query("INSERT INTO id_invitations(invitation,code,issuer,created,expires,state,places,stay) VALUES($1,$2,$3,$4,$5,'open',$6,$7)")
                .bind(&invitation)
                .bind(digest(code.as_bytes()))
                .bind(&caller)
                .bind(now)
                .bind(expires)
                .bind(places)
                .bind(request.stay)
                .execute(&mut *conn)
                .await?;
            Ok(
                json!({"invitation":invitation,"code":code,"created":now,"expires":expires,"people":places,"stay":request.stay}),
            )
        }
        "/v3/admin/invitation/list" => {
            serde_json::from_slice::<Empty>(body).map_err(|_| crate::invalid())?;
            let now = clock(conn).await?;
            // Every invitation that can still be used, so that each of them can be
            // revoked from here, and the newest of the others.
            let mut rows: Vec<Listed> = sqlx::query_as("SELECT i.invitation,i.created,i.expires,i.state,i.used,m.name,i.places,i.taken,i.stay FROM id_invitations i LEFT JOIN id_memberships m ON m.membership=i.membership WHERE i.state='open' AND i.taken < i.places AND i.expires > $1")
                .bind(now)
                .fetch_all(&mut *conn)
                .await?;
            let closed: Vec<Listed> = sqlx::query_as("SELECT i.invitation,i.created,i.expires,i.state,i.used,m.name,i.places,i.taken,i.stay FROM id_invitations i LEFT JOIN id_memberships m ON m.membership=i.membership WHERE NOT (i.state='open' AND i.taken < i.places AND i.expires > $1) ORDER BY i.created DESC, i.invitation LIMIT $2")
                .bind(now)
                .bind(LISTED)
                .fetch_all(&mut *conn)
                .await?;
            rows.extend(closed);
            rows.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
            let invitations: Vec<Value> = rows
                .into_iter()
                .map(
                    |(invitation, created, expires, state, used, name, places, taken, stay)| {
                        // One whose places are all taken is used, whenever
                        // its time ends; an invitation used before the
                        // places were counted took its one.
                        let state = match state.as_str() {
                            "open" if taken >= places => "used",
                            "open" if expires <= now => "expired",
                            other => other,
                        };
                        let joined = if state == "used" { taken.max(1) } else { taken };
                        // An invitation for many names nobody and gives no
                        // time of one enrollment.
                        let (used, name) = if places > 1 {
                            (None, None)
                        } else {
                            (used, name)
                        };
                        json!({"invitation":invitation,"created":created,"expires":expires,
                            "state":state,"used":used,"name":name,
                            "people":places,"joined":joined,"stay":stay})
                    },
                )
                .collect();
            Ok(json!({"invitations":invitations}))
        }
        // #439: the administrator sets, moves or ends the trial.
        "/v3/admin/trial" => {
            let now = clock(conn).await?;
            crate::trial::change(conn, body, now).await
        }
        "/v3/admin/invitation/revoke" => {
            let request: Revoke = serde_json::from_slice(body).map_err(|_| crate::invalid())?;
            let revoked = sqlx::query(
                "UPDATE id_invitations SET state='revoked' WHERE invitation=$1 AND state='open' AND taken < places AND expires > floor(extract(epoch FROM clock_timestamp()))::bigint",
            )
            .bind(&request.invitation)
            .execute(&mut *conn)
            .await?;
            if revoked.rows_affected() != 1 {
                return Err(Failure(StatusCode::CONFLICT, "invitation_closed"));
            }
            Ok(json!({"invitation":request.invitation,"state":"revoked"}))
        }
        "/v3/admin/member/list" => {
            let request: Members = serde_json::from_slice(body).map_err(|_| crate::invalid())?;
            if request
                .after
                .as_deref()
                .is_some_and(|a| paranoid_key_protocol::identity_v3::canonical_name(a).is_err())
            {
                return Err(crate::invalid());
            }
            // A page at a time, by nickname: a server has no member cap, and every
            // member must be reachable for removal.
            let mut rows: Vec<(String, String, Option<i64>)> = sqlx::query_as("SELECT name,identity,leaves FROM id_memberships WHERE state='active' AND ($1::text IS NULL OR name COLLATE \"C\" > $1::text COLLATE \"C\") ORDER BY name COLLATE \"C\" LIMIT $2")
                .bind(&request.after)
                .bind(MEMBERS_PAGE + 1)
                .fetch_all(&mut *conn)
                .await?;
            let more = rows.len() as i64 > MEMBERS_PAGE;
            rows.truncate(MEMBERS_PAGE as usize);
            let next = if more {
                rows.last().map(|(name, ..)| name.clone())
            } else {
                None
            };
            let members: Vec<Value> = rows
                .into_iter()
                .map(|(name, identity, leaves)| json!({"name":name,"administrator":identity == caller,"leaves":leaves}))
                .collect();
            Ok(json!({"members":members,"next":next}))
        }
        "/v3/admin/member/remove" => {
            let request: Remove = serde_json::from_slice(body).map_err(|_| crate::invalid())?;
            let found: Option<(String, String, String)> = sqlx::query_as(
                "SELECT membership,identity,account FROM id_memberships WHERE name=$1 AND state='active' FOR UPDATE",
            )
            .bind(&request.name)
            .fetch_optional(&mut *conn)
            .await?;
            let Some((membership, identity, account)) = found else {
                return Err(Failure(StatusCode::NOT_FOUND, "member_unknown"));
            };
            if identity == caller {
                return Err(Failure(StatusCode::CONFLICT, "member_is_administrator"));
            }
            // Its linked devices go with it (ADR-0069).
            retired = crate::devices::cut(conn, &account).await?;
            crate::message_store::discard(conn, &account).await?;
            // The removal is the ban of identity-v3: its trigger revokes the member's
            // transport account in this transaction, and there is no way back.
            sqlx::query("UPDATE id_memberships SET state='banned' WHERE membership=$1")
                .bind(&membership)
                .execute(&mut *conn)
                .await?;
            let push: bool =
                sqlx::query_scalar("SELECT to_regclass('public.ss_push_tokens') IS NOT NULL")
                    .fetch_one(&mut *conn)
                    .await?;
            if push {
                sqlx::query("DELETE FROM ss_push_tokens WHERE account=$1")
                    .bind(&account)
                    .execute(&mut *conn)
                    .await?;
            }
            retired.push(account);
            Ok(json!({"name":request.name,"state":"removed"}))
        }
        _ => Err(Failure(StatusCode::UNAUTHORIZED, "unauthorized")),
    }?;
    Ok(Handled { answer, retired })
}

#[cfg(test)]
mod tests {
    #[test]
    fn code_grammar() {
        assert!(super::valid_code("0123456789abcdef0123456789abcdef"));
        for bad in [
            "",
            "0123456789abcdef0123456789abcde",
            "0123456789abcdef0123456789abcdef0",
            "0123456789ABCDEF0123456789abcdef",
            "0123456789abcdef0123456789abcdeg",
        ] {
            assert!(!super::valid_code(bad), "{bad}");
        }
    }

    #[test]
    fn administrator_is_a_canonical_owner_address() {
        let owner = paranoid_key_protocol::identity_v3::base58_encode(&[7u8; 32]);
        assert_eq!(super::administrator(&owner).as_deref(), Ok(owner.as_str()));
        for bad in [
            "",
            "abc",
            "0OIl",
            &format!(" {owner}"),
            &format!("1{owner}"),
        ] {
            assert!(super::administrator(bad).is_err(), "{bad}");
        }
    }
}
