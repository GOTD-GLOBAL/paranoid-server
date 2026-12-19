//! ADR-0055: the routes of this server, signed by its routes key.
//!
//! The server makes an Ed25519 routes key when it starts for the first time
//! with this code and keeps it in the database, apart from its TLS key; it
//! is backed up with the database. Members read the list
//! (`POST /v3/routes`), the administrator names the routes
//! (`POST /v3/admin/routes`). Until then the list holds the realm's own
//! address; a realm named by a domain has no list until the administrator
//! names one. A new list's version is above both the last one and the
//! version the administrator's app holds, or the Unix second when that is
//! higher. The server never signs a list on its own after the first: the
//! administrator's app saves the routes again to keep a list alive, and
//! after an earlier copy of the database is put back it saves its newer
//! list back, naming that list's version.
use crate::Failure;
use paranoid_key_protocol::routes_v1::{valid_route, valid_routes, RouteList, RoutesKey};
use serde_json::Value;
use sqlx::PgConnection;

/// One row: the key, when and for how long the list was signed, its
/// version and the list itself (none, version 0, before the first).
pub(crate) const SCHEMA: &str = "CREATE TABLE IF NOT EXISTS public.id_routes(id smallint PRIMARY KEY CHECK (id=1), secret text NOT NULL, version bigint NOT NULL CHECK (version >= 0), signed bigint NOT NULL CHECK (signed > 0), days integer NOT NULL CHECK (days BETWEEN 1 AND 365), list text, CHECK ((version = 0) = (list IS NULL)))";

/// How long a list lasts unless the administrator names it, in days.
pub(crate) const DAYS: u32 = 90;
const DAY: u64 = 24 * 60 * 60;

async fn clock(conn: &mut PgConnection) -> Result<u64, Failure> {
    let now: i64 =
        sqlx::query_scalar("SELECT floor(extract(epoch FROM clock_timestamp()))::bigint")
            .fetch_one(&mut *conn)
            .await?;
    u64::try_from(now)
        .ok()
        .filter(|now| *now > 0)
        .ok_or(Failure(
            axum::http::StatusCode::SERVICE_UNAVAILABLE,
            "storage_unavailable",
        ))
}

/// The realm's own route: its address and port in canonical form; none for
/// a realm named by a domain.
pub(crate) fn realm_route(realm: &str) -> Option<String> {
    let address: std::net::SocketAddr = realm.strip_prefix("https://")?.parse().ok()?;
    let route = address.to_string();
    valid_route(&route).then_some(route)
}

fn broken() -> Failure {
    Failure(
        axum::http::StatusCode::INTERNAL_SERVER_ERROR,
        "routes_unavailable",
    )
}

/// The version of a list signed at `now` after one of version `last`.
fn next_version(last: u64, now: u64) -> Option<u64> {
    Some(last.checked_add(1)?.max(now))
}

/// Make the routes key and the first list, when the database has none:
/// before the server takes any request, so that a copy of the database made
/// after this start holds the key phones will be given.
pub(crate) async fn ensure(pool: &sqlx::PgPool, realm: &str, pin: &str) -> Result<(), sqlx::Error> {
    sqlx::raw_sql(SCHEMA).execute(pool).await?;
    let mut conn = pool.acquire().await?;
    let now: i64 =
        sqlx::query_scalar("SELECT floor(extract(epoch FROM clock_timestamp()))::bigint")
            .fetch_one(&mut *conn)
            .await?;
    let key = RoutesKey::generate();
    let list = match realm_route(realm) {
        Some(route) => Some(
            key.sign(
                realm,
                pin,
                now as u64,
                now as u64 + u64::from(DAYS) * DAY,
                vec![route],
            )
            .map_err(|e| sqlx::Error::Protocol(e.to_owned()))?,
        ),
        None => None,
    };
    let text = list
        .as_ref()
        .map(serde_json::to_string)
        .transpose()
        .map_err(|e| sqlx::Error::Protocol(e.to_string()))?;
    sqlx::query("INSERT INTO public.id_routes(id,secret,version,signed,days,list) VALUES(1,$1,$2,$3,$4,$5) ON CONFLICT(id) DO NOTHING")
        .bind(key.to_base64())
        .bind(list.as_ref().map_or(0, |l| l.version as i64))
        .bind(now)
        .bind(DAYS as i32)
        .bind(text)
        .execute(&mut *conn)
        .await?;
    Ok(())
}

struct Row {
    key: RoutesKey,
    version: u64,
    list: Option<RouteList>,
}

type Stored = (String, i64, Option<String>);

/// The row, locked for this transaction.
async fn locked(conn: &mut PgConnection, realm: &str, pin: &str) -> Result<Row, Failure> {
    let (secret, version, list) = sqlx::query_as::<_, Stored>(
        "SELECT secret,version,list FROM public.id_routes WHERE id=1 FOR UPDATE",
    )
    .fetch_optional(&mut *conn)
    .await?
    .ok_or_else(broken)?;
    let key = RoutesKey::from_base64(&secret).map_err(|_| broken())?;
    let version = u64::try_from(version).map_err(|_| broken())?;
    let list = match list {
        Some(list) => {
            let list: RouteList = serde_json::from_str(&list).map_err(|_| broken())?;
            // A list of another server or another key is never given: the
            // server does not sign for a name it does not hold.
            if list.key != key.public()
                || list.version != version
                || list.verify(realm, pin).is_err()
            {
                return Err(broken());
            }
            Some(list)
        }
        None => None,
    };
    Ok(Row { key, version, list })
}

/// Sign `routes` as the list after both `row`'s and `held`, and store it.
async fn store(
    conn: &mut PgConnection,
    row: &Row,
    realm: &str,
    pin: &str,
    routes: Vec<String>,
    days: u32,
    held: u64,
) -> Result<RouteList, Failure> {
    let now = clock(conn).await?;
    let version = next_version(row.version.max(held), now).ok_or_else(broken)?;
    let list = row
        .key
        .sign(realm, pin, version, now + u64::from(days) * DAY, routes)
        .map_err(|_| broken())?;
    sqlx::query("UPDATE public.id_routes SET version=$1,signed=$2,days=$3,list=$4 WHERE id=1")
        .bind(version as i64)
        .bind(now as i64)
        .bind(days as i32)
        .bind(serde_json::to_string(&list).map_err(|_| broken())?)
        .execute(&mut *conn)
        .await?;
    Ok(list)
}

fn answer(list: &RouteList) -> Result<Value, Failure> {
    serde_json::to_value(list).map_err(|_| broken())
}

/// `POST /v3/routes`, body `{}`: the list for a member as it was last
/// signed, run out or not; `404 routes_unset` while there is none.
pub(crate) async fn read(
    conn: &mut PgConnection,
    realm: &str,
    pin: &str,
    body: &[u8],
) -> Result<Value, Failure> {
    let empty = serde_json::from_slice::<Value>(body)
        .ok()
        .and_then(|body| body.as_object().map(serde_json::Map::is_empty));
    if empty != Some(true) {
        return Err(crate::invalid());
    }
    let row = locked(conn, realm, pin).await?;
    let Some(list) = &row.list else {
        return Err(Failure(axum::http::StatusCode::NOT_FOUND, "routes_unset"));
    };
    answer(list)
}

/// `POST /v3/admin/routes` body: the routes in the order phones try them,
/// and how many days the list lasts: a number, or nothing for 90.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Change {
    routes: Vec<String>,
    #[serde(default, deserialize_with = "present")]
    days: Option<Option<u32>>,
    held: u64,
}

/// A field that is there, also as null: `Some(None)` for null.
fn present<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<Option<u32>>, D::Error> {
    Ok(Some(serde::Deserialize::deserialize(d)?))
}

fn parse(body: &[u8]) -> Option<(Vec<String>, u32, u64)> {
    // An object only: serde would also fill the struct from an array.
    if body.trim_ascii_start().first() != Some(&b'{') {
        return None;
    }
    let change: Change = serde_json::from_slice(body).ok()?;
    let days = match change.days {
        None => DAYS,
        Some(None) => return None,
        Some(Some(days)) => days,
    };
    ((1..=365).contains(&days)
        && change.held <= paranoid_key_protocol::routes_v1::MAX_NUMBER
        && valid_routes(&change.routes))
    .then_some((change.routes, days, change.held))
}

/// The administrator's list, signed as a version above both the server's
/// and the one the app holds (`held`, 0 for none); `409 routes_stale` when
/// the server's is higher, so that the app reads it before saving again.
pub(crate) async fn change(
    conn: &mut PgConnection,
    realm: &str,
    pin: &str,
    body: &[u8],
) -> Result<Value, Failure> {
    let (routes, days, held) = parse(body).ok_or_else(crate::invalid)?;
    let row = locked(conn, realm, pin).await?;
    if row.version > held {
        return Err(Failure(axum::http::StatusCode::CONFLICT, "routes_stale"));
    }
    // A version a phone may hold is one this server gave: at most a day
    // ahead of its clock, which may have been set back since. Further
    // ahead would let one save use up the versions.
    let now = clock(conn).await?;
    if held > row.version.max(now).saturating_add(DAY) {
        return Err(crate::invalid());
    }
    let list = store(conn, &row, realm, pin, routes, days, held).await?;
    answer(&list)
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_request_names_routes_and_perhaps_days() {
        assert_eq!(
            super::parse(br#"{"routes":["203.0.113.7:443"],"held":0}"#),
            Some((vec!["203.0.113.7:443".to_owned()], 90, 0))
        );
        assert_eq!(
            super::parse(
                br#"{"routes":["203.0.113.7:443","[2001:db8::1]:38444"],"days":365,"held":7}"#
            )
            .map(|(r, d, h)| (r.len(), d, h)),
            Some((2, 365, 7))
        );
        for body in [
            &br#"{}"#[..],
            br#"{"routes":["203.0.113.7:443"]}"#,
            br#"{"routes":["203.0.113.7:443"],"held":-1}"#,
            br#"{"routes":["203.0.113.7:443"],"held":9007199254740992}"#,
            br#"{"routes":[],"held":0}"#,
            br#"{"routes":["203.0.113.7:443"],"days":0,"held":0}"#,
            br#"{"routes":["203.0.113.7:443"],"days":366,"held":0}"#,
            br#"{"routes":["203.0.113.7:443"],"days":-1,"held":0}"#,
            br#"{"routes":["203.0.113.7:443"],"days":null,"held":0}"#,
            br#"{"routes":["203.0.113.7:443"],"x":1,"held":0}"#,
            br#"{"routes":["example.com:443"],"held":0}"#,
            br#"{"routes":["203.0.113.7:443","203.0.113.7:443"],"held":0}"#,
            br#"{"routes":["203.0.113.7:443"],"routes":["203.0.113.8:443"],"held":0}"#,
            br#"[["203.0.113.7:443"]]"#,
            b"null",
        ] {
            assert_eq!(
                super::parse(body),
                None,
                "{}",
                String::from_utf8_lossy(body)
            );
        }
    }

    #[test]
    fn versions_only_grow() {
        assert_eq!(super::next_version(0, 1_800_000_000), Some(1_800_000_000));
        assert_eq!(
            super::next_version(1_800_000_000, 1_800_000_000),
            Some(1_800_000_001)
        );
        // A clock set back, or an earlier copy of the database put back
        // with a clock gone on: never a version given before.
        assert_eq!(
            super::next_version(1_900_000_000, 1_800_000_000),
            Some(1_900_000_001)
        );
        assert_eq!(super::next_version(u64::MAX, 1), None);
        // An earlier copy put back: the next version is above what the copy
        // holds, but two lists signed in one second gave `t` and `t + 1`,
        // and a list signed in second `t + 1` after the restore gives `t + 1`
        // again (docs/protocol/routes.md says what phones then do).
        let t = 1_800_000_000;
        assert_eq!(super::next_version(t, t), Some(t + 1));
        assert_eq!(super::next_version(t - 10, t + 1), Some(t + 1));
    }

    #[test]
    fn the_realm_names_its_own_route() {
        assert_eq!(
            super::realm_route("https://203.0.113.7:38444").as_deref(),
            Some("203.0.113.7:38444")
        );
        assert_eq!(
            super::realm_route("https://[0:0:0:0:0:0:0:1]:38444").as_deref(),
            Some("[::1]:38444")
        );
        assert_eq!(super::realm_route("https://example.com:38444"), None);
        assert_eq!(super::realm_route("http://203.0.113.7:38444"), None);
    }
}
