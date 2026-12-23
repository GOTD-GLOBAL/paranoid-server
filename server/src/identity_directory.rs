//! RFC-0028 server member directory (identity-v3 mode only).
//!
//! Every route here is reached ONLY through the signed v2 session path
//! (`self_service_http::session_query`), after the session proof, the `ss_meta FOR UPDATE`
//! lock and the exact active-binding check. This module additionally requires that the
//! caller's transport account is the CURRENT account of an ACTIVE identity membership, so a
//! retired (replaced) or banned member is refused even if some session survived.
//!
//! Rate limits are fixed windows persisted in PostgreSQL and updated under the same
//! `ss_meta` lock: 60 requests per member per 3600 s (`id_memberships.directory_*`) and,
//! per server per 3600 s (`id_meta.directory_*`), as many searches as the host's
//! capacity gives (`Timing::directory_searches`, at least 600). A wall-clock rollback denies.
//! A refused request (either budget) consumes nothing; an accepted-then-invalid request
//! still counts.
//!
//! ADR-0033 adds the listing (`/v3/directory/listing`), with its own windows: 200 pages
//! per member per day and, per server per hour, as many pages as searches. A member is
//! listed while it is active, visible, has a card and its binding carries the device
//! signature (`/v3/directory/own` and `/v3/directory/attest` let a bound phone add it);
//! a trigger keeps the order of changes and the removals. Every writer of these rows
//! holds `ss_meta FOR UPDATE`, so the order of changes is the order of commits.
use crate::Failure;
use axum::http::StatusCode;
use paranoid_key_protocol::identity_v3::DirectoryProof;
use paranoid_key_protocol::{digest, olm_digest, transcript, verify, Credential};
use serde_json::{json, Value};
use sqlx::PgConnection;

pub(crate) const PAGE: i64 = 50;
const WINDOW: i64 = 3600;
pub(crate) const MEMBER_BUDGET: i64 = 60;
pub(crate) const CARD_LIMIT: usize = 4096;
/// ADR-0033: listing pages a member may read in a day.
pub(crate) const LISTING_MEMBER_BUDGET: i64 = 200;
const LISTING_WINDOW: i64 = 86_400;

/// ADR-0033: run on every start, idempotent. `entry` is an opaque id of a listed
/// member, new each time it is listed again, so that a removal names nothing a
/// deleted account leaves behind; `listed_seq` orders the changes of listed rows.
pub(crate) const LISTING_SCHEMA: &str = r#"
ALTER TABLE public.id_memberships ADD COLUMN IF NOT EXISTS device_signature TEXT
 CHECK(device_signature IS NULL OR octet_length(device_signature) BETWEEN 1 AND 256);
ALTER TABLE public.id_memberships ADD COLUMN IF NOT EXISTS entry TEXT UNIQUE;
ALTER TABLE public.id_memberships ADD COLUMN IF NOT EXISTS listed_seq BIGINT;
ALTER TABLE public.id_memberships ADD COLUMN IF NOT EXISTS listing_window BIGINT NOT NULL DEFAULT 0;
ALTER TABLE public.id_memberships ADD COLUMN IF NOT EXISTS listing_count BIGINT NOT NULL DEFAULT 0 CHECK(listing_count >= 0);
ALTER TABLE public.id_meta ADD COLUMN IF NOT EXISTS listing_window BIGINT NOT NULL DEFAULT 0;
ALTER TABLE public.id_meta ADD COLUMN IF NOT EXISTS listing_count BIGINT NOT NULL DEFAULT 0 CHECK(listing_count >= 0);
ALTER TABLE public.id_meta ADD COLUMN IF NOT EXISTS listing_floor BIGINT NOT NULL DEFAULT 0 CHECK(listing_floor >= 0);
CREATE SEQUENCE IF NOT EXISTS public.id_listing_seq;
CREATE TABLE IF NOT EXISTS public.id_listing_removals (
 seq BIGINT PRIMARY KEY, entry TEXT NOT NULL, at BIGINT NOT NULL
);
CREATE INDEX IF NOT EXISTS id_listing_removals_at ON public.id_listing_removals(at);
CREATE INDEX IF NOT EXISTS id_memberships_listed_seq ON public.id_memberships(listed_seq)
 WHERE entry IS NOT NULL;
-- Removals older than 30 days go, at most 100 at a time, when a removal is
-- written or the listing is read; the oldest cursor still served moves past them.
CREATE OR REPLACE FUNCTION public.id_listing_prune(stamp BIGINT) RETURNS void
 LANGUAGE plpgsql SET search_path = pg_catalog, public AS $$
DECLARE
 pruned BIGINT;
BEGIN
 WITH old AS (SELECT seq FROM public.id_listing_removals WHERE at < stamp - 2592000
  ORDER BY seq LIMIT 100), dropped AS (DELETE FROM public.id_listing_removals r USING old
  WHERE r.seq = old.seq RETURNING r.seq)
 SELECT max(seq) INTO pruned FROM dropped;
 IF pruned IS NOT NULL THEN
  UPDATE public.id_meta SET listing_floor = GREATEST(listing_floor, pruned) WHERE id = 1;
 END IF;
END; $$;
CREATE OR REPLACE FUNCTION public.id_listing_removed(gone TEXT, stamp BIGINT) RETURNS void
 LANGUAGE plpgsql SET search_path = pg_catalog, public AS $$
BEGIN
 INSERT INTO public.id_listing_removals VALUES(nextval('public.id_listing_seq'), gone, stamp);
 PERFORM public.id_listing_prune(stamp);
END; $$;
CREATE OR REPLACE FUNCTION public.id_listing_track() RETURNS trigger LANGUAGE plpgsql
 SET search_path = pg_catalog, public AS $$
DECLARE
 listed BOOLEAN := false;
 stamp BIGINT := floor(extract(epoch FROM clock_timestamp()))::bigint;
BEGIN
 IF TG_OP = 'DELETE' THEN
  IF OLD.entry IS NOT NULL THEN
   PERFORM public.id_listing_removed(OLD.entry, stamp);
  END IF;
  RETURN OLD;
 END IF;
 -- A signature made for an earlier proof (written by a build that did not know
 -- the column) never stands for a new one.
 IF TG_OP = 'UPDATE' AND NEW.proof IS DISTINCT FROM OLD.proof
  AND NEW.device_signature IS NOT DISTINCT FROM OLD.device_signature THEN
  NEW.device_signature := NULL;
 END IF;
 listed := NEW.state = 'active' AND NEW.visible AND NEW.card IS NOT NULL
  AND NEW.device_signature IS NOT NULL;
 IF TG_OP = 'UPDATE' AND OLD.entry IS NOT NULL
  AND (NOT listed OR NEW.account IS DISTINCT FROM OLD.account) THEN
  PERFORM public.id_listing_removed(OLD.entry, stamp);
  NEW.entry := NULL;
 ELSIF TG_OP = 'UPDATE' THEN
  NEW.entry := OLD.entry;
 ELSE
  NEW.entry := NULL;
 END IF;
 IF NOT listed THEN
  NEW.entry := NULL;
  NEW.listed_seq := NULL;
 ELSIF NEW.entry IS NULL THEN
  NEW.entry := gen_random_uuid()::text;
  NEW.listed_seq := nextval('public.id_listing_seq');
 ELSIF NEW.card IS DISTINCT FROM OLD.card OR NEW.proof IS DISTINCT FROM OLD.proof
  OR NEW.device_signature IS DISTINCT FROM OLD.device_signature
  OR NEW.owner IS DISTINCT FROM OLD.owner
  OR NEW.record_generation IS DISTINCT FROM OLD.record_generation THEN
  NEW.listed_seq := nextval('public.id_listing_seq');
 ELSE
  NEW.listed_seq := OLD.listed_seq;
 END IF;
 RETURN NEW;
END; $$;
-- A binding retired by any build (a replacement, the registry feed) takes its
-- device signature along, so its member leaves the listing with a removal.
CREATE OR REPLACE FUNCTION public.id_listing_retired() RETURNS trigger LANGUAGE plpgsql
 SET search_path = pg_catalog, public AS $$
BEGIN
 IF NEW.retired AND NOT OLD.retired THEN
  UPDATE public.id_memberships SET device_signature = NULL
   WHERE account = NEW.account AND device_signature IS NOT NULL;
 END IF;
 RETURN NEW;
END; $$;
DROP TRIGGER IF EXISTS id_listing_binding ON public.id_bindings;
CREATE TRIGGER id_listing_binding AFTER UPDATE OF retired ON public.id_bindings
 FOR EACH ROW EXECUTE FUNCTION public.id_listing_retired();
DROP TRIGGER IF EXISTS id_listing ON public.id_memberships;
DROP TRIGGER IF EXISTS id_listing_gone ON public.id_memberships;
CREATE TRIGGER id_listing BEFORE INSERT OR UPDATE ON public.id_memberships
 FOR EACH ROW EXECUTE FUNCTION public.id_listing_track();
CREATE TRIGGER id_listing_gone BEFORE DELETE ON public.id_memberships
 FOR EACH ROW EXECUTE FUNCTION public.id_listing_track();
"#;

fn denied() -> Failure {
    Failure(StatusCode::UNAUTHORIZED, "unauthorized")
}

/// Directory query grammar: empty, or a prefix of an RFC-0026 canonical name.
fn valid_prefix(query: &str) -> bool {
    query.len() <= 24
        && query
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_')
        && query.bytes().next().is_none_or(|c| c.is_ascii_lowercase())
}

/// Minimal server-side mirror of the client `ContactV2` wire object (crates/core
/// `contact_v2.rs`). The server checks the binding and signature only; the phone that adds
/// the contact re-verifies everything, including Curve25519 key canonicity.
#[derive(serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Card {
    #[serde(rename = "type")]
    kind: String,
    credential: Credential,
    bundle: Bundle,
    fallback_key: String,
    signature: String,
}
#[derive(serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct Bundle {
    device: String,
    realm: String,
    curve: String,
    one_time_key: String,
}

pub(crate) fn check_card(card: &Card, active: &Credential, realm: &str) -> Result<(), Failure> {
    let bad = || crate::invalid();
    let b = &card.bundle;
    if card.kind != "paranoid-contact-v2"
        || card.credential != *active
        || b.realm != realm
        || card.credential.olm != olm_digest(&b.curve, &b.one_time_key)
        || !["unassigned", "alice", "bob"].contains(&b.device.as_str())
        || [&b.curve, &b.one_time_key, &card.fallback_key]
            .iter()
            .any(|k| k.is_empty() || k.len() > 64)
    {
        return Err(Failure(StatusCode::CONFLICT, "card_mismatch"));
    }
    let bytes = transcript(&[
        "paranoid-contact-v2",
        &card.credential.fingerprint(),
        &b.device,
        &b.realm,
        &b.curve,
        &b.one_time_key,
        &card.fallback_key,
    ]);
    verify(&card.credential.auth, &bytes, &card.signature).map_err(|_| bad())?;
    Ok(())
}

/// Consume one request from the member window and, for searches, the server window;
/// refuse without consuming. Visibility and card publication never touch the server
/// window, so other members cannot stop anyone from hiding or being listed (review P2-1).
async fn take_budget(
    conn: &mut PgConnection,
    membership: &str,
    search: Option<i64>,
) -> Result<(), Failure> {
    let busy = || Failure(StatusCode::TOO_MANY_REQUESTS, "directory_rate");
    if let Some(budget) = search {
        take_server_budget(conn, budget).await?;
    }
    let member: Option<i64> = sqlx::query_scalar("UPDATE id_memberships SET directory_count=CASE WHEN t.n-directory_window>=$2 THEN 1 ELSE directory_count+1 END, directory_window=CASE WHEN t.n-directory_window>=$2 THEN t.n ELSE directory_window END FROM (SELECT floor(extract(epoch FROM clock_timestamp()))::bigint AS n) t WHERE membership=$1 AND t.n>=directory_window AND (directory_count<$3 OR t.n-directory_window>=$2) RETURNING directory_count")
        .bind(membership)
        .bind(WINDOW)
        .bind(MEMBER_BUDGET)
        .fetch_optional(&mut *conn)
        .await?;
    if member.is_none() {
        return Err(busy());
    }
    Ok(())
}

async fn take_server_budget(conn: &mut PgConnection, budget: i64) -> Result<(), Failure> {
    let busy = || Failure(StatusCode::TOO_MANY_REQUESTS, "directory_rate");
    let server: Option<i64> = sqlx::query_scalar("UPDATE id_meta SET directory_count=CASE WHEN t.n-directory_window>=$1 THEN 1 ELSE directory_count+1 END, directory_window=CASE WHEN t.n-directory_window>=$1 THEN t.n ELSE directory_window END FROM (SELECT floor(extract(epoch FROM clock_timestamp()))::bigint AS n) t WHERE id=1 AND t.n>=directory_window AND (directory_count<$2 OR t.n-directory_window>=$1) RETURNING directory_count")
        .bind(WINDOW)
        .bind(budget)
        .fetch_optional(&mut *conn)
        .await?;
    if server.is_none() {
        return Err(busy());
    }
    Ok(())
}

/// One listing page from the member's daily window and the server's hourly one.
async fn take_listing_budget(
    conn: &mut PgConnection,
    membership: &str,
    budget: i64,
) -> Result<(), Failure> {
    let busy = || Failure(StatusCode::TOO_MANY_REQUESTS, "directory_rate");
    let server: Option<i64> = sqlx::query_scalar("UPDATE id_meta SET listing_count=CASE WHEN t.n-listing_window>=$1 THEN 1 ELSE listing_count+1 END, listing_window=CASE WHEN t.n-listing_window>=$1 THEN t.n ELSE listing_window END FROM (SELECT floor(extract(epoch FROM clock_timestamp()))::bigint AS n) t WHERE id=1 AND t.n>=listing_window AND (listing_count<$2 OR t.n-listing_window>=$1) RETURNING listing_count")
        .bind(WINDOW)
        .bind(budget)
        .fetch_optional(&mut *conn)
        .await?;
    if server.is_none() {
        return Err(busy());
    }
    let member: Option<i64> = sqlx::query_scalar("UPDATE id_memberships SET listing_count=CASE WHEN t.n-listing_window>=$2 THEN 1 ELSE listing_count+1 END, listing_window=CASE WHEN t.n-listing_window>=$2 THEN t.n ELSE listing_window END FROM (SELECT floor(extract(epoch FROM clock_timestamp()))::bigint AS n) t WHERE membership=$1 AND t.n>=listing_window AND (listing_count<$3 OR t.n-listing_window>=$2) RETURNING listing_count")
        .bind(membership)
        .bind(LISTING_WINDOW)
        .bind(LISTING_MEMBER_BUDGET)
        .fetch_optional(&mut *conn)
        .await?;
    if member.is_none() {
        return Err(busy());
    }
    Ok(())
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Search {
    query: String,
    after: Option<String>,
}
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Visibility {
    visible: bool,
}
/// `account` (today's form) or, ADR-0033, `name`, with `attested` asking for the
/// device signature beside the proof. A name is looked up only with `attested`.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Member {
    #[serde(default)]
    account: Option<String>,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    attested: bool,
    /// ADR-0069: the member's devices too; with `attested` only.
    #[serde(default)]
    devices: bool,
}
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Listing {
    after: Option<String>,
}
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Own {}
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Attest {
    device_signature: String,
}

/// Where a listing page starts: after a change, or inside a reading from the start
/// that began at `start`.
enum Cursor {
    Changes(i64),
    Full(i64, i64),
}

type Entry = (String, String, String, String, String);
type AttestedEntry = (String, String, String, String, String, Option<String>, bool);
type ListingRow = (
    i64,
    String,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
);

fn entry_json(
    name: String,
    owner: String,
    identity: String,
    card: &str,
    proof: &str,
) -> Result<Value, Failure> {
    let contact: Value = serde_json::from_str(card).map_err(|_| crate::invalid())?;
    let proof: Value = serde_json::from_str(proof).map_err(|_| crate::invalid())?;
    Ok(json!({"name":name,"owner":owner,"identity":identity,"contact":contact,"proof":proof}))
}

/// The members with an entry, also those who hide from search; `$1` is the
/// caller's membership.
macro_rules! entered {
    () => {
        "FROM id_memberships m JOIN ss_accounts a ON a.account=m.account JOIN id_bindings b ON b.account=m.account AND b.membership=m.membership WHERE m.state='active' AND a.mode='active' AND NOT b.retired AND m.card IS NOT NULL AND m.membership<>$1"
    };
}
/// Those of them whom others may see, as search has them.
macro_rules! listed {
    () => {
        concat!(entered!(), " AND m.visible")
    };
}

/// Runs inside the caller's locked transaction. An outer `Err` rolls back (nothing was
/// charged). An inner result is returned only after the budget was taken: the caller
/// commits the transaction for both inner `Ok` and inner `Err`, so a well-formed but
/// rejected request (for example a card that does not match) still counts.
pub(crate) async fn handle(
    conn: &mut PgConnection,
    realm: &str,
    searches: i64,
    credential: &Credential,
    route: &str,
    body: &[u8],
) -> Result<Result<Value, Failure>, Failure> {
    let person = crate::devices::person(conn, &credential.account)
        .await?
        .ok_or_else(denied)?;
    // A linked device (ADR-0069) reads the directory for its person and
    // publishes a card of its own; what the entry of the nickname says is the
    // main phone's.
    let linked = person.main != credential.account;
    if linked
        && !matches!(
            route,
            "/v3/directory/search"
                | "/v3/directory/member"
                | "/v3/directory/listing"
                | "/v3/directory/card"
        )
    {
        return Err(denied());
    }
    let membership = person.membership;
    let (own_name, visible, card): (String, bool, Option<String>) =
        sqlx::query_as("SELECT name,visible,card FROM id_memberships WHERE membership=$1")
            .bind(&membership)
            .fetch_one(&mut *conn)
            .await?;
    // Parse before charging: malformed bodies never reach the database.
    enum Request {
        Search(Search),
        Member(String),
        Attested(Member),
        Listing(Option<Cursor>),
        Own,
        Attest(String),
        Visibility(bool),
        Card(Box<Card>),
    }
    let account_ok =
        |a: &str| !a.is_empty() && a.len() <= 128 && a.bytes().all(|b| b.is_ascii_graphic());
    // serde also reads a struct from an array; the requests of ADR-0033 take objects only.
    let object = || -> Result<(), Failure> {
        match serde_json::from_slice::<Value>(body) {
            Ok(Value::Object(_)) => Ok(()),
            _ => Err(crate::invalid()),
        }
    };
    let request = match route {
        "/v3/directory/search" => {
            let s: Search = serde_json::from_slice(body).map_err(|_| crate::invalid())?;
            if !valid_prefix(&s.query)
                || s.after
                    .as_deref()
                    .is_some_and(|a| paranoid_key_protocol::identity_v3::canonical_name(a).is_err())
            {
                return Err(crate::invalid());
            }
            Request::Search(s)
        }
        "/v3/directory/member" => {
            object()?;
            let m: Member = serde_json::from_slice(body).map_err(|_| crate::invalid())?;
            match (&m.account, &m.name, m.attested) {
                (Some(a), None, false) if account_ok(a) && !m.devices => Request::Member(a.clone()),
                (Some(a), None, true) if account_ok(a) => Request::Attested(m),
                (None, Some(n), true)
                    if paranoid_key_protocol::identity_v3::canonical_name(n).is_ok() =>
                {
                    Request::Attested(m)
                }
                _ => return Err(crate::invalid()),
            }
        }
        "/v3/directory/listing" => {
            object()?;
            let l: Listing = serde_json::from_slice(body).map_err(|_| crate::invalid())?;
            // A cursor is the seq of the last change read. `f<start>.<seq>` continues
            // a reading from the start that began when the newest change was `start`.
            let number = |d: &str| match d.parse::<i64>() {
                Ok(n) if n >= 0 && n.to_string() == d => Ok(n),
                _ => Err(crate::invalid()),
            };
            let after = match l.after {
                None => None,
                Some(a) => match a.strip_prefix('f') {
                    None => Some(Cursor::Changes(number(&a)?)),
                    Some(rest) => {
                        let (start, seq) = rest.split_once('.').ok_or_else(crate::invalid)?;
                        Some(Cursor::Full(number(start)?, number(seq)?))
                    }
                },
            };
            Request::Listing(after)
        }
        "/v3/directory/own" => {
            object()?;
            serde_json::from_slice::<Own>(body).map_err(|_| crate::invalid())?;
            Request::Own
        }
        "/v3/directory/attest" => {
            object()?;
            let a: Attest = serde_json::from_slice(body).map_err(|_| crate::invalid())?;
            if a.device_signature.is_empty() || a.device_signature.len() > 256 {
                return Err(crate::invalid());
            }
            Request::Attest(a.device_signature)
        }
        "/v3/directory/visibility" => Request::Visibility(
            serde_json::from_slice::<Visibility>(body)
                .map_err(|_| crate::invalid())?
                .visible,
        ),
        "/v3/directory/card" => {
            if body.len() > CARD_LIMIT {
                return Err(crate::invalid());
            }
            Request::Card(Box::new(
                serde_json::from_slice(body).map_err(|_| crate::invalid())?,
            ))
        }
        _ => return Err(denied()),
    };
    if matches!(request, Request::Listing(_)) {
        take_listing_budget(conn, &membership, searches).await?;
    } else {
        take_budget(
            conn,
            &membership,
            matches!(
                request,
                Request::Search(_) | Request::Member(_) | Request::Attested(_)
            )
            .then_some(searches),
        )
        .await?;
    }
    let result = match request {
        Request::Search(s) => {
            let rows: Vec<Entry> = sqlx::query_as("SELECT m.name,m.owner,m.identity,m.card,m.proof FROM id_memberships m JOIN ss_accounts a ON a.account=m.account JOIN id_bindings b ON b.account=m.account AND b.membership=m.membership WHERE m.state='active' AND a.mode='active' AND NOT b.retired AND m.visible AND m.card IS NOT NULL AND m.membership<>$1 AND starts_with(m.name,$2) AND ($3::text IS NULL OR m.name COLLATE \"C\" > $3::text COLLATE \"C\") ORDER BY m.name COLLATE \"C\" LIMIT $4")
                .bind(&membership)
                .bind(&s.query)
                .bind(&s.after)
                .bind(PAGE + 1)
                .fetch_all(&mut *conn)
                .await?;
            let more = rows.len() as i64 > PAGE;
            let mut members = Vec::new();
            for (name, owner, identity, card, proof) in rows.into_iter().take(PAGE as usize) {
                let contact: Value = serde_json::from_str(&card).map_err(|_| crate::invalid())?;
                let proof: Value = serde_json::from_str(&proof).map_err(|_| crate::invalid())?;
                members.push(json!({"name":name,"owner":owner,"identity":identity,"contact":contact,"proof":proof}));
            }
            let next = if more {
                members.last().map(|m| m["name"].clone())
            } else {
                None
            };
            Ok(
                json!({"members":members,"next":next,"me":{"name":own_name,"visible":visible,"card":card.is_some()}}),
            )
        }
        // The listing of one account, under the same rules as search: a member who
        // hides from search is not named here either.
        Request::Member(account) => {
            let row: Option<Entry> = sqlx::query_as("SELECT m.name,m.owner,m.identity,m.card,m.proof FROM id_memberships m JOIN ss_accounts a ON a.account=m.account JOIN id_bindings b ON b.account=m.account AND b.membership=m.membership WHERE m.state='active' AND a.mode='active' AND NOT b.retired AND m.visible AND m.card IS NOT NULL AND m.membership<>$1 AND m.account=$2")
                .bind(&membership)
                .bind(&account)
                .fetch_optional(&mut *conn)
                .await?;
            let member = match row {
                None => Value::Null,
                Some((name, owner, identity, card, proof)) => {
                    let contact: Value =
                        serde_json::from_str(&card).map_err(|_| crate::invalid())?;
                    let proof: Value =
                        serde_json::from_str(&proof).map_err(|_| crate::invalid())?;
                    json!({"name":name,"owner":owner,"identity":identity,"contact":contact,"proof":proof})
                }
            };
            Ok(json!({ "member": member }))
        }
        // ADR-0033: the entry with the device signature beside the proof, under the
        // rules of search: a hidden member is not named, but for the devices of the
        // account given.
        Request::Attested(mut m) => {
            // Whoever gets a message of a linked device knows only the
            // device's account (ADR-0069). A device of an earlier main phone
            // leads to that phone's account, which is nobody's entry: no list
            // in force speaks of it.
            if m.devices {
                if let Some(account) = &mut m.account {
                    *account = crate::devices::main_of(conn, account).await?;
                }
            }
            // With a device list a hidden member too is shown to whoever knows
            // the account: a message of a new device could not be checked
            // otherwise, and would be lost. A nickname alone finds nobody hidden.
            let row: Option<AttestedEntry> = sqlx::query_as(concat!(
                "SELECT m.name,m.owner,m.identity,m.card,m.proof,m.device_signature,m.visible ",
                entered!(),
                " AND ((m.visible AND m.name=$3) OR (m.account=$2 AND (m.visible OR $4)))"
            ))
            .bind(&membership)
            .bind(m.account.as_deref().unwrap_or(""))
            .bind(m.name.as_deref().unwrap_or(""))
            .bind(m.devices)
            .fetch_optional(&mut *conn)
            .await?;
            let member = match row {
                None => Value::Null,
                Some((name, owner, identity, card, proof, signature, visible)) => {
                    let mut entry = entry_json(name, owner, identity, &card, &proof)?;
                    entry["device_signature"] = json!(signature);
                    if m.devices {
                        let account = entry["contact"]["credential"]["account"]
                            .as_str()
                            .unwrap_or_default()
                            .to_owned();
                        entry["devices"] = crate::devices::shown(conn, &account).await?;
                    }
                    if visible || !entry["devices"].is_null() {
                        entry
                    } else {
                        Value::Null
                    }
                }
            };
            Ok(json!({ "member": member }))
        }
        Request::Listing(after) => listing(conn, &membership, after).await,
        Request::Own => {
            let (identity, owner, proof, signature): (String, String, String, Option<String>) =
                sqlx::query_as("SELECT identity,owner,proof,device_signature FROM id_memberships WHERE membership=$1")
                    .bind(&membership)
                    .fetch_one(&mut *conn)
                    .await?;
            let proof: Value = serde_json::from_str(&proof).map_err(|_| crate::invalid())?;
            Ok(
                json!({"name":own_name,"identity":identity,"owner":owner,"proof":proof,"attested":signature.is_some()}),
            )
        }
        // The device signature over the stored challenge of the caller's own commit: the
        // phone agrees to the binding again without a new one (ADR-0033). Repeating it
        // with the same signature changes nothing.
        Request::Attest(signature) => {
            let proof: String =
                sqlx::query_scalar("SELECT proof FROM id_memberships WHERE membership=$1")
                    .bind(&membership)
                    .fetch_one(&mut *conn)
                    .await?;
            let proof: DirectoryProof =
                serde_json::from_str(&proof).map_err(|_| crate::invalid())?;
            match proof.verify_device(credential, &signature) {
                Err(_) => Err(Failure(StatusCode::CONFLICT, "attestation_invalid")),
                Ok(()) => {
                    sqlx::query(
                        "UPDATE id_memberships SET device_signature=$2 WHERE membership=$1",
                    )
                    .bind(&membership)
                    .bind(&signature)
                    .execute(&mut *conn)
                    .await?;
                    Ok(json!({"name":own_name,"attested":true}))
                }
            }
        }
        Request::Visibility(v) => {
            sqlx::query("UPDATE id_memberships SET visible=$2 WHERE membership=$1")
                .bind(&membership)
                .bind(v)
                .execute(&mut *conn)
                .await?;
            Ok(json!({"name":own_name,"visible":v}))
        }
        Request::Card(c) => match check_card(&c, credential, realm) {
            Err(e) => Err(e),
            Ok(()) => {
                let canonical = serde_json::to_string(&c).map_err(|_| crate::invalid())?;
                if linked {
                    crate::devices::publish(conn, &credential.account, &canonical).await?;
                } else {
                    sqlx::query("UPDATE id_memberships SET card=$2 WHERE membership=$1")
                        .bind(&membership)
                        .bind(&canonical)
                        .execute(&mut *conn)
                        .await?;
                }
                Ok(json!({"published":true,"name":own_name,"card":digest(canonical.as_bytes())}))
            }
        },
    };
    Ok(result)
}

/// ADR-0033: one page of changes, in the order they were made: a listed member with
/// its proof and device signature, or the removal of an entry. Without a cursor, or
/// with a cursor older than the oldest kept removal (`reset`), a reading from the
/// start begins: every listed member, and only the removals made after it began.
/// `next` continues it with an `f` cursor, which is reset in turn if a removal it
/// still had to read is gone. A cursor ahead of the newest change is reset too. `cursor` is where the next reading of changes starts
/// once `next` is null.
async fn listing(
    conn: &mut PgConnection,
    membership: &str,
    after: Option<Cursor>,
) -> Result<Value, Failure> {
    sqlx::query(
        "SELECT public.id_listing_prune(floor(extract(epoch FROM clock_timestamp()))::bigint)",
    )
    .execute(&mut *conn)
    .await?;
    let floor: i64 = sqlx::query_scalar("SELECT listing_floor FROM id_meta WHERE id=1")
        .fetch_one(&mut *conn)
        .await?;
    let newest: i64 = sqlx::query_scalar(
        "SELECT CASE WHEN is_called THEN last_value ELSE 0 END FROM id_listing_seq",
    )
    .fetch_one(&mut *conn)
    .await?;
    // A cursor needs every removal after what it has read; one ahead of the newest
    // change comes from a database that was restored since, and starts over too.
    let reset = match after {
        Some(Cursor::Changes(seq)) => seq < floor || seq > newest,
        Some(Cursor::Full(start, seq)) => start.max(seq) < floor || start.max(seq) > newest,
        None => false,
    };
    // (after, the removals after this, the start of a reading from the start)
    let (after, removals, start) = match after {
        Some(Cursor::Changes(seq)) if !reset => (seq, seq, None),
        Some(Cursor::Full(start, seq)) if !reset => (seq, start.max(seq), Some(start)),
        _ => (0, newest, Some(newest)),
    };
    let rows: Vec<ListingRow> = sqlx::query_as(concat!(
        "SELECT seq,entry,name,owner,identity,card,proof,device_signature FROM (SELECT m.listed_seq AS seq,m.entry,m.name,m.owner,m.identity,m.card,m.proof,m.device_signature ",
        listed!(),
        " AND m.entry IS NOT NULL AND m.listed_seq>$2 UNION ALL SELECT r.seq,r.entry,NULL,NULL,NULL,NULL,NULL,NULL FROM id_listing_removals r WHERE r.seq>$4) x ORDER BY seq LIMIT $3"
    ))
    .bind(membership)
    .bind(after)
    .bind(PAGE + 1)
    .bind(removals)
    .fetch_all(&mut *conn)
    .await?;
    let more = rows.len() as i64 > PAGE;
    let mut entries = Vec::new();
    let mut last = after;
    for (seq, entry, name, owner, identity, card, proof, signature) in
        rows.into_iter().take(PAGE as usize)
    {
        last = seq;
        let item = match (name, owner, identity, card, proof) {
            (Some(name), Some(owner), Some(identity), Some(card), Some(proof)) => {
                json!({"seq":seq.to_string(),"entry":entry,"member":entry_json(name, owner, identity, &card, &proof)?,"device_signature":signature})
            }
            _ => json!({"seq":seq.to_string(),"entry":entry,"removed":true}),
        };
        entries.push(item);
    }
    let next = more.then(|| match start {
        Some(start) => format!("f{start}.{last}"),
        None => last.to_string(),
    });
    // A reading from the start has read everything up to where it began.
    let cursor = start.map_or(last, |start| start.max(last));
    Ok(json!({"entries":entries,"next":next,"cursor":cursor.to_string(),"reset":reset}))
}

#[cfg(test)]
mod tests {
    #[test]
    fn prefix_grammar() {
        for ok in ["", "a", "bob", "bob_1", "a23456789012345678901234"] {
            assert!(super::valid_prefix(ok), "{ok}");
        }
        for bad in [
            "_",
            "1",
            "B",
            "bo b",
            "%",
            "a%",
            "a\\",
            "a2345678901234567890123456",
        ] {
            assert!(!super::valid_prefix(bad), "{bad}");
        }
    }
}
