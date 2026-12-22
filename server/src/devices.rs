//! Linked devices of a member (ADR-0069, docs/protocol/devices.md).
//!
//! The main phone, whose transport account is the membership's, hands in the
//! signed list of the link keys that may act for the nickname here. A device
//! whose key is on it enrols: it gets a transport account of its own, with
//! its own credential, sessions, inbox and wake handles. Everything that asks
//! for the account of a membership (groups, administration, the account
//! itself) goes by `id_memberships.account` and so knows the main phone only.
//!
//! A linked account serves only as long as the account of its main phone
//! does. A trigger revokes them together, whichever path or build revokes
//! the main one; `cut` also frees what waited for them.
//!
//! A device ends once and for good, under one main phone: stopped by it, by
//! itself (`leave`) or with everything else (`cut`). Its row then holds the
//! sequence of the last message the server took from it, and the main
//! phone's later lists have to name the device as removed at that sequence
//! or at 0.
//!
//! Every function that takes a connection runs in the caller's transaction,
//! which holds the `ss_meta` lock.
use crate::identity_directory::{check_card, Card};
use crate::identity_v3::Waiting;
use crate::self_service_http::Service;
use crate::Failure;
use axum::{body::Bytes, extract::State, http::StatusCode, Json};
use paranoid_key_protocol::device_link_v1::{Leave, LinkChallenge, LinkProof, LinkRequest};
use paranoid_key_protocol::devices_v1::DeviceList;
use paranoid_key_protocol::identity_v3::{base58_decode32, CHALLENGE_SECONDS};
use paranoid_key_protocol::{Credential, SessionV2};
use serde_json::{json, Value};
use sqlx::PgConnection;
use std::sync::Arc;
use std::time::Instant;

/// What `GET /health` says of a server that takes linked devices.
pub(crate) const ANNOUNCED: &str = "devices-v1";
/// The longest body of `POST /v3/devices/list`: a list of 128 devices.
pub(crate) const LIST_LIMIT: usize = 24_576;

/// Run at every start, idempotent. `id_device_lists` holds the newest list of
/// each member. `id_devices` holds every device that enrolled or was ended
/// under a main phone's transport account (`main`): `account` is NULL for one
/// that never enrolled, `since` the server's sequence when it did, `sent`
/// the last sequence of its messages that were deleted with their recipient (a
/// trigger notes it, whichever build deletes them),
/// `ended` the sequence of its last message once it is over, `own` that it left by
/// itself. `id_device_clients` holds the accounts whose app said that it reads
/// device lists. The keys of a linked credential are tombstones in `id_bindings`
/// like any other, with no membership, so that no build binds them again.
pub(crate) const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS public.id_device_lists (
 membership TEXT PRIMARY KEY REFERENCES public.id_memberships(membership) ON DELETE CASCADE,
 list TEXT NOT NULL CHECK(octet_length(list) BETWEEN 2 AND 24576)
);
CREATE TABLE IF NOT EXISTS public.id_devices (
 main TEXT NOT NULL REFERENCES public.ss_accounts(account),
 key TEXT NOT NULL,
 membership TEXT NOT NULL REFERENCES public.id_memberships(membership) ON DELETE CASCADE,
 account TEXT UNIQUE REFERENCES public.ss_accounts(account),
 proof TEXT CHECK(proof IS NULL OR octet_length(proof) BETWEEN 2 AND 8192),
 card TEXT CHECK(card IS NULL OR octet_length(card) BETWEEN 2 AND 4096),
 since BIGINT NOT NULL DEFAULT 0 CHECK(since >= 0),
 sent BIGINT NOT NULL DEFAULT 0 CHECK(sent >= 0),
 ended BIGINT CHECK(ended >= 0),
 own BOOLEAN NOT NULL DEFAULT false,
 PRIMARY KEY(main, key),
 CHECK(account IS NOT NULL OR ended IS NOT NULL),
 CHECK((account IS NULL) = (proof IS NULL) AND (account IS NULL) = (card IS NULL))
);
CREATE INDEX IF NOT EXISTS id_devices_membership ON public.id_devices(membership);
CREATE TABLE IF NOT EXISTS public.id_device_clients (
 account TEXT PRIMARY KEY REFERENCES public.ss_accounts(account)
);
CREATE OR REPLACE FUNCTION public.id_devices_with_main() RETURNS trigger LANGUAGE plpgsql
 SET search_path = pg_catalog, public AS $$
BEGIN
 UPDATE public.id_bindings SET retired=true WHERE NOT retired
  AND account IN (SELECT account FROM public.id_devices WHERE main=NEW.account);
 UPDATE public.ss_accounts SET mode='revoked' WHERE mode<>'revoked'
  AND account IN (SELECT account FROM public.id_devices WHERE main=NEW.account);
 RETURN NEW;
END; $$;
DROP TRIGGER IF EXISTS id_devices_main ON public.ss_accounts;
CREATE TRIGGER id_devices_main AFTER UPDATE OF mode ON public.ss_accounts
 FOR EACH ROW WHEN (NEW.mode = 'revoked' AND OLD.mode <> 'revoked')
 EXECUTE FUNCTION public.id_devices_with_main();
CREATE OR REPLACE FUNCTION public.id_devices_note_sent() RETURNS trigger LANGUAGE plpgsql
 SET search_path = pg_catalog, public AS $$
BEGIN
 UPDATE public.id_devices d SET sent=GREATEST(d.sent,g.last)
  FROM (SELECT sender,max(sequence) AS last FROM gone GROUP BY sender) g
  WHERE g.sender=d.account AND d.ended IS NULL;
 RETURN NULL;
END; $$;
DROP TRIGGER IF EXISTS id_devices_sent ON public.ss_messages;
CREATE TRIGGER id_devices_sent AFTER DELETE ON public.ss_messages
 REFERENCING OLD TABLE AS gone FOR EACH STATEMENT
 EXECUTE FUNCTION public.id_devices_note_sent();
"#;

fn conflict(code: &'static str) -> Failure {
    Failure(StatusCode::CONFLICT, code)
}
fn denied() -> Failure {
    Failure(StatusCode::UNAUTHORIZED, "unauthorized")
}
/// No list of this member allows the key, or there is no such member: the
/// two look the same.
fn not_listed() -> Failure {
    Failure(StatusCode::FORBIDDEN, "device_not_listed")
}

/// The member behind a transport account that serves now.
pub(crate) struct Person {
    pub(crate) membership: String,
    /// The transport account of the main phone.
    pub(crate) main: String,
}

/// Whose device `account` is, main phone or linked.
pub(crate) async fn person(
    conn: &mut PgConnection,
    account: &str,
) -> Result<Option<Person>, sqlx::Error> {
    let found: Option<(String, String)> = sqlx::query_as("SELECT m.membership,m.account FROM id_memberships m JOIN id_bindings b ON b.account=m.account AND b.membership=m.membership JOIN ss_accounts a ON a.account=m.account WHERE m.state='active' AND NOT b.retired AND a.mode='active' AND (m.account=$1 OR m.account=(SELECT main FROM id_devices WHERE account=$1 AND ended IS NULL))")
        .bind(account)
        .fetch_optional(&mut *conn)
        .await?;
    Ok(found.map(|(membership, main)| Person { membership, main }))
}

/// The account of the main phone that linked `account`, also after the
/// device is over; `account` itself when it is no linked device's. A report
/// is by and about a member, and names the main phone's account.
pub(crate) async fn main_of(conn: &mut PgConnection, account: &str) -> Result<String, sqlx::Error> {
    let main: Option<String> = sqlx::query_scalar("SELECT main FROM id_devices WHERE account=$1")
        .bind(account)
        .fetch_optional(&mut *conn)
        .await?;
    Ok(main.unwrap_or_else(|| account.to_owned()))
}

/// The transport accounts whose storage counts together: the main phone
/// behind `account` and every device it ever linked, also those that are
/// over, so that a new device brings no new share. Another main phone of the
/// member starts anew, as a new phone always did: records are never deleted,
/// and their bound must not follow a person from phone to phone.
pub(crate) async fn siblings(
    conn: &mut PgConnection,
    account: &str,
) -> Result<Vec<String>, sqlx::Error> {
    if !created(conn).await? {
        return Ok(vec![account.to_owned()]);
    }
    sqlx::query_scalar("WITH main AS (SELECT coalesce((SELECT main FROM id_devices WHERE account=$1),$1) AS account) SELECT account FROM main UNION SELECT d.account FROM id_devices d JOIN main ON d.main=main.account WHERE d.account IS NOT NULL")
        .bind(account)
        .fetch_all(&mut *conn)
        .await
}

/// The linked accounts of the main phone `main` that serve now.
pub(crate) async fn serving(
    conn: &mut PgConnection,
    main: &str,
) -> Result<Vec<String>, sqlx::Error> {
    sqlx::query_scalar("SELECT d.account FROM id_devices d JOIN ss_accounts a ON a.account=d.account WHERE d.main=$1 AND d.ended IS NULL AND a.mode='active'")
        .bind(main)
        .fetch_all(&mut *conn)
        .await
}

/// Whether the app of `account` said that it reads device lists.
pub(crate) async fn reads_lists(
    conn: &mut PgConnection,
    account: &str,
) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM id_device_clients WHERE account=$1)")
        .bind(account)
        .fetch_one(&mut *conn)
        .await
}

/// Whether a plain message from `sender` can be read by the app of
/// `recipient`. A linked device writes only to an app that reads device
/// lists, which alone knows whose device it is, and to its own person.
pub(crate) async fn may_write(
    conn: &mut PgConnection,
    sender: &str,
    recipient: &str,
) -> Result<bool, sqlx::Error> {
    let own = main_of(conn, sender).await?;
    if own == sender {
        return Ok(true);
    }
    let theirs = main_of(conn, recipient).await?;
    Ok(theirs == own || reads_lists(conn, &theirs).await?)
}

/// Deletes what these accounts said about their apps. The table is not there
/// yet when an operator's command runs before the first start.
pub(crate) async fn forget(
    conn: &mut PgConnection,
    accounts: &[String],
) -> Result<(), sqlx::Error> {
    let exists: bool =
        sqlx::query_scalar("SELECT to_regclass('public.id_device_clients') IS NOT NULL")
            .fetch_one(&mut *conn)
            .await?;
    if exists {
        sqlx::query("DELETE FROM id_device_clients WHERE account=ANY($1)")
            .bind(accounts)
            .execute(&mut *conn)
            .await?;
    }
    Ok(())
}

/// The newest list of a member, whichever of its main phones signed it.
async fn newest(conn: &mut PgConnection, membership: &str) -> Result<Option<DeviceList>, Failure> {
    let list: Option<String> =
        sqlx::query_scalar("SELECT list FROM id_device_lists WHERE membership=$1")
            .bind(membership)
            .fetch_optional(&mut *conn)
            .await?;
    list.map(|list| serde_json::from_str(&list).map_err(|_| crate::invalid()))
        .transpose()
}

/// The list that counts now: signed by the phone that is the main one.
pub(crate) async fn current(
    conn: &mut PgConnection,
    person: &Person,
) -> Result<Option<DeviceList>, Failure> {
    let list = newest(conn, &person.membership).await?;
    Ok(list.filter(|list| list.account == person.main))
}

/// How a device ended.
struct Ended {
    account: Option<String>,
    through: i64,
    /// Its account served until now: its sessions end with the commit.
    retired: bool,
}

/// Ends a device for good, or tells how it ended before. From here on the
/// server takes nothing from it, and what waited for it is deleted.
async fn end(
    conn: &mut PgConnection,
    person: &Person,
    key: &str,
    own: bool,
) -> Result<Ended, sqlx::Error> {
    let row: Option<(Option<String>, Option<i64>)> =
        sqlx::query_as("SELECT account,ended FROM id_devices WHERE main=$1 AND key=$2")
            .bind(&person.main)
            .bind(key)
            .fetch_optional(&mut *conn)
            .await?;
    let account = match row {
        Some((account, Some(through))) => {
            return Ok(Ended {
                account,
                through,
                retired: false,
            })
        }
        Some((account, None)) => account,
        None => None,
    };
    let (mut through, mut retired) = (0, false);
    if let Some(account) = &account {
        through =
            sqlx::query_scalar("SELECT GREATEST((SELECT max(sequence) FROM ss_messages WHERE sender=$1),(SELECT sent FROM id_devices WHERE account=$1))")
                .bind(account)
                .fetch_one(&mut *conn)
                .await?;
        crate::message_store::discard(&mut *conn, account).await?;
        retired = crate::registry_feed::revoke(&mut *conn, account).await?;
    }
    sqlx::query("INSERT INTO id_devices(main,key,membership,ended,own) VALUES($1,$2,$3,$4,$5) ON CONFLICT(main,key) DO UPDATE SET ended=EXCLUDED.ended,own=EXCLUDED.own")
        .bind(&person.main)
        .bind(key)
        .bind(&person.membership)
        .bind(through)
        .bind(own)
        .execute(&mut *conn)
        .await?;
    Ok(Ended {
        retired,
        account,
        through,
    })
}

/// Whether the tables are there: an operator's command may run on a database
/// that no server of this release has opened yet.
async fn created(conn: &mut PgConnection) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar("SELECT to_regclass('public.id_devices') IS NOT NULL")
        .fetch_one(&mut *conn)
        .await
}

/// At the server's start: finishes what the trigger alone could not. A main
/// phone revoked by application SQL or by an earlier build took its devices'
/// access away; what waited for them is freed here.
pub(crate) async fn sweep(pool: &sqlx::PgPool) -> Result<(), sqlx::Error> {
    let mut tx = pool.begin().await?;
    sqlx::query("SELECT id FROM ss_meta WHERE id=1 FOR UPDATE")
        .execute(&mut *tx)
        .await?;
    let mains: Vec<String> = sqlx::query_scalar("SELECT DISTINCT d.main FROM id_devices d JOIN ss_accounts a ON a.account=d.main WHERE d.ended IS NULL AND a.mode='revoked'")
        .fetch_all(&mut *tx)
        .await?;
    for main in mains {
        cut(&mut tx, &main).await?;
    }
    // An earlier build deleted the account and knew nothing of its devices: a
    // linked binding whose device is on record no more.
    let left: Vec<String> = sqlx::query_scalar("SELECT b.account FROM id_bindings b JOIN ss_devices s ON s.account=b.account WHERE b.membership IS NULL AND NOT EXISTS(SELECT 1 FROM id_devices d WHERE d.account=b.account)")
        .fetch_all(&mut *tx)
        .await?;
    if !left.is_empty() {
        crate::account_deletion::forget(&mut tx, &left).await?;
    }
    sqlx::query("DELETE FROM id_device_clients c WHERE NOT EXISTS(SELECT 1 FROM ss_accounts a WHERE a.account=c.account AND a.mode='active')")
        .execute(&mut *tx)
        .await?;
    tx.commit().await
}

/// The transport accounts of every device the member ever linked, for the
/// deletion of the account.
pub(crate) async fn accounts_of(
    conn: &mut PgConnection,
    membership: &str,
) -> Result<Vec<String>, sqlx::Error> {
    if !created(conn).await? {
        return Ok(Vec::new());
    }
    sqlx::query_scalar("SELECT account FROM id_devices WHERE membership=$1 AND account IS NOT NULL")
        .bind(membership)
        .fetch_all(&mut *conn)
        .await
}

/// Whether `account` is a linked device of a member the administrator
/// removed: no phone will ever read what is sent to it, as with the member's
/// own account.
pub(crate) async fn of_a_removed_member(
    conn: &mut PgConnection,
    account: &str,
) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM id_devices d JOIN id_memberships m ON m.membership=d.membership WHERE d.account=$1 AND m.state='banned')")
        .bind(account)
        .fetch_one(&mut *conn)
        .await
}

/// Ends every device that the main phone `main` linked. Called before that
/// phone's own account is revoked, and when it takes its devices off the
/// server. Returns the accounts whose sessions end with the commit.
pub(crate) async fn cut(conn: &mut PgConnection, main: &str) -> Result<Vec<String>, sqlx::Error> {
    if !created(conn).await? {
        return Ok(Vec::new());
    }
    let rows: Vec<(String, String, String)> = sqlx::query_as(
        "SELECT key,membership,account FROM id_devices WHERE main=$1 AND ended IS NULL",
    )
    .bind(main)
    .fetch_all(&mut *conn)
    .await?;
    let mut accounts = Vec::new();
    for (key, membership, account) in rows {
        let person = Person {
            membership,
            main: main.to_owned(),
        };
        // One that the trigger ended before is only cleaned up after.
        if end(conn, &person, &key, false).await?.retired {
            accounts.push(account);
        }
    }
    Ok(accounts)
}

/// The routes inside a signed session: `list` and `stop` for the main phone,
/// `own` and `capable` for every device of the member.
pub(crate) async fn session(
    s: &Arc<Service>,
    context: &SessionV2,
    credential: &Credential,
    route: &str,
    body: &[u8],
) -> Result<Value, Failure> {
    // The keys of a long list take a while to check: before the lock that
    // every request waits for. Whose list it is is decided under it.
    let list = match route {
        "/v3/devices/list" => Some(signed_list(s, body)?),
        _ => None,
    };
    let mut tx = crate::self_service_http::checked_transaction(s, context, credential).await?;
    let person = person(&mut tx, &credential.account)
        .await?
        .ok_or_else(denied)?;
    if route == "/v3/devices/own" {
        crate::empty_object(body)?;
        let answer = own(&mut tx, &person).await?;
        tx.commit().await?;
        return Ok(answer);
    }
    if route == "/v3/devices/capable" {
        crate::empty_object(body)?;
        sqlx::query("INSERT INTO id_device_clients(account) VALUES($1) ON CONFLICT DO NOTHING")
            .bind(&credential.account)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        return Ok(json!({"capable": true}));
    }
    // A linked device can remove only itself.
    if person.main != credential.account {
        return Err(Failure(StatusCode::FORBIDDEN, "not_main_phone"));
    }
    let (answer, retired) = match (route, list) {
        ("/v3/devices/list", Some(list)) => hand_in(&mut tx, &person, &list).await?,
        ("/v3/devices/stop", _) => stop(&mut tx, &person, body).await?,
        _ => return Err(denied()),
    };
    s.commit_retiring(tx, retired).await?;
    Ok(answer)
}

/// A list for this server that the key it names has signed.
fn signed_list(s: &Service, body: &[u8]) -> Result<DeviceList, Failure> {
    let list: DeviceList = serde_json::from_slice(body)
        .map_err(|_| Failure(StatusCode::BAD_REQUEST, "devices_invalid"))?;
    let network = crate::identity_v3::v3(s).network;
    list.verify(
        network,
        &s.realm,
        &s.pin,
        &list.identity,
        &list.owner,
        list.record_generation,
    )
    .map_err(|code| match code {
        "devices_invalid" => Failure(StatusCode::BAD_REQUEST, code),
        code => conflict(code),
    })?;
    Ok(list)
}

/// Takes the main phone's list in the place of the one before. The same list
/// again gets the same answer.
async fn hand_in(
    conn: &mut PgConnection,
    person: &Person,
    list: &DeviceList,
) -> Result<(Value, Vec<String>), Failure> {
    let digest = list.digest();
    let answer = json!({"version": list.version, "digest": digest});
    // The record's newest generation the server knows: proved at a login or
    // seen by the registry feed.
    let (identity, owner, generation): (String, String, i64) = sqlx::query_as("SELECT identity,owner,GREATEST(record_generation,record_floor) FROM id_memberships WHERE membership=$1")
        .bind(&person.membership)
        .fetch_one(&mut *conn)
        .await?;
    if list.identity != identity || list.owner != owner || list.account != person.main {
        return Err(conflict("devices_other_person"));
    }
    if list.record_generation > generation as u64 {
        return Err(conflict("devices_ahead"));
    }
    if let Some(earlier) = newest(conn, &person.membership).await? {
        if earlier.digest() == digest {
            return Ok((answer, Vec::new()));
        }
        list.follows(&earlier).map_err(conflict)?;
    }
    let mut retired = Vec::new();
    if list.leaves {
        retired = cut(conn, &person.main).await?;
    }
    // A device leaves the allowed ones only after the server has stopped
    // taking its messages, and at the sequence where it stopped.
    let ended: Vec<(String, Option<String>, i64)> = sqlx::query_as(
        "SELECT key,account,ended FROM id_devices WHERE main=$1 AND ended IS NOT NULL",
    )
    .bind(&person.main)
    .fetch_all(&mut *conn)
    .await?;
    if ended.iter().any(|(key, ..)| list.allows(key)) {
        return Err(conflict("device_ended"));
    }
    for removed in &list.removed {
        let Some((_, account, through)) = ended.iter().find(|(key, ..)| *key == removed.key) else {
            return Err(conflict("device_not_stopped"));
        };
        if removed.account != *account
            || (removed.through != 0 && removed.through != *through as u64)
        {
            return Err(conflict("device_boundary"));
        }
    }
    let text = serde_json::to_string(list).map_err(|_| crate::invalid())?;
    sqlx::query("INSERT INTO id_device_lists(membership,list) VALUES($1,$2) ON CONFLICT(membership) DO UPDATE SET list=EXCLUDED.list")
        .bind(&person.membership)
        .bind(text)
        .execute(&mut *conn)
        .await?;
    Ok((answer, retired))
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Stop {
    key: String,
}

/// Stops a device the main phone wants to remove: the first half of a
/// removal, whose second is the list that names the answer.
async fn stop(
    conn: &mut PgConnection,
    person: &Person,
    body: &[u8],
) -> Result<(Value, Vec<String>), Failure> {
    let request: Stop = serde_json::from_slice(body).map_err(|_| crate::invalid())?;
    if !known(conn, person, &request.key).await? {
        return Err(Failure(StatusCode::NOT_FOUND, "device_unknown"));
    }
    let ended = end(conn, person, &request.key, false).await?;
    Ok((
        json!({"key": request.key, "account": ended.account, "through": ended.through}),
        ended
            .account
            .filter(|_| ended.retired)
            .into_iter()
            .collect(),
    ))
}

/// Whether the key is on the current list or has been a device's here.
async fn known(conn: &mut PgConnection, person: &Person, key: &str) -> Result<bool, Failure> {
    let row: bool =
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM id_devices WHERE main=$1 AND key=$2)")
            .bind(&person.main)
            .bind(key)
            .fetch_one(&mut *conn)
            .await?;
    Ok(row
        || current(conn, person)
            .await?
            .is_some_and(|list| list.allows(key)))
}

type Active = (String, String, i64, String, String);

/// The devices of the main phone `main` that serve now, as a peer checks
/// them: the link key with the contact card and the proof of the binding.
/// A listed device that has not enrolled, or that was stopped, is not here.
async fn active(conn: &mut PgConnection, main: &str) -> Result<Vec<Value>, Failure> {
    let rows: Vec<Active> = sqlx::query_as("SELECT d.key,d.account,d.since,d.card,d.proof FROM id_devices d JOIN ss_accounts a ON a.account=d.account WHERE d.main=$1 AND d.ended IS NULL AND a.mode='active' ORDER BY d.key COLLATE \"C\"")
        .bind(main)
        .fetch_all(&mut *conn)
        .await?;
    let read = |text: &str| serde_json::from_str::<Value>(text).map_err(|_| crate::invalid());
    rows.iter()
        .map(|(key, account, since, card, proof)| {
            Ok(json!({"key": key, "account": account, "since": since,
                "contact": read(card)?, "proof": read(proof)?}))
        })
        .collect()
}

/// What a directory entry says of a member's devices, or null when the
/// member's main phone has handed in no list.
pub(crate) async fn shown(conn: &mut PgConnection, account: &str) -> Result<Value, Failure> {
    let Some(person) = person(conn, account).await? else {
        return Ok(Value::Null);
    };
    let Some(list) = current(conn, &person).await? else {
        return Ok(Value::Null);
    };
    Ok(json!({"list": list, "active": active(conn, &person.main).await?}))
}

type Entry = (
    String,
    String,
    String,
    Option<String>,
    String,
    Option<String>,
);

/// `POST /v3/devices/own`: the member's own devices, for each of them: the
/// main phone's directory entry, the newest list (also one of an earlier
/// main phone, whose version the next list has to exceed), the devices that
/// serve and those that are over.
async fn own(conn: &mut PgConnection, person: &Person) -> Result<Value, Failure> {
    let (name, identity, owner, card, proof, signature): Entry = sqlx::query_as("SELECT name,identity,owner,card,proof,device_signature FROM id_memberships WHERE membership=$1")
        .bind(&person.membership)
        .fetch_one(&mut *conn)
        .await?;
    let read = |text: &str| serde_json::from_str::<Value>(text).map_err(|_| crate::invalid());
    let ended: Vec<(String, Option<String>, i64, bool)> = sqlx::query_as("SELECT key,account,ended,own FROM id_devices WHERE main=$1 AND ended IS NOT NULL ORDER BY key COLLATE \"C\"")
        .bind(&person.main)
        .fetch_all(&mut *conn)
        .await?;
    let ended: Vec<Value> = ended
        .into_iter()
        .map(|(key, account, through, own)| {
            json!({"key": key, "account": account, "through": through, "left": own})
        })
        .collect();
    Ok(json!({
        "main": {"account": person.main, "name": name, "identity": identity, "owner": owner,
            "contact": card.as_deref().map(read).transpose()?, "proof": read(&proof)?,
            "device_signature": signature},
        "list": newest(conn, &person.membership).await?,
        "active": active(conn, &person.main).await?,
        "ended": ended,
    }))
}

/// `POST /v3/devices/leave`: a device removes itself. Its link key signs, no
/// session is needed, so a device whose answer was lost, or that never
/// enrolled, can say it again. The key is never taken back; the main phone
/// finds it among the ended ones and signs its next list.
pub(crate) async fn leave(
    State(s): State<Arc<Service>>,
    bytes: Bytes,
) -> Result<Json<Value>, Failure> {
    let request: Leave = serde_json::from_slice(&bytes).map_err(|_| crate::invalid())?;
    request.verify(&s.realm, &s.pin).map_err(|_| denied())?;
    // Strangers' keys do not get as far as the lock.
    {
        let mut conn = s.pool.acquire().await?;
        listed_under(&mut conn, &request).await?;
    }
    let mut tx = crate::identity_v3::locked(&s).await?;
    let person = listed_under(&mut tx, &request).await?;
    let ended = end(&mut tx, &person, &request.key, true).await?;
    let retired = ended.account.filter(|_| ended.retired);
    s.commit_retiring(tx, retired.into_iter().collect()).await?;
    Ok(Json(json!({"key": request.key, "left": true})))
}

/// The member whose main phone linked the key that leaves.
async fn listed_under(conn: &mut PgConnection, request: &Leave) -> Result<Person, Failure> {
    let person = person(conn, &request.main)
        .await?
        .filter(|person| person.main == request.main)
        .ok_or_else(not_listed)?;
    match known(conn, &person, &request.key).await? {
        true => Ok(person),
        false => Err(not_listed()),
    }
}

/// `POST /v3/devices/challenge`: like the challenge of a login, issued
/// without a look at the database.
pub(crate) async fn challenge(
    State(s): State<Arc<Service>>,
    client: Option<axum::Extension<crate::ingress::Client>>,
    bytes: Bytes,
) -> Result<Json<Value>, Failure> {
    let request: LinkRequest = serde_json::from_slice(&bytes).map_err(|_| crate::invalid())?;
    let state = crate::identity_v3::v3(&s);
    request
        .validate(state.network, &s.realm, &s.pin)
        .map_err(|_| crate::invalid())?;
    let expires = crate::identity_v3::now() + CHALLENGE_SECONDS;
    let challenge = LinkChallenge::try_issue(&request, &s.realm, &s.pin, &s.epoch, expires)
        .map_err(|_| Failure(StatusCode::SERVICE_UNAVAILABLE, "randomness_unavailable"))?;
    let kept = state.pending.lock().unwrap().insert_for(
        challenge.id.clone(),
        Waiting::Link(Box::new((challenge.clone(), request.credential_object))),
        Instant::now(),
        crate::identity_v3::client_address(client),
        crate::identity_v3::challenge_share(s.timing.identity_challenges),
    );
    if !kept {
        return Err(Failure(StatusCode::TOO_MANY_REQUESTS, "challenge_capacity"));
    }
    Ok(Json(
        serde_json::to_value(challenge).map_err(|_| crate::invalid())?,
    ))
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Enrolment {
    id: String,
    link_signature: String,
    device_signature: String,
    /// The device's contact card for the new credential: with it the device
    /// is there for others from the moment it is bound.
    card: Box<Card>,
}

/// The place a key has under a main phone now.
enum Place {
    /// On the list, not bound yet: the nickname, its device key and the
    /// newest generation of its record that the server knows.
    Free(Person, String, u64),
    /// Bound to this very credential already.
    Bound(Value),
}

async fn place(conn: &mut PgConnection, ch: &LinkChallenge) -> Result<Place, Failure> {
    let person = person(conn, &ch.main)
        .await?
        .filter(|person| person.main == ch.main)
        .ok_or_else(not_listed)?;
    let named: Option<(String, i64)> = sqlx::query_as("SELECT name,GREATEST(record_generation,record_floor) FROM id_memberships WHERE membership=$1 AND identity=$2 AND owner=$3")
        .bind(&person.membership)
        .bind(&ch.identity)
        .bind(&ch.owner)
        .fetch_optional(&mut *conn)
        .await?;
    let (name, generation) = named.ok_or_else(not_listed)?;
    let row: Option<(Option<String>, i64, Option<i64>)> =
        sqlx::query_as("SELECT account,since,ended FROM id_devices WHERE main=$1 AND key=$2")
            .bind(&ch.main)
            .bind(&ch.key)
            .fetch_optional(&mut *conn)
            .await?;
    match row {
        Some((_, _, Some(_))) => Err(conflict("device_ended")),
        // The account is derived from the credential's root key; the
        // fingerprint names all of the credential.
        Some((Some(account), since, None)) if account == ch.account => {
            let same: bool = sqlx::query_scalar(
                "SELECT EXISTS(SELECT 1 FROM ss_devices WHERE account=$1 AND fingerprint=$2)",
            )
            .bind(&account)
            .bind(&ch.credential_fingerprint)
            .fetch_one(&mut *conn)
            .await?;
            match same {
                true => Ok(Place::Bound(enrolled(ch, since))),
                false => Err(conflict("device_bound")),
            }
        }
        Some(_) => Err(conflict("device_bound")),
        None => match current(conn, &person).await? {
            Some(list) if list.allows(&ch.key) => Ok(Place::Free(person, name, generation as u64)),
            _ => Err(not_listed()),
        },
    }
}

fn enrolled(ch: &LinkChallenge, since: i64) -> Value {
    json!({"key": ch.key, "account": ch.account, "since": since})
}

/// `POST /v3/devices/enrol`: the device proves its link key and its new
/// credential, and becomes one of the member's devices with its binding and
/// its card in one step. The registry is asked as for a login.
pub(crate) async fn enrol(
    State(s): State<Arc<Service>>,
    bytes: Bytes,
) -> Result<Json<Value>, Failure> {
    let request: Enrolment = serde_json::from_slice(&bytes).map_err(|_| crate::invalid())?;
    let (proof, credential) = take(&s, &request)?;
    let ch = &proof.challenge;
    check_card(&request.card, &credential, &s.realm)?;
    let card = serde_json::to_string(&request.card).map_err(|_| crate::invalid())?;
    if card.len() > crate::identity_directory::CARD_LIMIT {
        return Err(crate::invalid());
    }
    // Before the registry is asked: a stranger costs no request, and a
    // repeat gets its answer.
    let (name, generation) = {
        let mut conn = s.pool.acquire().await?;
        match place(&mut conn, ch).await? {
            Place::Bound(answer) => return Ok(Json(answer)),
            Place::Free(_, name, generation) => (name, generation),
        }
    };
    let owner = base58_decode32(&ch.owner).map_err(|_| crate::invalid())?;
    let proved = crate::identity_v3::prove(&s, &name, owner, generation)
        .await
        .map_err(|failure| match failure {
            // The record is not what the server last saw. New words may name
            // this main phone again at a higher generation, and the list
            // holds; or it names another phone, and the list is over. The
            // feed finds out within its next pass, so the device asks again
            // and is then enrolled, or refused for good.
            Failure(_, "identity_invalid") if crate::identity_v3::v3(&s).feed.is_some() => {
                Failure(StatusCode::SERVICE_UNAVAILABLE, "registry_unavailable")
            }
            failure => failure,
        })?;
    let mut tx = crate::identity_v3::locked(&s).await?;
    proved.still(&mut tx, ch.expires).await?;
    let person = match place(&mut tx, ch).await? {
        Place::Bound(answer) => return Ok(Json(answer)),
        // The feed saw a newer generation of the record meanwhile: the proof
        // is older than what the server knows. The device asks again.
        Place::Free(_, _, now) if now != generation => {
            return Err(Failure(
                StatusCode::SERVICE_UNAVAILABLE,
                "registry_unavailable",
            ))
        }
        Place::Free(person, ..) => person,
    };
    let c = &credential;
    // As for a login: which key was used before is not told.
    let taken = crate::identity_v3::credential_used(&mut tx, c, &ch.credential_fingerprint).await?;
    if taken {
        return Err(Failure(StatusCode::FORBIDDEN, "identity_invalid"));
    }
    crate::identity_v3::take_mutation(&s, &mut tx).await?;
    crate::identity_v3::store_account(&mut tx, c, &ch.credential_fingerprint).await?;
    sqlx::query("INSERT INTO id_bindings VALUES($1,NULL,1,$2,$3,$4,$5,$6,$7,false)")
        .bind(&c.account)
        .bind(uuid::Uuid::new_v4().to_string())
        .bind(&c.root)
        .bind(&c.device)
        .bind(&c.auth)
        .bind(&ch.credential_fingerprint)
        .bind(&c.olm)
        .execute(&mut *tx)
        .await?;
    // Messages after this sequence are addressed to the device too.
    let since: i64 = sqlx::query_scalar("INSERT INTO id_devices(main,key,membership,account,proof,card,since) SELECT $1,$2,$3,$4,$5,$6,sequence FROM ss_meta WHERE id=1 RETURNING since")
        .bind(&person.main)
        .bind(&ch.key)
        .bind(&person.membership)
        .bind(&c.account)
        .bind(serde_json::to_string(&proof).map_err(|_| crate::invalid())?)
        .bind(&card)
        .fetch_one(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(Json(enrolled(ch, since)))
}

/// The challenge that both keys signed, taken out: a valid proof counts once,
/// an invalid one takes nothing.
fn take(s: &Service, request: &Enrolment) -> Result<(LinkProof, Credential), Failure> {
    let mut pending = crate::identity_v3::v3(s).pending.lock().unwrap();
    let Some(Waiting::Link(waiting)) = pending.get(&request.id, Instant::now()) else {
        return Err(denied());
    };
    let (challenge, credential) = &**waiting;
    if challenge.expires <= crate::identity_v3::now() {
        return Err(denied());
    }
    let proof = LinkProof {
        challenge: challenge.clone(),
        link_signature: request.link_signature.clone(),
        device_signature: request.device_signature.clone(),
    };
    proof.verify_signatures(credential).map_err(|_| denied())?;
    let Some(Waiting::Link(waiting)) = pending.remove(&request.id) else {
        return Err(denied());
    };
    Ok((proof, waiting.1))
}

/// A linked device's own card anew (`POST /v3/directory/card`), checked by
/// the caller.
pub(crate) async fn publish(
    conn: &mut PgConnection,
    account: &str,
    card: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE id_devices SET card=$2 WHERE account=$1 AND ended IS NULL")
        .bind(account)
        .bind(card)
        .execute(&mut *conn)
        .await?;
    Ok(())
}
