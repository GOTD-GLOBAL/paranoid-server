//! A 1:1 message for several devices (ADR-0069, docs/protocol/devices.md):
//! one request with a copy for every device of the person written to and for
//! the sender's own other devices, stored whole or not at all.
//!
//! The request names, for both people, the device list its copies were
//! encrypted for. When a list is no longer the newest one, or the copies are
//! not exactly for the devices that serve now, nothing is stored and the
//! answer holds what counts now, so the sender encrypts anew.
use crate::devices::{self, Person};
use crate::message_store::{store, Upload};
use crate::push_relay::WakeKind;
use crate::self_service_http::Service;
use crate::{invalid, Failure};
use axum::{
    body::Bytes,
    extract::State,
    http::{HeaderMap, Method, StatusCode, Uri},
    response::{IntoResponse, Response},
    Json,
};
use paranoid_key_protocol::group_v1::canonical_id;
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::Digest;
use sqlx::PgConnection;
use std::sync::Arc;

/// What `GET /health` says of a server that takes such messages.
pub(crate) const ANNOUNCED: &str = "device-messages-v1";
/// The main phone and four linked devices of the person written to, and the
/// sender's four other devices.
const COPIES: usize = 9;
/// Request body limit: each copy with the room a plain message has.
pub(crate) const BODY_LIMIT: usize = COPIES * 24_576;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    id: String,
    /// The sender's own list; `null` while its main phone has none.
    #[serde(deserialize_with = "or_null")]
    from: Option<Named>,
    /// Whom the message is for; `null` when it is only for the sender's own
    /// other devices.
    #[serde(deserialize_with = "or_null")]
    to: Option<To>,
    copies: Vec<Copy>,
}

/// A device list, as every encrypted message names it.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Named {
    version: u64,
    digest: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct To {
    /// The transport account of the person's main phone.
    account: String,
    #[serde(deserialize_with = "or_null")]
    list: Option<Named>,
}

/// One device's copy, with the wake and the call hint of a plain message.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Copy {
    account: String,
    ciphertext: String,
    #[serde(default)]
    wake: WakeKind,
    #[serde(default, deserialize_with = "crate::present")]
    hint: Option<String>,
}

/// A field that may be `null` but has to be there: leaving a list out must
/// not read as «no list».
fn or_null<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::deserialize(deserializer)
}

/// Whether every part of the body that has fields is an object: serde's form
/// of a struct would also take a list of their values.
fn shaped(body: &[u8]) -> bool {
    let Ok(Value::Object(top)) = serde_json::from_slice(body) else {
        return false;
    };
    let object = |value: Option<&Value>| value.is_none_or(|v| v.is_object() || v.is_null());
    let to = top.get("to");
    object(top.get("from"))
        && object(to)
        && object(to.and_then(|to| to.get("list")))
        && top
            .get("copies")
            .and_then(Value::as_array)
            .is_some_and(|copies| copies.iter().all(Value::is_object))
}

/// A copy whose form has been checked.
struct Checked {
    account: String,
    bytes: Vec<u8>,
    wake: WakeKind,
    hint: Option<crate::Hint>,
}

/// The request's copies, sorted by account.
fn checked(request: &mut Request) -> Result<Vec<Checked>, Failure> {
    let named = |to: &To| paranoid_key_protocol::hex32(&to.account);
    if !request.to.as_ref().is_none_or(named)
        || !canonical_id(&request.id)
        || request.copies.is_empty()
        || request.copies.len() > COPIES
    {
        return Err(invalid());
    }
    let mut copies = Vec::with_capacity(request.copies.len());
    for copy in std::mem::take(&mut request.copies) {
        if !paranoid_key_protocol::hex32(&copy.account) {
            return Err(invalid());
        }
        copies.push(Checked {
            bytes: crate::envelope(&copy.ciphertext)?,
            hint: crate::call_hint(copy.wake, copy.hint.as_deref())?,
            wake: copy.wake,
            account: copy.account,
        });
    }
    copies.sort_by(|a, b| a.account.cmp(&b.account));
    if copies
        .windows(2)
        .any(|two| two[0].account == two[1].account)
    {
        return Err(invalid());
    }
    Ok(copies)
}

/// What a retry has to repeat: whom the message is for, the accounts and
/// their ciphertexts. Every part has a fixed length.
fn digest_of(to: Option<&To>, copies: &[Checked]) -> Vec<u8> {
    let mut digest = sha2::Sha256::new();
    digest.update(sha2::Sha256::digest(to.map_or("", |to| &to.account)));
    for copy in copies {
        digest.update(copy.account.as_bytes());
        digest.update(sha2::Sha256::digest(&copy.bytes));
    }
    digest.finalize().to_vec()
}

enum Outcome {
    /// Stored under this sequence, now or (`false`) by an earlier request.
    Stored(i64, bool),
    /// Encrypted for devices that are not the ones that count now.
    Outdated(Value),
}

/// `POST /v3/devices/message`.
pub(crate) async fn send(
    State(s): State<Arc<Service>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, Failure> {
    let (context, credential) =
        crate::self_service_http::session_proof(&s, &method, &uri, &headers, &body)?;
    // Decoding and hashing come before the lock that every request waits for.
    if !shaped(&body) {
        return Err(invalid());
    }
    let mut request: Request = serde_json::from_slice(&body).map_err(|_| invalid())?;
    let copies = checked(&mut request)?;
    let digest = digest_of(request.to.as_ref(), &copies);
    let mut tx = crate::self_service_http::checked_transaction(&s, &context, &credential).await?;
    match accept(&mut tx, &credential.account, &request, &copies, digest).await? {
        Outcome::Stored(sequence, new) => {
            tx.commit().await?;
            if new {
                for copy in copies {
                    crate::self_service_http::wake_copy(
                        &s,
                        copy.account,
                        copy.wake,
                        copy.hint,
                        Some(sequence),
                    );
                }
            }
            Ok(Json(json!({"id": request.id, "sequence": sequence})).into_response())
        }
        Outcome::Outdated(answer) => Ok((StatusCode::CONFLICT, Json(answer)).into_response()),
    }
}

async fn accept(
    conn: &mut PgConnection,
    sender: &str,
    request: &Request,
    copies: &[Checked],
    digest: Vec<u8>,
) -> Result<Outcome, Failure> {
    // An exact retry gets its sequence, whatever changed since.
    let old: Option<(i64, Option<Vec<u8>>)> = sqlx::query_as(
        "SELECT sequence,request FROM ss_messages WHERE sender=$1 AND message_id=$2",
    )
    .bind(sender)
    .bind(&request.id)
    .fetch_optional(&mut *conn)
    .await?;
    if let Some((sequence, stored)) = old {
        return match stored == Some(digest) {
            true => Ok(Outcome::Stored(sequence, false)),
            false => Err(Failure(StatusCode::CONFLICT, "idempotency_conflict")),
        };
    }
    let own = devices::person(conn, sender)
        .await?
        .ok_or(Failure(StatusCode::UNAUTHORIZED, "unauthorized"))?;
    let (mut accounts, mut newest) = expected(conn, &own, request.from.as_ref()).await?;
    accounts.retain(|account| account != sender);
    let mine = accounts.clone();
    if let Some(to) = &request.to {
        // The person is named by the main phone, and is somebody else.
        if to.account == own.main || devices::main_of(conn, &to.account).await? != to.account {
            return Err(invalid());
        }
        let Some(person) = devices::person(conn, &to.account).await? else {
            return Err(crate::self_service_messages::unreachable(conn, &to.account).await?);
        };
        // An app that does not read lists would not know whose device wrote.
        if !devices::reads_lists(conn, &person.main).await? {
            return Err(Failure(StatusCode::CONFLICT, "recipient_unsupported"));
        }
        let (theirs, named) = expected(conn, &person, to.list.as_ref()).await?;
        accounts.extend(theirs);
        newest &= named;
    }
    accounts.sort();
    if !newest || !accounts.iter().eq(copies.iter().map(|copy| &copy.account)) {
        let mut answer = json!({"error": "devices_changed",
            "from": devices::shown(conn, &own.main).await?});
        if let Some(to) = &request.to {
            answer["to"] = devices::shown(conn, &to.account).await?;
        }
        return Ok(Outcome::Outdated(answer));
    }
    let mut upload: Vec<(&str, &[u8])> = copies
        .iter()
        .map(|copy| (copy.account.as_str(), copy.bytes.as_slice()))
        .collect();
    // The record of the message is a copy of the sender's own, which goes only
    // with the sender's account. Without one it goes with the account written
    // to, and a retry is then refused.
    upload.sort_by_key(|(account, _)| !mine.iter().any(|own| own == account));
    let upload = Upload {
        sender,
        id: &request.id,
        copies: upload,
        request: Some(digest),
    };
    Ok(Outcome::Stored(store(conn, upload).await?, true))
}

/// The accounts of a person's devices that serve now, and whether `named` is
/// the list that counts now.
async fn expected(
    conn: &mut PgConnection,
    person: &Person,
    named: Option<&Named>,
) -> Result<(Vec<String>, bool), Failure> {
    let list = devices::current(conn, person).await?;
    let same = match (&list, named) {
        (None, None) => true,
        (Some(list), Some(named)) => list.version == named.version && list.digest() == named.digest,
        _ => false,
    };
    let mut accounts = devices::serving(conn, &person.main).await?;
    accounts.push(person.main.clone());
    Ok((accounts, same))
}
