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
pub(crate) const ANNOUNCED: &str = "device-messages-v2";
/// The main phone and four linked devices of the person written to, and the
/// sender's four other devices.
const COPIES: usize = 9;
/// Largest request body without records: each copy with the room a plain
/// message has.
const PLAIN: usize = COPIES * crate::self_service_messages::BODY_LIMIT;
/// Request body limit, with the records that may come with the message.
pub(crate) const BODY_LIMIT: usize = PLAIN + crate::archive::BODY_LIMIT;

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
    /// Records of the sender's archive that are stored with the message
    /// (ADR-0099).
    #[serde(default, deserialize_with = "crate::archive::strict")]
    archive: Option<crate::archive::Rider>,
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

/// What a repeat under the message's ID has to keep: whether it is for a
/// contact or for the person's own devices only. The copies may be others
/// (`device-messages-v2`). Whom it is for is no part of it: the record
/// outlives the recipient's account, and nothing kept may tell who it was.
fn digest_of(id: &str, to: Option<&To>) -> Vec<u8> {
    let mut digest = sha2::Sha256::new();
    digest.update(sha2::Sha256::digest(id));
    digest.update([u8::from(to.is_some())]);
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
    if body.len() > PLAIN && request.archive.is_none() {
        return Err(invalid());
    }
    let copies = checked(&mut request)?;
    let digest = digest_of(&request.id, request.to.as_ref());
    let riding = request
        .archive
        .take()
        .map(crate::archive::Rider::checked)
        .transpose()?;
    let mut tx = crate::self_service_http::checked_transaction(&s, &context, &credential).await?;
    match accept(&mut tx, &credential.account, &request, &copies, digest).await? {
        Outcome::Stored(sequence, new) => {
            let mut answer = json!({"id": request.id, "sequence": sequence});
            // The message and its record, or neither.
            if let Some(riding) = riding {
                answer["archive"] = crate::archive::ride(
                    &mut tx,
                    &|| s.archive_disk_full(),
                    &credential,
                    riding,
                    crate::archive::Sent {
                        group: None,
                        id: &request.id,
                        sequence,
                    },
                )
                .await?;
            }
            let service = s.clone();
            let recipients: Vec<String> = copies
                .iter()
                .filter(|_| new)
                .map(|copy| copy.account.clone())
                .collect();
            crate::self_service_http::commit_then(&service, &recipients, tx, move || {
                for copy in copies.into_iter().filter(|_| new) {
                    crate::self_service_http::wake_copy(
                        &s,
                        copy.account,
                        copy.wake,
                        copy.hint,
                        Some(sequence),
                    );
                }
            })
            .await?;
            Ok(Json(answer).into_response())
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
    // A message taken before gets its sequence, whatever changed since, and
    // also with other copies: a sender whose copies waited while its channels
    // to the devices moved on encrypts them anew, not knowing whether the
    // first ones arrived, and learns here that they did.
    let old: Option<(i64, Option<Vec<u8>>)> = sqlx::query_as(
        "SELECT sequence,request FROM ss_messages WHERE sender=$1 AND message_id=$2",
    )
    .bind(sender)
    .bind(&request.id)
    .fetch_optional(&mut *conn)
    .await?;
    if let Some((sequence, stored)) = old {
        // A plain message has the ID, or one for somebody else: that is
        // another message, which the sender must not take for delivered.
        if stored.as_ref() != Some(&digest) {
            return Err(Failure(StatusCode::CONFLICT, "idempotency_conflict"));
        }
        return Ok(Outcome::Stored(sequence, false));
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
    let mut upload: Vec<(&str, &[u8], WakeKind)> = copies
        .iter()
        .map(|copy| (copy.account.as_str(), copy.bytes.as_slice(), copy.wake))
        .collect();
    // The record of the message is a copy of the sender's own, which goes only
    // with the sender's account. Without one it goes with the account written
    // to, and a retry is then refused.
    upload.sort_by_key(|(account, ..)| !mine.iter().any(|own| own == account));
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
