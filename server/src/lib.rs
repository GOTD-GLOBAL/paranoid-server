use axum::{
    http::StatusCode,
    response::{IntoResponse, Response},
    Json,
};
pub mod account_deletion;
mod attachments;
mod avatars;
mod group_calls;
mod groups;
pub use attachments::Limits as AttachmentLimits;
mod admission;
pub mod android_updates;
mod archive;
pub mod call_media;
pub mod capacity;
mod device_messages;
mod devices;
pub mod entrance;
pub mod helper;
mod identity_directory;
pub mod identity_v3;
pub mod ingress;
pub mod limited_accept;
mod message_store;
mod pending;
mod pinned_tls;
mod protected_names;
pub mod push_fcm;
pub mod push_relay;
pub mod registrar;
pub mod registrar_relay;
pub mod registrar_service;
pub mod registry_feed;
pub mod registry_service;
pub mod reports;
mod route_list;
pub mod self_service;
mod self_service_http;
pub use self_service_http::request_seconds;
mod self_service_messages;
mod signals;
mod status;
mod trial;
pub use status::RELEASE;
/// The PostgreSQL advisory lock taken, for its transaction, by whatever
/// lays out an empty database: a chat server's schema
/// (`identity_v3::initialize`) or a registrar's ledger
/// (`registrar_service`), so that no database gets both.
pub const SCHEMA_LOCK: i64 = 0x7061_7261_6e73_6368;
/// The hourly sweep of last seen notes (ADR-0039), in portions; public for
/// the tests only.
#[doc(hidden)]
pub async fn sweep_signal_notes(pool: &sqlx::PgPool) -> Result<u64, sqlx::Error> {
    signals::sweep_portions(pool).await
}
/// The hourly sweep of the acceptance records of group messages; public for
/// the tests only.
#[doc(hidden)]
pub async fn sweep_group_records(pool: &sqlx::PgPool) -> Result<u64, sqlx::Error> {
    groups::sweep_records(pool).await
}
/// The hourly sweep of messages nobody fetched (ADR-0084), 1:1 and of groups;
/// public for the tests only.
#[doc(hidden)]
pub async fn sweep_messages(pool: &sqlx::PgPool) -> Result<(), sqlx::Error> {
    message_store::sweep_unfetched(pool, true).await
}
/// The hourly sweeps of the 1:1 message store, in their order; the answer is
/// the acceptance records deleted. Public for the tests only.
#[doc(hidden)]
pub async fn sweep_message_records(pool: &sqlx::PgPool) -> Result<u64, sqlx::Error> {
    message_store::sweep(pool).await?;
    message_store::sweep_records(pool).await
}
/// The hourly sweep of the readings of a group's attachment objects and,
/// after it, of the objects; the answer is the readings ended. Public for
/// the tests only.
#[doc(hidden)]
pub async fn sweep_attachment_readers(pool: &sqlx::PgPool) -> Result<u64, sqlx::Error> {
    let ended = attachments::sweep_readers(pool).await?;
    attachments::sweep(pool).await?;
    Ok(ended)
}
/// The sweep of the archives (ADR-0099): those past their time, and the
/// records of every archive that is gone; the answer is the records deleted.
/// Public for the tests only.
#[doc(hidden)]
pub async fn sweep_archives(pool: &sqlx::PgPool) -> Result<u64, sqlx::Error> {
    archive::sweep(pool).await
}
/// The hourly deletion of the accounts whose stay has ended (ADR-0089); the
/// answer is their transport accounts. Public for the tests only.
#[doc(hidden)]
pub async fn end_stays(pool: &sqlx::PgPool) -> Result<Vec<String>, sqlx::Error> {
    let mut retired = Vec::new();
    while let Some(accounts) = account_deletion::end_stays(pool).await? {
        retired.extend(accounts);
    }
    Ok(retired)
}

/// What a start does for the administrator's invitations and membership
/// (ADR-0018, ADR-0089). Public for the tests only.
#[doc(hidden)]
pub async fn start_administrator(
    pool: &sqlx::PgPool,
    administrator: &str,
) -> Result<(), sqlx::Error> {
    admission::retire_others(pool, administrator).await
}
mod voice_turn;
mod waiters;
mod wake_marks;

#[derive(Debug)]
struct Failure(StatusCode, &'static str);
impl IntoResponse for Failure {
    fn into_response(self) -> Response {
        (self.0, Json(serde_json::json!({"error":self.1}))).into_response()
    }
}
impl From<sqlx::Error> for Failure {
    fn from(_: sqlx::Error) -> Self {
        Self(StatusCode::SERVICE_UNAVAILABLE, "storage_unavailable")
    }
}
fn invalid() -> Failure {
    Failure(StatusCode::BAD_REQUEST, "invalid_envelope")
}
/// Body of `POST /v2/messages`.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Submission {
    id: String,
    recipient: String,
    ciphertext: String,
    /// Which wake the recipient gets (ADR-0023); `message` when missing.
    #[serde(default)]
    wake: push_relay::WakeKind,
    /// A call hint for the recipient's phone (ADR-0056 point 3): with a
    /// `call` wake only, kept in memory until that wake is sent. Absent or a
    /// string: `"hint":null` is refused with its submission.
    #[serde(default, deserialize_with = "present")]
    hint: Option<String>,
    /// Records of the sender's archive that are stored with the message
    /// (ADR-0099); inside a session only.
    #[serde(default, deserialize_with = "archive::strict")]
    archive: Option<archive::Rider>,
}
/// A field that, when it is there, has a value of its type, never null.
fn present<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: serde::Deserialize<'de>,
{
    T::deserialize(deserializer).map(Some)
}
impl Submission {
    /// The hint's bytes; `Err` for one that is not 80 bytes in canonical
    /// base64, or that comes with another wake than `call`.
    fn hint(&self) -> Result<Option<Hint>, Failure> {
        call_hint(self.wake, self.hint.as_deref())
    }
}
/// A call hint as a member submitted it (ADR-0056 point 1).
type Hint = [u8; push_relay::HINT_LEN];
fn call_hint(wake: push_relay::WakeKind, hint: Option<&str>) -> Result<Option<Hint>, Failure> {
    let Some(text) = hint else {
        return Ok(None);
    };
    if wake != push_relay::WakeKind::Call {
        return Err(invalid());
    }
    push_relay::exact(text).map(Some).ok_or_else(invalid)
}
/// The decoded ciphertext of a 1:1 message: 1 to 16384 bytes in canonical
/// base64.
fn envelope(ciphertext: &str) -> Result<Vec<u8>, Failure> {
    use base64::{engine::general_purpose::STANDARD, Engine};
    let bytes = STANDARD.decode(ciphertext).map_err(|_| invalid())?;
    if bytes.is_empty() || bytes.len() > 16384 || STANDARD.encode(&bytes) != ciphertext {
        return Err(invalid());
    }
    Ok(bytes)
}
/// Refuses a body that is not exactly an empty JSON object: serde's form of
/// a struct without fields would also take `[]`.
fn empty_object(body: &[u8]) -> Result<(), Failure> {
    match serde_json::from_slice(body) {
        Ok(serde_json::Value::Object(fields)) if fields.is_empty() => Ok(()),
        _ => Err(invalid()),
    }
}
/// Query of `GET /v2/messages` and `GET /v2/events`.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Cursor {
    #[serde(default)]
    after: i64,
    limit: Option<i64>,
    /// `1`: the answer carries `signals` (ADR-0039), on a server that has them.
    signals: Option<u8>,
    /// `1`: the caller's app passes over a 1:1 message that comes again
    /// under a new sequence (ADR-0077 point 3).
    repeats: Option<u8>,
}
impl Cursor {
    /// Whether the query is valid apart from `after` and `limit`.
    fn valid_signals(&self) -> bool {
        self.signals.is_none_or(|value| value == 1) && self.repeats.is_none_or(|value| value == 1)
    }
}

/// A database is acceptable only through a private Unix socket in a
/// `paranoid-*` directory (mode 0700), or, with `ci`, the fixed disposable CI
/// service.
pub fn development_database_allowed(options: &sqlx::postgres::PgConnectOptions, ci: bool) -> bool {
    use std::os::unix::fs::MetadataExt;
    if let Some(socket) = options.get_socket() {
        let Some(parent) = socket.parent() else {
            return false;
        };
        if !socket.is_absolute()
            || !parent
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("paranoid-"))
        {
            return false;
        }
        let (Ok(s), Ok(p)) = (
            std::fs::symlink_metadata(socket),
            std::fs::symlink_metadata(parent),
        ) else {
            return false;
        };
        return s.is_dir()
            && p.is_dir()
            && s.mode() & 0o777 == 0o700
            && p.mode() & 0o777 == 0o700
            && s.uid() == p.uid();
    }
    // Explicitly opted-in disposable CI service only; never arbitrary remote URLs.
    ci && options.get_host() == "127.0.0.1"
        && options.get_port() == 5432
        && options.get_database() == Some("paranoid_test")
        && options.get_username() == "paranoid_test"
}
