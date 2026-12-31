//! A member's archive of sealed records (ADR-0099, docs/protocol/archive.md).
//!
//! A server keeps nothing by default. Its administrator may turn the mode to
//! `chats`; a member's main phone then opens an archive by storing the archive
//! key, wrapped under a key from the recovery words, and appends records to
//! it. The server reads none of it: a record is bytes with a place in a chain.
//!
//! Every archive has a number of its own, and its records name that number,
//! not the membership: deleting an archive deletes one row, and the records
//! it leaves are deleted in portions by `sweep`, without the `ss_meta` lock,
//! so that an archive of any size goes without holding up a message.
//! `id_archive_gone` lists the numbers whose records wait for that, and
//! `id_archive_state.bytes` is what all archives count together; a trigger of
//! the table keeps both, whichever build or command deletes a row.
//!
//! Every archive ends at once when keeping has been off for 7 days: `lapse`
//! moves `id_archive_state.epoch` on, one row, and an archive of an earlier
//! epoch is found by no request; `sweep` deletes those rows in portions.
//! Requests may arrive late and twice, so each one that changes something
//! names the state it was made for: the member's turn (`turn`), the version
//! of the administrator's settings, or for records the chain.
//!
//! A record comes with the message it is of (`Rider`, `ride`), with the
//! acknowledgement of what the phone received, or by itself (`append`): in
//! each case in the one transaction of the request, all or nothing.
//!
//! `control`, `ride` and `admin` run inside the caller's transaction, which
//! holds the `ss_meta` lock, after the session proof and the active-binding
//! check.
use crate::{invalid, Failure};
use axum::http::StatusCode;
use base64::{engine::general_purpose::STANDARD, Engine};
use paranoid_key_protocol::{hex32, Credential};
use rand::RngCore;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use sqlx::PgConnection;
use std::collections::HashMap;

/// What `GET /health` announces on a server that has the routes.
pub(crate) const ANNOUNCED: &str = "archive-v3";
/// Largest body of `POST /v3/archive`: the records of one `append` in
/// base64, the positions they empty and the rest of the request. A request
/// that sends a message has as much room beside the message.
pub(crate) const BODY_LIMIT: usize = 200 << 10;
/// A record that empties nothing is a sealed history event, padded: never
/// shorter than this, so that the record that deletes it always fits.
const SHORTEST: usize = 256;
const LONGEST: usize = 24576;
/// Records and their bytes in one `append`, and the positions they empty.
const BATCH: usize = 64;
const BATCH_BYTES: usize = 128 << 10;
const BATCH_EMPTIES: usize = 1024;
/// What every record counts beside its bytes, and all that an emptied one
/// counts: its row stays.
const ROW: i64 = 128;
/// Wrapped copies of the archive key: under the present recovery words, under
/// requested ones, and under earlier ones while the phone replaces them.
const KEYS: usize = 4;
const WRAPPED: usize = 128;
/// Records and their bytes in one answer of `read`.
const PAGE: i64 = 100;
const PAGE_BYTES: usize = 256 << 10;
/// How long archives stay after the administrator turned keeping off.
const OFF_SECONDS: i64 = 7 * 24 * 3600;
/// The limits of a server whose administrator set none, in MiB.
const MEMBER_MB: i64 = 64;
const SERVER_MB: i64 = 2048;
const MOST_MEMBER_MB: i64 = 1 << 16;
const MOST_SERVER_MB: i64 = 1 << 24;
/// Rows of a deleted archive that go in one transaction.
const PORTION: i64 = 5000;
/// Archives that one statement of `sweep` deletes.
const ARCHIVES: i64 = 100;

/// Additive and idempotent, run at every start of an identity-v3 server.
/// `mode` has no check: a later build knows more modes, and this one keeps
/// nothing new under a mode it does not know (`Settings::keeps`).
pub(crate) const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS public.id_archive_state(id smallint PRIMARY KEY CHECK(id=1), mode text NOT NULL,
 member_bytes bigint NOT NULL CHECK(member_bytes>0), server_bytes bigint NOT NULL CHECK(server_bytes>0),
 off_since bigint, bytes bigint NOT NULL CHECK(bytes>=0), epoch bigint NOT NULL DEFAULT 0 CHECK(epoch>=0),
 version bigint NOT NULL DEFAULT 0 CHECK(version>=0));
CREATE SEQUENCE IF NOT EXISTS public.id_archive_seq;
CREATE TABLE IF NOT EXISTS public.id_archives(
 membership text PRIMARY KEY REFERENCES public.id_memberships(membership) ON DELETE CASCADE,
 archive bigint NOT NULL UNIQUE DEFAULT nextval('public.id_archive_seq'),
 id bytea NOT NULL CHECK(octet_length(id)=16), epoch bigint NOT NULL,
 head bigint NOT NULL CHECK(head>=0), chain bytea NOT NULL CHECK(octet_length(chain)=32),
 bytes bigint NOT NULL CHECK(bytes>=0));
CREATE TABLE IF NOT EXISTS public.id_archive_keys(
 archive bigint NOT NULL REFERENCES public.id_archives(archive) ON DELETE CASCADE,
 id text NOT NULL, wrapped bytea NOT NULL CHECK(octet_length(wrapped) BETWEEN 1 AND 128), PRIMARY KEY(archive,id));
CREATE TABLE IF NOT EXISTS public.id_archive_records(archive bigint NOT NULL, position bigint NOT NULL CHECK(position>=0),
 digest bytea NOT NULL CHECK(octet_length(digest)=32), record bytea,
 named bytea CHECK(octet_length(named)=32),
 PRIMARY KEY(archive,position));
ALTER TABLE public.id_archive_records ADD COLUMN IF NOT EXISTS sequence bigint;
ALTER TABLE public.id_archive_records ADD COLUMN IF NOT EXISTS message bytea CHECK(octet_length(message)=32);
CREATE UNIQUE INDEX IF NOT EXISTS id_archive_records_message ON public.id_archive_records(archive,message) WHERE message IS NOT NULL;
CREATE TABLE IF NOT EXISTS public.id_archive_gone(archive bigint PRIMARY KEY);
CREATE TABLE IF NOT EXISTS public.id_archive_turns(
 membership text PRIMARY KEY REFERENCES public.id_memberships(membership) ON DELETE CASCADE,
 turns bigint NOT NULL CHECK(turns>0));
CREATE OR REPLACE FUNCTION public.id_archive_counted() RETURNS trigger LANGUAGE plpgsql
 SET search_path = pg_catalog, public AS $$
BEGIN
 IF TG_OP = 'DELETE' THEN
  INSERT INTO public.id_archive_gone(archive) VALUES (OLD.archive) ON CONFLICT DO NOTHING;
  UPDATE public.id_archive_state SET bytes = greatest(bytes - OLD.bytes, 0) WHERE id = 1 AND epoch = OLD.epoch;
  RETURN OLD;
 END IF;
 IF TG_OP = 'UPDATE' THEN
  UPDATE public.id_archive_state SET bytes = greatest(bytes + NEW.bytes - OLD.bytes, 0) WHERE id = 1 AND epoch = NEW.epoch;
 ELSE
  UPDATE public.id_archive_state SET bytes = bytes + NEW.bytes WHERE id = 1 AND epoch = NEW.epoch;
 END IF;
 RETURN NEW;
END; $$;
DROP TRIGGER IF EXISTS id_archive_count ON public.id_archives;
CREATE TRIGGER id_archive_count BEFORE INSERT OR DELETE OR UPDATE OF bytes ON public.id_archives
 FOR EACH ROW EXECUTE FUNCTION public.id_archive_counted();";

/// The administrator's settings and what all archives count together.
struct Settings {
    mode: String,
    member: i64,
    server: i64,
    off_since: Option<i64>,
    bytes: i64,
    /// How many times every archive went at once (`lapse`): an archive of
    /// an earlier epoch is gone, whatever rows are left of it.
    epoch: i64,
    /// How many times the administrator changed the settings: a change
    /// names the version it was made for.
    version: i64,
}

impl Settings {
    /// Whether new records are kept. A mode of a later build keeps nothing
    /// new here.
    fn keeps(&self) -> bool {
        self.mode == "chats"
    }

    /// The mode as it is told: what this build keeps.
    fn told(&self) -> &'static str {
        if self.keeps() {
            "chats"
        } else {
            "nothing"
        }
    }

    /// When the archives are deleted: 7 days after keeping was turned off.
    fn ends(&self) -> Option<i64> {
        self.off_since
            .filter(|_| !self.keeps())
            .map(|since| since.saturating_add(OFF_SECONDS))
    }
}

async fn settings(conn: &mut PgConnection) -> Result<Settings, sqlx::Error> {
    let (mode, member, server, off_since, bytes, epoch, version) = sqlx::query_as(
        "SELECT mode,member_bytes,server_bytes,off_since,bytes,epoch,version FROM public.id_archive_state WHERE id=1",
    )
    .fetch_one(&mut *conn)
    .await?;
    Ok(Settings {
        mode,
        member,
        server,
        off_since,
        bytes,
        epoch,
        version,
    })
}

/// The mode `GET /health` announces: what the administrator offers now.
pub(crate) async fn mode(conn: &mut PgConnection) -> Result<&'static str, sqlx::Error> {
    Ok(settings(conn).await?.told())
}

/// A field that, when it is there, has a value of its type, never null.
fn present<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: serde::Deserialize<'de>,
{
    T::deserialize(deserializer).map(Some)
}

/// A JSON object and nothing else: serde would fill a struct from an array.
pub(crate) fn object(body: &[u8]) -> Result<(), Failure> {
    match body.trim_ascii_start().first() {
        Some(b'{') => Ok(()),
        _ => Err(invalid()),
    }
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Change {
    #[serde(default, deserialize_with = "present")]
    mode: Option<String>,
    #[serde(default, deserialize_with = "present")]
    member_mb: Option<i64>,
    #[serde(default, deserialize_with = "present")]
    server_mb: Option<i64>,
    #[serde(default, deserialize_with = "present")]
    version: Option<i64>,
}

/// `POST /v3/admin/archive`: the administrator reads the settings (`{}`) or
/// changes those the body names. The caller has checked that the request
/// comes from the administrator's current phone, and has committed `lapse`:
/// turning keeping on again saves only archives that still had time. `disk` says that the disk
/// is too full to keep more.
pub(crate) async fn admin(
    conn: &mut PgConnection,
    disk: bool,
    body: &[u8],
) -> Result<Value, Failure> {
    object(body)?;
    let change: Change = serde_json::from_slice(body).map_err(|_| invalid())?;
    let mut found = settings(conn).await?;
    // A change names the version of the settings it was made for: one that
    // arrives after a later change, a repeated one too, changes nothing.
    let changes = change.mode.is_some() || change.member_mb.is_some() || change.server_mb.is_some();
    if changes != change.version.is_some() {
        return Err(invalid());
    }
    if let Some(mode) = change.mode {
        match mode.as_str() {
            "nothing" | "chats" => {}
            // ADR-0099: decided, and not built yet.
            "chats_and_files" => {
                return Err(Failure(StatusCode::CONFLICT, "archive_mode_unsupported"))
            }
            _ => return Err(invalid()),
        }
        if mode != found.told() {
            // Turned off: the archives there are stay for 7 days, counted
            // from now. Turned on: what waited for its deletion stays.
            found.off_since = if mode == "nothing" && found.keeps() {
                sqlx::query_scalar("SELECT floor(extract(epoch FROM clock_timestamp()))::bigint WHERE EXISTS(SELECT 1 FROM public.id_archives WHERE epoch=$1)")
                    .bind(found.epoch)
                    .fetch_optional(&mut *conn)
                    .await?
            } else {
                None
            };
            found.mode = mode;
        }
    }
    if let Some(mb) = change.member_mb {
        if !(1..=MOST_MEMBER_MB).contains(&mb) {
            return Err(invalid());
        }
        found.member = mb << 20;
    }
    if let Some(mb) = change.server_mb {
        if !(1..=MOST_SERVER_MB).contains(&mb) {
            return Err(invalid());
        }
        found.server = mb << 20;
    }
    if let Some(version) = change.version {
        if version != found.version {
            return Err(stale());
        }
        found.version += 1;
        sqlx::query("UPDATE public.id_archive_state SET mode=$1,member_bytes=$2,server_bytes=$3,off_since=$4,version=$5 WHERE id=1")
            .bind(&found.mode)
            .bind(found.member)
            .bind(found.server)
            .bind(found.off_since)
            .bind(found.version)
            .execute(&mut *conn)
            .await?;
    }
    let archives: i64 =
        sqlx::query_scalar("SELECT count(*) FROM public.id_archives WHERE epoch=$1")
            .bind(found.epoch)
            .fetch_one(&mut *conn)
            .await?;
    // Why no record that empties nothing is taken from anybody: the
    // smallest of them does not fit.
    let full = if !found.keeps() {
        None
    } else if found.bytes + SHORTEST as i64 + ROW > found.server {
        Some("server")
    } else if disk {
        Some("disk")
    } else {
        None
    };
    Ok(
        json!({"version": found.version, "mode": found.told(), "member_mb": found.member >> 20, "server_mb": found.server >> 20,
        "ends": found.ends().filter(|_| archives > 0), "archives": archives, "bytes": found.bytes, "full": full}),
    )
}

struct Sealed {
    record: String,
    empties: Option<Vec<i64>>,
}

/// A JSON object `{record, empties?}` and nothing else: the derived reader
/// would also fill it from an array. A field given twice, an unknown one and
/// a null are refused.
impl<'de> serde::Deserialize<'de> for Sealed {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Object;
        impl<'de> serde::de::Visitor<'de> for Object {
            type Value = Sealed;

            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("an object {record, empties?}")
            }

            fn visit_map<M: serde::de::MapAccess<'de>>(
                self,
                mut map: M,
            ) -> Result<Sealed, M::Error> {
                use serde::de::Error;
                let (mut record, mut empties) = (None, None);
                while let Some(field) = map.next_key::<String>()? {
                    match field.as_str() {
                        "record" if record.is_none() => record = Some(map.next_value()?),
                        "empties" if empties.is_none() => empties = Some(map.next_value()?),
                        "record" => return Err(M::Error::duplicate_field("record")),
                        "empties" => return Err(M::Error::duplicate_field("empties")),
                        _ => return Err(M::Error::unknown_field(&field, &["record", "empties"])),
                    }
                }
                let record = record.ok_or_else(|| M::Error::missing_field("record"))?;
                Ok(Sealed { record, empties })
            }
        }
        deserializer.deserialize_map(Object)
    }
}

#[derive(serde::Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
enum Request {
    /// The mode, and the caller's archive with its wrapped keys.
    State {},
    /// Every wrapped copy of the archive key there is to be, in the member's
    /// turn `turn`, in place of the ones there are: all at once, so that no
    /// lost answer leaves the archive without a copy it needs or full of old
    /// ones. The first ones open the archive.
    Keys { keys: Vec<KeyCopy>, turn: i64 },
    /// Records at `position`, where the chain is `chain`; with `after` and
    /// `held`, what they are the records of is acknowledged with them.
    Append {
        position: i64,
        chain: String,
        records: Vec<Sealed>,
        /// The phone has stored its inbox up to here, as `after` of a read
        /// says.
        #[serde(default, deserialize_with = "present")]
        after: Option<i64>,
        #[serde(default, deserialize_with = "strict")]
        held: Option<Held>,
    },
    /// A page of the records from `from`.
    Read {
        #[serde(default, deserialize_with = "present")]
        from: Option<i64>,
        #[serde(default, deserialize_with = "present")]
        limit: Option<i64>,
    },
    /// The caller's archive is deleted, and what was sent to open one in
    /// this turn opens none.
    Delete { turn: i64 },
}

/// A JSON object `{id, wrapped}` and nothing else.
struct KeyCopy {
    id: String,
    wrapped: String,
}

impl<'de> serde::Deserialize<'de> for KeyCopy {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(serde::Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Fields {
            id: String,
            wrapped: String,
        }
        match strict(deserializer)? {
            Some(Fields { id, wrapped }) => Ok(Self { id, wrapped }),
            None => Err(serde::de::Error::missing_field("id")),
        }
    }
}

/// What was held for the phone in `group` is stored there up to `after`, as
/// `after` of the operation `held` of `POST /v2/groups` says.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Held {
    group: String,
    after: i64,
}

/// A field that, when it is there, is an object: serde's form of a struct
/// would also take a list of its values, or null.
pub(crate) fn strict<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: serde::Deserialize<'de>,
{
    struct Object<T>(std::marker::PhantomData<T>);
    impl<'de, T: serde::Deserialize<'de>> serde::de::Visitor<'de> for Object<T> {
        type Value = T;

        fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
            f.write_str("an object")
        }

        fn visit_map<M: serde::de::MapAccess<'de>>(self, map: M) -> Result<T, M::Error> {
            T::deserialize(serde::de::value::MapAccessDeserializer::new(map))
        }
    }
    deserializer
        .deserialize_map(Object(std::marker::PhantomData))
        .map(Some)
}

/// Whether the disk is too full for an archive to keep more: read only for a
/// request that brings records, since every message waits for the lock it is
/// read under.
pub(crate) type DiskFull<'a> = &'a (dyn Fn() -> bool + Sync);

/// The field `archive` of a request that sends a message: records that are
/// stored with it, as `append` stores them.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Rider {
    position: i64,
    chain: String,
    records: Vec<Sealed>,
    /// The last record is the one of the message itself: the server puts
    /// the message's sequence beside it.
    sent: bool,
}

/// The message that records came with.
pub(crate) struct Sent<'a> {
    /// The group it is for; a message to a person has none.
    pub group: Option<&'a str>,
    pub id: &'a str,
    pub sequence: i64,
}

/// The message a record is of: what tells it from the sender's others, and
/// its sequence. The server forgets a message it delivered after 30 days
/// (ADR-0077) and gives a repeat another sequence, so the sequence alone does
/// not say that a message has its record.
struct Own {
    message: Vec<u8>,
    sequence: i64,
}

impl Own {
    fn of(sent: &Sent<'_>) -> Self {
        let mut hash = Sha256::new();
        hash.update(sent.group.unwrap_or_default());
        hash.update([0]);
        hash.update(sent.id);
        Own {
            message: hash.finalize().to_vec(),
            sequence: sent.sequence,
        }
    }
}

/// A `Rider` that is well formed by itself.
pub(crate) struct Riding {
    batch: Batch,
    sent: bool,
}

impl Rider {
    pub(crate) fn checked(self) -> Result<Riding, Failure> {
        Ok(Riding {
            batch: unsealed(self.position, self.chain, self.records)?,
            sent: self.sent,
        })
    }
}

/// Stores the records that came with a message, after the message was given
/// its sequence, now or by an earlier request, and in its transaction: what is
/// refused here refuses the message too. A record that finds no room is no
/// refusal. The answer goes into the message's as `archive`.
pub(crate) async fn ride(
    conn: &mut PgConnection,
    disk: DiskFull<'_>,
    credential: &Credential,
    riding: Riding,
    message: Sent<'_>,
) -> Result<Value, Failure> {
    // Archives whose time is over are gone for this request too. The
    // refusal takes this back with the message; the next request to the
    // archive's own routes, or the sweep, does it for good.
    lapse(conn).await?;
    let (membership, _) = caller(conn, credential).await?;
    let found = settings(conn).await?;
    let archive = archive_of(conn, &membership).await?.ok_or_else(unknown)?;
    let own = riding.sent.then(|| Own::of(&message));
    append(conn, &found, disk(), archive, riding.batch, own).await
}

/// A member's archive: its number, how many records it has, the chain after
/// the last of them and what it counts.
struct Archive {
    number: i64,
    /// The random name of this archive, new for each one a member opens.
    id: Vec<u8>,
    head: i64,
    chain: Vec<u8>,
    bytes: i64,
}

async fn archive_of(
    conn: &mut PgConnection,
    membership: &str,
) -> Result<Option<Archive>, sqlx::Error> {
    /// A row of `id_archives`.
    type Row = (i64, Vec<u8>, i64, Vec<u8>, i64);
    let found: Option<Row> = sqlx::query_as(
        "SELECT archive,id,head,chain,bytes FROM public.id_archives WHERE membership=$1 AND epoch=(SELECT epoch FROM public.id_archive_state WHERE id=1)",
    )
    .bind(membership)
    .fetch_optional(&mut *conn)
    .await?;
    Ok(found.map(|(number, id, head, chain, bytes)| Archive {
        number,
        id,
        head,
        chain,
        bytes,
    }))
}

fn unknown() -> Failure {
    Failure(StatusCode::NOT_FOUND, "archive_unknown")
}

fn stale() -> Failure {
    Failure(StatusCode::CONFLICT, "archive_stale")
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Bytes in canonical standard base64 with padding, 1 to `most` of them.
fn decoded(text: &str, most: usize) -> Result<Vec<u8>, Failure> {
    let bytes = STANDARD.decode(text).map_err(|_| invalid())?;
    if bytes.is_empty() || bytes.len() > most || STANDARD.encode(&bytes) != text {
        return Err(invalid());
    }
    Ok(bytes)
}

/// The numbers of the archives of `membership`, also of one that is over and
/// waits for the sweep. None on a database no server with archives has
/// started on.
pub(crate) async fn numbers(
    conn: &mut PgConnection,
    membership: &str,
) -> Result<Vec<i64>, sqlx::Error> {
    let known: bool = sqlx::query_scalar("SELECT to_regclass('public.id_archives') IS NOT NULL")
        .fetch_one(&mut *conn)
        .await?;
    if !known {
        return Ok(Vec::new());
    }
    sqlx::query_scalar("SELECT archive FROM public.id_archives WHERE membership=$1")
        .bind(membership)
        .fetch_all(&mut *conn)
        .await
}

/// The chain of an archive without records: it names the server, the
/// nickname and the archive's own random name (lowercase hex), so no archive
/// begins like another, also not like an earlier one of the same member.
pub(crate) fn chain_start(realm: &str, pin: &str, identity: &str, id: &str) -> [u8; 32] {
    Sha256::digest(paranoid_key_protocol::transcript(&[
        "paranoid-archive-chain-v1",
        realm,
        pin,
        identity,
        id,
    ]))
    .into()
}

/// The chain after a record whose SHA-256 is `digest`.
pub(crate) fn chain_next(chain: &[u8], digest: &[u8]) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(chain);
    hash.update(digest);
    hash.finalize().into()
}

/// The membership and nickname identity whose main phone the caller is. A
/// linked device (ADR-0069) writes and reads no archive: only the main phone
/// has its key (ADR-0099, "A record goes with the message", point 7).
async fn caller(
    conn: &mut PgConnection,
    credential: &Credential,
) -> Result<(String, String), Failure> {
    sqlx::query_as("SELECT m.membership,m.identity FROM id_memberships m JOIN id_bindings b ON b.account=m.account AND b.membership=m.membership WHERE m.account=$1 AND m.state='active' AND NOT b.retired")
        .bind(&credential.account)
        .fetch_optional(&mut *conn)
        .await?
        .ok_or(Failure(StatusCode::FORBIDDEN, "archive_main_only"))
}

/// The member's turn: it moves on with every change of the member's archive
/// apart from its records (the copies of the key named, the archive opened
/// or deleted) and with every `lapse`. Each of those requests
/// names the turn it was made in, so one that arrives after another change,
/// a repeated one too, changes nothing: the phone reads the state and sees
/// what stands. Records are bound by the chain instead.
async fn turn(
    conn: &mut PgConnection,
    found: &Settings,
    membership: &str,
) -> Result<i64, sqlx::Error> {
    let own: Option<i64> =
        sqlx::query_scalar("SELECT turns FROM public.id_archive_turns WHERE membership=$1")
            .bind(membership)
            .fetch_optional(&mut *conn)
            .await?;
    Ok(found.epoch.saturating_add(own.unwrap_or(0)))
}

/// What `state` and `keys` answer.
async fn described(
    conn: &mut PgConnection,
    found: &Settings,
    membership: &str,
) -> Result<Value, sqlx::Error> {
    let archive = match archive_of(conn, membership).await? {
        Some(archive) => {
            let keys: Vec<(String, Vec<u8>)> = sqlx::query_as(
                "SELECT id,wrapped FROM public.id_archive_keys WHERE archive=$1 ORDER BY id",
            )
            .bind(archive.number)
            .fetch_all(&mut *conn)
            .await?;
            let keys: Vec<Value> = keys
                .into_iter()
                .map(|(id, wrapped)| json!({"id": id, "wrapped": STANDARD.encode(wrapped)}))
                .collect();
            json!({"id": hex(&archive.id), "head": archive.head, "chain": hex(&archive.chain), "bytes": archive.bytes, "keys": keys})
        }
        None => Value::Null,
    };
    // The end is told to a member whose archive it deletes.
    let ends = found.ends().filter(|_| !archive.is_null());
    let turn = turn(conn, found, membership).await?;
    Ok(
        json!({"mode": found.told(), "member_mb": found.member >> 20, "ends": ends, "turn": turn, "archive": archive}),
    )
}

/// `POST /v3/archive`. The caller has committed `lapse`: an archive whose 7
/// days are over is gone for its member too, whatever this request answers.
/// `disk` says that the disk is too full to keep more.
/// The second answer says that an archive was deleted: its records wait for
/// `sweep`.
pub(crate) async fn control(
    conn: &mut PgConnection,
    (realm, pin): (&str, &str),
    disk: bool,
    credential: &Credential,
    body: &[u8],
) -> Result<(Value, bool), Failure> {
    object(body)?;
    let request: Request = serde_json::from_slice(body).map_err(|_| invalid())?;
    let (membership, identity) = caller(conn, credential).await?;
    let found = settings(conn).await?;
    let now = turn(conn, &found, &membership).await?;
    let answer = match request {
        Request::State {} => (described(conn, &found, &membership).await?, false),
        Request::Keys { keys, turn } => {
            let mut ids = std::collections::BTreeSet::new();
            if !(1..=KEYS).contains(&keys.len())
                || !keys.iter().all(|key| hex32(&key.id) && ids.insert(&key.id))
            {
                return Err(invalid());
            }
            let wrapped = keys
                .iter()
                .map(|key| decoded(&key.wrapped, WRAPPED))
                .collect::<Result<Vec<_>, _>>()?;
            if turn != now {
                return Err(stale());
            }
            let number = match archive_of(conn, &membership).await? {
                Some(held) => held.number,
                None if !found.keeps() => return Err(Failure(StatusCode::CONFLICT, "archive_off")),
                None => {
                    // What `lapse` left of an earlier one goes with its keys.
                    sqlx::query("DELETE FROM public.id_archives WHERE membership=$1")
                        .bind(&membership)
                        .execute(&mut *conn)
                        .await?;
                    let mut name = [0u8; 16];
                    rand::rngs::OsRng.fill_bytes(&mut name);
                    sqlx::query_scalar("INSERT INTO public.id_archives(membership,id,epoch,head,chain,bytes) VALUES($1,$2,$3,0,$4,0) RETURNING archive")
                        .bind(&membership)
                        .bind(name.as_slice())
                        .bind(found.epoch)
                        .bind(chain_start(realm, pin, &identity, &hex(&name)).to_vec())
                        .fetch_one(&mut *conn)
                        .await?
                }
            };
            sqlx::query("DELETE FROM public.id_archive_keys WHERE archive=$1")
                .bind(number)
                .execute(&mut *conn)
                .await?;
            for (key, wrapped) in keys.iter().zip(&wrapped) {
                sqlx::query(
                    "INSERT INTO public.id_archive_keys(archive,id,wrapped) VALUES($1,$2,$3)",
                )
                .bind(number)
                .bind(&key.id)
                .bind(wrapped)
                .execute(&mut *conn)
                .await?;
            }
            // Also where they are the ones there were: a request made before
            // this one and still on its way changes nothing.
            turned(conn, &membership).await?;
            (described(conn, &found, &membership).await?, false)
        }
        Request::Append {
            position,
            chain,
            records,
            after,
            held,
        } => {
            let batch = unsealed(position, chain, records)?;
            if after.is_some_and(|after| after < 0)
                || held
                    .as_ref()
                    .is_some_and(|held| held.after < 0 || !hex32(&held.group))
            {
                return Err(invalid());
            }
            let archive = archive_of(conn, &membership).await?.ok_or_else(unknown)?;
            let answer = append(conn, &found, disk, archive, batch, None).await?;
            // Acknowledged also when a record found no room: a record never
            // holds up what it is of.
            if let Some(after) = after {
                crate::message_store::acknowledge(conn, &credential.account, after).await?;
                crate::groups::acknowledge(conn, &credential.account, after).await?;
            }
            if let Some(Held { group, after }) = held {
                crate::groups::release(conn, &credential.account, &group, after).await?;
            }
            (answer, false)
        }
        Request::Read { from, limit } => {
            /// Position, bytes, digest and the message's sequence.
            type Row = (i64, Option<Vec<u8>>, Vec<u8>, Option<i64>);
            let archive = archive_of(conn, &membership).await?.ok_or_else(unknown)?;
            let (from, limit) = (from.unwrap_or(0), limit.unwrap_or(PAGE));
            if !(0..=archive.head).contains(&from) || !(1..=PAGE).contains(&limit) {
                return Err(invalid());
            }
            // The page is cut by its bytes in the database, by the lengths
            // alone: the bytes of a record the page leaves out are not read.
            let rows: Vec<Row> = sqlx::query_as("SELECT position,record,digest,sequence FROM (SELECT position,record,digest,sequence,sum(coalesce(octet_length(record),0)) OVER (ORDER BY position) AS total FROM (SELECT position,record,digest,sequence FROM public.id_archive_records WHERE archive=$1 AND position>=$2 ORDER BY position LIMIT $3) page) counted WHERE total<=$4 OR position=$2 ORDER BY position")
                .bind(archive.number)
                .bind(from)
                .bind(limit)
                .bind(PAGE_BYTES as i64)
                .fetch_all(&mut *conn)
                .await?;
            let page: Vec<Value> = rows
                .into_iter()
                .map(|(position, record, digest, sequence)| {
                    let mut entry = json!({"position": position});
                    match record {
                        Some(bytes) => entry["record"] = STANDARD.encode(bytes).into(),
                        None => entry["digest"] = hex(&digest).into(),
                    }
                    if let Some(sequence) = sequence {
                        entry["sequence"] = sequence.into();
                    }
                    entry
                })
                .collect();
            let next = Some(from + page.len() as i64).filter(|next| *next < archive.head);
            (
                json!({"head": archive.head, "chain": hex(&archive.chain), "records": page, "next": next}),
                false,
            )
        }
        Request::Delete { turn } => {
            if turn != now {
                return Err(stale());
            }
            let gone = sqlx::query("DELETE FROM public.id_archives WHERE membership=$1")
                .bind(&membership)
                .execute(&mut *conn)
                .await?
                .rows_affected()
                > 0;
            // Also without an archive: a request to open one that is still
            // on its way was made for the turn that ends here.
            turned(conn, &membership).await?;
            (json!({"deleted": true}), gone)
        }
    };
    Ok(answer)
}

/// The member's next turn: every request made for the present one is late
/// from now on.
async fn turned(conn: &mut PgConnection, membership: &str) -> Result<(), sqlx::Error> {
    sqlx::query("INSERT INTO public.id_archive_turns(membership,turns) VALUES($1,1) ON CONFLICT(membership) DO UPDATE SET turns=public.id_archive_turns.turns+1")
        .bind(membership)
        .execute(&mut *conn)
        .await?;
    Ok(())
}

/// Ends every archive once the 7 days after keeping was turned off are
/// over, under the caller's `ss_meta` lock; says whether that time had come.
/// One row changes, however many archives there are: they belong to an epoch
/// that is over, count no more and are found by no request, and `sweep`
/// deletes their rows in portions. The caller commits it by itself, apart
/// from a request that may fail.
pub(crate) async fn lapse(conn: &mut PgConnection) -> Result<bool, sqlx::Error> {
    let over = sqlx::query("UPDATE public.id_archive_state SET off_since=NULL,epoch=epoch+1,bytes=0 WHERE id=1 AND mode<>'chats' AND off_since IS NOT NULL AND off_since<=floor(extract(epoch FROM clock_timestamp()))::bigint-$1")
        .bind(OFF_SECONDS)
        .execute(&mut *conn)
        .await?
        .rows_affected()
        > 0;
    Ok(over)
}

/// One record of an `append`: its bytes and the positions it empties.
struct Record {
    bytes: Vec<u8>,
    empties: Option<Vec<i64>>,
}

/// Records at `position`, where the chain is `chain`: at least one.
struct Batch {
    position: i64,
    chain: String,
    records: Vec<Record>,
}

/// The records of an `append` that is well formed by itself, whatever the
/// archive holds.
fn unsealed(position: i64, chain: String, records: Vec<Sealed>) -> Result<Batch, Failure> {
    if position < 0 || !hex32(&chain) || records.is_empty() || records.len() > BATCH {
        return Err(invalid());
    }
    let (mut size, mut named) = (0, 0);
    let mut unsealed = Vec::with_capacity(records.len());
    for (index, sealed) in records.into_iter().enumerate() {
        let bytes = decoded(&sealed.record, LONGEST)?;
        size += bytes.len();
        if let Some(empties) = &sealed.empties {
            // Each names an earlier record, once.
            let own = position.checked_add(index as i64).ok_or_else(invalid)?;
            let mut sorted = empties.clone();
            sorted.sort_unstable();
            sorted.dedup();
            named += empties.len();
            if empties.is_empty()
                || sorted.len() != empties.len()
                || sorted[0] < 0
                || sorted[sorted.len() - 1] >= own
            {
                return Err(invalid());
            }
        } else if bytes.len() < SHORTEST {
            return Err(invalid());
        }
        unsealed.push(Record {
            bytes,
            empties: sealed.empties,
        });
    }
    if size > BATCH_BYTES || named > BATCH_EMPTIES {
        return Err(invalid());
    }
    Ok(Batch {
        position,
        chain,
        records: unsealed,
    })
}

/// What stands for the positions a record empties, in the order it names
/// them: a retry of the record is one that names the same.
fn names(empties: &[i64]) -> Vec<u8> {
    let mut hash = Sha256::new();
    for position in empties {
        hash.update(position.to_be_bytes());
    }
    hash.finalize().to_vec()
}

/// Stores the records of an `append` that the archive does not have yet, up
/// to the first that finds no room. `own` is the message the last record is
/// of, when the request sends that message.
async fn append(
    conn: &mut PgConnection,
    found: &Settings,
    disk: bool,
    mut archive: Archive,
    batch: Batch,
    own: Option<Own>,
) -> Result<Value, Failure> {
    let Batch {
        position,
        chain,
        records,
    } = batch;
    let last = records.len() - 1;
    // A request below the head is a retry: what it has up to the head is
    // what is stored there, or the phone and the server disagree.
    if position > archive.head || (position == archive.head && hex(&archive.chain) != chain) {
        return Err(stale());
    }
    let known = ((archive.head - position) as usize).min(records.len());
    if known > 0 {
        type Row = (Vec<u8>, Option<Vec<u8>>, Option<Vec<u8>>);
        let held: Vec<Row> = sqlx::query_as("SELECT digest,named,message FROM public.id_archive_records WHERE archive=$1 AND position>=$2 ORDER BY position LIMIT $3")
            .bind(archive.number)
            .bind(position)
            .bind(known as i64)
            .fetch_all(&mut *conn)
            .await?;
        // The same bytes that empty the same records: those were checked
        // when they were stored. And the record of a message is the one of
        // that very message.
        let same = held.len() == known
            && held.iter().zip(&records).enumerate().all(
                |(index, ((digest, named, message), record))| {
                    digest.as_slice() == Sha256::digest(&record.bytes).as_slice()
                        && *named == record.empties.as_deref().map(names)
                        && (index != last
                            || own
                                .as_ref()
                                .is_none_or(|own| message.as_ref() == Some(&own.message)))
                },
            );
        if !same {
            return Err(stale());
        }
    }
    // A message has one record: a phone that lost the answer and sealed the
    // record anew, for another position, has it in the archive already.
    if let Some(own) = own.as_ref().filter(|_| known <= last) {
        let recorded: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM public.id_archive_records WHERE archive=$1 AND message=$2)",
        )
        .bind(archive.number)
        .bind(&own.message)
        .fetch_one(&mut *conn)
        .await?;
        if recorded {
            return Err(stale());
        }
    }
    // What the new records empty is checked for all of them before one is
    // stored: a record that empties is never emptied (an emptied record is
    // taken by a restoring phone only with the one that emptied it), so a
    // request with such a record stores nothing, wherever the room ends.
    let mut held = Vec::new();
    for (index, record) in records.iter().enumerate().skip(known) {
        for named in record.empties.iter().flatten() {
            if *named < archive.head {
                held.push(*named);
            } else if records[(*named - position) as usize].empties.is_some() {
                return Err(invalid());
            }
        }
        debug_assert!(position + index as i64 >= archive.head);
    }
    held.sort_unstable();
    held.dedup();
    // The bytes each named record holds, by its position: read once, then
    // kept in step here, so that the shared lock is held for a few
    // statements however many records the request brings.
    let mut live: HashMap<i64, i64> = HashMap::new();
    if !held.is_empty() {
        let rows: Vec<(i64, Option<i32>, bool)> = sqlx::query_as("SELECT position,octet_length(record),named IS NULL FROM public.id_archive_records WHERE archive=$1 AND position=ANY($2)")
            .bind(archive.number)
            .bind(&held)
            .fetch_all(&mut *conn)
            .await?;
        if rows.len() != held.len() || rows.iter().any(|(_, _, plain)| !plain) {
            return Err(invalid());
        }
        for (position, length, _) in rows {
            if let Some(length) = length {
                live.insert(position, i64::from(length));
            }
        }
    }
    let (mut stored, mut full, mut server) = (known, None, found.bytes);
    let (mut positions, mut digests, mut bodies, mut nameds, mut emptied) =
        (Vec::new(), Vec::new(), Vec::new(), Vec::new(), Vec::new());
    let (mut sequences, mut messages) = (Vec::new(), Vec::new());
    for (index, record) in records.into_iter().enumerate().skip(known) {
        let size = record.bytes.len() as i64;
        // What the record empties: the records it names that hold bytes.
        let (mut count, mut freed) = (0, 0);
        for named in record.empties.iter().flatten() {
            if let Some(length) = live.get(named) {
                count += 1;
                freed += length;
            }
        }
        // A deletion of what the archive holds is taken whatever the limits
        // and the mode: it is no longer than `ROW` for each record it
        // empties, each of which is at least `SHORTEST`, so the archive
        // does not grow by it.
        let free = count > 0 && size <= ROW * count;
        let cost = size + ROW;
        if !free {
            full = if !found.keeps() {
                Some("off")
            } else if archive.bytes + cost > found.member {
                Some("member")
            } else if server + cost > found.server {
                Some("server")
            } else if disk {
                Some("disk")
            } else {
                None
            };
            if full.is_some() {
                break;
            }
        }
        let digest = Sha256::digest(&record.bytes);
        for named in record.empties.iter().flatten() {
            if live.remove(named).is_some() {
                emptied.push(*named);
            }
        }
        if record.empties.is_none() {
            live.insert(archive.head, size);
        }
        archive.chain = chain_next(&archive.chain, &digest).to_vec();
        positions.push(archive.head);
        digests.push(digest.to_vec());
        nameds.push(record.empties.as_deref().map(names));
        bodies.push(record.bytes);
        let own = own.as_ref().filter(|_| index == last);
        sequences.push(own.map(|own| own.sequence));
        messages.push(own.map(|own| own.message.clone()));
        archive.head += 1;
        archive.bytes += cost - freed;
        server += cost - freed;
        stored += 1;
    }
    // A retry of what is stored and a request that found no room write
    // nothing.
    if stored > known {
        sqlx::query("INSERT INTO public.id_archive_records(archive,position,digest,record,named,sequence,message) SELECT $1,p,d,r,n,s,m FROM UNNEST($2::bigint[],$3::bytea[],$4::bytea[],$5::bytea[],$6::bigint[],$7::bytea[]) AS t(p,d,r,n,s,m)")
            .bind(archive.number)
            .bind(&positions)
            .bind(&digests)
            .bind(&bodies)
            .bind(&nameds)
            .bind(&sequences)
            .bind(&messages)
            .execute(&mut *conn)
            .await?;
        if !emptied.is_empty() {
            sqlx::query("UPDATE public.id_archive_records SET record=NULL WHERE archive=$1 AND position=ANY($2)")
                .bind(archive.number)
                .bind(&emptied)
                .execute(&mut *conn)
                .await?;
        }
        sqlx::query("UPDATE public.id_archives SET head=$2,chain=$3,bytes=$4 WHERE archive=$1")
            .bind(archive.number)
            .bind(archive.head)
            .bind(&archive.chain)
            .bind(archive.bytes.max(0))
            .execute(&mut *conn)
            .await?;
    }
    Ok(
        json!({"head": archive.head, "chain": hex(&archive.chain), "bytes": archive.bytes.max(0), "stored": stored, "full": full}),
    )
}

/// Brings the tables of an identity-v3 server up to date. A server that never
/// had them keeps nothing, with the limits of a small host.
pub(crate) async fn prepare(pool: &sqlx::PgPool) -> Result<(), sqlx::Error> {
    sqlx::raw_sql(SCHEMA).execute(pool).await?;
    sqlx::query("INSERT INTO public.id_archive_state(id,mode,member_bytes,server_bytes,bytes) VALUES(1,'nothing',$1,$2,0) ON CONFLICT(id) DO NOTHING")
        .bind(MEMBER_MB << 20)
        .bind(SERVER_MB << 20)
        .execute(pool)
        .await?;
    Ok(())
}

/// At start, every hour and when an archive was deleted. Under the `ss_meta`
/// lock: every archive goes 7 days after the administrator turned keeping
/// off, and the archive of a membership that is no longer active (a removed
/// member) goes. Then, without the lock and in portions, the records of
/// every archive that is gone. The answer is the records deleted.
pub(crate) async fn sweep(pool: &sqlx::PgPool) -> Result<u64, sqlx::Error> {
    // One row, whatever the number of archives.
    let mut tx = crate::groups::locked(pool).await?;
    lapse(&mut tx).await?;
    tx.commit().await?;
    // The archives of memberships that are no longer active: looked for
    // without the lock, and deleted under it a portion at a time, each
    // checked again there, so that no message waits for more than one
    // portion.
    loop {
        let found: Vec<i64> = sqlx::query_scalar("SELECT a.archive FROM public.id_archives a WHERE NOT EXISTS(SELECT 1 FROM id_memberships m WHERE m.membership=a.membership AND m.state='active') ORDER BY a.archive LIMIT $1")
            .bind(ARCHIVES)
            .fetch_all(pool)
            .await?;
        if found.is_empty() {
            break;
        }
        let mut tx = crate::groups::locked(pool).await?;
        let deleted = sqlx::query("DELETE FROM public.id_archives a WHERE a.archive=ANY($1) AND NOT EXISTS(SELECT 1 FROM id_memberships m WHERE m.membership=a.membership AND m.state='active')")
            .bind(&found)
            .execute(&mut *tx)
            .await?
            .rows_affected();
        tx.commit().await?;
        // A membership that is active again keeps its archive.
        if deleted == 0 {
            break;
        }
    }
    // The archives of an epoch that is over, with their keys, a portion at a
    // time and without the lock: no request finds them any more.
    loop {
        let portion = sqlx::query("DELETE FROM public.id_archives WHERE archive IN (SELECT archive FROM public.id_archives WHERE epoch<(SELECT epoch FROM public.id_archive_state WHERE id=1) ORDER BY archive LIMIT $1)")
            .bind(ARCHIVES)
            .execute(pool)
            .await?
            .rows_affected();
        if portion == 0 {
            break;
        }
    }
    purge(pool, None).await
}

/// Deletes, without the `ss_meta` lock and in portions, the records of every
/// archive that is gone, or of those among `only`: the operator's
/// `account-delete`, in a process of its own, sees to the archive it deleted
/// and leaves others to the server. The answer is the records deleted.
pub(crate) async fn purge(pool: &sqlx::PgPool, only: Option<&[i64]>) -> Result<u64, sqlx::Error> {
    // The operator's command also runs on a database no server of this
    // release has started on.
    let known: bool =
        sqlx::query_scalar("SELECT to_regclass('public.id_archive_gone') IS NOT NULL")
            .fetch_one(pool)
            .await?;
    if !known {
        return Ok(0);
    }
    let mut swept = 0;
    let gone: Vec<i64> = sqlx::query_scalar("SELECT archive FROM public.id_archive_gone WHERE $1::bigint[] IS NULL OR archive=ANY($1) ORDER BY archive")
        .bind(only)
        .fetch_all(pool)
        .await?;
    for archive in gone {
        loop {
            let portion = sqlx::query("DELETE FROM public.id_archive_records WHERE archive=$1 AND position IN (SELECT position FROM public.id_archive_records WHERE archive=$1 ORDER BY position LIMIT $2)")
                .bind(archive)
                .bind(PORTION)
                .execute(pool)
                .await?
                .rows_affected();
            swept += portion;
            // Two may delete at once (the server and the operator's
            // command): the one that waited for the other's portion deleted
            // nothing while rows are left, and goes on until none is.
            let left: bool = sqlx::query_scalar(
                "SELECT EXISTS(SELECT 1 FROM public.id_archive_records WHERE archive=$1)",
            )
            .bind(archive)
            .fetch_one(pool)
            .await?;
            if !left {
                break;
            }
        }
        sqlx::query("DELETE FROM public.id_archive_gone g WHERE g.archive=$1 AND NOT EXISTS(SELECT 1 FROM public.id_archive_records r WHERE r.archive=g.archive)")
            .bind(archive)
            .execute(pool)
            .await?;
    }
    Ok(swept)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sealed(size: usize, empties: Option<Vec<i64>>) -> Sealed {
        Sealed {
            record: STANDARD.encode(vec![7u8; size]),
            empties,
        }
    }

    #[test]
    fn the_chain_names_its_server_and_nickname_and_every_record_in_order() {
        let start = chain_start(
            "https://192.0.2.1:38444",
            &"a".repeat(64),
            "nick",
            &"1".repeat(32),
        );
        assert_ne!(
            start,
            chain_start(
                "https://192.0.2.2:38444",
                &"a".repeat(64),
                "nick",
                &"1".repeat(32)
            )
        );
        assert_ne!(
            start,
            chain_start(
                "https://192.0.2.1:38444",
                &"b".repeat(64),
                "nick",
                &"1".repeat(32)
            )
        );
        assert_ne!(
            start,
            chain_start(
                "https://192.0.2.1:38444",
                &"a".repeat(64),
                "kcin",
                &"1".repeat(32)
            )
        );
        assert_ne!(
            start,
            chain_start(
                "https://192.0.2.1:38444",
                &"a".repeat(64),
                "nick",
                &"2".repeat(32)
            )
        );
        let (one, two) = (Sha256::digest(b"one"), Sha256::digest(b"two"));
        assert_ne!(
            chain_next(&chain_next(&start, &one), &two),
            chain_next(&chain_next(&start, &two), &one)
        );
    }

    #[test]
    fn an_append_is_well_formed_by_itself() {
        let chain = "0".repeat(64);
        let fine = |records| unsealed(5, chain.clone(), records).is_ok();
        assert!(fine(vec![sealed(SHORTEST, None)]));
        assert!(fine(vec![sealed(LONGEST, None)]));
        assert!(fine(vec![sealed(1, Some(vec![4, 0]))]));
        // A record names what stands before it, also in its own request.
        assert!(fine(vec![sealed(SHORTEST, None), sealed(1, Some(vec![5]))]));
        assert!(!fine(vec![]));
        assert!(!fine(vec![sealed(SHORTEST - 1, None)]));
        assert!(!fine(vec![sealed(LONGEST + 1, None)]));
        assert!(!fine(vec![sealed(1, Some(vec![]))]));
        assert!(!fine(vec![sealed(1, Some(vec![5]))]));
        assert!(!fine(vec![sealed(1, Some(vec![-1]))]));
        assert!(!fine(vec![sealed(1, Some(vec![3, 3]))]));
        assert!(!fine((0..=BATCH).map(|_| sealed(SHORTEST, None)).collect()));
        assert!(!fine((0..6).map(|_| sealed(LONGEST, None)).collect()));
        assert!(fine((0..5).map(|_| sealed(LONGEST, None)).collect()));
        assert!(unsealed(-1, chain.clone(), vec![sealed(SHORTEST, None)]).is_err());
        assert!(unsealed(0, "xyz".to_owned(), vec![sealed(SHORTEST, None)]).is_err());
        // Not canonical base64.
        let loose = Sealed {
            record: format!("{}\n", STANDARD.encode(vec![7u8; SHORTEST])),
            empties: None,
        };
        assert!(!fine(vec![loose]));
    }

    #[test]
    fn requests_are_strict() {
        let parsed = |body: &str| {
            object(body.as_bytes()).is_ok() && serde_json::from_str::<Request>(body).is_ok()
        };
        assert!(parsed(r#"{"op":"state"}"#));
        assert!(parsed(r#"{"op":"read"}"#));
        assert!(parsed(r#"{"op":"read","from":3,"limit":10}"#));
        assert!(parsed(r#"{"op":"delete","turn":1}"#));
        assert!(parsed(
            r#"{"op":"keys","keys":[{"wrapped":"2","id":"1"}],"turn":0}"#
        ));
        assert!(parsed(
            r#"{"op":"append","position":0,"chain":"","records":[{"record":"cg=="},{"empties":[1],"record":"cg=="}]}"#
        ));
        assert!(parsed(
            r#"{"op":"append","position":0,"chain":"","records":[],"after":3,"held":{"group":"","after":4}}"#
        ));
        for body in [
            r#"{"op":"append","position":0,"chain":"","records":[],"after":null}"#,
            r#"{"op":"append","position":0,"chain":"","records":[],"held":null}"#,
            r#"{"op":"append","position":0,"chain":"","records":[],"held":["",4]}"#,
            r#"{"op":"append","position":0,"chain":"","records":[],"held":{"group":""}}"#,
            r#"{"op":"append","position":0,"chain":"","records":[],"held":{"group":"","after":4,"x":1}}"#,
            r#"{"op":"append","position":0,"chain":"","records":[],"sent":true}"#,
            r#"{"op":"state","x":1}"#,
            r#"{"op":"read","from":null}"#,
            r#"{"op":"read","limit":null}"#,
            r#"{"op":"erase"}"#,
            r#"["state"]"#,
            r#"{"op":"delete"}"#,
            r#"{"op":"delete","turn":null}"#,
            r#"{"op":"delete","turn":1,"archive":"1"}"#,
            r#"{"op":"keys","keys":[]}"#,
            r#"{"op":"keys","keys":[],"turn":"0"}"#,
            r#"{"op":"keys","keys":[],"turn":0,"id":"1"}"#,
            r#"{"op":"keys","keys":null,"turn":0}"#,
            r#"{"op":"keys","keys":[["1","2"]],"turn":0}"#,
            r#"{"op":"keys","keys":[null],"turn":0}"#,
            r#"{"op":"keys","keys":[{"id":"1"}],"turn":0}"#,
            r#"{"op":"keys","keys":[{"id":"1","id":"1","wrapped":"2"}],"turn":0}"#,
            r#"{"op":"keys","keys":[{"id":"1","wrapped":"2","x":1}],"turn":0}"#,
            r#"{"op":"key","id":"1","wrapped":"2","turn":0}"#,
            r#"{"op":"unkey","id":"1","turn":0}"#,
            r#"{"op":"append","position":0,"chain":"","records":{}}"#,
            r#"{"op":"append","position":0,"chain":"","records":[["cg=="]]}"#,
            r#"{"op":"append","position":0,"chain":"","records":[{"record":"cg==","record":"cg=="}]}"#,
            r#"{"op":"append","position":0,"chain":"","records":[{"record":"cg==","empties":[1],"empties":[2]}]}"#,
            r#"{"op":"append","position":0,"chain":"","records":[{"record":"cg==","empties":null}]}"#,
            r#"{"op":"append","position":0,"chain":"","records":[{"record":"cg==","x":1}]}"#,
            r#"{"op":"append","position":0,"chain":"","records":[{"empties":[1]}]}"#,
            r#"{}"#,
        ] {
            assert!(!parsed(body), "{body}");
        }
        #[derive(serde::Deserialize)]
        struct Sending {
            #[serde(default, deserialize_with = "strict")]
            archive: Option<Rider>,
        }
        let rides = |archive: &str| {
            serde_json::from_str::<Sending>(&format!(r#"{{"archive":{archive}}}"#))
                .is_ok_and(|sending| sending.archive.is_some())
        };
        assert!(serde_json::from_str::<Sending>("{}").is_ok_and(|s| s.archive.is_none()));
        assert!(rides(
            r#"{"position":0,"chain":"","records":[],"sent":false}"#
        ));
        for archive in [
            "null",
            r#"[0,"",[],true]"#,
            r#"{"position":0,"chain":"","records":[]}"#,
            r#"{"position":0,"chain":"","records":[],"sent":null}"#,
            r#"{"position":0,"chain":"","records":[],"sent":true,"sent":true}"#,
            r#"{"position":0,"chain":"","records":[],"sent":true,"after":1}"#,
            r#"{"position":0,"chain":"","records":[["cg=="]],"sent":true}"#,
        ] {
            assert!(!rides(archive), "{archive}");
        }
        let changed = |body: &str| {
            object(body.as_bytes()).is_ok() && serde_json::from_str::<Change>(body).is_ok()
        };
        assert!(changed("{}"));
        assert!(changed(r#"{"mode":"chats","member_mb":1,"server_mb":2}"#));
        for body in [
            r#"{"mode":null}"#,
            r#"{"member_mb":"1"}"#,
            r#"{"x":1}"#,
            "[]",
        ] {
            assert!(!changed(body), "{body}");
        }
    }
}
