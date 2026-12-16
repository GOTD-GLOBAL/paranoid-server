//! Signals between contacts: typing, online and last seen (ADR-0039).
//!
//! The server forwards sealed bytes and reads none of them. A live signal
//! (`kept: false`) lives in memory only: it waits at most `LIVE` for its
//! recipient's next answer that asks for signals, one per sender, and is gone
//! once it was in an answer. A kept signal is a last seen note: one row per
//! sender and recipient in `ss_signal_notes`, with the highest version it was
//! given, served until the recipient acknowledges that version.
//!
//! Nothing here is a message: a signal never wakes a phone by push, never
//! gets a sequence or a record, and never counts against the message quotas.
//! A live signal ends the recipient's waiting `GET /v2/events` that asked
//! for signals; a kept note never ends a wait.
use crate::{invalid, Failure};
use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Value};
use sqlx::{PgConnection, PgPool};
use std::{
    collections::{HashMap, HashSet, VecDeque},
    sync::{Mutex, PoisonError},
    time::{Duration, Instant},
};

/// Additive and idempotent, run at every start of an identity-v3 server.
pub(crate) const SCHEMA: &str = "CREATE TABLE IF NOT EXISTS ss_signal_totals(sender TEXT PRIMARY KEY,rows BIGINT NOT NULL CHECK(rows>=0)); CREATE TABLE IF NOT EXISTS ss_signal_notes(sender TEXT NOT NULL,recipient TEXT NOT NULL,version BIGINT NOT NULL CHECK(version>0),ciphertext BYTEA,updated BIGINT NOT NULL CHECK(updated>0),PRIMARY KEY(sender,recipient)); CREATE INDEX IF NOT EXISTS ss_signal_notes_waiting ON ss_signal_notes(recipient,updated) WHERE ciphertext IS NOT NULL; CREATE INDEX IF NOT EXISTS ss_signal_notes_updated ON ss_signal_notes(updated)";

/// The totals row of the whole server in `ss_signal_totals`; accounts are
/// 64 hex digits, so it cannot be one.
const SERVER: &str = "server";

/// Signals in one request, and kept and live ones in one answer.
pub(crate) const BATCH: usize = 64;
/// Body of `POST /v2/signals`: 64 signals of 256 bytes and 64
/// acknowledgements, with room for their JSON.
pub(crate) const BODY_LIMIT: usize = 40960;
/// Bytes of one signal after base64 decoding.
pub(crate) const SIZE: usize = 256;
/// How long a live signal waits for an answer that takes it.
pub(crate) const LIVE: Duration = Duration::from_secs(15);
/// Live signals kept in memory for one recipient; the oldest goes.
pub(crate) const PER_RECIPIENT: usize = 64;
/// Signals a sender may send in a minute, in all and to one recipient.
pub(crate) const PER_SENDER: u32 = 120;
pub(crate) const PER_PAIR: u32 = 20;
/// Rows of kept notes per sender and per server; a new pair beyond them gets
/// `limit`, and no row is evicted for it.
pub(crate) const SENDER_ROWS: i64 = 4000;
pub(crate) const SERVER_ROWS: i64 = 2_000_000;
/// A row goes this long after its last note.
pub(crate) const KEPT_SECONDS: i64 = 30 * 24 * 3600;
/// A wait that only live signals end is answered at most this often.
pub(crate) const LIVE_ANSWERS: Duration = Duration::from_secs(1);
/// Versions are JSON numbers every client reads exactly.
const MAX_VERSION: i64 = (1 << 53) - 1;
const MINUTE: Duration = Duration::from_secs(60);

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

/// Body of `POST /v2/signals`. Serde would also take a struct written as
/// an array of its fields, and `null` for a missing `version`: `shaped`
/// refuses both before it is read.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    #[serde(default)]
    signals: Vec<Signal>,
    #[serde(default)]
    ack: Vec<Ack>,
}
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Signal {
    recipient: String,
    ciphertext: String,
    kept: bool,
    #[serde(default)]
    version: Option<i64>,
}
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Ack {
    sender: String,
    version: i64,
}

/// A live signal waiting for its recipient.
struct Entry {
    sender: String,
    bytes: Vec<u8>,
    at: Instant,
    /// The order of its request (`Live::order`).
    order: u64,
}

/// A count in a fixed minute.
#[derive(Clone, Copy)]
struct Window {
    start: Instant,
    count: u32,
}
impl Window {
    fn fresh(&self, now: Instant) -> bool {
        now.duration_since(self.start) < MINUTE
    }
}

#[derive(Default)]
struct State {
    /// Live signals per recipient, oldest first, one per sender.
    boxes: HashMap<String, VecDeque<Entry>>,
    senders: HashMap<String, Window>,
    pairs: HashMap<(String, String), Window>,
    /// The accounts whose waiting `GET /v2/events` asked for signals.
    listening: HashSet<String>,
    /// When an answer last carried live signals to an account.
    answered: HashMap<String, Instant>,
    /// The order of the last live signal kept per sender and recipient, and
    /// when it was kept: one of an earlier request that comes late is not
    /// kept after it (`Live::order`).
    published: HashMap<(String, String), (u64, Instant)>,
    /// The order the next request's live signals get.
    next: u64,
    swept: Option<Instant>,
}
impl State {
    /// Forgets what has expired, at most once in `LIVE` unless `always`:
    /// what this keeps is bounded by the accounts that sent or got a signal
    /// in the last minute.
    fn sweep(&mut self, now: Instant, always: bool) {
        if !always
            && self
                .swept
                .is_some_and(|swept| now.duration_since(swept) < LIVE)
        {
            return;
        }
        self.swept = Some(now);
        self.boxes.retain(|_, entries| {
            entries.retain(|entry| now.duration_since(entry.at) < LIVE);
            !entries.is_empty()
        });
        self.senders.retain(|_, window| window.fresh(now));
        self.pairs.retain(|_, window| window.fresh(now));
        self.answered
            .retain(|_, at| now.duration_since(*at) < LIVE_ANSWERS);
        self.published
            .retain(|_, (_, at)| now.duration_since(*at) < LIVE);
    }

    /// Keeps a live signal for `recipient`, replacing the sender's earlier
    /// one, unless one of a later order was kept; says whether the
    /// recipient's waiting request asked for signals and should be woken.
    /// Only the first signal that waits wakes it: the woken request looks
    /// again when they are due (`due_in`), so the signals that come before
    /// then join that answer without a wake of their own.
    fn keep(
        &mut self,
        sender: &str,
        recipient: &str,
        bytes: Vec<u8>,
        order: u64,
        now: Instant,
    ) -> bool {
        let pair = (sender.to_owned(), recipient.to_owned());
        if self
            .published
            .get(&pair)
            .is_some_and(|(kept, at)| *kept > order && now.duration_since(*at) < LIVE)
        {
            return false;
        }
        self.published.insert(pair, (order, now));
        // A recipient's signals stay in the order of their requests' commits,
        // whenever each was kept: the oldest of them goes beyond the limit.
        let entries = self.boxes.entry(recipient.to_owned()).or_default();
        let first = !entries
            .iter()
            .any(|entry| now.duration_since(entry.at) < LIVE);
        entries.retain(|entry| entry.sender != sender && now.duration_since(entry.at) < LIVE);
        let place = entries.partition_point(|entry| entry.order <= order);
        entries.insert(
            place,
            Entry {
                sender: sender.to_owned(),
                bytes,
                at: now,
                order,
            },
        );
        while entries.len() > PER_RECIPIENT {
            entries.pop_front();
        }
        first && self.listening.contains(recipient)
    }
}

/// The live signals in memory, the per-minute budgets and who listens.
#[derive(Default)]
pub(crate) struct Live {
    state: Mutex<State>,
}

impl Live {
    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Forgets what has expired; the server calls it every few seconds, so
    /// that a live signal nobody takes leaves memory after `LIVE` also when
    /// nothing else is sent.
    pub(crate) fn expire(&self) {
        self.lock().sweep(Instant::now(), true);
    }

    /// Forgets every live signal from or to `account`: the server no longer
    /// serves it (a deleted account, a replaced phone, a removed member).
    pub(crate) fn forget(&self, account: &str) {
        let mut state = self.lock();
        state.boxes.remove(account);
        state.boxes.retain(|_, entries| {
            entries.retain(|entry| entry.sender != account);
            !entries.is_empty()
        });
    }

    /// Takes one signal from `sender` to `recipient` into the minute's
    /// budgets; `false` when either is spent, which leaves both as they were.
    fn admit(&self, sender: &str, recipient: &str) -> bool {
        let now = Instant::now();
        let mut state = self.lock();
        state.sweep(now, false);
        let pair = (sender.to_owned(), recipient.to_owned());
        let current = |window: Option<&Window>| match window {
            Some(window) if window.fresh(now) => *window,
            _ => Window {
                start: now,
                count: 0,
            },
        };
        let mut own = current(state.senders.get(sender));
        let mut both = current(state.pairs.get(&pair));
        if own.count >= PER_SENDER || both.count >= PER_PAIR {
            return false;
        }
        own.count += 1;
        both.count += 1;
        state.senders.insert(sender.to_owned(), own);
        state.pairs.insert(pair, both);
        true
    }

    /// The order of a request's live signals. It is taken while the
    /// request holds the `ss_meta` lock, so orders follow the commits; the
    /// signals are kept after the commit (`publish`), and one that comes
    /// late does not replace a later one.
    pub(crate) fn order(&self) -> u64 {
        let mut state = self.lock();
        state.next += 1;
        state.next
    }

    /// Keeps the live signals of one committed request, all at once, in the
    /// order sent; gives the recipients whose waiting request asked for
    /// signals and is to be woken.
    pub(crate) fn publish(
        &self,
        sender: &str,
        order: u64,
        signals: Vec<(String, Vec<u8>)>,
    ) -> Vec<String> {
        let mut state = self.lock();
        // Read under the lock: a signal that expired while this waited for
        // it must not count as one that still waits (`State::keep`).
        let now = Instant::now();
        let mut wake: Vec<String> = Vec::new();
        for (recipient, bytes) in signals {
            if state.keep(sender, &recipient, bytes, order, now) && !wake.contains(&recipient) {
                wake.push(recipient);
            }
        }
        wake
    }

    /// `publish` of one signal, in an order of its own.
    #[cfg(test)]
    fn keep(&self, sender: &str, recipient: &str, bytes: Vec<u8>) -> bool {
        let order = self.order();
        !self
            .publish(sender, order, vec![(recipient.to_owned(), bytes)])
            .is_empty()
    }

    /// Whether an answer to `account` may carry live signals now: it has
    /// some, and no answer carried any in the last `LIVE_ANSWERS`.
    pub(crate) fn due(&self, account: &str) -> bool {
        let now = Instant::now();
        let state = self.lock();
        let waiting = state.boxes.get(account).is_some_and(|entries| {
            entries
                .iter()
                .any(|entry| now.duration_since(entry.at) < LIVE)
        });
        waiting
            && !state
                .answered
                .get(account)
                .is_some_and(|at| now.duration_since(*at) < LIVE_ANSWERS)
    }

    /// How long until live signals waiting for `account` are `due`; `None`
    /// when none wait.
    pub(crate) fn due_in(&self, account: &str) -> Option<Duration> {
        let now = Instant::now();
        let state = self.lock();
        state
            .boxes
            .get(account)?
            .iter()
            .any(|entry| now.duration_since(entry.at) < LIVE)
            .then(|| {
                state.answered.get(account).map_or(Duration::ZERO, |at| {
                    LIVE_ANSWERS.saturating_sub(now.duration_since(*at))
                })
            })
    }

    /// The live signals for `account`, oldest first, if they are `due`; they
    /// are gone from memory once taken. The caller marks the answer that
    /// carries any of them (`answered`).
    fn take(&self, account: &str) -> Vec<(String, Vec<u8>)> {
        if !self.due(account) {
            return Vec::new();
        }
        let now = Instant::now();
        let mut state = self.lock();
        let Some(entries) = state.boxes.remove(account) else {
            return Vec::new();
        };
        entries
            .into_iter()
            .filter(|entry| now.duration_since(entry.at) < LIVE)
            .map(|entry| (entry.sender, entry.bytes))
            .collect()
    }

    /// An answer to `account` carried live signals: the next may carry
    /// them only after `LIVE_ANSWERS`.
    fn answered(&self, account: &str) {
        self.lock()
            .answered
            .insert(account.to_owned(), Instant::now());
    }

    /// `account`'s waiting request asks for signals until the guard is
    /// dropped.
    pub(crate) fn listen<'a>(&'a self, account: &str) -> Listening<'a> {
        self.lock().listening.insert(account.to_owned());
        Listening {
            live: self,
            account: account.to_owned(),
        }
    }
}

pub(crate) struct Listening<'a> {
    live: &'a Live,
    account: String,
}
impl Drop for Listening<'_> {
    fn drop(&mut self) {
        self.live.lock().listening.remove(&self.account);
    }
}

/// Whether `body` is an object whose lists hold only objects, none with a
/// `version` that is not a number.
fn shaped(body: &[u8]) -> bool {
    let Ok(Value::Object(top)) = serde_json::from_slice::<Value>(body) else {
        return false;
    };
    top.values().all(|list| {
        list.as_array().is_some_and(|items| {
            items.iter().all(|item| {
                item.as_object().is_some_and(|fields| {
                    fields
                        .get("version")
                        .is_none_or(serde_json::Value::is_number)
                })
            })
        })
    })
}

fn canonical(text: &str) -> Option<Vec<u8>> {
    let bytes = STANDARD.decode(text).ok()?;
    (!bytes.is_empty() && bytes.len() <= SIZE && STANDARD.encode(&bytes) == text).then_some(bytes)
}

fn version_valid(version: i64) -> bool {
    (1..=MAX_VERSION).contains(&version)
}

/// What `POST /v2/signals` did: the answer, and the live signals to keep
/// once its transaction is committed (`Live::publish`), with their order. A
/// request that failed keeps none: nothing of it is seen.
pub(crate) struct Posted {
    pub answer: Value,
    pub live: Vec<(String, Vec<u8>)>,
    pub order: u64,
}

/// `POST /v2/signals`, in the caller's transaction, which holds the `ss_meta`
/// lock and has checked the caller's session and binding.
pub(crate) async fn post(
    conn: &mut PgConnection,
    live: &Live,
    sender: &str,
    body: &[u8],
) -> Result<Posted, Failure> {
    if !shaped(body) {
        return Err(invalid());
    }
    let request: Request = serde_json::from_slice(body).map_err(|_| invalid())?;
    if request.signals.len() > BATCH || request.ack.len() > BATCH {
        return Err(invalid());
    }
    let mut checked = Vec::with_capacity(request.signals.len());
    for signal in request.signals {
        let bytes = canonical(&signal.ciphertext).ok_or_else(invalid)?;
        let version_fits = match (signal.kept, signal.version) {
            (true, Some(version)) => version_valid(version),
            (false, None) => true,
            _ => false,
        };
        if !paranoid_key_protocol::hex32(&signal.recipient)
            || signal.recipient == sender
            || !version_fits
        {
            return Err(invalid());
        }
        checked.push((signal.recipient, bytes, signal.version));
    }
    for ack in &request.ack {
        if !paranoid_key_protocol::hex32(&ack.sender) || !version_valid(ack.version) {
            return Err(invalid());
        }
    }
    let recipients: Vec<&str> = checked.iter().map(|s| s.0.as_str()).collect();
    let members: HashSet<String> = sqlx::query_scalar(
        "SELECT account FROM ss_accounts WHERE account=ANY($1) AND mode='active'",
    )
    .bind(&recipients)
    .fetch_all(&mut *conn)
    .await?
    .into_iter()
    .collect();
    let mut results = Vec::with_capacity(checked.len());
    let mut kept_live = Vec::new();
    let mut places = Places::new(sender, now());
    for (recipient, bytes, version) in checked {
        if !members.contains(&recipient) {
            results.push("gone");
            continue;
        }
        if !live.admit(sender, &recipient) {
            results.push("limit");
            continue;
        }
        let Some(version) = version else {
            kept_live.push((recipient, bytes));
            results.push("ok");
            continue;
        };
        results.push(note(&mut *conn, &mut places, &recipient, version, &bytes).await?);
    }
    places.store(&mut *conn).await?;
    if !request.ack.is_empty() {
        let (senders, versions): (Vec<String>, Vec<i64>) = request
            .ack
            .into_iter()
            .map(|ack| (ack.sender, ack.version))
            .unzip();
        sqlx::query("UPDATE ss_signal_notes n SET ciphertext=NULL FROM unnest($1::text[],$2::bigint[]) AS a(sender,version) WHERE n.sender=a.sender AND n.recipient=$3 AND n.version=a.version")
            .bind(&senders)
            .bind(&versions)
            .bind(sender)
            .execute(&mut *conn)
            .await?;
    }
    Ok(Posted {
        answer: json!({ "results": results }),
        live: kept_live,
        order: live.order(),
    })
}

/// The places of one request's new notes. They are counted in
/// `ss_signal_totals`, kept with every row written, so no request counts
/// the table: read once a request needs a place, kept here while it
/// stores, and written back once (`store`). A row past its 30 days is gone
/// for the version check and for the places even before the hourly sweep:
/// the sender's own go with its first new pair, the server's when they
/// would refuse one.
struct Places {
    sender: String,
    now: i64,
    /// The server's rows and the sender's, once read.
    read: Option<(i64, i64)>,
    added: i64,
    /// Whether the server's expired rows went in this request already.
    swept: bool,
}
impl Places {
    fn new(sender: &str, now: i64) -> Self {
        Self {
            sender: sender.to_owned(),
            now,
            read: None,
            added: 0,
            swept: false,
        }
    }

    fn cut(&self) -> i64 {
        self.now - KEPT_SECONDS
    }

    /// Whether one more row fits; it is counted when it does.
    async fn take(&mut self, conn: &mut PgConnection) -> Result<bool, sqlx::Error> {
        let (mut server, own) = match self.read {
            Some(read) => read,
            None => {
                expire(conn, Some(&self.sender), self.cut()).await?;
                totals(conn, &self.sender).await?
            }
        };
        if server >= SERVER_ROWS && own < SENDER_ROWS && !self.swept {
            self.swept = true;
            if expire(conn, None, self.cut()).await? > 0 {
                server = totals(conn, &self.sender).await?.0 + self.added;
            }
        }
        if own >= SENDER_ROWS || server >= SERVER_ROWS {
            self.read = Some((server, own));
            return Ok(false);
        }
        self.read = Some((server + 1, own + 1));
        self.added += 1;
        Ok(true)
    }

    /// Writes the rows added to the totals.
    async fn store(&self, conn: &mut PgConnection) -> Result<(), sqlx::Error> {
        if self.added > 0 {
            sqlx::query("INSERT INTO ss_signal_totals VALUES($1,$3),($2,$3) ON CONFLICT(sender) DO UPDATE SET rows=ss_signal_totals.rows+EXCLUDED.rows")
                .bind(SERVER)
                .bind(&self.sender)
                .bind(self.added)
                .execute(&mut *conn)
                .await?;
        }
        Ok(())
    }
}

/// Deletes the rows past `cut`, of `sender` or of everyone, and takes them
/// off the totals of their senders and of the server; gives how many went.
async fn expire(
    conn: &mut PgConnection,
    sender: Option<&str>,
    cut: i64,
) -> Result<i64, sqlx::Error> {
    let gone: i64 = sqlx::query_scalar("WITH gone AS (DELETE FROM ss_signal_notes WHERE updated<=$1 AND ($2::text IS NULL OR sender=$2) RETURNING sender), per AS (SELECT sender,count(*) AS n FROM gone GROUP BY sender UNION ALL SELECT $3,count(*) FROM gone), changed AS (UPDATE ss_signal_totals t SET rows=t.rows-per.n FROM per WHERE t.sender=per.sender AND per.n>0) SELECT count(*) FROM gone")
        .bind(cut)
        .bind(sender)
        .bind(SERVER)
        .fetch_one(&mut *conn)
        .await?;
    Ok(gone)
}

/// Stores a kept note above the version its pair holds.
async fn note(
    conn: &mut PgConnection,
    places: &mut Places,
    recipient: &str,
    version: i64,
    bytes: &[u8],
) -> Result<&'static str, Failure> {
    let held: Option<i64> = sqlx::query_scalar(
        "SELECT version FROM ss_signal_notes WHERE sender=$1 AND recipient=$2 AND updated>$3",
    )
    .bind(&places.sender)
    .bind(recipient)
    .bind(places.cut())
    .fetch_optional(&mut *conn)
    .await?;
    match held {
        Some(stored) if version <= stored => return Ok("stale"),
        Some(_) => {
            sqlx::query("UPDATE ss_signal_notes SET version=$3,ciphertext=$4,updated=$5 WHERE sender=$1 AND recipient=$2")
                .bind(&places.sender)
                .bind(recipient)
                .bind(version)
                .bind(bytes)
                .bind(places.now)
                .execute(&mut *conn)
                .await?;
            return Ok("ok");
        }
        None => {}
    }
    // A new pair, or one whose row has expired (and went with the
    // sender's expired rows): it needs a place.
    if !places.take(conn).await? {
        return Ok("limit");
    }
    sqlx::query("INSERT INTO ss_signal_notes VALUES($1,$2,$3,$4,$5)")
        .bind(&places.sender)
        .bind(recipient)
        .bind(version)
        .bind(bytes)
        .bind(places.now)
        .execute(&mut *conn)
        .await?;
    Ok("ok")
}

/// The rows of the whole server, then of `sender`.
async fn totals(conn: &mut PgConnection, sender: &str) -> Result<(i64, i64), sqlx::Error> {
    let found: Vec<(String, i64)> =
        sqlx::query_as("SELECT sender,rows FROM ss_signal_totals WHERE sender=$1 OR sender=$2")
            .bind(SERVER)
            .bind(sender)
            .fetch_all(&mut *conn)
            .await?;
    let of = |name: &str| {
        found
            .iter()
            .find(|row| row.0 == name)
            .map_or(0, |row| row.1)
    };
    Ok((of(SERVER), of(sender)))
}

/// Counts the totals again from the table.
async fn recount(conn: &mut PgConnection) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM ss_signal_totals")
        .execute(&mut *conn)
        .await?;
    sqlx::query(
        "INSERT INTO ss_signal_totals SELECT sender,count(*) FROM ss_signal_notes GROUP BY sender",
    )
    .execute(&mut *conn)
    .await?;
    sqlx::query("INSERT INTO ss_signal_totals SELECT $1,count(*) FROM ss_signal_notes")
        .bind(SERVER)
        .execute(&mut *conn)
        .await?;
    Ok(())
}

/// The `signals` of an answer to `GET /v2/messages` or `/v2/events` with
/// `signals=1`: the kept notes that wait for `account` and its live signals,
/// if they are due, at most `BATCH` of each.
pub(crate) async fn answer(
    conn: &mut PgConnection,
    live: &Live,
    account: &str,
) -> Result<Value, Failure> {
    let kept: Vec<(String, i64, Vec<u8>)> = sqlx::query_as(
        "SELECT n.sender,n.version,n.ciphertext FROM ss_signal_notes n WHERE n.recipient=$1 AND n.ciphertext IS NOT NULL AND n.updated>$2 AND EXISTS(SELECT 1 FROM ss_accounts a WHERE a.account=n.sender AND a.mode='active') ORDER BY n.updated,n.sender LIMIT $3",
    )
    .bind(account)
    .bind(now() - KEPT_SECONDS)
    .bind(BATCH as i64)
    .fetch_all(&mut *conn)
    .await?;
    let mut signals: Vec<Value> = kept
        .into_iter()
        .map(|(sender, version, bytes)| {
            json!({"sender": sender, "ciphertext": STANDARD.encode(bytes), "kept": true, "version": version})
        })
        .collect();
    // A sender whose service ended after it sent is forgotten then
    // (`Live::forget`); this covers one that ended while this answer is made.
    let taken = live.take(account);
    let senders: Vec<&str> = taken.iter().map(|(sender, _)| sender.as_str()).collect();
    let active: HashSet<String> = if senders.is_empty() {
        HashSet::new()
    } else {
        sqlx::query_scalar(
            "SELECT account FROM ss_accounts WHERE account=ANY($1) AND mode='active'",
        )
        .bind(&senders)
        .fetch_all(&mut *conn)
        .await?
        .into_iter()
        .collect()
    };
    let before = signals.len();
    signals.extend(
        taken
            .into_iter()
            .filter(|(sender, _)| active.contains(sender))
            .map(|(sender, bytes)| {
                json!({"sender": sender, "ciphertext": STANDARD.encode(bytes), "kept": false})
            }),
    );
    if signals.len() > before {
        live.answered(account);
    }
    Ok(Value::Array(signals))
}

/// Whether an answer's `signals` carry a live one.
pub(crate) fn carries_live(answer: &Value) -> bool {
    answer["signals"]
        .as_array()
        .is_some_and(|signals| signals.iter().any(|s| s["kept"] == false))
}

/// The rows that go: past their 30 days (`$1`), or of an account that is no
/// longer active (a replaced phone, a removed member).
macro_rules! swept {
    () => {
        "(n.updated<=$1 OR NOT EXISTS(SELECT 1 FROM ss_accounts a WHERE a.account=n.sender AND a.mode='active') OR NOT EXISTS(SELECT 1 FROM ss_accounts a WHERE a.account=n.recipient AND a.mode='active'))"
    };
}

/// Rows the hourly sweep deletes under one hold of the `ss_meta` lock.
const SWEEP_PORTION: i64 = 1000;

/// At start: the rows that go (`swept!`) go at once, under the `ss_meta`
/// lock, and the totals are counted again from the table.
pub(crate) async fn sweep(pool: &PgPool) -> Result<u64, sqlx::Error> {
    let mut tx = pool.begin().await?;
    sqlx::query("SELECT id FROM ss_meta WHERE id=1 FOR UPDATE")
        .execute(&mut *tx)
        .await?;
    let swept = sqlx::query(concat!("DELETE FROM ss_signal_notes n WHERE ", swept!()))
        .bind(now() - KEPT_SECONDS)
        .execute(&mut *tx)
        .await?;
    recount(&mut tx).await?;
    tx.commit().await?;
    Ok(swept.rows_affected())
}

/// Every hour: the rows that go are found without the lock, walking the
/// table once in the order of its key, and deleted in portions of
/// `SWEEP_PORTION`, each under the `ss_meta` lock and taken off the totals
/// of its senders and of the server, as a request's `expire` does. No pass
/// holds the lock for a scan of the whole table.
pub(crate) async fn sweep_portions(pool: &PgPool) -> Result<u64, sqlx::Error> {
    let mut swept = 0;
    let cut = now() - KEPT_SECONDS;
    let mut after = (String::new(), String::new());
    loop {
        let found: Vec<(String, String)> = sqlx::query_as(concat!(
            "SELECT n.sender,n.recipient FROM ss_signal_notes n WHERE (n.sender,n.recipient)>($3,$4) AND ",
            swept!(),
            " ORDER BY n.sender,n.recipient LIMIT $2"
        ))
        .bind(cut)
        .bind(SWEEP_PORTION)
        .bind(&after.0)
        .bind(&after.1)
        .fetch_all(pool)
        .await?;
        let Some(last) = found.last() else {
            return Ok(swept);
        };
        after = last.clone();
        let (senders, recipients): (Vec<String>, Vec<String>) = found.iter().cloned().unzip();
        let mut tx = pool.begin().await?;
        sqlx::query("SELECT id FROM ss_meta WHERE id=1 FOR UPDATE")
            .execute(&mut *tx)
            .await?;
        // A row is checked again under the lock: a note given since it was
        // found keeps it.
        let gone: i64 = sqlx::query_scalar(concat!(
            "WITH gone AS (DELETE FROM ss_signal_notes n USING unnest($2::text[],$3::text[]) AS k(sender,recipient) WHERE n.sender=k.sender AND n.recipient=k.recipient AND ",
            swept!(),
            " RETURNING n.sender), per AS (SELECT sender,count(*) AS n FROM gone GROUP BY sender UNION ALL SELECT $4,count(*) FROM gone), changed AS (UPDATE ss_signal_totals t SET rows=t.rows-per.n FROM per WHERE t.sender=per.sender AND per.n>0) SELECT count(*) FROM gone"
        ))
            .bind(cut)
            .bind(&senders)
            .bind(&recipients)
            .bind(SERVER)
            .fetch_one(&mut *tx)
            .await?;
        tx.commit().await?;
        swept += gone as u64;
        if (found.len() as i64) < SWEEP_PORTION {
            return Ok(swept);
        }
    }
}

/// The rows of deleted accounts go with them.
pub(crate) async fn forget(
    conn: &mut PgConnection,
    accounts: &[String],
) -> Result<(), sqlx::Error> {
    let exists: bool =
        sqlx::query_scalar("SELECT to_regclass('public.ss_signal_notes') IS NOT NULL")
            .fetch_one(&mut *conn)
            .await?;
    if exists {
        sqlx::query("DELETE FROM ss_signal_notes WHERE sender=ANY($1) OR recipient=ANY($1)")
            .bind(accounts)
            .execute(&mut *conn)
            .await?;
        recount(conn).await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: &str = "a";
    const B: &str = "b";

    #[test]
    fn a_sender_and_a_pair_have_their_minute() {
        let live = Live::default();
        for _ in 0..PER_PAIR {
            assert!(live.admit(A, B));
        }
        assert!(!live.admit(A, B));
        // Other recipients share the sender's budget only.
        let mut others = 0;
        while live.admit(A, &format!("r{others}")) {
            others += 1;
        }
        assert_eq!(others + PER_PAIR, PER_SENDER);
        assert!(live.admit(B, A));
    }

    #[test]
    fn one_live_signal_per_sender_and_the_newest_stays() {
        let live = Live::default();
        assert!(!live.keep(A, B, vec![1]));
        live.keep(A, B, vec![2]);
        live.keep("c", B, vec![3]);
        let taken = live.take(B);
        assert_eq!(
            taken,
            vec![(A.to_owned(), vec![2]), ("c".to_owned(), vec![3])]
        );
        // Taken once: gone.
        assert!(live.take(B).is_empty());
    }

    #[test]
    fn a_late_request_does_not_replace_a_later_one() {
        let live = Live::default();
        let (first, second) = (live.order(), live.order());
        live.publish(A, second, vec![(B.to_owned(), vec![2])]);
        live.publish(A, first, vec![(B.to_owned(), vec![1])]);
        assert_eq!(live.take(B), vec![(A.to_owned(), vec![2])]);
        // Also once the later one was taken.
        live.publish(A, first, vec![(B.to_owned(), vec![1])]);
        assert!(live.take(B).is_empty());
        // One request's signals to a recipient: the last stays.
        let third = live.order();
        live.publish(
            A,
            third,
            vec![(B.to_owned(), vec![3]), (B.to_owned(), vec![4])],
        );
        assert_eq!(live.take(B), vec![(A.to_owned(), vec![4])]);
    }

    #[test]
    fn a_recipient_keeps_the_signals_of_the_latest_commits() {
        let live = Live::default();
        let (first, second) = (live.order(), live.order());
        // The later commit is kept first.
        live.publish("late", second, vec![(B.to_owned(), vec![2])]);
        live.publish("early", first, vec![(B.to_owned(), vec![1])]);
        for i in 0..(PER_RECIPIENT - 1) {
            live.keep(&format!("s{i}"), B, vec![0]);
        }
        let taken = live.take(B);
        assert_eq!(taken.len(), PER_RECIPIENT);
        assert_eq!(taken[0].0, "late");
    }

    #[test]
    fn a_recipient_keeps_the_newest_sixty_four() {
        let live = Live::default();
        for i in 0..(PER_RECIPIENT + 5) {
            live.keep(&format!("s{i}"), B, vec![i as u8]);
        }
        let taken = live.take(B);
        assert_eq!(taken.len(), PER_RECIPIENT);
        assert_eq!(taken[0].0, "s5");
    }

    #[test]
    fn live_signals_are_given_at_most_once_a_second() {
        let live = Live::default();
        live.keep(A, B, vec![1]);
        assert!(live.due(B));
        assert_eq!(live.take(B).len(), 1);
        // Taken but not given (its sender went meanwhile): no second waits.
        live.keep(A, B, vec![2]);
        assert!(live.due(B));
        assert_eq!(live.take(B).len(), 1);
        live.answered(B);
        live.keep(A, B, vec![2]);
        assert!(!live.due(B));
        // The wait is woken when the second ends.
        let due = live.due_in(B).unwrap();
        assert!(due > Duration::ZERO && due <= LIVE_ANSWERS);
        assert!(live.due_in(A).is_none());
        assert!(live.take(B).is_empty());
        // Still there for the next answer that may carry it.
        assert_eq!(live.lock().boxes[B].len(), 1);
    }

    #[test]
    fn a_listener_is_woken_until_its_wait_ends() {
        let live = Live::default();
        {
            let _listening = live.listen(B);
            assert!(live.keep(A, B, vec![1]));
        }
        // Nothing waits any longer, so only the ended wait keeps this quiet.
        assert_eq!(live.take(B).len(), 1);
        assert!(!live.keep(A, B, vec![2]));
    }

    #[test]
    fn only_the_first_signal_that_waits_wakes_the_listener() {
        let live = Live::default();
        let _listening = live.listen(B);
        assert!(live.keep(A, B, vec![1]));
        // The woken request takes what comes before its answer along.
        assert!(!live.keep("c", B, vec![2]));
        assert!(!live.keep(A, B, vec![3]));
        assert_eq!(live.take(B).len(), 2);
        live.answered(B);
        // Nothing waits any longer: the next one wakes again.
        assert!(live.keep(A, B, vec![4]));
    }

    #[test]
    fn only_objects_are_signals() {
        assert!(shaped(
            br#"{"signals":[{"kept":false}],"ack":[{"version":1}]}"#
        ));
        assert!(shaped(br#"{}"#));
        assert!(!shaped(br#"{"ack":[["a",5]]}"#));
        assert!(!shaped(br#"{"signals":[{"version":null}]}"#));
        assert!(!shaped(br#"{"signals":{}}"#));
        assert!(!shaped(br#"[]"#));
    }

    #[test]
    fn a_forgotten_account_leaves_no_live_signal() {
        let live = Live::default();
        live.keep(A, B, vec![1]);
        live.keep(B, A, vec![2]);
        live.keep("c", B, vec![3]);
        live.forget(A);
        assert!(live.take(A).is_empty());
        assert_eq!(live.take(B), vec![("c".to_owned(), vec![3])]);
    }

    #[test]
    fn ciphertexts_are_canonical_and_bounded() {
        assert_eq!(canonical("AQID"), Some(vec![1, 2, 3]));
        assert!(canonical("").is_none());
        assert!(canonical("AQI=x").is_none());
        assert!(canonical(&STANDARD.encode([0u8; SIZE])).is_some());
        assert!(canonical(&STANDARD.encode([0u8; SIZE + 1])).is_none());
        assert!(version_valid(1) && version_valid(MAX_VERSION));
        assert!(!version_valid(0) && !version_valid(MAX_VERSION + 1));
    }
}
