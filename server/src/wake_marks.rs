//! Whom the server still has to wake (ADR-0102).
//!
//! A stored 1:1 message (`ss_messages`) and a member's inbox entry of a group
//! message (`gr_inbox`) carry in `wake` the wake the server chose for them,
//! `message` or `call`, while their phone is to be woken. The mark is written
//! with the message and goes when the message is fetched or dropped, or when
//! the relay took a message wake at least `Timing::remind` after the message
//! came. The memory (`push_fcm::Pending`) only knows which wakes were taken
//! since the server started.
use sqlx::PgPool;

/// What `GET /health` says of a server that follows a call wake with a
/// message wake for apps that ask for it (point 7).
pub(crate) const ANNOUNCED: &str = "missed-calls-v1";

/// The registration of a phone that can be woken.
pub(crate) struct Phone {
    pub handle: String,
    /// Its app tells of a missed call (point 7): the row holds the SHA-256
    /// of the handle it said so with.
    missed_calls: bool,
    /// It has no `call` handle: a call wakes it with a message wake.
    messages_only: bool,
}

/// What the marks on the waiting messages of one account say at one moment,
/// in whole seconds by the clock of the database.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Owed {
    pub now: i64,
    /// The highest sequence a message wake is owed for because the message
    /// was stored; 0 without one. A message wake sent now tells of everything
    /// up to it.
    pub newest: i64,
    /// The highest sequence of a call that nobody answered and whose ring is
    /// over: it is owed a message wake sent after that. 0 without one.
    pub missed: i64,
    /// The highest sequence of all the marks, a call that rings included; 0
    /// without one. What came after this moment has a higher one.
    pub last: i64,
    /// How long until the next ring is over.
    pub next: Option<i64>,
    /// How long ago the newest came for which a wake is owed now.
    pub age: Option<i64>,
}

impl Owed {
    /// The same with a message that is known to be stored up to `noted`.
    pub(crate) fn with(self, noted: i64) -> Self {
        Self {
            newest: self.newest.max(noted),
            last: self.last.max(noted),
            ..self
        }
    }
}

/// `message` handle of `account`, if the account serves.
pub(crate) async fn phone(pool: &PgPool, account: &str) -> Result<Option<Phone>, sqlx::Error> {
    let found: Option<(String, bool, bool)> = sqlx::query_as("SELECT h.handle,coalesce(h.missed_calls=sha256(convert_to(h.handle,'UTF8')),false),NOT EXISTS(SELECT 1 FROM ss_push_handles c WHERE c.account=h.account AND c.kind='call') FROM ss_push_handles h JOIN ss_accounts a USING(account) WHERE h.account=$1 AND h.kind='message' AND a.mode='active'")
        .bind(account)
        .fetch_optional(pool)
        .await?;
    Ok(found.map(|(handle, missed_calls, messages_only)| Phone {
        handle,
        missed_calls,
        messages_only,
    }))
}

/// `$2` is how long a call rings, `$3` whether the app tells of a missed one,
/// `$4` the highest sequence of a call this process itself woke the phone for
/// with a message wake; 0 for a phone with a `call` handle.
macro_rules! owed {
    ($($marks:literal),+) => {
        concat!("WITH moment AS (SELECT floor(extract(epoch FROM now()))::bigint AS now), waiting AS (", $($marks),+, "), marks AS (SELECT sequence,wake='call' AS call,greatest(now-accepted,0) AS age FROM waiting,moment), said AS (SELECT *,NOT call OR (age<$2 AND sequence<=$4) AS asks FROM marks) SELECT (SELECT now FROM moment),coalesce(max(sequence) FILTER(WHERE asks),0),coalesce(max(sequence) FILTER(WHERE call AND age>=$2 AND $3),0),coalesce(max(sequence),0),min($2-age) FILTER(WHERE call AND age<$2 AND $3),min(age) FILTER(WHERE asks OR (age>=$2 AND $3)) FROM said")
    };
}
const OWED: &str = owed!("SELECT sequence,wake,accepted FROM ss_messages WHERE recipient=$1 AND wake IS NOT NULL AND ciphertext IS NOT NULL");
/// With the inbox of group messages, which only an identity-v3 server has.
const OWED_GROUPED: &str = owed!("SELECT sequence,wake,accepted FROM ss_messages WHERE recipient=$1 AND wake IS NOT NULL AND ciphertext IS NOT NULL", " UNION ALL SELECT sequence,wake,accepted FROM gr_inbox WHERE account=$1 AND wake IS NOT NULL AND NOT held");

/// What the phone of `account` is owed; `ring` is how long a call rings, and
/// `told` the highest sequence of a call that this process told a phone without
/// a `call` handle of. That is tried again while it rings, but not after a
/// restart: of a call mark only what follows is taken up (ADR-0102 point 6).
pub(crate) async fn owed(
    pool: &PgPool,
    grouped: bool,
    account: &str,
    phone: &Phone,
    ring: i64,
    told: i64,
) -> Result<Owed, sqlx::Error> {
    let (now, newest, missed, last, next, age) =
        sqlx::query_as(if grouped { OWED_GROUPED } else { OWED })
            .bind(account)
            .bind(ring)
            .bind(phone.missed_calls)
            .bind(if phone.messages_only { told } else { 0 })
            .fetch_one(pool)
            .await?;
    Ok(Owed {
        now,
        newest,
        missed,
        last,
        next,
        age,
    })
}

/// How many of the two tables of marks the server has.
fn tables(grouped: bool) -> usize {
    1 + usize::from(grouped)
}

/// How many accounts are looked up, or marks cleared, at once.
pub(crate) const PORTION: usize = 1024;

macro_rules! asked {
    () => {
        " AND (m.wake='message' OR p.tells)"
    };
}
/// The accounts of a portion (see `accounts`) that have a mark in one of the
/// `$marks`: `m` is the message, `h` the registration. A
/// call is owed one only for an app that tells of missed calls (`owed`).
macro_rules! portion {
    ($first:literal $(,$more:literal)*) => {
        concat!("SELECT h.account FROM ss_push_handles h JOIN ss_accounts a USING(account),LATERAL(SELECT coalesce(h.missed_calls=sha256(convert_to(h.handle,'UTF8')),false) AS tells) p WHERE h.kind='message' AND a.mode='active' AND h.account>$1 AND ($2='' OR h.account<=$2) AND (EXISTS(", $first, asked!(), ")", $(" OR EXISTS(", $more, asked!(), ")",)* ") ORDER BY h.account LIMIT $3")
    };
}
const MARKED: &str = portion!("SELECT 1 FROM ss_messages m WHERE m.recipient=h.account AND m.wake IS NOT NULL AND m.ciphertext IS NOT NULL");
const MARKED_GROUPED: &str = portion!("SELECT 1 FROM ss_messages m WHERE m.recipient=h.account AND m.wake IS NOT NULL AND m.ciphertext IS NOT NULL", "SELECT 1 FROM gr_inbox m WHERE m.account=h.account AND m.wake IS NOT NULL AND NOT m.held");

/// The next accounts, `PORTION` at most, with a phone that is owed a wake for
/// a mark on their messages, now or later: those that follow `after`, and not
/// those that follow `upto` unless it is empty.
pub(crate) async fn accounts(
    pool: &PgPool,
    grouped: bool,
    after: &str,
    upto: &str,
) -> Result<Vec<String>, sqlx::Error> {
    sqlx::query_scalar(if grouped { MARKED_GROUPED } else { MARKED })
        .bind(after)
        .bind(upto)
        .bind(PORTION as i64)
        .fetch_all(pool)
        .await
}

/// Whether `handle` is still the one `account` is woken by for a message.
pub(crate) async fn current(
    pool: &PgPool,
    account: &str,
    handle: &str,
) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM ss_push_handles WHERE account=$1 AND kind='message' AND handle=$2)")
        .bind(account)
        .bind(handle)
        .fetch_one(pool)
        .await
}

/// The relay keeps a message wake to `handle` of `account` for long: what came
/// by `cut` is owed no other, up to the sequence `last`, the highest stored
/// before the wake was sent, whatever the clock did meanwhile. Looked up first
/// without the `ss_meta` lock, since most wakes find nothing that old, and
/// cleared in portions, since everybody's messages wait for that lock. A handle
/// registered meanwhile was not woken, so the marks stay for it.
pub(crate) async fn clear(
    pool: &PgPool,
    grouped: bool,
    account: &str,
    handle: &str,
    cut: i64,
    last: i64,
) -> Result<(), sqlx::Error> {
    let queries = [
        ("SELECT sequence FROM ss_messages WHERE recipient=$1 AND wake IS NOT NULL AND accepted<=$2 AND sequence<=$4 LIMIT $3",
         "UPDATE ss_messages SET wake=NULL WHERE recipient=$1 AND sequence=ANY($2) AND wake IS NOT NULL AND EXISTS(SELECT 1 FROM ss_push_handles WHERE account=$1 AND kind='message' AND handle=$3)"),
        ("SELECT sequence FROM gr_inbox WHERE account=$1 AND wake IS NOT NULL AND accepted<=$2 AND sequence<=$4 LIMIT $3",
         "UPDATE gr_inbox SET wake=NULL WHERE account=$1 AND sequence=ANY($2) AND wake IS NOT NULL AND EXISTS(SELECT 1 FROM ss_push_handles WHERE account=$1 AND kind='message' AND handle=$3)"),
    ];
    for (find, clear) in &queries[..tables(grouped)] {
        loop {
            let found: Vec<i64> = sqlx::query_scalar(*find)
                .bind(account)
                .bind(cut)
                .bind(PORTION as i64)
                .bind(last)
                .fetch_all(pool)
                .await?;
            if found.is_empty() {
                break;
            }
            let mut tx = crate::groups::locked(pool).await?;
            let cleared = sqlx::query(*clear)
                .bind(account)
                .bind(&found)
                .bind(handle)
                .execute(&mut *tx)
                .await?;
            tx.commit().await?;
            if found.len() < PORTION || cleared.rows_affected() == 0 {
                break;
            }
        }
    }
    Ok(())
}
