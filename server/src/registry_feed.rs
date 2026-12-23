//! Following the registry for changes of members' records (ADR-0027,
//! "Revoking the old device").
//!
//! A membership is bound to a device key and a generation of the nickname's
//! registry record. When the words move the nickname to another device, the
//! record changes on chain, and the server must stop serving the old device
//! at once, before the new one has logged in. The server does not poll its
//! members. It keeps a durable cursor, the last finalized transaction of the
//! registry program it has fully processed, and once a minute reads the
//! program's transactions newer than the cursor, re-reads the records of its
//! own members that those transactions touch, revokes the devices whose
//! record no longer names them, and only then stores the new cursor and the
//! time of the reading. A record that still names the member's device key at
//! a higher generation has new recovery words and the same phone: the device
//! is kept, and the phone proves the new generation itself
//! (`identity_v3`, a renewal).
//!
//! Anything that keeps a pass from being complete leaves the cursor where it
//! was: the next pass starts from it again, and the reading is not fresh.
//! While the last complete pass is older than `STALE`, the server opens no
//! new sessions, so a device the registry may already have replaced is served
//! for five minutes at most. A cursor that is not found in the program's
//! history is rebuilt: the newest transaction is noted first, every member is
//! re-read at a slot not older than it, and only then it becomes the cursor,
//! so a change made meanwhile lies after the cursor and is seen next time.
//!
//! One transaction that the node cannot show must not hold the cursor for
//! good. Reading every member answers for any transaction, so once the
//! registry has left `PATIENCE` passes in a row incomplete, the next pass
//! does that in place of a transaction it cannot read, as a rebuild does,
//! and the cursor moves as after any complete pass. It costs what a rebuild
//! costs, which is why it is the last resort and not the usual way.
use crate::identity_v3::RegistryFailure;
use sqlx::{PgConnection, PgPool};
use std::collections::HashSet;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicI64, Ordering};
use std::time::Duration;

/// Seconds between passes.
pub(crate) const PERIOD: Duration = Duration::from_secs(60);
/// The shortest pause after a pass that took the whole period or longer.
const BREATH: Duration = Duration::from_secs(5);
/// A pass that failed is tried again after this.
const RETRY: Duration = Duration::from_secs(15);
/// No new session when the last complete pass is older than this, in seconds.
pub(crate) const STALE: i64 = 120;
/// Transactions one page of the program's history holds at most.
pub const PAGE: usize = 1000;
/// Pages one pass reads at most; more means the history cannot be trusted to
/// end, and the pass fails.
const PAGES: usize = 500;
/// Members re-read in one batch when every member is read.
const MEMBERS: i64 = 500;
/// After this many passes in a row that the registry left incomplete, the
/// next one steps over a transaction it cannot read by reading every member.
const PATIENCE: u32 = 3;

pub type Reading<'a, T> = Pin<Box<dyn Future<Output = Result<T, RegistryFailure>> + Send + 'a>>;

/// One finalized transaction of the registry program.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub signature: String,
    pub slot: u64,
    /// A failed transaction changed nothing.
    pub failed: bool,
}

/// What a registry record says now.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Current {
    pub device: [u8; 32],
    pub generation: u64,
}

/// The registry program's history and records, as the feed reads them. All
/// readings are of finalized state. Implementations must fail closed.
pub trait RegistryFeed: Send + Sync + 'static {
    /// One page of the program's transactions, newest first: those older than
    /// `before`, or the newest ones. Fewer than `PAGE` entries mean the
    /// history ends there.
    fn page<'a>(&'a self, before: Option<&'a str>) -> Reading<'a, Vec<Entry>>;
    /// The addresses of all accounts of a transaction.
    fn accounts<'a>(&'a self, signature: &'a str) -> Reading<'a, Vec<String>>;
    /// The record of `name`, read at a slot not older than `min_slot`.
    fn current<'a>(&'a self, name: &'a str, min_slot: Option<u64>) -> Reading<'a, Current>;
    /// Unix time, by which the age of the last complete pass is judged.
    fn now(&self) -> i64 {
        now()
    }
}

/// Why a pass was not complete.
#[derive(Debug)]
pub enum Incomplete {
    Registry(RegistryFailure),
    Storage,
    /// A login gave a membership a binding while the pass ran, and the pass
    /// may not have seen it.
    Raced,
}
impl From<RegistryFailure> for Incomplete {
    fn from(f: RegistryFailure) -> Self {
        Self::Registry(f)
    }
}
impl From<sqlx::Error> for Incomplete {
    fn from(_: sqlx::Error) -> Self {
        Self::Storage
    }
}

/// What a complete pass did.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Pass {
    /// Transactions of the program read since the cursor.
    pub transactions: usize,
    /// Members whose records were read again.
    pub reread: usize,
    /// Transport accounts revoked because the record names another device.
    pub revoked: Vec<String>,
    /// The cursor was not found and was rebuilt from all members.
    pub rebuilt: bool,
    /// A transaction could not be read: every member was read in its place.
    pub unread: bool,
}

/// When the last complete pass ended, Unix seconds; zero before the first.
#[derive(Default)]
pub(crate) struct Freshness(AtomicI64);

impl Freshness {
    pub(crate) fn fresh(&self, now: i64) -> bool {
        let read = self.0.load(Ordering::SeqCst);
        read > 0 && now.saturating_sub(read) <= STALE
    }
    fn set(&self, now: i64) {
        self.0.store(now, Ordering::SeqCst);
    }
}

type MemberRow = (String, String, String, i64, String, i64);

/// A member whose record must be compared with its binding.
struct Member {
    membership: String,
    name: String,
    owner: String,
    record_generation: i64,
    account: String,
    /// The newest generation of the record the feed has seen.
    record_floor: i64,
}

impl From<MemberRow> for Member {
    fn from(
        (membership, name, owner, record_generation, account, record_floor): MemberRow,
    ) -> Self {
        Self {
            membership,
            name,
            owner,
            record_generation,
            account,
            record_floor,
        }
    }
}

/// Revokes the member's device if the record no longer names it. The binding
/// is checked again under the lock: a login that took the membership over in
/// the meantime has already done this. A record that names the same device
/// key at a higher generation revokes nothing: its master key was replaced
/// (`FinishMaster`), or the words named this device again, and either way
/// the registry says that this is the nickname's device now. Returns the
/// accounts it revoked, those of linked devices too.
async fn compare(
    pool: &PgPool,
    feed: &dyn RegistryFeed,
    member: &Member,
    min_slot: Option<u64>,
    told: &(dyn Fn(&str) + Sync),
) -> Result<Vec<String>, Incomplete> {
    let current = feed.current(&member.name, min_slot).await?;
    // The record only moves forward. A reading below the generation this
    // binding was proved for, or below one already seen for this record
    // (the same device at a higher generation revokes nothing, so the two
    // can differ), is of a node that lags behind: it is no ground to retire
    // a device for good, and no ground to count the pass as a fresh look.
    if (current.generation as i64) < member.record_generation.max(member.record_floor) {
        return Err(Incomplete::Registry(RegistryFailure::Unavailable));
    }
    let device = paranoid_key_protocol::identity_v3::base58_encode(&current.device);
    if device == member.owner && current.generation as i64 == member.record_generation {
        return Ok(Vec::new());
    }
    let mut tx = pool.begin().await?;
    sqlx::query("SET LOCAL synchronous_commit=on")
        .execute(&mut *tx)
        .await?;
    sqlx::query("SELECT id FROM ss_meta WHERE id=1 FOR UPDATE")
        .execute(&mut *tx)
        .await?;
    let still: Option<(String, i64, String, i64)> = sqlx::query_as(
        "SELECT owner,record_generation,account,record_floor FROM id_memberships WHERE membership=$1",
    )
    .bind(&member.membership)
    .fetch_optional(&mut *tx)
    .await?;
    let Some((owner, generation, account, floor)) = still else {
        return Ok(Vec::new());
    };
    if (owner, generation, account)
        != (
            member.owner.clone(),
            member.record_generation,
            member.account.clone(),
        )
    {
        return Ok(Vec::new());
    }
    // The newest generation ever seen of this record may be above the one
    // the binding was proved for: the same device at a higher generation
    // revokes nothing. A reading below it is of a node that lags behind,
    // like one below the binding's own generation, and retires nobody.
    if (current.generation as i64) < floor {
        return Err(Incomplete::Registry(RegistryFailure::Unavailable));
    }
    // The devices that phone linked end with it (ADR-0069).
    let mut revoked = Vec::new();
    if device != member.owner {
        revoked = crate::devices::cut(&mut tx, &member.account).await?;
        if revoke(&mut tx, &member.account).await? {
            revoked.push(member.account.clone());
        }
    }
    // What was seen stays known: a login whose registry proof is older than
    // this generation, made from a reading that lagged behind, is refused
    // from now on, also after the cursor has moved past the change.
    sqlx::query(
        "UPDATE id_memberships SET record_floor=GREATEST(record_floor,$2) WHERE membership=$1",
    )
    .bind(&member.membership)
    .bind(current.generation as i64)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    for account in &revoked {
        told(account);
    }
    Ok(revoked)
}

/// Ends a transport account: it authenticates nothing and receives nothing
/// any more. Returns whether it was still active.
pub(crate) async fn revoke(conn: &mut PgConnection, account: &str) -> Result<bool, sqlx::Error> {
    let changed =
        sqlx::query("UPDATE ss_accounts SET mode='revoked' WHERE account=$1 AND mode<>'revoked'")
            .bind(account)
            .execute(&mut *conn)
            .await?
            .rows_affected();
    sqlx::query("UPDATE id_bindings SET retired=true WHERE account=$1")
        .bind(account)
        .execute(&mut *conn)
        .await?;
    for (table, delete) in [
        (
            "public.ss_push_tokens",
            "DELETE FROM ss_push_tokens WHERE account=$1",
        ),
        (
            "public.ss_push_handles",
            "DELETE FROM ss_push_handles WHERE account=$1",
        ),
    ] {
        let exists: bool = sqlx::query_scalar("SELECT to_regclass($1) IS NOT NULL")
            .bind(table)
            .fetch_one(&mut *conn)
            .await?;
        if exists {
            sqlx::query(delete)
                .bind(account)
                .execute(&mut *conn)
                .await?;
        }
    }
    Ok(changed > 0)
}

/// One pass over the registry's changes. On `Ok` the cursor and the time of
/// the reading are stored; on `Err` nothing of the cursor has changed.
pub async fn pass(pool: &PgPool, feed: &dyn RegistryFeed) -> Result<Pass, Incomplete> {
    pass_with(pool, feed, &|_| {}).await
}

/// `pass`, telling `revoked` every transport account it has revoked as soon
/// as that revocation is committed: also when the pass then fails, since the
/// next pass finds the account revoked already and has nothing to tell.
pub async fn pass_with(
    pool: &PgPool,
    feed: &dyn RegistryFeed,
    revoked: &(dyn Fn(&str) + Sync),
) -> Result<Pass, Incomplete> {
    pass_as(pool, feed, revoked, false).await
}

/// `pass_with` for a feed that has waited long enough: a transaction that
/// cannot be read does not end the pass. Every member is read instead, at a
/// slot not older than the newest transaction, which answers for whatever
/// that transaction changed.
pub async fn pass_through(
    pool: &PgPool,
    feed: &dyn RegistryFeed,
    revoked: &(dyn Fn(&str) + Sync),
) -> Result<Pass, Incomplete> {
    pass_as(pool, feed, revoked, true).await
}

async fn pass_as(
    pool: &PgPool,
    feed: &dyn RegistryFeed,
    revoked: &(dyn Fn(&str) + Sync),
    through: bool,
) -> Result<Pass, Incomplete> {
    // The reading is as old as its first look at the history: whatever the
    // registry does after that is the next pass's, however long this one
    // takes. That moment, not the end of the pass, is stored as its time.
    let (cursor, applied, sampled): (Option<String>, Option<i64>, i64) = sqlx::query_as(
        "SELECT cursor,slot,floor(extract(epoch FROM clock_timestamp()))::bigint FROM id_registry_feed WHERE id=1",
    )
    .fetch_one(pool)
    .await?;
    // Every binding written from here on has a higher number. Read under the
    // lock that logins hold, so none with a lower one is still on its way.
    let bound: i64 = {
        let mut tx = pool.begin().await?;
        sqlx::query("SELECT id FROM ss_meta WHERE id=1 FOR UPDATE")
            .execute(&mut *tx)
            .await?;
        sqlx::query_scalar("SELECT COALESCE(max(bound_seq),0) FROM id_memberships")
            .fetch_one(&mut *tx)
            .await?
    };
    // The program's transactions from the newest back to the cursor. Without
    // a cursor there is nothing to walk back to: the newest transaction is
    // enough, and every member is read at its slot. A server that starts on a
    // registry with a long history does not page through it.
    let mut newer: Vec<Entry> = Vec::new();
    let mut found = false;
    let mut before: Option<String> = None;
    let pages = if cursor.is_some() { PAGES } else { 1 };
    for _ in 0..pages {
        let page = feed.page(before.as_deref()).await?;
        let full = page.len() >= PAGE;
        for entry in page {
            if cursor.as_deref() == Some(entry.signature.as_str()) {
                found = true;
                break;
            }
            newer.push(entry);
        }
        if found || !full {
            break;
        }
        before = newer.last().map(|e| e.signature.clone());
    }
    // A cursor that is not among the newest `PAGES` pages counts as lost,
    // like one the history no longer holds.
    if !found {
        newer.truncate(1);
    }
    // The registry does not go back. A history whose newest transaction is
    // older than the one already applied comes from a node that lags behind:
    // nothing read from it may count as fresh.
    if let Some(applied) = applied {
        let behind = match newer.first() {
            Some(newest) => (newest.slot as i64) < applied,
            None => !found,
        };
        if behind {
            return Err(Incomplete::Registry(RegistryFailure::Unavailable));
        }
    }
    let mut done = Pass {
        transactions: if found { newer.len() } else { 0 },
        ..Pass::default()
    };
    let newest = newer.first().cloned();
    // The records this pass answers for: those the new transactions touch, or
    // all of them when the cursor is rebuilt.
    let mut answered: Option<Vec<String>> = None;
    // The accounts the new transactions name, or `None` where every member
    // is read instead.
    let mut touched: Option<HashSet<String>> = None;
    if found {
        // Oldest first, so that a failure leaves the earlier state untouched.
        let mut named = HashSet::new();
        for entry in newer.iter().rev().filter(|e| !e.failed) {
            match feed.accounts(&entry.signature).await {
                Ok(accounts) => named.extend(accounts),
                // Every member is read in place of this transaction and of
                // those after it.
                Err(_) if through => {
                    done.unread = true;
                    break;
                }
                Err(failure) => return Err(failure.into()),
            }
        }
        touched = (!done.unread).then_some(named);
    } else {
        done.rebuilt = true;
    }
    if let Some(touched) = touched {
        let addresses: Vec<String> = touched.into_iter().collect();
        answered = Some(addresses.clone());
        if !addresses.is_empty() {
            let rows: Vec<MemberRow> = sqlx::query_as(
                "SELECT membership,name,owner,record_generation,account,record_floor FROM id_memberships WHERE identity = ANY($1)",
            )
            .bind(&addresses)
            .fetch_all(pool)
            .await?;
            // Not older than the newest transaction read: a node whose
            // accounts lag behind its history must not show the record from
            // before a change this pass is about to step over.
            let min_slot = newest.as_ref().map(|e| e.slot);
            for member in rows.into_iter().map(Member::from) {
                done.reread += 1;
                done.revoked
                    .extend(compare(pool, feed, &member, min_slot, revoked).await?);
            }
        }
    } else {
        // No cursor yet, or it is not in the history any more, or a
        // transaction cannot be read: every member is compared, at a slot
        // not older than the transaction that becomes the cursor. A login
        // that bound any membership meanwhile keeps the cursor, since what
        // it was proved from may be older than what was not read.
        let min_slot = newest
            .as_ref()
            .map(|e| e.slot)
            .max(applied.map(|slot| slot as u64));
        let mut after = String::new();
        loop {
            let rows: Vec<MemberRow> = sqlx::query_as(
                "SELECT membership,name,owner,record_generation,account,record_floor FROM id_memberships WHERE membership > $1 ORDER BY membership LIMIT $2",
            )
            .bind(&after)
            .bind(MEMBERS)
            .fetch_all(pool)
            .await?;
            let Some(last) = rows.last() else { break };
            after = last.0.clone();
            for member in rows.into_iter().map(Member::from) {
                done.reread += 1;
                done.revoked
                    .extend(compare(pool, feed, &member, min_slot, revoked).await?);
            }
        }
    }
    // Everything the new transactions could have changed is applied: only now
    // does the cursor move, under the lock that logins hold. A login that
    // gave one of these records a binding while the pass ran was proved from
    // a state the pass may have been ahead of, and was not in what the pass
    // read: the cursor stays, and the next pass takes that binding in. From
    // the moment the cursor has moved, a login needs a proof that is not
    // older than it (`identity_v3::commit`). An empty history keeps an absent
    // cursor.
    let mut tx = pool.begin().await?;
    sqlx::query("SELECT id FROM ss_meta WHERE id=1 FOR UPDATE")
        .execute(&mut *tx)
        .await?;
    let raced: bool = match &answered {
        Some(addresses) => {
            sqlx::query_scalar(
                "SELECT EXISTS(SELECT 1 FROM id_memberships WHERE bound_seq > $1 AND identity = ANY($2))",
            )
            .bind(bound)
            .bind(addresses)
            .fetch_one(&mut *tx)
            .await?
        }
        None => {
            sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM id_memberships WHERE bound_seq > $1)")
                .bind(bound)
                .fetch_one(&mut *tx)
                .await?
        }
    };
    if raced {
        return Err(Incomplete::Raced);
    }
    let slot = newest.as_ref().map(|e| e.slot as i64);
    let signature = newest.map(|e| e.signature).or(cursor);
    sqlx::query(
        "UPDATE id_registry_feed SET cursor=$1, slot=GREATEST(COALESCE($2,slot),slot), read_at=GREATEST(read_at,$3) WHERE id=1",
    )
    .bind(signature)
    .bind(slot)
    .bind(sampled)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(done)
}

/// A pass with the time of the feed's clock at which it began. A pass is as
/// fresh as the moment it began to read: one that took long must not count
/// as a recent look.
async fn dated(
    pool: &PgPool,
    source: &dyn RegistryFeed,
    revoked: &(dyn Fn(&str) + Sync),
    through: bool,
) -> Result<(Pass, i64), Incomplete> {
    let sampled = source.now();
    Ok((pass_as(pool, source, revoked, through).await?, sampled))
}

/// Runs passes for the life of the server, `period` apart. `revoked` is
/// told every transport account a pass revokes, as soon as it is committed.
pub(crate) async fn run<F>(
    pool: PgPool,
    feed: std::sync::Arc<dyn crate::identity_v3::RegistryVerifier>,
    freshness: std::sync::Arc<Freshness>,
    period: Duration,
    revoked: F,
) where
    F: Fn(&str) + Send + Sync + 'static,
{
    let mut waited = 0u32;
    loop {
        // Passes begin `period` apart, however long one takes: the age of a
        // reading counts from its beginning, so a slow pass followed by a
        // full pause would leave the server stale between two good passes.
        let began = std::time::Instant::now();
        let wait = match feed.feed() {
            Some(source) => match dated(&pool, source, &revoked, waited >= PATIENCE).await {
                Ok((done, sampled)) => {
                    waited = patience(waited, None);
                    freshness.set(sampled);
                    if done.rebuilt || done.unread || !done.revoked.is_empty() {
                        println!(
                            "registry feed: {} transactions, {} records read, {} devices revoked{}{}",
                            done.transactions,
                            done.reread,
                            done.revoked.len(),
                            if done.rebuilt { ", cursor rebuilt" } else { "" },
                            if done.unread {
                                ", a transaction could not be read: every member read instead"
                            } else {
                                ""
                            }
                        );
                    }
                    pause(period, began.elapsed())
                }
                Err(reason) => {
                    waited = patience(waited, Some(&reason));
                    eprintln!("registry feed: pass incomplete: {reason:?}");
                    period.min(RETRY)
                }
            },
            None => return,
        };
        tokio::time::sleep(wait).await;
    }
}

/// Passes in a row that the registry left incomplete, after one more pass:
/// a complete one (`None`), or one that was incomplete for `reason`. Only a
/// run of the registry's own failures counts; the database's, or a login
/// that raced the pass, begin it anew.
fn patience(waited: u32, reason: Option<&Incomplete>) -> u32 {
    match reason {
        Some(Incomplete::Registry(_)) => waited.saturating_add(1),
        _ => 0,
    }
}

/// The pause after a complete pass that took `took`: what is left of the
/// period, so that passes begin `period` apart. A pass that used the whole
/// period or more is followed by a short breath, not by another pass at once.
fn pause(period: Duration, took: Duration) -> Duration {
    match period.saturating_sub(took) {
        Duration::ZERO => period.min(BREATH),
        left => left,
    }
}

pub(crate) fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::{patience, pause, Incomplete, BREATH, PATIENCE, PERIOD, STALE};
    use crate::identity_v3::RegistryFailure;
    use std::time::Duration;

    #[test]
    fn only_a_run_of_the_registrys_own_failures_uses_up_the_patience() {
        let registry = Incomplete::Registry(RegistryFailure::Unavailable);
        let mut waited = 0;
        for _ in 0..PATIENCE {
            assert!(waited < PATIENCE);
            waited = patience(waited, Some(&registry));
        }
        assert_eq!(waited, PATIENCE);
        // It stays used up while the registry keeps failing.
        assert_eq!(patience(u32::MAX, Some(&registry)), u32::MAX);
        // A complete pass, the database or a login that raced begin anew.
        assert_eq!(patience(waited, None), 0);
        assert_eq!(patience(waited, Some(&Incomplete::Storage)), 0);
        assert_eq!(patience(waited, Some(&Incomplete::Raced)), 0);
        let two = patience(patience(0, Some(&registry)), Some(&registry));
        let broken = patience(two, Some(&Incomplete::Storage));
        assert_eq!(patience(broken, Some(&registry)), 1);
    }

    #[test]
    fn passes_begin_a_period_apart_and_a_long_one_is_followed_by_a_breath() {
        let secs = Duration::from_secs;
        assert_eq!(pause(PERIOD, secs(2)), secs(58));
        // Two passes of 59 seconds each fit the period: the second begins one
        // second after the first ends, and its reading is there 119 seconds
        // after the first one was sampled, while that one still counts.
        let took = secs(59);
        assert_eq!(pause(PERIOD, took), secs(1));
        let second_done = took + pause(PERIOD, took) + took;
        assert_eq!(second_done, secs(119));
        assert!(second_done.as_secs() as i64 <= STALE);
        // Whatever is left of the period is waited, however little.
        assert_eq!(
            pause(PERIOD, PERIOD - Duration::from_millis(1)),
            Duration::from_millis(1)
        );
        // A pass that used the whole period, or more, is not followed at once.
        assert_eq!(pause(PERIOD, PERIOD), BREATH);
        assert_eq!(pause(PERIOD, secs(75)), BREATH);
        // The tests' short period bounds the breath too.
        assert_eq!(pause(secs(1), secs(3)), secs(1));
    }
}
