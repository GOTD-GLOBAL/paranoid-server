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
//! Records are read `BATCH` at a time (ADR-0078), so reading every member
//! costs a request for each batch, and it answers for any number of
//! transactions. When reading the new ones one by one would take longer
//! than that, and more requests than a `FEW`, the pass reads every member
//! instead, as a rebuild does, and the cursor moves as after any complete
//! pass: a server that was down for long is current again within a pass.
//!
//! What cannot be read must not hold the cursor for good while something
//! else answers for it. A pass whose way fails goes the other at once, from
//! the same look at the history: every member in place of a transaction or a page of
//! the history, or up to `LONG` transactions in place of the members.
//!
//! The history is asked of one endpoint, and that endpoint may not serve it
//! while two endpoints still agree on every record (ADR-0092). A pass that
//! could read nothing of the history reads every member and is complete, so
//! the server goes on opening sessions; its cursor stays, and the first pass
//! that can read the history again reads what came after it.
use crate::identity_v3::{RegistryFailure, FEED_RECORDS, FEED_REQUESTS};
use sqlx::{PgConnection, PgPool};
use std::collections::HashSet;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicI64, Ordering};
use std::task::Poll;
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
/// Records read in one request: with the program and its ProgramData they
/// make the 100 accounts an endpoint answers at once.
pub const BATCH: usize = 98;
/// Requests a pass spends on the new transactions before it considers
/// reading every member instead: ten seconds of them at the feed's pace.
/// Transactions need one endpoint and members two that agree, so the usual
/// few are read one by one however small the server is.
pub const FEW: usize = 30;
/// Transactions, and pages of them, that a pass reads when the members could
/// not be read: a minute of them, longer where requests have to be repeated.
pub const LONG: usize = 180;
/// Transactions, or batches of records, read at once. One after another, a
/// slow answer would set the pace instead of the ceilings by which the two
/// ways are weighed (`FEED_REQUESTS`, `FEED_RECORDS`): with eight, answers
/// may take some three seconds.
pub const ABREAST: usize = 8;
/// How often a pass that reads every member goes back for those that logins
/// have bound meanwhile, before it leaves them to the next pass.
const LATE: usize = 8;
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
    /// The records of `names`, at most `BATCH`, in their order, all of one
    /// bank not older than `min_slot`. A name without a well-formed record
    /// has its failure in its place.
    fn current<'a>(
        &'a self,
        names: &'a [&'a str],
        min_slot: Option<u64>,
    ) -> Reading<'a, Vec<Result<Current, RegistryFailure>>>;
    /// Batches of records this feed may ask an endpoint for in the time of
    /// `FEED_REQUESTS.0` transactions.
    fn records(&self) -> usize {
        FEED_RECORDS
    }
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
    /// Transactions of the program seen since the cursor. When there were
    /// too many (`many`), the pass may not have looked for all of them.
    pub transactions: usize,
    /// Members whose records were read again.
    pub reread: usize,
    /// Transport accounts revoked because the record names another device.
    pub revoked: Vec<String>,
    /// The cursor was not found and was rebuilt from all members.
    pub rebuilt: bool,
    /// Reading the new transactions would have cost more than reading every
    /// member, which was done instead.
    pub many: bool,
    /// A transaction, or the history down to the cursor, could not be read:
    /// every member was read in its place.
    pub unread: bool,
    /// Nothing of the history could be read: every member was read, and the
    /// cursor stayed where it was (ADR-0092).
    pub silent: bool,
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

type MemberRow = (String, String, String, i64, String, i64, bool);

/// A member whose record must be compared with its binding.
struct Member {
    membership: String,
    name: String,
    owner: String,
    record_generation: i64,
    account: String,
    /// The newest generation of the record the feed has seen.
    record_floor: i64,
    /// Whether that account is revoked already.
    revoked: bool,
}

impl From<MemberRow> for Member {
    fn from(
        (membership, name, owner, record_generation, account, record_floor, revoked): MemberRow,
    ) -> Self {
        Self {
            membership,
            name,
            owner,
            record_generation,
            account,
            record_floor,
            revoked,
        }
    }
}

/// Revokes the member's device if the record no longer names it. The binding
/// is checked again under the lock: a login that took the membership over in
/// the meantime has already done this. A record that names the same device
/// key at a higher generation revokes nothing: its master key was replaced
/// (`FinishMaster`), or the words named this device again, and either way
/// the registry says that this is the nickname's device now. `told` hears
/// the accounts it revoked, those of linked devices too.
async fn compare(
    pool: &PgPool,
    member: &Member,
    current: &Current,
    told: &(dyn Fn(&str) + Sync),
) -> Result<(), Incomplete> {
    // The record only moves forward. A reading below the generation this
    // binding was proved for, or below one already seen for this record
    // (the same device at a higher generation revokes nothing, so the two
    // can differ), is of a node that lags behind: it is no ground to retire
    // a device for good, and no ground to count the pass as a fresh look.
    let seen = member.record_generation.max(member.record_floor);
    if (current.generation as i64) < seen {
        return Err(Incomplete::Registry(RegistryFailure::Unavailable));
    }
    let device = paranoid_key_protocol::identity_v3::base58_encode(&current.device);
    // Nothing new, or what an earlier pass has applied: a nickname that
    // moved keeps its old binding until the new phone logs in.
    if current.generation as i64 == seen && (device == member.owner || member.revoked) {
        return Ok(());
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
        return Ok(());
    };
    if (owner, generation, account)
        != (
            member.owner.clone(),
            member.record_generation,
            member.account.clone(),
        )
    {
        return Ok(());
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
    Ok(())
}

/// A transaction that holds the lock under which logins bind.
async fn locked(pool: &PgPool) -> Result<Locked, sqlx::Error> {
    let mut tx = pool.begin().await?;
    sqlx::query("SELECT id FROM ss_meta WHERE id=1 FOR UPDATE")
        .execute(&mut *tx)
        .await?;
    Ok(tx)
}

/// Ends a transport account: it authenticates nothing and receives nothing
/// any more, and what waited for it is deleted (ADR-0084). Returns whether it
/// was still active.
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
    crate::message_store::discard(&mut *conn, account).await?;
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
    let (done, _) = pass_as(pool, feed, revoked).await?;
    Ok(done)
}

/// The program's transactions from the newest back to the cursor, as far as a
/// pass has walked.
#[derive(Default)]
struct History {
    newest: Option<Entry>,
    /// The signatures of the successful ones, newest first: a failed
    /// transaction changed nothing and is not read.
    newer: Vec<String>,
    /// All transactions seen, and the oldest of them.
    seen: usize,
    oldest: Option<String>,
    pages: usize,
    /// The cursor was reached.
    found: bool,
    /// There is nothing further back to look for.
    ended: bool,
}

impl History {
    /// The requests that reading these transactions takes. A page without
    /// the cursor counts as one of them.
    fn cost(&self) -> usize {
        self.newer.len() + self.pages - usize::from(self.found)
    }

    /// Walks on until the cursor, the end, or a cost above `bearable`:
    /// then it does not matter whether the cursor is further back or lost.
    /// Without a cursor there is nothing to walk back to: the newest
    /// transaction is enough, and a server that starts on a registry with a
    /// long history does not page through it.
    async fn walk(
        &mut self,
        feed: &dyn RegistryFeed,
        cursor: Option<&str>,
        bearable: usize,
    ) -> Result<(), RegistryFailure> {
        while !self.found && !self.ended && self.cost() <= bearable {
            let page = feed.page(self.oldest.as_deref()).await?;
            self.pages += 1;
            self.ended = page.len() < PAGE || cursor.is_none();
            for entry in page {
                if cursor == Some(entry.signature.as_str()) {
                    self.found = true;
                    break;
                }
                self.seen += 1;
                self.oldest = Some(entry.signature.clone());
                if !entry.failed {
                    self.newer.push(entry.signature.clone());
                }
                self.newest.get_or_insert(entry);
            }
        }
        Ok(())
    }
}

/// The two ways of a pass to apply what the new transactions changed. Each
/// ends with the lock that logins hold, under which the cursor may move.
struct Reader<'a> {
    pool: &'a PgPool,
    feed: &'a dyn RegistryFeed,
    min_slot: Option<u64>,
    told: &'a (dyn Fn(&str) + Sync),
}

type Locked = sqlx::Transaction<'static, sqlx::Postgres>;

impl Reader<'_> {
    /// The accounts that `transactions` name.
    async fn named(&self, transactions: &[String]) -> Result<Vec<String>, RegistryFailure> {
        let mut named = HashSet::new();
        // Those next to the cursor first: one that cannot be read is met
        // where the last pass met it, not after all that came since.
        for window in transactions.rchunks(ABREAST) {
            let mut readings =
                Abreast::of(window.iter().map(|signature| self.feed.accounts(signature)));
            while let Some((_, accounts)) = readings.next().await {
                named.extend(accounts?);
            }
        }
        Ok(named.into_iter().collect())
    }

    /// Reads the members whose records are at `addresses`. A binding of one
    /// of them made after `bound` was not in what was read: the cursor stays,
    /// and the next pass takes that binding in.
    async fn touched(
        &self,
        addresses: &[String],
        bound: i64,
        done: &mut Pass,
    ) -> Result<Locked, Incomplete> {
        let rows: Vec<MemberRow> = sqlx::query_as(
            "SELECT membership,name,owner,record_generation,account,record_floor,mode='revoked' FROM id_memberships JOIN ss_accounts USING(account) WHERE identity = ANY($1)",
        )
        .bind(addresses)
        .fetch_all(self.pool)
        .await?;
        let touched: Vec<Member> = rows.into_iter().map(Member::from).collect();
        self.reread(&touched, done).await?;
        let mut tx = locked(self.pool).await?;
        let raced: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM id_memberships WHERE bound_seq > $1 AND identity = ANY($2))",
        )
        .bind(bound)
        .bind(addresses)
        .fetch_one(&mut *tx)
        .await?;
        if raced {
            return Err(Incomplete::Raced);
        }
        Ok(tx)
    }

    /// Reads every member, then those bound meanwhile, for the first time or
    /// again, until a round finds none.
    async fn members(&self, done: &mut Pass) -> Result<Locked, Incomplete> {
        let mut after = -1i64;
        for round in 0.. {
            // Seen under the lock, so a binding made from here on has a
            // higher number, and the next round reads it.
            let mut tx = locked(self.pool).await?;
            let upto: i64 =
                sqlx::query_scalar("SELECT COALESCE(max(bound_seq),-1) FROM id_memberships")
                    .fetch_one(&mut *tx)
                    .await?;
            if upto <= after {
                return Ok(tx);
            }
            drop(tx);
            if round > LATE {
                break;
            }
            let mut last = String::new();
            loop {
                let rows: Vec<MemberRow> = sqlx::query_as(
                    "SELECT membership,name,owner,record_generation,account,record_floor,mode='revoked' FROM id_memberships JOIN ss_accounts USING(account) WHERE bound_seq > $1 AND bound_seq <= $2 AND membership > $3 ORDER BY membership LIMIT $4",
                )
                .bind(after)
                .bind(upto)
                .bind(&last)
                .bind((BATCH * ABREAST) as i64)
                .fetch_all(self.pool)
                .await?;
                let window: Vec<Member> = rows.into_iter().map(Member::from).collect();
                let Some(member) = window.last() else { break };
                last = member.membership.clone();
                self.reread(&window, done).await?;
            }
            after = upto;
        }
        Err(Incomplete::Raced)
    }

    /// Reads the records of `members` again, `ABREAST` batches at a time, and
    /// compares each with its binding as soon as its batch is there: a device
    /// to revoke does not wait for the slowest answer. A record that proves
    /// nothing fails the pass, after the others read with it have been applied.
    async fn reread(&self, members: &[Member], done: &mut Pass) -> Result<(), Incomplete> {
        for window in members.chunks(BATCH * ABREAST) {
            let batches: Vec<&[Member]> = window.chunks(BATCH).collect();
            let names: Vec<Vec<&str>> = batches
                .iter()
                .map(|batch| batch.iter().map(|m| m.name.as_str()).collect())
                .collect();
            let mut readings = Abreast::of(
                names
                    .iter()
                    .map(|names| self.feed.current(names, self.min_slot)),
            );
            let mut failed = None;
            while let Some((nth, records)) = readings.next().await {
                let batch = batches[nth];
                let records = match records {
                    Ok(records) if records.len() == batch.len() => records,
                    Ok(_) => vec![Err(RegistryFailure::Unavailable); batch.len()],
                    Err(failure) => {
                        failed = failed.or(Some(failure));
                        continue;
                    }
                };
                for (member, record) in batch.iter().zip(records) {
                    done.reread += 1;
                    let compared = match record {
                        Ok(current) => compare(self.pool, member, &current, self.told).await,
                        Err(failure) => Err(failure.into()),
                    };
                    match compared {
                        Ok(()) => {}
                        Err(Incomplete::Registry(failure)) => failed = failed.or(Some(failure)),
                        Err(other) => return Err(other),
                    }
                }
            }
            if let Some(failure) = failed {
                return Err(failure.into());
            }
        }
        Ok(())
    }
}

/// Readings that go on at once, each with its place among them.
struct Abreast<'a, T>(Vec<(usize, Reading<'a, T>)>);

impl<'a, T> Abreast<'a, T> {
    fn of(readings: impl Iterator<Item = Reading<'a, T>>) -> Self {
        Self(readings.enumerate().collect())
    }

    /// The next one to end, whichever it is, and what it came to.
    async fn next(&mut self) -> Option<(usize, Result<T, RegistryFailure>)> {
        std::future::poll_fn(|cx| {
            for at in 0..self.0.len() {
                let (nth, reading) = &mut self.0[at];
                if let Poll::Ready(outcome) = reading.as_mut().poll(cx) {
                    let nth = *nth;
                    drop(self.0.swap_remove(at));
                    return Poll::Ready(Some((nth, outcome)));
                }
            }
            match self.0.is_empty() {
                true => Poll::Ready(None),
                false => Poll::Pending,
            }
        })
        .await
    }
}

/// A pass, with the time of the feed's clock at which it began. When the way
/// that costs less fails, the pass goes the other: every member, read at a
/// slot not older than the newest transaction, answers for whatever a
/// transaction or a page that cannot be read changed; and the transactions,
/// unless they are too many, answer for the members they do not touch, when
/// those cannot be read or logins outrun the reading. Both ways go by one
/// look at the history, so the second cannot miss what the first has seen.
async fn pass_as(
    pool: &PgPool,
    feed: &dyn RegistryFeed,
    revoked: &(dyn Fn(&str) + Sync),
) -> Result<(Pass, i64), Incomplete> {
    // A pass is as fresh as the moment it began to read: one that took long
    // must not count as a recent look.
    let mut began = feed.now();
    // The reading is as old as its first look at the history: whatever the
    // registry does after that is the next pass's, however long this one
    // takes. That moment, not the end of the pass, is stored as its time.
    let (cursor, applied, mut sampled): (Option<String>, Option<i64>, i64) = sqlx::query_as(
        "SELECT cursor,slot,floor(extract(epoch FROM clock_timestamp()))::bigint FROM id_registry_feed WHERE id=1",
    )
    .fetch_one(pool)
    .await?;
    // Every binding written from here on has a higher number. Read under the
    // lock that logins hold, so none with a lower one is still on its way.
    let (bound, members): (i64, i64) =
        sqlx::query_as("SELECT COALESCE(max(bound_seq),0),count(*) FROM id_memberships")
            .fetch_one(&mut *locked(pool).await?)
            .await?;
    // Requests the new transactions may cost before every member is read in
    // their place: as many as the feed's pace lets go in the time that the
    // members' batches take.
    let batches = (members as usize).div_ceil(BATCH);
    let bearable = (batches * FEED_REQUESTS.0 / feed.records()).max(FEW);
    let mut done = Pass::default();
    let mut history = History::default();
    match history.walk(feed, cursor.as_deref(), bearable).await {
        // What was read of the history names the newest transaction, and
        // every member answers for the rest.
        Err(_) if history.newest.is_some() => done.unread = true,
        // Not even the newest page (ADR-0092): every member answers alone,
        // and nothing of this look at the history is used.
        Err(_) => {
            done.unread = true;
            done.silent = true;
            // The wait for the history proved nothing: the pass is as old
            // as the moment it turns to the members.
            began = feed.now();
            sampled =
                sqlx::query_scalar("SELECT floor(extract(epoch FROM clock_timestamp()))::bigint")
                    .fetch_one(pool)
                    .await?;
        }
        Ok(()) => {}
    }
    // The registry does not go back. A history whose newest transaction is
    // older than the one already applied comes from a node that lags behind:
    // nothing read from it may count as fresh. When the cursor is the
    // newest, that is the one applied.
    let applied = applied.map(|slot| slot as u64);
    let shown = match &history.newest {
        Some(newest) => Some(newest.slot),
        None if history.found => applied,
        None => None,
    };
    // Without the history nothing is shown, and nothing is stepped over:
    // the members are read at a slot not older than the cursor's.
    if shown < applied && !done.silent {
        return Err(Incomplete::Registry(RegistryFailure::Unavailable));
    }
    done.rebuilt = history.ended && !history.found;
    done.many = !done.rebuilt && !done.unread && history.cost() > bearable;
    // Records are read at a slot not older than the newest transaction: a
    // node whose accounts lag behind its history must not show a record from
    // before a change this pass is about to step over.
    //
    // Everything the new transactions could have changed is applied before
    // the cursor moves, under the lock that logins hold. A login that gave
    // one of these records a binding while the pass ran was proved from a
    // state the pass may have been ahead of. From the moment the cursor has
    // moved, a login needs a proof that is not older than it
    // (`identity_v3::commit`). An empty history keeps an absent cursor.
    let min_slot = shown.max(applied);
    let gone = std::sync::Mutex::new(Vec::new());
    let tell = |account: &str| {
        gone.lock().unwrap().push(account.to_owned());
        revoked(account);
    };
    let reading = Reader {
        pool,
        feed,
        min_slot,
        told: &tell,
    };
    let mut named = None;
    if !(done.rebuilt || done.many || done.unread) {
        named = reading.named(&history.newer).await.ok();
        done.unread = named.is_none();
    }
    let mut tx = match named {
        // A record that proves nothing is not read better among all others.
        Some(addresses) => reading.touched(&addresses, bound, &mut done).await?,
        None => match reading.members(&mut done).await {
            Err(failure @ (Incomplete::Registry(_) | Incomplete::Raced)) if done.many => {
                // The members may be what cannot be read, when no second
                // endpoint answers or logins keep binding them, and the
                // transactions still can.
                history.walk(feed, cursor.as_deref(), LONG).await?;
                if !history.found || history.cost() > LONG {
                    return Err(failure);
                }
                done.many = false;
                let addresses = reading.named(&history.newer).await?;
                reading.touched(&addresses, bound, &mut done).await?
            }
            read => read?,
        },
    };
    if !done.rebuilt {
        done.transactions = history.seen;
    }
    let newest = history.newest;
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
    done.revoked = gone.into_inner().unwrap();
    Ok((done, began))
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
    loop {
        // Passes begin `period` apart, however long one takes: the age of a
        // reading counts from its beginning, so a slow pass followed by a
        // full pause would leave the server stale between two good passes.
        let began = std::time::Instant::now();
        let wait = match feed.feed() {
            Some(source) => match pass_as(&pool, source, &revoked).await {
                Ok((done, began_at)) => {
                    freshness.set(began_at);
                    if done.rebuilt || done.unread || !done.revoked.is_empty() {
                        println!(
                            "registry feed: {} transactions, {} records read, {} devices revoked{}{}",
                            done.transactions,
                            done.reread,
                            done.revoked.len(),
                            if done.rebuilt { ", cursor rebuilt" } else { "" },
                            if done.silent {
                                ", the history could not be read: every member read instead, cursor kept"
                            } else if done.unread {
                                ", a transaction could not be read: every member read instead"
                            } else {
                                ""
                            }
                        );
                    }
                    pause(period, began.elapsed())
                }
                Err(reason) => {
                    eprintln!("registry feed: pass incomplete: {reason:?}");
                    period.min(RETRY)
                }
            },
            None => return,
        };
        tokio::time::sleep(wait).await;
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
    use super::{pause, BREATH, PERIOD, STALE};
    use std::time::Duration;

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
