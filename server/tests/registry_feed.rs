//! The pass that follows the registry for changes of members' records
//! (`registry_feed::pass`), against PostgreSQL and a registry whose history
//! and records the test controls.
mod common;
use paranoid_key_protocol::identity_v3::base58_encode;
use paranoid_server::identity_v3::RegistryFailure;
use paranoid_server::registry_feed::{
    pass, pass_with, Current, Entry, Incomplete, Reading, RegistryFeed, ABREAST, BATCH, FEW, LONG,
    PAGE,
};
use sqlx::PgPool;
use std::collections::HashMap;
use std::sync::Mutex;

#[derive(Clone)]
struct Tx {
    signature: String,
    slot: u64,
    failed: bool,
    accounts: Vec<String>,
}

type Hook = Box<dyn FnOnce(&mut Chain) + Send>;

#[derive(Default)]
struct Chain {
    /// Oldest first.
    history: Vec<Tx>,
    records: HashMap<String, Current>,
    /// Fail the n-th page request from now (0 = the next one).
    fail_page: Option<usize>,
    /// Fail the request for the accounts of this transaction.
    fail_accounts: Option<String>,
    /// Fail the n-th record read from now.
    fail_current: Option<usize>,
    /// What to do to the chain when the first record is read.
    on_first_read: Option<Hook>,
    /// The node's accounts lag behind its history: these records are what a
    /// read without a minimum slot still shows, and a read with one fails.
    lagging: Option<HashMap<String, Current>>,
    /// Transactions ever made, also those the node has forgotten.
    made: u64,
    pages: usize,
    reads: Vec<(String, Option<u64>)>,
    /// How many names each request for records had.
    batches: Vec<usize>,
    /// Transactions whose accounts were asked for.
    opened: usize,
}

/// Stops the pass at its first record read until the test lets it go on.
struct Gate {
    reached: tokio::sync::mpsc::UnboundedSender<()>,
    resume: std::sync::Arc<tokio::sync::Notify>,
}

#[derive(Default)]
struct Fake(Mutex<Chain>, Mutex<Option<Gate>>);

impl Fake {
    fn chain(&self) -> std::sync::MutexGuard<'_, Chain> {
        self.0.lock().unwrap()
    }
    /// Appends a successful transaction that touches `accounts`.
    fn push(&self, accounts: &[&str]) -> String {
        let mut chain = self.chain();
        chain.push(accounts, false)
    }
}

impl Chain {
    fn push(&mut self, accounts: &[&str], failed: bool) -> String {
        self.made += 1;
        let n = self.made;
        let signature = format!("sig{n:06}");
        self.history.push(Tx {
            signature: signature.clone(),
            slot: 1000 + n,
            failed,
            accounts: accounts.iter().map(|a| a.to_string()).collect(),
        });
        signature
    }
}

fn countdown(counter: &mut Option<usize>) -> bool {
    match counter {
        Some(0) => {
            *counter = None;
            true
        }
        Some(n) => {
            *n -= 1;
            false
        }
        None => false,
    }
}

impl RegistryFeed for Fake {
    fn page<'a>(&'a self, before: Option<&'a str>) -> Reading<'a, Vec<Entry>> {
        Box::pin(async move {
            let mut chain = self.chain();
            chain.pages += 1;
            if countdown(&mut chain.fail_page) {
                return Err(RegistryFailure::Unavailable);
            }
            let end = match before {
                None => chain.history.len(),
                // A signature the node does not know: nothing older to show.
                Some(b) => chain
                    .history
                    .iter()
                    .position(|t| t.signature == b)
                    .unwrap_or(0),
            };
            Ok(chain.history[..end]
                .iter()
                .rev()
                .take(PAGE)
                .map(|t| Entry {
                    signature: t.signature.clone(),
                    slot: t.slot,
                    failed: t.failed,
                })
                .collect())
        })
    }
    fn accounts<'a>(&'a self, signature: &'a str) -> Reading<'a, Vec<String>> {
        Box::pin(async move {
            let mut chain = self.chain();
            chain.opened += 1;
            if chain.fail_accounts.as_deref() == Some(signature) {
                return Err(RegistryFailure::Unavailable);
            }
            chain
                .history
                .iter()
                .find(|t| t.signature == signature)
                .map(|t| t.accounts.clone())
                .ok_or(RegistryFailure::Unavailable)
        })
    }
    fn current<'a>(
        &'a self,
        names: &'a [&'a str],
        min_slot: Option<u64>,
    ) -> Reading<'a, Vec<Result<Current, RegistryFailure>>> {
        Box::pin(async move {
            let gate = self.1.lock().unwrap().take();
            if let Some(gate) = gate {
                gate.reached.send(()).unwrap();
                gate.resume.notified().await;
            }
            let mut chain = self.chain();
            if let Some(hook) = chain.on_first_read.take() {
                hook(&mut chain);
            }
            chain.batches.push(names.len());
            if chain.lagging.is_some() && min_slot.is_some() {
                let asked = names.iter().map(|name| (name.to_string(), min_slot));
                chain.reads.extend(asked);
                return Err(RegistryFailure::Unavailable);
            }
            let records = names.iter().map(|name| {
                chain.reads.push((name.to_string(), min_slot));
                if countdown(&mut chain.fail_current) {
                    return Err(RegistryFailure::Unavailable);
                }
                let shown = chain.lagging.as_ref().unwrap_or(&chain.records);
                shown.get(*name).cloned().ok_or(RegistryFailure::Invalid)
            });
            Ok(records.collect())
        })
    }
}

fn key(seed: u8) -> [u8; 32] {
    [seed; 32]
}

/// An active member `name` bound to device key `seed` at generation 1, with
/// the matching record on the chain. Returns its record address.
async fn member(db: &PgPool, chain: &Fake, name: &str, seed: u8) -> String {
    let identity = format!("record-{name}");
    sqlx::query("INSERT INTO ss_accounts VALUES($1,$2,'active')")
        .bind(name)
        .bind(format!("root-{name}"))
        .execute(db)
        .await
        .unwrap();
    sqlx::query("INSERT INTO id_memberships(membership,identity,owner,name,state,generation,account,operation,intent,result,proof,card,record_generation,bound_seq) VALUES($1,$2,$3,$1,'active',1,$1,$4,'i','{}','{}','{}',1,nextval('id_bound_seq'))")
        .bind(name)
        .bind(&identity)
        .bind(base58_encode(&key(seed)))
        .bind(format!("op-{name}"))
        .execute(db)
        .await
        .unwrap();
    sqlx::query("INSERT INTO id_bindings VALUES($1,$1,1,$2,$3,$4,$5,$6,$7,false)")
        .bind(name)
        .bind(format!("op-{name}"))
        .bind(format!("root-{name}"))
        .bind(format!("dev-{name}"))
        .bind(format!("auth-{name}"))
        .bind(format!("fp-{name}"))
        .bind(format!("olm-{name}"))
        .execute(db)
        .await
        .unwrap();
    chain.chain().records.insert(
        name.to_owned(),
        Current {
            device: key(seed),
            generation: 1,
        },
    );
    identity
}

/// `n` more active members with matching records, `crowd0000` and on.
async fn crowd(db: &PgPool, chain: &Fake, n: usize) {
    let names: Vec<String> = (0..n).map(|i| format!("crowd{i:04}")).collect();
    let mut owners = Vec::new();
    for (i, name) in names.iter().enumerate() {
        let mut device = key(250);
        device[..8].copy_from_slice(&(i as u64).to_le_bytes());
        owners.push(base58_encode(&device));
        let record = Current {
            device,
            generation: 1,
        };
        chain.chain().records.insert(name.clone(), record);
    }
    sqlx::query(
        "INSERT INTO ss_accounts SELECT name,'root-'||name,'active' FROM unnest($1::text[]) name",
    )
    .bind(&names)
    .execute(db)
    .await
    .unwrap();
    sqlx::query("INSERT INTO id_memberships(membership,identity,owner,name,state,generation,account,operation,intent,result,proof,card,record_generation,bound_seq) SELECT name,'record-'||name,owner,name,'active',1,name,'op-'||name,'i','{}','{}','{}',1,nextval('id_bound_seq') FROM unnest($1::text[],$2::text[]) m(name,owner)")
        .bind(&names)
        .bind(&owners)
        .execute(db)
        .await
        .unwrap();
}

/// The words move `name` to another device: generation 2 of its record.
fn recover(chain: &mut Chain, name: &str) {
    chain.records.insert(
        name.to_owned(),
        Current {
            device: key(200),
            generation: 2,
        },
    );
}

async fn mode(db: &PgPool, account: &str) -> (String, bool) {
    sqlx::query_as("SELECT a.mode,b.retired FROM ss_accounts a JOIN id_bindings b USING(account) WHERE a.account=$1")
        .bind(account)
        .fetch_one(db)
        .await
        .unwrap()
}

async fn cursor(db: &PgPool) -> (Option<String>, i64) {
    sqlx::query_as("SELECT cursor,read_at FROM id_registry_feed WHERE id=1")
        .fetch_one(db)
        .await
        .unwrap()
}

async fn database() -> PgPool {
    common::database("feed", "https://127.0.0.9:38444").await.0
}

#[tokio::test]
async fn the_first_pass_reads_every_member_and_takes_the_newest_transaction_as_cursor() {
    let (db, chain) = (database().await, Fake::default());
    member(&db, &chain, "alice", 1).await;
    member(&db, &chain, "bobby", 2).await;
    assert_eq!(cursor(&db).await, (None, 0));
    // An empty history: every member is read, no cursor yet.
    let done = pass(&db, &chain).await.unwrap();
    assert!(done.rebuilt);
    assert_eq!((done.reread, done.revoked.len()), (2, 0));
    let (at, read) = cursor(&db).await;
    assert_eq!(at, None);
    assert!(read > 0);
    // With a history, the newest transaction becomes the cursor and the
    // members are read at a slot not older than it.
    chain.push(&["somebody-else"]);
    let newest = chain.push(&["somebody-else"]);
    chain.chain().reads.clear();
    let done = pass(&db, &chain).await.unwrap();
    assert!(done.rebuilt);
    assert_eq!(cursor(&db).await.0, Some(newest));
    assert!(chain
        .chain()
        .reads
        .iter()
        .all(|(_, slot)| *slot == Some(1002)));
    // Nothing new: one page, nothing read.
    chain.chain().pages = 0;
    let done = pass(&db, &chain).await.unwrap();
    assert_eq!(
        (done.rebuilt, done.transactions, done.reread),
        (false, 0, 0)
    );
    assert_eq!(chain.chain().pages, 1);
}

#[tokio::test]
async fn a_changed_record_revokes_that_member_and_nobody_else() {
    let (db, chain) = (database().await, Fake::default());
    let alice = member(&db, &chain, "alice", 1).await;
    let bobby = member(&db, &chain, "bobby", 2).await;
    member(&db, &chain, "carol", 3).await;
    chain.push(&["genesis"]);
    pass(&db, &chain).await.unwrap();

    // Alice's record changes. Bobby's is touched without changing. A failed
    // transaction names carol; another touches nobody here.
    recover(&mut chain.chain(), "alice");
    chain.push(&[&alice, "payer"]);
    chain.push(&[&bobby]);
    chain.chain().push(&["record-carol"], true);
    let newest = chain.push(&["a-stranger"]);
    chain.chain().reads.clear();
    let done = pass(&db, &chain).await.unwrap();
    assert_eq!(done.transactions, 4);
    assert_eq!(done.revoked, vec!["alice".to_string()]);
    let mut read: Vec<String> = chain.chain().reads.iter().map(|(n, _)| n.clone()).collect();
    read.sort();
    assert_eq!(
        read,
        ["alice", "bobby"],
        "carol's failed transaction is not followed"
    );
    assert_eq!(mode(&db, "alice").await, ("revoked".into(), true));
    assert_eq!(mode(&db, "bobby").await, ("active".into(), false));
    assert_eq!(mode(&db, "carol").await, ("active".into(), false));
    assert_eq!(cursor(&db).await.0, Some(newest));
    // The generation that was seen is kept with the membership.
    let floors: Vec<(String, i64)> =
        sqlx::query_as("SELECT name,record_floor FROM id_memberships ORDER BY name")
            .fetch_all(&db)
            .await
            .unwrap();
    assert_eq!(
        floors,
        [
            ("alice".into(), 2),
            ("bobby".into(), 0),
            ("carol".into(), 0)
        ]
    );
    // The membership itself stays, for the new device to take over.
    let state: String = sqlx::query_scalar("SELECT state FROM id_memberships WHERE name='alice'")
        .fetch_one(&db)
        .await
        .unwrap();
    assert_eq!(state, "active");
    // Once revoked, nothing is revoked twice.
    chain.push(&[&alice]);
    assert!(pass(&db, &chain).await.unwrap().revoked.is_empty());
}

/// The node that serves accounts may be behind the one that served the
/// history. The pass must not take the record from before a recovery for the
/// record after it, and step over the recovery for good.
#[tokio::test]
async fn accounts_that_lag_behind_the_history_do_not_hide_a_recovery() {
    let (db, chain) = (database().await, Fake::default());
    let alice = member(&db, &chain, "alice", 1).await;
    let start = chain.push(&["genesis"]);
    pass(&db, &chain).await.unwrap();

    let before = chain.chain().records.clone();
    recover(&mut chain.chain(), "alice");
    let recovery = chain.push(&[&alice]);
    let slot = chain.chain().history.last().unwrap().slot;
    chain.chain().lagging = Some(before);
    chain.chain().reads.clear();
    assert!(matches!(
        pass(&db, &chain).await,
        Err(Incomplete::Registry(_))
    ));
    assert_eq!(
        chain.chain().reads,
        [("alice".to_string(), Some(slot))],
        "the record is asked for at the slot of the newest transaction read"
    );
    assert_eq!(cursor(&db).await.0, Some(start));
    assert_eq!(mode(&db, "alice").await, ("active".into(), false));

    chain.chain().lagging = None;
    assert_eq!(pass(&db, &chain).await.unwrap().revoked, ["alice"]);
    assert_eq!(cursor(&db).await.0, Some(recovery));
}

async fn position(db: &PgPool) -> (Option<String>, Option<i64>, i64) {
    sqlx::query_as("SELECT cursor,slot,read_at FROM id_registry_feed WHERE id=1")
        .fetch_one(db)
        .await
        .unwrap()
}

/// A server that starts on a registry with a long history does not walk
/// through it: without a cursor the newest transaction is enough, and the
/// members are read at its slot.
#[tokio::test]
async fn a_new_server_starts_on_a_long_history_with_one_page() {
    let (db, chain) = (database().await, Fake::default());
    member(&db, &chain, "alice", 1).await;
    let mut newest = String::new();
    for _ in 0..3 * PAGE + 7 {
        newest = chain.chain().push(&["a-stranger"], false);
    }
    let done = pass(&db, &chain).await.unwrap();
    assert!(done.rebuilt);
    assert_eq!((done.reread, done.transactions), (1, 0));
    assert_eq!(chain.chain().pages, 1, "one page, whatever the length");
    let slot = 1000 + (3 * PAGE + 7) as i64;
    let (cursor, at, read) = position(&db).await;
    assert_eq!((cursor, at), (Some(newest), Some(slot)));
    assert!(read > 0, "the reading counts as fresh");
    assert_eq!(
        chain.chain().reads,
        [("alice".to_string(), Some(slot as u64))]
    );
    // And a server without members.
    let (db, chain) = (database().await, Fake::default());
    for _ in 0..2 * PAGE {
        chain.chain().push(&["a-stranger"], false);
    }
    pass(&db, &chain).await.unwrap();
    assert_eq!(chain.chain().pages, 1);
    assert!(position(&db).await.2 > 0);
}

/// The registry does not go back. A node that shows an older end of the
/// history than the one already applied lags behind: the pass is incomplete,
/// and neither the cursor, its slot nor the time of the reading change.
#[tokio::test]
async fn a_history_that_went_back_is_not_taken_for_fresh() {
    let (db, chain) = (database().await, Fake::default());
    member(&db, &chain, "alice", 1).await;
    chain.push(&["genesis"]);
    chain.push(&["a-stranger"]);
    let newest = chain.push(&["a-stranger"]);
    pass(&db, &chain).await.unwrap();
    sqlx::query("UPDATE id_registry_feed SET read_at=read_at-1000")
        .execute(&db)
        .await
        .unwrap();
    let before = position(&db).await;
    assert_eq!((before.0.clone(), before.1), (Some(newest), Some(1003)));

    // The node shows only the first transaction, then nothing at all.
    let full = chain.chain().history.clone();
    chain.chain().history.truncate(1);
    chain.chain().reads.clear();
    assert!(matches!(
        pass(&db, &chain).await,
        Err(Incomplete::Registry(RegistryFailure::Unavailable))
    ));
    assert_eq!(position(&db).await, before);
    chain.chain().history.clear();
    assert!(matches!(
        pass(&db, &chain).await,
        Err(Incomplete::Registry(RegistryFailure::Unavailable))
    ));
    assert_eq!(position(&db).await, before);
    assert!(chain.chain().reads.is_empty(), "nothing is read from it");

    // The node has caught up: the pass is complete again.
    chain.chain().history = full;
    pass(&db, &chain).await.unwrap();
    let after = position(&db).await;
    assert_eq!((after.0, after.1), (before.0.clone(), before.1));
    assert!(after.2 > before.2);

    // A cursor the history has forgotten is rebuilt from a newer end only,
    // and the members are read at a slot not older than what was applied.
    chain.chain().history.clear();
    let later = chain.push(&["a-stranger"]);
    chain.chain().reads.clear();
    assert!(pass(&db, &chain).await.unwrap().rebuilt);
    assert_eq!(position(&db).await.0, Some(later));
    assert_eq!(position(&db).await.1, Some(1004));
    assert_eq!(chain.chain().reads, [("alice".to_string(), Some(1004))]);
}

/// Runs a pass and, while it waits at its first record read, `meanwhile`.
async fn pass_while<F: std::future::Future<Output = ()>>(
    db: &PgPool,
    chain: &Fake,
    meanwhile: F,
) -> Result<paranoid_server::registry_feed::Pass, Incomplete> {
    let (reached, mut arrived) = tokio::sync::mpsc::unbounded_channel();
    let resume = std::sync::Arc::new(tokio::sync::Notify::new());
    *chain.1.lock().unwrap() = Some(Gate {
        reached,
        resume: resume.clone(),
    });
    let (result, ()) = tokio::join!(pass(db, chain), async {
        arrived.recv().await.unwrap();
        meanwhile.await;
        resume.notify_one();
    });
    result
}

/// A pass is as old as its first look at the history, however long the rest
/// of it takes: a slow pass is not stored as a recent reading.
#[tokio::test]
async fn a_slow_pass_is_dated_by_when_it_looked_at_the_history() {
    let (db, chain) = (database().await, Fake::default());
    member(&db, &chain, "alice", 1).await;
    chain.push(&["genesis"]);
    let clock = || async {
        sqlx::query_scalar::<_, i64>("SELECT floor(extract(epoch FROM clock_timestamp()))::bigint")
            .fetch_one(&db)
            .await
            .unwrap()
    };
    let began = clock().await;
    pass_while(&db, &chain, async {
        tokio::time::sleep(std::time::Duration::from_millis(3100)).await;
    })
    .await
    .unwrap();
    let ended = clock().await;
    let read = position(&db).await.2;
    assert!(ended - began >= 3);
    assert!(
        (began..=began + 1).contains(&read),
        "read at {read}, began at {began}, ended at {ended}"
    );
}

/// A login gives a record that the pass answers for a new binding while the
/// pass runs: the old device logs in again with a proof from before the
/// recovery. The pass has not read that binding, so the cursor stays, and the
/// next pass revokes it.
#[tokio::test]
async fn a_binding_made_during_a_pass_keeps_the_cursor_until_it_is_read() {
    let (db, chain) = (database().await, Fake::default());
    let alice = member(&db, &chain, "alice", 1).await;
    member(&db, &chain, "bobby", 2).await;
    let start = chain.push(&["genesis"]);
    pass(&db, &chain).await.unwrap();

    recover(&mut chain.chain(), "alice");
    let recovery = chain.push(&[&alice]);
    // Alice's old device replaces its phone meanwhile: same key and record
    // generation, another transport account.
    let relogin = async {
        sqlx::query("INSERT INTO ss_accounts VALUES('alice-2','root-alice-2','active')")
            .execute(&db)
            .await
            .unwrap();
        sqlx::query("INSERT INTO id_bindings VALUES('alice-2','alice',2,'op-2','root-alice-2','dev-2','auth-2','fp-2','olm-2',false)")
            .execute(&db)
            .await
            .unwrap();
        sqlx::query("UPDATE id_memberships SET account='alice-2', generation=2, bound_seq=nextval('id_bound_seq') WHERE membership='alice'")
            .execute(&db)
            .await
            .unwrap();
    };
    assert!(matches!(
        pass_while(&db, &chain, relogin).await,
        Err(Incomplete::Raced)
    ));
    assert_eq!(cursor(&db).await.0, Some(start));
    assert_eq!(mode(&db, "alice-2").await, ("active".into(), false));
    // The next pass reads the binding as it is now.
    assert_eq!(pass(&db, &chain).await.unwrap().revoked, ["alice-2"]);
    assert_eq!(mode(&db, "alice-2").await, ("revoked".into(), true));
    assert_eq!(cursor(&db).await.0, Some(recovery));

    // A login of somebody the new transactions do not touch is no reason to
    // wait: bobby logs in again while a pass about alice runs.
    let again = chain.push(&[&alice]);
    let other = async {
        sqlx::query(
            "UPDATE id_memberships SET bound_seq=nextval('id_bound_seq') WHERE membership='bobby'",
        )
        .execute(&db)
        .await
        .unwrap();
    };
    pass_while(&db, &chain, other).await.unwrap();
    assert_eq!(cursor(&db).await.0, Some(again));
}

/// The same for a nickname that had no membership when the pass looked: its
/// old device enrolls for the first time with a proof from before the
/// recovery. And while the cursor is rebuilt, any new binding counts.
#[tokio::test]
async fn a_first_enrollment_during_a_pass_keeps_the_cursor_until_it_is_read() {
    let (db, chain) = (database().await, Fake::default());
    let bobby = member(&db, &chain, "bobby", 2).await;
    let start = chain.push(&["genesis"]);
    pass(&db, &chain).await.unwrap();

    // One transaction touches bobby (unchanged) and the record of alice, who
    // is no member yet and whose record now names another device.
    let recovery = chain.push(&[&bobby, "record-alice"]);
    let enrolls = async {
        member(&db, &chain, "alice", 1).await;
        recover(&mut chain.chain(), "alice");
    };
    assert!(matches!(
        pass_while(&db, &chain, enrolls).await,
        Err(Incomplete::Raced)
    ));
    assert_eq!(cursor(&db).await.0, Some(start));
    assert_eq!(pass(&db, &chain).await.unwrap().revoked, ["alice"]);
    assert_eq!(cursor(&db).await.0, Some(recovery.clone()));

    // A cursor that is rebuilt answers for every record.
    chain.chain().history.clear();
    let newest = chain.push(&["a-stranger"]);
    let enrolls = async {
        member(&db, &chain, "carol", 3).await;
    };
    chain.chain().reads.clear();
    let done = pass_while(&db, &chain, enrolls).await.unwrap();
    assert!(done.rebuilt);
    let read: Vec<String> = chain.chain().reads.iter().map(|(n, _)| n.clone()).collect();
    assert_eq!(read, ["alice", "bobby", "carol"], "carol is read last");
    assert_eq!(cursor(&db).await.0, Some(newest));
}

/// While a pass reads every member, the old device of one that was read
/// already logs in again with a proof from before the recovery: the pass
/// reads that member again before the cursor moves.
#[tokio::test]
async fn a_pass_over_every_member_takes_in_what_is_bound_meanwhile() {
    let (db, chain) = (database().await, Fake::default());
    member(&db, &chain, "alice", 1).await;
    member(&db, &chain, "bobby", 2).await;
    let newest = chain.push(&["a-stranger"]);
    let relogin = async {
        sqlx::query(
            "UPDATE id_memberships SET bound_seq=nextval('id_bound_seq') WHERE membership='alice'",
        )
        .execute(&db)
        .await
        .unwrap();
        // What the first reading of alice did not show yet.
        chain.chain().on_first_read = Some(Box::new(|c: &mut Chain| {
            c.on_first_read = Some(Box::new(|c: &mut Chain| recover(c, "alice")));
        }));
    };
    let done = pass_while(&db, &chain, relogin).await.unwrap();
    assert_eq!((done.reread, done.revoked), (3, vec!["alice".to_string()]));
    assert_eq!(chain.chain().batches, [2, 1]);
    assert_eq!(cursor(&db).await.0, Some(newest));
    assert_eq!(mode(&db, "alice").await, ("revoked".into(), true));
}

/// A registry during whose every reading a member logs in again.
struct Restless<'a>(&'a PgPool, &'a Fake);
impl RegistryFeed for Restless<'static> {
    fn page<'a>(&'a self, before: Option<&'a str>) -> Reading<'a, Vec<Entry>> {
        self.1.page(before)
    }
    fn accounts<'a>(&'a self, signature: &'a str) -> Reading<'a, Vec<String>> {
        self.1.accounts(signature)
    }
    fn current<'a>(
        &'a self,
        names: &'a [&'a str],
        min_slot: Option<u64>,
    ) -> Reading<'a, Vec<Result<Current, RegistryFailure>>> {
        Box::pin(async move {
            sqlx::query("UPDATE id_memberships SET bound_seq=nextval('id_bound_seq')")
                .execute(self.0)
                .await
                .unwrap();
            self.1.current(names, min_slot).await
        })
    }
}

/// Logins that never pause do not keep a pass going for ever: without a
/// cursor it ends incomplete, and with one the transactions are read.
#[tokio::test]
async fn a_pass_that_logins_outrun_ends() {
    let db: &'static PgPool = Box::leak(Box::new(database().await));
    let chain: &'static Fake = Box::leak(Box::default());
    member(db, chain, "alice", 1).await;
    let newest = chain.push(&["a-stranger"]);
    let restless = Restless(db, chain);
    assert!(matches!(pass(db, &restless).await, Err(Incomplete::Raced)));
    assert_eq!(chain.chain().batches.len(), 9, "the members and eight more");
    assert_eq!(cursor(db).await.0, None);
    pass(db, chain).await.unwrap();
    assert_eq!(cursor(db).await.0, Some(newest));
    // With a cursor to go on from, the transactions are read instead, and
    // they touch none of those that log in.
    let mut last = String::new();
    for _ in 0..=FEW {
        last = chain.push(&["a-stranger"]);
    }
    let done = pass(db, &restless).await.unwrap();
    assert_eq!((done.many, done.transactions), (false, FEW + 1));
    assert_eq!(cursor(db).await.0, Some(last));
}

/// A registry that takes its time, and the most it was asked at once.
struct Slow(Fake, std::sync::atomic::AtomicUsize, Mutex<usize>);
impl Slow {
    async fn wait(&self) {
        use std::sync::atomic::Ordering::SeqCst;
        let now = self.1.fetch_add(1, SeqCst) + 1;
        {
            let mut most = self.2.lock().unwrap();
            *most = now.max(*most);
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        self.1.fetch_sub(1, SeqCst);
    }
}
impl RegistryFeed for Slow {
    fn page<'a>(&'a self, before: Option<&'a str>) -> Reading<'a, Vec<Entry>> {
        self.0.page(before)
    }
    fn accounts<'a>(&'a self, signature: &'a str) -> Reading<'a, Vec<String>> {
        Box::pin(async move {
            self.wait().await;
            self.0.accounts(signature).await
        })
    }
    fn current<'a>(
        &'a self,
        names: &'a [&'a str],
        min_slot: Option<u64>,
    ) -> Reading<'a, Vec<Result<Current, RegistryFailure>>> {
        Box::pin(async move {
            self.wait().await;
            self.0.current(names, min_slot).await
        })
    }
}

/// Transactions and batches are read several at once, so that the pace of
/// the requests and not the time of an answer says how long a pass takes.
#[tokio::test]
async fn several_readings_go_on_at_once() {
    let db = database().await;
    let slow = Slow(Fake::default(), Default::default(), Mutex::new(0));
    let chain = &slow.0;
    crowd(&db, chain, BATCH * (ABREAST + 1)).await;
    chain.push(&["genesis"]);
    let done = pass(&db, &slow).await.unwrap();
    assert_eq!(done.reread, BATCH * (ABREAST + 1));
    assert_eq!(chain.chain().batches, [BATCH; ABREAST + 1]);
    assert_eq!(std::mem::take(&mut *slow.2.lock().unwrap()), ABREAST);
    recover(&mut chain.chain(), "crowd0003");
    chain.push(&["record-crowd0003"]);
    for _ in 0..ABREAST {
        chain.push(&["a-stranger"]);
    }
    assert_eq!(pass(&db, &slow).await.unwrap().revoked, ["crowd0003"]);
    assert_eq!(chain.chain().opened, ABREAST + 1);
    assert_eq!(*slow.2.lock().unwrap(), ABREAST);
}

/// Answers for the batch of `first` at once, and for the others only when the
/// device to revoke there has been revoked.
struct Held(Fake, &'static str, tokio::sync::Notify);
impl RegistryFeed for Held {
    fn page<'a>(&'a self, before: Option<&'a str>) -> Reading<'a, Vec<Entry>> {
        self.0.page(before)
    }
    fn accounts<'a>(&'a self, signature: &'a str) -> Reading<'a, Vec<String>> {
        self.0.accounts(signature)
    }
    fn current<'a>(
        &'a self,
        names: &'a [&'a str],
        min_slot: Option<u64>,
    ) -> Reading<'a, Vec<Result<Current, RegistryFailure>>> {
        Box::pin(async move {
            if !names.contains(&self.1) {
                self.2.notified().await;
                return Err(RegistryFailure::Unavailable);
            }
            self.0.current(names, min_slot).await
        })
    }
}

/// A device that a batch shows replaced is revoked when that batch is read,
/// not when the slowest one beside it has answered or failed.
#[tokio::test]
async fn a_revocation_does_not_wait_for_the_other_batches() {
    let db = database().await;
    // In the second batch, so that the first is one that waits.
    let held = Held(Fake::default(), "crowd0100", Default::default());
    crowd(&db, &held.0, 2 * BATCH).await;
    held.0.push(&["genesis"]);
    recover(&mut held.0.chain(), "crowd0100");
    let told = |account: &str| {
        assert_eq!(account, "crowd0100");
        held.2.notify_one();
    };
    let done = tokio::time::timeout(
        std::time::Duration::from_secs(20),
        pass_with(&db, &held, &told),
    )
    .await
    .expect("the revocation waited for the other batch");
    assert!(done.is_err());
    let mode: String = sqlx::query_scalar("SELECT mode FROM ss_accounts WHERE account='crowd0100'")
        .fetch_one(&db)
        .await
        .unwrap();
    assert_eq!(mode, "revoked");
    assert_eq!(cursor(&db).await.0, None);
}

/// Of a long run, the transactions next to the cursor are read first: one
/// that cannot be read does not cost the reading of all that came later.
#[tokio::test]
async fn a_transaction_that_cannot_be_read_is_met_first() {
    let (db, chain) = (database().await, Fake::default());
    member(&db, &chain, "alice", 1).await;
    chain.push(&["genesis"]);
    pass(&db, &chain).await.unwrap();
    let gap = chain.push(&["a-stranger"]);
    chain.chain().fail_accounts = Some(gap);
    for _ in 1..FEW {
        chain.push(&["a-stranger"]);
    }
    chain.chain().opened = 0;
    assert!(pass(&db, &chain).await.unwrap().unread);
    let opened = chain.chain().opened;
    assert!(opened <= ABREAST, "{opened}");
}

/// Reading every member costs a request for each batch of them. A pass with
/// more transactions than that, and than a few, reads the members and moves
/// its cursor to the newest transaction; one with fewer reads those.
#[tokio::test]
async fn many_transactions_are_answered_by_the_members() {
    let (db, chain) = (database().await, Fake::default());
    let alice = member(&db, &chain, "alice", 1).await;
    crowd(&db, &chain, BATCH + 1).await;
    chain.push(&["genesis"]);
    let done = pass(&db, &chain).await.unwrap();
    assert_eq!((done.reread, done.rebuilt), (BATCH + 2, true));
    assert_eq!(chain.chain().batches, [BATCH, 2], "batches, not members");

    // A few: each is read, and the one member they touch. A failed
    // transaction is not read and does not count.
    let clear = || {
        let mut chain = chain.chain();
        chain.batches.clear();
        chain.reads.clear();
        (chain.opened, chain.pages) = (0, 0);
    };
    clear();
    chain.push(&[&alice]);
    for _ in 1..FEW {
        chain.push(&["a-stranger"]);
    }
    chain.chain().push(&["a-stranger"], true);
    let done = pass(&db, &chain).await.unwrap();
    assert_eq!(
        (done.many, done.reread, done.transactions),
        (false, 1, FEW + 1)
    );
    assert_eq!(chain.chain().opened, FEW);

    // One more than a few: no transaction is read, and the recovery among
    // them is found all the same, at the slot of the newest.
    clear();
    recover(&mut chain.chain(), "alice");
    chain.push(&[&alice]);
    let mut newest = String::new();
    for _ in 0..FEW {
        newest = chain.push(&["a-stranger"]);
    }
    let slot = chain.chain().history.last().unwrap().slot;
    let done = pass(&db, &chain).await.unwrap();
    assert!(done.many && !done.rebuilt && !done.unread);
    assert_eq!((done.reread, done.transactions), (BATCH + 2, FEW + 1));
    assert_eq!(done.revoked, ["alice"]);
    assert_eq!(chain.chain().opened, 0);
    assert_eq!(chain.chain().pages, 1);
    assert_eq!(chain.chain().batches, [BATCH, 2]);
    assert!(chain.chain().reads.iter().all(|(_, s)| *s == Some(slot)));
    assert_eq!(cursor(&db).await.0, Some(newest.clone()));

    // Where one member cannot be read, the transactions are read at once,
    // and what the first way has revoked is named with the rest.
    clear();
    recover(&mut chain.chain(), "crowd0003");
    for _ in 0..=FEW {
        newest = chain.push(&["a-stranger"]);
    }
    chain.chain().fail_current = Some(BATCH);
    let done = pass(&db, &chain).await.unwrap();
    assert_eq!(done.revoked, ["crowd0003"]);
    assert_eq!((done.many, done.transactions), (false, FEW + 1));
    assert_eq!(chain.chain().opened, FEW + 1);
    assert_eq!(cursor(&db).await.0, Some(newest));
}

/// A feed with a smaller share of the methods that read records.
struct Halved(Fake);
impl RegistryFeed for Halved {
    fn page<'a>(&'a self, before: Option<&'a str>) -> Reading<'a, Vec<Entry>> {
        self.0.page(before)
    }
    fn accounts<'a>(&'a self, signature: &'a str) -> Reading<'a, Vec<String>> {
        self.0.accounts(signature)
    }
    fn current<'a>(
        &'a self,
        names: &'a [&'a str],
        min_slot: Option<u64>,
    ) -> Reading<'a, Vec<Result<Current, RegistryFailure>>> {
        self.0.current(names, min_slot)
    }
    fn records(&self) -> usize {
        10
    }
}

/// Where batches go at half the pace, as beside a registrar, twice as many
/// transactions are worth reading before every member is.
#[tokio::test]
async fn the_choice_goes_by_the_feeds_own_pace() {
    let (db, feed) = (database().await, Halved(Fake::default()));
    let chain = &feed.0;
    // 21 batches: 63 transactions at this pace, 31 at the usual one.
    crowd(&db, chain, 20 * BATCH + 1).await;
    chain.push(&["genesis"]);
    pass(&db, &feed).await.unwrap();
    for (transactions, many) in [(63, false), (64, true)] {
        for _ in 0..transactions {
            chain.push(&["a-stranger"]);
        }
        assert_eq!(pass(&db, &feed).await.unwrap().many, many);
    }
}

/// Shows the whole history once, and then, as a node that lags behind, only
/// what was there before the newest `1` transactions. No record can be read.
struct Lagging(Fake, usize, std::sync::atomic::AtomicBool);
impl RegistryFeed for Lagging {
    fn page<'a>(&'a self, before: Option<&'a str>) -> Reading<'a, Vec<Entry>> {
        Box::pin(async move {
            let page = self.0.page(before).await?;
            let lags = self.2.swap(true, std::sync::atomic::Ordering::SeqCst);
            Ok(page
                .into_iter()
                .skip(if lags { self.1 } else { 0 })
                .collect())
        })
    }
    fn accounts<'a>(&'a self, signature: &'a str) -> Reading<'a, Vec<String>> {
        self.0.accounts(signature)
    }
    fn current<'a>(
        &'a self,
        _: &'a [&'a str],
        _: Option<u64>,
    ) -> Reading<'a, Vec<Result<Current, RegistryFailure>>> {
        Box::pin(async { Err(RegistryFailure::Unavailable) })
    }
}

/// The second way of a pass goes by the history the first has seen: a node
/// that has fallen behind meanwhile is not asked for it again, and the member
/// touched there still has to be proved.
#[tokio::test]
async fn both_ways_of_a_pass_go_by_one_look_at_the_history() {
    for lag in [1, FEW + 1] {
        let db = database().await;
        let node = Lagging(Fake::default(), lag, Default::default());
        let chain = &node.0;
        let alice = member(&db, chain, "alice", 1).await;
        chain.push(&["genesis"]);
        pass(&db, chain).await.unwrap();
        let before = cursor(&db).await;
        for _ in 0..FEW {
            chain.push(&["a-stranger"]);
        }
        recover(&mut chain.chain(), "alice");
        chain.push(&[&alice]);
        assert!(pass(&db, &node).await.is_err());
        assert_eq!(cursor(&db).await, before);
        assert_eq!(chain.chain().opened, FEW + 1);
        assert_eq!(pass(&db, chain).await.unwrap().revoked, ["alice"]);
    }
}

/// The members' records need two endpoints that agree. When they cannot be
/// read, the pass reads the transactions one by one after all, up to a
/// minute of them, and moves on if they touch nobody here.
#[tokio::test]
async fn transactions_are_read_when_the_members_cannot_be() {
    let (db, chain) = (database().await, Fake::default());
    let alice = member(&db, &chain, "alice", 1).await;
    chain.push(&["genesis"]);
    pass(&db, &chain).await.unwrap();
    // Nothing is shown at a slot as new as the history's.
    let records = chain.chain().records.clone();
    chain.chain().lagging = Some(records);
    for _ in 0..LONG - 1 {
        chain.push(&["a-stranger"]);
    }
    let newest = chain.push(&["a-stranger"]);
    let done = pass(&db, &chain).await.unwrap();
    assert_eq!((done.many, done.reread), (false, 0));
    assert_eq!(chain.chain().opened, LONG);
    assert_eq!(cursor(&db).await.0, Some(newest.clone()));

    // As soon as the members can be read again, they are enough: a page of
    // the history that cannot be read holds nothing up.
    let records = chain.chain().lagging.take();
    for _ in 0..PAGE {
        chain.chain().push(&["a-stranger"], true);
    }
    let newest = chain.push(&["a-stranger"]);
    chain.chain().fail_page = Some(1);
    let done = pass(&db, &chain).await.unwrap();
    assert_eq!((done.unread, done.reread), (true, 1));
    assert_eq!(cursor(&db).await.0, Some(newest.clone()));
    // Without the newest page the members answer alone, and the cursor stays.
    chain.chain().fail_page = Some(0);
    assert!(pass(&db, &chain).await.unwrap().silent);
    assert_eq!(cursor(&db).await.0, Some(newest.clone()));
    // Where they cannot be read either, the pass is incomplete.
    chain.chain().lagging = records;
    chain.chain().fail_page = Some(0);
    assert!(pass(&db, &chain).await.is_err());

    // A member's record still has to be proved: when it cannot be, the
    // others are not asked for in its place. And more than a minute of
    // transactions is not tried.
    chain.push(&[&alice]);
    chain.chain().batches.clear();
    assert!(pass(&db, &chain).await.is_err());
    assert_eq!(chain.chain().batches, [1]);
    for _ in 0..LONG {
        chain.push(&["a-stranger"]);
    }
    chain.chain().opened = 0;
    assert!(pass(&db, &chain).await.is_err());
    assert_eq!(chain.chain().opened, 0);
    assert_eq!(cursor(&db).await.0, Some(newest));
}

/// A nickname that moved keeps its old binding until the new phone logs in.
/// A pass that finds it revoked already writes nothing about it again.
#[tokio::test]
async fn what_is_applied_already_is_not_written_again() {
    let (db, chain) = (database().await, Fake::default());
    member(&db, &chain, "alice", 1).await;
    chain.push(&["genesis"]);
    recover(&mut chain.chain(), "alice");
    assert_eq!(pass(&db, &chain).await.unwrap().revoked, ["alice"]);
    let version = || async {
        sqlx::query_scalar::<_, String>("SELECT ctid::text||xmin::text FROM id_memberships")
            .fetch_one(&db)
            .await
            .unwrap()
    };
    let before = version().await;
    for _ in 0..=FEW {
        chain.push(&["a-stranger"]);
    }
    let done = pass(&db, &chain).await.unwrap();
    assert_eq!((done.many, done.reread), (true, 1));
    assert_eq!(version().await, before);
}

/// On a larger server the members cost more than a few requests, and that
/// cost is what the transactions are measured against: the feed's pace lets
/// three of them go in the time of two batches.
#[tokio::test]
async fn a_larger_server_reads_more_transactions_one_by_one() {
    let (db, chain) = (database().await, Fake::default());
    crowd(&db, &chain, BATCH * FEW + 1).await;
    chain.push(&["genesis"]);
    pass(&db, &chain).await.unwrap();
    assert_eq!(chain.chain().batches.len(), FEW + 1);
    // 31 batches take as long as 46.5 transactions.
    for (transactions, many) in [(46, false), (47, true)] {
        for _ in 0..transactions {
            chain.push(&["a-stranger"]);
        }
        assert_eq!(pass(&db, &chain).await.unwrap().many, many);
    }
}

/// A record that proves nothing fails the pass and not the others that were
/// read with it.
#[tokio::test]
async fn a_batch_applies_what_it_proves_before_the_pass_fails() {
    let (db, chain) = (database().await, Fake::default());
    let alice = member(&db, &chain, "alice", 1).await;
    let bobby = member(&db, &chain, "bobby", 2).await;
    let carol = member(&db, &chain, "carol", 3).await;
    let start = chain.push(&["genesis"]);
    pass(&db, &chain).await.unwrap();
    chain.chain().records.remove("alice");
    recover(&mut chain.chain(), "bobby");
    recover(&mut chain.chain(), "carol");
    chain.push(&[&alice, &bobby, &carol]);
    assert!(matches!(
        pass(&db, &chain).await,
        Err(Incomplete::Registry(RegistryFailure::Invalid))
    ));
    assert_eq!(mode(&db, "alice").await.0, "active");
    assert_eq!(mode(&db, "bobby").await.0, "revoked");
    assert_eq!(mode(&db, "carol").await.0, "revoked");
    assert_eq!(cursor(&db).await.0, Some(start));
}

/// A reading of a record that is older than what a binding was proved for
/// comes from a node that lags behind: it retires nobody.
#[tokio::test]
async fn a_reading_older_than_the_binding_revokes_nobody() {
    let (db, chain) = (database().await, Fake::default());
    let alice = member(&db, &chain, "alice", 1).await;
    let start = chain.push(&["genesis"]);
    pass(&db, &chain).await.unwrap();
    // The new phone logged in with a proof of generation 2; the node the
    // feed reads from still shows generation 1 with the old device.
    sqlx::query("UPDATE id_memberships SET owner=$1, record_generation=2 WHERE membership='alice'")
        .bind(base58_encode(&key(200)))
        .execute(&db)
        .await
        .unwrap();
    chain.push(&[&alice]);
    assert!(matches!(
        pass(&db, &chain).await,
        Err(Incomplete::Registry(RegistryFailure::Unavailable))
    ));
    assert_eq!(mode(&db, "alice").await, ("active".into(), false));
    assert_eq!(cursor(&db).await.0, Some(start));
    // Once the node has caught up, the pass finds the binding current.
    recover(&mut chain.chain(), "alice");
    assert!(pass(&db, &chain).await.unwrap().revoked.is_empty());
    assert_eq!(mode(&db, "alice").await, ("active".into(), false));
}

#[tokio::test]
async fn a_burst_longer_than_a_page_does_not_hide_a_recovery_in_an_older_page() {
    let (db, chain) = (database().await, Fake::default());
    let alice = member(&db, &chain, "alice", 1).await;
    chain.push(&["genesis"]);
    pass(&db, &chain).await.unwrap();
    recover(&mut chain.chain(), "alice");
    chain.push(&[&alice]);
    for _ in 0..(2 * PAGE + 10) {
        chain.chain().push(&["a-stranger"], true);
    }
    chain.chain().pages = 0;
    let done = pass(&db, &chain).await.unwrap();
    assert_eq!((done.transactions, done.many), (2 * PAGE + 11, false));
    assert_eq!(chain.chain().pages, 3);
    assert_eq!(done.revoked, vec!["alice".to_string()]);

    // Successful ones are too many after a page: the pass looks no further
    // back, and finds the recovery in the member's record.
    let bobby = member(&db, &chain, "bobby", 2).await;
    recover(&mut chain.chain(), "bobby");
    chain.push(&[&bobby]);
    let mut newest = String::new();
    for _ in 0..(2 * PAGE + 10) {
        newest = chain.chain().push(&["a-stranger"], false);
    }
    chain.chain().pages = 0;
    let done = pass(&db, &chain).await.unwrap();
    assert!(done.many && !done.rebuilt);
    assert_eq!((done.transactions, chain.chain().pages), (PAGE, 1));
    assert_eq!(done.revoked, vec!["bobby".to_string()]);
    assert_eq!(cursor(&db).await.0, Some(newest));

    // A page of failed ones that does not reach the cursor counts as one
    // successful transaction, also when the next page reaches it.
    for (successful, many) in [(FEW - 1, false), (FEW, true)] {
        for _ in 0..successful {
            chain.push(&["a-stranger"]);
        }
        for _ in 0..PAGE {
            chain.chain().push(&["a-stranger"], true);
        }
        chain.chain().pages = 0;
        assert_eq!(pass(&db, &chain).await.unwrap().many, many);
        assert_eq!(chain.chain().pages, 2);
    }

    // Pages of failed ones cost a request each and count as such.
    for _ in 0..((FEW + 1) * PAGE) {
        chain.chain().push(&["a-stranger"], true);
    }
    chain.chain().pages = 0;
    assert!(pass(&db, &chain).await.unwrap().many);
    assert_eq!(chain.chain().pages, FEW + 1);
}

#[tokio::test]
async fn an_incomplete_pass_keeps_the_cursor_and_the_next_one_misses_nothing() {
    let (db, chain) = (database().await, Fake::default());
    let alice = member(&db, &chain, "alice", 1).await;
    let bobby = member(&db, &chain, "bobby", 2).await;
    let start = chain.push(&["genesis"]);
    pass(&db, &chain).await.unwrap();
    let read_at = cursor(&db).await.1;

    recover(&mut chain.chain(), "alice");
    recover(&mut chain.chain(), "bobby");
    let first = chain.push(&[&alice]);
    for _ in 0..PAGE {
        chain.chain().push(&["a-stranger"], true);
    }
    chain.push(&[&bobby]);

    // The second page of the history cannot be fetched, and no member can
    // be read in its place.
    let records = chain.chain().records.clone();
    chain.chain().lagging = Some(records);
    chain.chain().fail_page = Some(1);
    assert!(matches!(
        pass(&db, &chain).await,
        Err(Incomplete::Registry(RegistryFailure::Unavailable))
    ));
    assert_eq!(cursor(&db).await, (Some(start.clone()), read_at));
    assert_eq!(mode(&db, "alice").await.0, "active");

    // A transaction of the history cannot be shown: a gap.
    chain.chain().fail_accounts = Some(first.clone());
    assert!(pass(&db, &chain).await.is_err());
    assert_eq!(cursor(&db).await.0, Some(start.clone()));
    chain.chain().fail_accounts = None;
    chain.chain().lagging = None;

    // The pass stops in the middle of applying, as at a restart: one member
    // is already revoked, the cursor has not moved. Whoever ends the live
    // sessions of revoked accounts is told of that one at once: the next pass
    // finds it revoked already and would have nothing to tell.
    let told = Mutex::new(Vec::<String>::new());
    let tell = |account: &str| told.lock().unwrap().push(account.to_owned());
    chain.chain().fail_current = Some(1);
    assert!(pass_with(&db, &chain, &tell).await.is_err());
    assert_eq!(told.lock().unwrap().len(), 1);
    assert_eq!(cursor(&db).await.0, Some(start));
    let revoked_so_far = [mode(&db, "alice").await.0, mode(&db, "bobby").await.0]
        .iter()
        .filter(|m| *m == "revoked")
        .count();
    assert_eq!(revoked_so_far, 1);

    // The next pass starts from the same cursor and finishes the work.
    let done = pass_with(&db, &chain, &tell).await.unwrap();
    assert_eq!(done.revoked.len(), 1);
    let mut told = told.into_inner().unwrap();
    told.sort();
    assert_eq!(
        told,
        ["alice", "bobby"],
        "both accounts' sessions are ended"
    );
    assert_eq!(mode(&db, "alice").await.0, "revoked");
    assert_eq!(mode(&db, "bobby").await.0, "revoked");
    assert!(cursor(&db).await.1 >= read_at);
}

#[tokio::test]
async fn a_lost_cursor_is_rebuilt_without_missing_a_recovery_that_lands_meanwhile() {
    let (db, chain) = (database().await, Fake::default());
    let alice = member(&db, &chain, "alice", 1).await;
    member(&db, &chain, "bobby", 2).await;
    chain.push(&["genesis"]);
    pass(&db, &chain).await.unwrap();
    // The node forgets the old history, cursor included; alice recovered in
    // the forgotten part.
    recover(&mut chain.chain(), "alice");
    {
        let mut c = chain.chain();
        c.history.clear();
        c.push(&["a-stranger"], false);
        c.push(&["a-stranger"], false);
        // While the members are being re-read, bobby recovers too.
        c.on_first_read = Some(Box::new(|c: &mut Chain| {
            recover(c, "bobby");
            c.push(&["record-bobby"], false);
        }));
        c.reads.clear();
    }
    let done = pass(&db, &chain).await.unwrap();
    assert!(done.rebuilt);
    assert_eq!(done.reread, 2);
    assert!(done.revoked.contains(&"alice".to_string()));
    // The cursor is the transaction noted before the re-read, not bobby's.
    assert_eq!(cursor(&db).await.0.as_deref(), Some("sig000003"));
    assert!(chain
        .chain()
        .reads
        .iter()
        .all(|(_, slot)| *slot == Some(1003)));
    // Whether or not the re-read already saw bobby's new record, the next
    // pass finds his transaction after the cursor.
    let next = pass(&db, &chain).await.unwrap();
    assert!(!next.rebuilt);
    assert_eq!(next.transactions, 1);
    assert_eq!(mode(&db, "bobby").await.0, "revoked");
    assert_eq!(mode(&db, "alice").await.0, "revoked");
    let _ = alice;
}

#[tokio::test]
async fn a_record_that_cannot_be_read_stops_the_pass_and_revokes_nobody() {
    let (db, chain) = (database().await, Fake::default());
    let alice = member(&db, &chain, "alice", 1).await;
    chain.push(&["genesis"]);
    pass(&db, &chain).await.unwrap();
    // The node shows no record where there was one.
    chain.chain().records.remove("alice");
    chain.push(&[&alice]);
    assert!(matches!(
        pass(&db, &chain).await,
        Err(Incomplete::Registry(RegistryFailure::Invalid))
    ));
    assert_eq!(mode(&db, "alice").await, ("active".into(), false));
}

#[tokio::test]
async fn a_membership_already_taken_over_by_a_login_is_left_alone() {
    let (db, chain) = (database().await, Fake::default());
    let alice = member(&db, &chain, "alice", 1).await;
    chain.push(&["genesis"]);
    pass(&db, &chain).await.unwrap();
    recover(&mut chain.chain(), "alice");
    chain.push(&[&alice]);
    // The new device logged in before the pass: the binding is the new one.
    sqlx::query("UPDATE id_memberships SET owner=$1, record_generation=2 WHERE name='alice'")
        .bind(base58_encode(&key(200)))
        .execute(&db)
        .await
        .unwrap();
    let done = pass(&db, &chain).await.unwrap();
    assert_eq!((done.reread, done.revoked.len()), (1, 0));
    assert_eq!(mode(&db, "alice").await.0, "active");
}

/// New recovery words take effect: the record names the same device key at
/// its next generation (`FinishMaster`). The phone is the same, so nothing is
/// revoked; the generation that was seen is kept, and a later move of the
/// nickname to another device revokes as before.
#[tokio::test]
async fn new_words_for_the_same_device_revoke_nobody() {
    let (db, chain) = (database().await, Fake::default());
    let alice = member(&db, &chain, "alice", 1).await;
    chain.push(&["genesis"]);
    pass(&db, &chain).await.unwrap();

    chain.chain().records.insert(
        "alice".to_owned(),
        Current {
            device: key(1),
            generation: 2,
        },
    );
    chain.push(&[&alice]);
    let done = pass(&db, &chain).await.unwrap();
    assert_eq!((done.reread, done.revoked.len()), (1, 0));
    assert_eq!(mode(&db, "alice").await, ("active".into(), false));
    // The proof contacts check is still of generation 1, until the phone
    // renews it; a login proved for less than was seen is refused.
    let kept: (i64, i64) = sqlx::query_as(
        "SELECT record_generation,record_floor FROM id_memberships WHERE name='alice'",
    )
    .fetch_one(&db)
    .await
    .unwrap();
    assert_eq!(kept, (1, 2));
    // Seen again in a rebuild of the cursor, it is still not revoked.
    sqlx::query("UPDATE id_registry_feed SET cursor='gone' WHERE id=1")
        .execute(&db)
        .await
        .unwrap();
    let done = pass(&db, &chain).await.unwrap();
    assert!(done.rebuilt && done.revoked.is_empty());
    assert_eq!(mode(&db, "alice").await, ("active".into(), false));

    // A node that lags behind shows the record from before the words
    // changed, the very one the binding was proved for: below what was
    // seen, the pass is no fresh look.
    chain.chain().records.insert(
        "alice".to_owned(),
        Current {
            device: key(1),
            generation: 1,
        },
    );
    chain.push(&[&alice]);
    assert!(pass(&db, &chain).await.is_err());
    chain.chain().records.insert(
        "alice".to_owned(),
        Current {
            device: key(1),
            generation: 2,
        },
    );
    pass(&db, &chain).await.unwrap();
    // A node that lags behind shows an earlier generation with another
    // device: below what was seen, it retires nobody and the pass fails.
    chain.chain().records.insert(
        "alice".to_owned(),
        Current {
            device: key(200),
            generation: 1,
        },
    );
    chain.push(&[&alice]);
    assert!(pass(&db, &chain).await.is_err());
    assert_eq!(mode(&db, "alice").await, ("active".into(), false));

    // The new words move the nickname to another device.
    chain.chain().records.insert(
        "alice".to_owned(),
        Current {
            device: key(200),
            generation: 3,
        },
    );
    chain.push(&[&alice]);
    assert_eq!(
        pass(&db, &chain).await.unwrap().revoked,
        vec!["alice".to_string()]
    );
    assert_eq!(mode(&db, "alice").await, ("revoked".into(), true));
}

#[tokio::test]
async fn every_member_answers_for_a_transaction_that_cannot_be_read() {
    let (db, chain) = (database().await, Fake::default());
    let alice = member(&db, &chain, "alice", 1).await;
    member(&db, &chain, "bobby", 2).await;
    member(&db, &chain, "clara", 3).await;
    chain.push(&["genesis"]);
    pass(&db, &chain).await.unwrap();

    // The words moved alice's nickname in a transaction the node cannot
    // show; another one after it names nobody of this server.
    recover(&mut chain.chain(), "alice");
    let gap = chain.push(&[&alice]);
    let newest = chain.push(&["a-stranger"]);
    chain.chain().fail_accounts = Some(gap);

    // Every member is read instead, not older than the newest transaction:
    // that answers for the one that could not be read.
    chain.chain().reads.clear();
    let done = pass(&db, &chain).await.unwrap();
    assert!(done.unread && !done.rebuilt);
    assert_eq!((done.transactions, done.reread), (2, 3));
    assert_eq!(done.revoked, vec!["alice".to_string()]);
    assert!(chain
        .chain()
        .reads
        .iter()
        .all(|(_, slot)| *slot == Some(1003)));
    assert_eq!(cursor(&db).await.0, Some(newest.clone()));
    assert_eq!(mode(&db, "alice").await.0, "revoked");

    // The transaction stays unreadable and is behind the cursor now.
    let done = pass(&db, &chain).await.unwrap();
    assert_eq!((done.transactions, done.unread), (0, false));
    assert_eq!(cursor(&db).await.0, Some(newest));

    // Where the records cannot be read either, nothing is stepped over.
    recover(&mut chain.chain(), "bobby");
    let later = chain.push(&["record-bobby"]);
    chain.chain().fail_accounts = Some(later);
    chain.chain().fail_current = Some(1);
    assert!(pass(&db, &chain).await.is_err());
    assert_eq!(mode(&db, "bobby").await.0, "active");
    assert_eq!(pass(&db, &chain).await.unwrap().revoked, ["bobby"]);
}

/// The endpoint that serves the history is silent about it, and the records
/// can still be read (ADR-0092): every member is read at a slot not older
/// than the cursor's, the pass is complete, and the cursor stays, so the pass
/// that reads the history again steps over nothing.
#[tokio::test]
async fn a_pass_without_the_history_reads_every_member_and_keeps_its_cursor() {
    let (db, chain) = (database().await, Fake::default());
    let alice = member(&db, &chain, "alice", 1).await;
    let bobby = member(&db, &chain, "bobby", 2).await;
    let start = chain.push(&["genesis"]);
    pass(&db, &chain).await.unwrap();
    sqlx::query("UPDATE id_registry_feed SET read_at=read_at-1000")
        .execute(&db)
        .await
        .unwrap();
    let before = position(&db).await;
    assert_eq!((before.0.clone(), before.1), (Some(start), Some(1001)));

    // The words move alice's nickname while the history cannot be read.
    recover(&mut chain.chain(), "alice");
    chain.push(&[&alice]);
    chain.chain().fail_page = Some(0);
    chain.chain().reads.clear();
    let done = pass(&db, &chain).await.unwrap();
    assert!(done.silent && done.unread && !done.rebuilt && !done.many);
    assert_eq!((done.transactions, done.reread), (0, 2));
    assert_eq!(done.revoked, vec!["alice".to_string()]);
    assert!(chain
        .chain()
        .reads
        .iter()
        .all(|(_, slot)| *slot == Some(1001)));
    assert_eq!(mode(&db, "alice").await, ("revoked".into(), true));
    assert_eq!(mode(&db, "bobby").await.0, "active");
    // A complete pass: its time is stored, the cursor and its slot are not.
    let silent = position(&db).await;
    assert_eq!((silent.0.clone(), silent.1), (before.0.clone(), before.1));
    assert!(silent.2 > before.2);

    // A record that cannot be read proves nothing: the pass is incomplete.
    chain.chain().fail_page = Some(0);
    chain.chain().fail_current = Some(0);
    assert!(matches!(
        pass(&db, &chain).await,
        Err(Incomplete::Registry(RegistryFailure::Unavailable))
    ));
    assert_eq!(position(&db).await.0, before.0);

    // Another move, and the history answers again: the transactions since
    // the cursor are read, and it moves to the newest of them.
    recover(&mut chain.chain(), "bobby");
    let newest = chain.push(&[&bobby]);
    let done = pass(&db, &chain).await.unwrap();
    assert!(!done.silent && !done.unread);
    assert_eq!(done.transactions, 2);
    assert_eq!(done.revoked, vec!["bobby".to_string()]);
    let after = position(&db).await;
    assert_eq!((after.0, after.1), (Some(newest), Some(1003)));
}

/// A server that has no cursor yet and cannot read the history serves its
/// members all the same, and still has no cursor.
#[tokio::test]
async fn a_new_server_without_the_history_reads_its_members() {
    let (db, chain) = (database().await, Fake::default());
    member(&db, &chain, "alice", 1).await;
    chain.push(&["genesis"]);
    chain.chain().fail_page = Some(0);
    let done = pass(&db, &chain).await.unwrap();
    assert!(done.silent && !done.rebuilt);
    assert_eq!(chain.chain().reads, [("alice".to_string(), None)]);
    let stored = position(&db).await;
    assert_eq!((stored.0, stored.1), (None, None));
    assert!(stored.2 > 0);

    // The history answers: the cursor is taken as at any first start.
    assert!(pass(&db, &chain).await.unwrap().rebuilt);
    assert_eq!(position(&db).await.1, Some(1001));
}
