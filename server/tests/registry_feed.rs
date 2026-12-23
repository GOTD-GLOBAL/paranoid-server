//! The pass that follows the registry for changes of members' records
//! (`registry_feed::pass`), against PostgreSQL and a registry whose history
//! and records the test controls.
mod common;
use paranoid_key_protocol::identity_v3::base58_encode;
use paranoid_server::identity_v3::RegistryFailure;
use paranoid_server::registry_feed::{
    pass, pass_through, pass_with, Current, Entry, Incomplete, Reading, RegistryFeed, PAGE,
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
            let chain = self.chain();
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
    fn current<'a>(&'a self, name: &'a str, min_slot: Option<u64>) -> Reading<'a, Current> {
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
            chain.reads.push((name.to_owned(), min_slot));
            if countdown(&mut chain.fail_current) {
                return Err(RegistryFailure::Unavailable);
            }
            if let Some(old) = &chain.lagging {
                return match min_slot {
                    Some(_) => Err(RegistryFailure::Unavailable),
                    None => old.get(name).cloned().ok_or(RegistryFailure::Invalid),
                };
            }
            chain
                .records
                .get(name)
                .cloned()
                .ok_or(RegistryFailure::Invalid)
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
    assert!(matches!(
        pass_while(&db, &chain, enrolls).await,
        Err(Incomplete::Raced)
    ));
    assert_eq!(cursor(&db).await.0, Some(recovery));
    let done = pass(&db, &chain).await.unwrap();
    assert!(done.rebuilt);
    assert_eq!(cursor(&db).await.0, Some(newest));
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
        chain.chain().push(&["a-stranger"], false);
    }
    chain.chain().pages = 0;
    let done = pass(&db, &chain).await.unwrap();
    assert_eq!(done.transactions, 2 * PAGE + 11);
    assert_eq!(chain.chain().pages, 3);
    assert_eq!(done.revoked, vec!["alice".to_string()]);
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
        chain.chain().push(&["a-stranger"], false);
    }
    chain.push(&[&bobby]);

    // The second page of the history cannot be fetched.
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
async fn a_transaction_that_cannot_be_read_stops_a_pass_until_the_feed_has_waited() {
    let (db, chain) = (database().await, Fake::default());
    let alice = member(&db, &chain, "alice", 1).await;
    member(&db, &chain, "bobby", 2).await;
    member(&db, &chain, "clara", 3).await;
    let start = chain.push(&["genesis"]);
    pass(&db, &chain).await.unwrap();

    // The words moved alice's nickname in a transaction the node cannot
    // show; another one after it names nobody of this server.
    recover(&mut chain.chain(), "alice");
    let gap = chain.push(&[&alice]);
    let newest = chain.push(&["a-stranger"]);
    chain.chain().fail_accounts = Some(gap);

    // A gap: the pass is incomplete, as often as it is tried.
    for _ in 0..2 {
        assert!(matches!(
            pass(&db, &chain).await,
            Err(Incomplete::Registry(RegistryFailure::Unavailable))
        ));
    }
    assert_eq!(cursor(&db).await.0, Some(start));
    assert_eq!(mode(&db, "alice").await.0, "active");

    // A feed that has waited reads every member instead, not older than the
    // newest transaction: that answers for the one it could not read.
    chain.chain().reads.clear();
    let done = pass_through(&db, &chain, &|_| {}).await.unwrap();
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
    chain.chain().fail_current = Some(0);
    assert!(pass_through(&db, &chain, &|_| {}).await.is_err());
    assert_eq!(mode(&db, "bobby").await.0, "active");
    assert_eq!(
        pass_through(&db, &chain, &|_| {}).await.unwrap().revoked,
        ["bobby"]
    );
}
