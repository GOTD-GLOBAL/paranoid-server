use crate::{push_fcm::Cause, self_service_messages::Caller, Failure};
use axum::{
    body::Bytes,
    extract::{DefaultBodyLimit, State},
    http::{HeaderMap, Method, StatusCode, Uri},
    routing::post,
    Json, Router,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use paranoid_key_protocol::{
    digest, session_nonce_valid, verify, ChallengeV2, Credential, SessionV2,
};
use rand::RngCore;
use sqlx::PgPool;
use std::{
    collections::{HashMap, HashSet},
    sync::{Arc, Mutex},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

/// Session lifetime, long-poll wait and the server's capacity limits.
/// Production takes the limits from the host (`for_capacity`); tests may
/// shorten the times so they do not wait for real five-minute expiries, and
/// lower the limits so they reach them with a handful of accounts.
///
/// The limits bound what the server keeps in memory and how much work one
/// second can bring. They are sized for a few hundred people online on a
/// small host (2 cores, 2 GB), not to ration ordinary use.
#[derive(Clone, Copy, Debug)]
pub struct Timing {
    pub session: Duration,
    pub wait: Duration,
    /// How often a long poll that nothing woke looks at its inbox by itself.
    pub tick: Duration,
    /// How long the phone behind a long poll has, after something was stored
    /// for it, to fetch it before it is taken for gone and woken by push
    /// like a phone that is not connected (`wake_stored`).
    pub heard: Duration,
    /// How long after the last message a phone was woken for the server looks
    /// whether it has been fetched, and if not wakes the phone once more; and
    /// how often a wake is tried that has failed for an hour or was refused.
    pub remind: Duration,
    /// How long after a call was stored its ring is over, and its phone is
    /// owed a message wake for it (ADR-0102 point 6).
    pub ring: Duration,
    /// For tests: what the long polls do is noted here, `wait <account>`
    /// each time one has read its inbox, found nothing and starts to wait,
    /// `wake <account>` the moment one is woken, and `look <account>` each
    /// time one looks at its inbox again because it was woken or its tick
    /// came. Production notes nothing.
    pub looks: Option<&'static Mutex<Vec<String>>>,
    pub requests_per_session: usize,
    /// Time between two passes over the registry's changes (`registry_feed`).
    pub registry_period: Duration,
    /// Accounts with a live session at a time: the people connected. An
    /// account beyond it gets no session until someone's expires.
    pub online: usize,
    /// Live sessions on the whole server; a new one beyond it is refused.
    pub sessions: usize,
    /// Live sessions of one account. A new one beyond it ends the oldest:
    /// a phone opens a session on every start of its process and cannot
    /// close the ones its earlier processes left behind.
    pub sessions_per_account: usize,
    /// Long polls held at a time on the whole server (one per account).
    pub waiters: usize,
    /// Challenges waiting for their proof on the whole server.
    pub challenges: usize,
    /// Requests the whole server takes in one second, and how many of them
    /// may be login requests (`uses_login_bucket`).
    pub requests_per_second: u32,
    pub logins_per_second: u32,
    /// Megabyte bodies (an attachment chunk, a piece of a server payload)
    /// the server takes in at a time. Such a body is held in memory before
    /// its sender is known, so their number is bounded apart from the
    /// sockets; one beyond it is turned away like any request beyond the
    /// ingress budget, and the phone sends it again.
    pub uploads: usize,
    /// Bytes of profile photo files the whole server stores (ADR-0034),
    /// unless `PARANOID_AVATAR_SERVER_MB` says otherwise.
    pub avatar_bytes: i64,
    /// Member directory searches the whole server answers in an hour
    /// (`429 directory_rate` beyond them).
    pub directory_searches: i64,
    /// Logins that may ask the registry in a minute, and logins that may
    /// change a membership in a minute. One is one request to the
    /// registry's RPC, so the number stays within what a public endpoint
    /// gives one address.
    pub verifications: i64,
    /// Requests of one method the logins send to the registry's RPC in any
    /// ten seconds (`identity_v3::REGISTRY_INTERVAL`, `SolanaRegistry::paced`):
    /// as many logins may ask the registry in that time.
    pub verification_burst: usize,
    /// Logins that may be asking the registry at a time.
    pub verifying: usize,
    /// Identity challenges that may wait for their commit at a time
    /// (`429 challenge_capacity` beyond them).
    pub identity_challenges: usize,
    /// Voice relay credentials the server gives out in a minute; a call
    /// takes one for each of its two phones.
    pub relay_credentials: usize,
    /// What the host was measured to serve, when the limits follow from it
    /// (`for_capacity`); told to the administrator.
    pub capacity: Option<crate::capacity::Capacity>,
    /// The UDP port of the group call forwarder on the relay's address
    /// (ADR-0038). It is outside the relay's own ports and closed to the
    /// internet: only the relay sends to it.
    pub forwarder_port: u16,
    /// How long the forwarder waits for a phone.
    pub forwarder: crate::call_media::Timing,
    /// How often the calls that are over are ended and the forwarder is
    /// checked against the groups (`group_calls::sweep`).
    pub call_sweep: Duration,
    /// How long a phone stays in a group call without a live session: the
    /// time it may take to open the next one when one has ended.
    pub call_session: Duration,
    /// The used share of the database's disk from which no archive takes a
    /// new record (ADR-0099): the share the administrator is alerted at. A
    /// value above 1, which no disk reaches, leaves the disk unread: for
    /// tests, whose database may not name its directory to them.
    pub archive_disk: f64,
    /// Whether the server sweeps archives by itself (`archive::sweep`), as
    /// every server does. Off only where a test must see what a request
    /// does without it.
    pub archive_sweeps: bool,
}
impl Default for Timing {
    fn default() -> Self {
        Self {
            session: Duration::from_secs(300),
            wait: Duration::from_secs(20),
            tick: Duration::from_secs(1),
            heard: Duration::from_secs(3),
            remind: Duration::from_secs(15 * 60),
            ring: Duration::from_secs(60),
            looks: None,
            requests_per_session: 2048,
            registry_period: crate::registry_feed::PERIOD,
            online: 2048,
            sessions: 4096,
            sessions_per_account: 4,
            waiters: 2048,
            challenges: 1024,
            requests_per_second: 600,
            logins_per_second: 120,
            uploads: 64,
            avatar_bytes: 1 << 30,
            directory_searches: 600,
            verifications: 8,
            verification_burst: 8,
            verifying: 2,
            identity_challenges: 64,
            relay_credentials: 32,
            capacity: None,
            forwarder_port: 34782,
            forwarder: crate::call_media::Timing::default(),
            call_sweep: Duration::from_secs(10),
            call_session: Duration::from_secs(60),
            archive_disk: crate::status::DISK_LOW,
            archive_sweeps: true,
        }
    }
}
impl Timing {
    /// Notes what a long poll of `account` does, for a test that asked
    /// (`looks`).
    fn note(&self, what: &str, account: &str) {
        if let Some(looks) = self.looks {
            looks
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(format!("{what} {account}"));
        }
    }

    /// The limits of a host that serves `capacity`: as many people
    /// connected as it allows, each with a long poll and the sessions of
    /// its app's last starts, and the requests they bring in a second. The
    /// floors keep a small host usable while everyone logs in at once.
    pub fn for_capacity(capacity: crate::capacity::Capacity) -> Self {
        let online = capacity.online();
        // One for every forty people who may connect: the smallest host
        // (300 connected) keeps eight a minute. A verification is two
        // requests to the registry's RPC (`REGISTRY_REQUESTS`), and a
        // public endpoint gives one address 100 requests in ten seconds, 40
        // of one method: logins send at most 20 of a method in any ten
        // seconds, counted where the requests are sent
        // (`SolanaRegistry::paced`), which leaves the feed its share.
        let verifications = (online / 40).clamp(8, 120);
        Self {
            online,
            sessions: online * 4,
            waiters: online,
            challenges: online.max(64),
            requests_per_second: (online * 2).clamp(200, 1_000_000) as u32,
            logins_per_second: (online / 2).clamp(40, 250_000) as u32,
            // A megabyte each, for one in four of the people connected: a
            // host that lets 300 connect takes in 75 at a time.
            uploads: (online / 4).clamp(16, 1024),
            avatar_bytes: 1 << 30,
            // Two searches an hour for every person who may connect.
            directory_searches: (online as i64 * 2).max(600),
            verifications: verifications as i64,
            verification_burst: (verifications / 6).clamp(8, 20),
            // One for every five people who may connect, 64 on the smallest
            // host.
            identity_challenges: (online / 5).max(64),
            // A verification has six seconds: this many at a time leave
            // none of the minute's waiting for a place.
            verifying: (verifications / 8).clamp(2, 16),
            // One credential a minute for every ten people who may connect.
            relay_credentials: (online / 10).max(32),
            capacity: Some(capacity),
            ..Self::default()
        }
    }
}

pub(crate) struct Service {
    pub(crate) pool: PgPool,
    pub(crate) timing: Timing,
    pub(crate) realm: String,
    pub(crate) pin: String,
    pub(crate) epoch: String,
    devices: Mutex<HashMap<String, (Instant, u8)>>,
    pending: Mutex<HashMap<String, (ChallengeV2, Credential, Instant)>>,
    sessions: Mutex<HashMap<String, Session>>,
    /// The accounts whose phone waits in a long poll, each with what wakes it.
    waiters: crate::waiters::Waiters,
    turn: Option<crate::voice_turn::Issuer>,
    push: Option<Arc<crate::push_fcm::Gateway>>,
    /// Present only in the RFC-0027 identity-v3 mode.
    pub(crate) v3: Option<crate::identity_v3::V3State>,
    /// Attachment storage limits (ADR-0019).
    pub(crate) attachments: crate::attachments::Limits,
    /// Storage limit of profile photos (ADR-0034).
    pub(crate) avatars: crate::avatars::Limits,
    /// The forwarder of group calls, on a server that holds them
    /// (ADR-0038).
    pub(crate) calls: Option<crate::call_media::Forwarder>,
    /// Live signals between contacts (ADR-0039), on an identity-v3 server.
    live: crate::signals::Live,
    /// Signalled when an archive was deleted (ADR-0099): its records go
    /// without waiting for the hour (`archive::sweep`).
    pub(crate) archives: Arc<tokio::sync::Notify>,
}
/// Wakes the sweep of archives when it is dropped: made before a commit that
/// deletes an archive, it also wakes when the request is given up while the
/// commit is under way. The sweep begins by waiting for the `ss_meta` lock
/// the committing transaction holds, so it sees what was committed.
pub(crate) struct SweepArchives(Arc<tokio::sync::Notify>);
impl Drop for SweepArchives {
    fn drop(&mut self) {
        self.0.notify_one();
    }
}

impl Service {
    /// See `SweepArchives`.
    pub(crate) fn sweep_archives(&self) -> SweepArchives {
        SweepArchives(self.archives.clone())
    }

    /// Whether the disk of the database is too full for an archive to take
    /// a new record (ADR-0099). A server that cannot tell takes none: one
    /// that does not watch its host (it has no administrator, who alone
    /// turns keeping on and off), or whose disk cannot be read now.
    pub(crate) fn archive_disk_full(&self) -> bool {
        let Some(monitor) = self.v3.as_ref().and_then(|v3| v3.status.as_ref()) else {
            return true;
        };
        // A share above the whole disk is never reached: nothing to read.
        self.timing.archive_disk <= 1.0
            && monitor
                .disk_used()
                .is_none_or(|used| used >= self.timing.archive_disk)
    }

    /// What `GET /health` says of calls prepared while they ring (ADR-0056):
    /// `call_hint`, on a server that wakes through the push relay, and
    /// `turn_early`, on one that gives relay credentials.
    pub(crate) fn call_announcements(&self) -> (bool, bool) {
        (
            self.push
                .as_ref()
                .is_some_and(|gateway| gateway.relay.is_some()),
            self.turn.is_some(),
        )
    }

    /// Accounts with a live session now: the people connected.
    pub(crate) fn online(&self) -> usize {
        let sessions = self
            .sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        sessions
            .values()
            .filter(|session| session.alive())
            .map(|session| session.context.account.as_str())
            .collect::<HashSet<_>>()
            .len()
    }

    /// Drop every live session of a retired account. Its later operations already fail
    /// the locked binding check; this only releases capacity and wakes its waiters.
    fn end_sessions(&self, account: &str) {
        // Runs after a durable commit: never panic here, even on a poisoned lock.
        self.sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .retain(|_, session| session.context.account != account);
        self.live.forget(account);
        self.waiters.wake(account);
    }

    /// The server stopped serving `account`: its sessions end now, and its
    /// connections to group calls (ADR-0038) as soon as the forwarder
    /// takes the word. Who answers a request waits for that (`retire`).
    pub(crate) fn retire_sessions(&self, account: &str) {
        self.end_sessions(account);
        if let Some(calls) = self.calls.clone() {
            let account = account.to_owned();
            tokio::spawn(async move { calls.drop_everywhere(&account).await });
        }
    }

    /// Commit `tx` and then `retire_all` the accounts it stopped serving,
    /// in one task that the caller waits for and that goes on when the
    /// caller's request is given up: nothing is committed with those
    /// phones left in their sessions and calls.
    pub(crate) async fn commit_retiring(
        self: &Arc<Self>,
        tx: sqlx::Transaction<'static, sqlx::Postgres>,
        accounts: Vec<String>,
    ) -> Result<(), sqlx::Error> {
        if accounts.is_empty() {
            return tx.commit().await;
        }
        let service = self.clone();
        let stored = tokio::spawn(async move {
            tx.commit().await?;
            service.retire_all(&accounts).await;
            Ok(())
        });
        stored.await.unwrap_or(Err(sqlx::Error::WorkerCrashed))
    }

    /// `retire_sessions` for several accounts, returning only when the
    /// forwarder has closed their phones' connections to group calls:
    /// nothing is passed on to or from them when the request that ended
    /// their service is answered. The sessions end before anything is
    /// waited for, and the forwarder is told in a task of its own: a
    /// request that is given up while it waits leaves nothing undone.
    pub(crate) async fn retire_all(&self, accounts: &[String]) {
        for account in accounts {
            self.end_sessions(account);
        }
        if let Some(calls) = self.calls.clone() {
            let accounts = accounts.to_vec();
            let closed = tokio::spawn(async move {
                for account in &accounts {
                    calls.drop_everywhere(account).await;
                }
            });
            let _ = closed.await;
        }
    }
}
struct Session {
    lifetime: Duration,
    context: SessionV2,
    credential: Credential,
    issued: Instant,
    nonces: HashSet<String>,
}
impl Session {
    fn alive(&self) -> bool {
        self.issued.elapsed() < self.lifetime && self.context.expires > now()
    }
}
fn denied() -> Failure {
    Failure(StatusCode::UNAUTHORIZED, "unauthorized")
}
fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}
struct Intent {
    credential: Credential,
    purpose: String,
    method: String,
    path: String,
    body: String,
}
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Auth {
    account: String,
    device: String,
    credential: String,
    purpose: String,
    method: String,
    path: String,
    body: String,
}

pub(crate) async fn service(
    pool: PgPool,
    turn: Option<crate::voice_turn::TurnConfig>,
    push: Option<crate::push_fcm::PushConfig>,
    v3: Option<crate::identity_v3::V3State>,
    timing: Timing,
) -> Result<Arc<Service>, sqlx::Error> {
    let push = push
        .map(|config| config.gateway().map(Arc::new))
        .transpose()
        .map_err(|e| sqlx::Error::Configuration(e.into()))?;
    if push.as_ref().is_some_and(|p| p.has_fcm()) {
        // Additive, idempotent: the pinned v2 base schema stays byte-identical;
        // the token table exists only on gateways that actually send wakes.
        sqlx::raw_sql("CREATE TABLE IF NOT EXISTS ss_push_tokens(account TEXT PRIMARY KEY REFERENCES ss_accounts(account),device TEXT NOT NULL REFERENCES ss_devices(device),platform TEXT NOT NULL CHECK(platform='fcm'),token TEXT NOT NULL CHECK(octet_length(token) BETWEEN 1 AND 4096),updated BIGINT NOT NULL CHECK(updated>0))")
            .execute(&pool)
            .await?;
    }
    // ADR-0017: additive and idempotent like the push token table. Reports
    // older than 90 days go at start and then every hour.
    sqlx::raw_sql(crate::reports::SCHEMA).execute(&pool).await?;
    crate::reports::expire(&pool).await?;
    // ADR-0019: attachment objects, additive like the tables above. Expired
    // objects go at start and then every hour; the readings of a group's
    // object that count no more only in the hourly pass, which reads them all.
    let attachments =
        crate::attachments::Limits::from_env().map_err(|e| sqlx::Error::Configuration(e.into()))?;
    sqlx::raw_sql(crate::attachments::SCHEMA)
        .execute(&pool)
        .await?;
    // ADR-0050: the size checks of an older table, only when they differ.
    sqlx::raw_sql(crate::attachments::LIFT)
        .execute(&pool)
        .await?;
    crate::attachments::sweep(&pool).await?;
    // Issue #405: a delivered 1:1 message frees its ciphertext; additive like
    // the tables above.
    crate::message_store::prepare(&pool).await?;
    crate::message_store::sweep(&pool).await?;
    // ADR-0029: group chats, additive like the tables above; only an
    // identity-v3 server has the nickname identities that groups name.
    if v3.is_some() {
        // ADR-0069: after the message totals, which it lowers.
        crate::devices::sweep(&pool).await?;
        sqlx::raw_sql(crate::groups::SCHEMA).execute(&pool).await?;
        crate::groups::sweep(&pool).await?;
        crate::group_calls::prepare(&pool).await?;
    }
    // ADR-0038: the forwarder of group calls, on the relay's own address on
    // this machine (ADR-0057 point 3),
    // where only the relay reaches it. Without a relay, or when the address
    // cannot be bound (it is not this host's, or the port is taken), the
    // server holds no group calls and says so.
    let calls = match turn.as_ref().filter(|_| v3.is_some()) {
        Some(config) => {
            let relay = std::net::IpAddr::V4(config.machine());
            let address = std::net::SocketAddr::new(relay, timing.forwarder_port);
            let relays = [relay];
            let started =
                crate::call_media::Forwarder::start_with(address, &relays, timing.forwarder);
            match started.await {
                Ok(forwarder) => Some(forwarder),
                Err(error) => {
                    eprintln!("group calls are off: the forwarder cannot use {address}: {error}");
                    None
                }
            }
        }
        None => None,
    };
    // ADR-0034: profile photos, additive like the tables above; they belong
    // to the memberships of an identity-v3 server. The files of members who
    // are no longer active go at start and then every hour.
    let avatars = crate::avatars::Limits::from_env(timing.avatar_bytes)
        .map_err(|e| sqlx::Error::Configuration(e.into()))?;
    if v3.is_some() {
        sqlx::raw_sql(crate::avatars::SCHEMA).execute(&pool).await?;
        crate::avatars::sweep(&pool).await?;
        // ADR-0039: last seen notes, additive like the tables above. Notes
        // past their 30 days and those of accounts no longer active go at
        // start and then every hour.
        sqlx::raw_sql(crate::signals::SCHEMA).execute(&pool).await?;
        crate::signals::sweep(&pool).await?;
        // ADR-0099: the archives of members' chats, additive like the
        // tables above; nothing is kept until the administrator says so.
        crate::archive::prepare(&pool).await?;
    }
    let grouped = v3.is_some();
    let expiring = pool.clone();
    tokio::spawn(async move {
        let mut hourly = tokio::time::interval(Duration::from_secs(3600));
        // The first tick comes at once: the start has just swept the notes.
        let mut started = true;
        loop {
            hourly.tick().await;
            let _ = crate::reports::expire(&expiring).await;
            let _ = crate::attachments::sweep_readers(&expiring).await;
            let _ = crate::attachments::sweep(&expiring).await;
            let _ = crate::message_store::sweep(&expiring).await;
            if let Err(error) = crate::message_store::sweep_unfetched(&expiring, grouped).await {
                eprintln!(
                    "messages nobody fetched are not swept, next try in an hour: {}",
                    crate::groups::failure(&error)
                );
            }
            // Without it sending ends at the bound of records, so a failure
            // must not go unseen.
            if let Err(error) = crate::message_store::sweep_records(&expiring).await {
                eprintln!(
                    "message records are not swept, next try in an hour: {}",
                    crate::groups::failure(&error)
                );
            }
            if grouped {
                let _ = crate::groups::sweep(&expiring).await;
                // Its indexes and the times of older records are made here
                // and not at start, so a failure must not go unseen.
                if let Err(error) = crate::groups::sweep_records(&expiring).await {
                    eprintln!(
                        "group records are not swept, next try in an hour: {}",
                        crate::groups::failure(&error)
                    );
                }
                let _ = crate::avatars::sweep(&expiring).await;
                if !started {
                    let _ = crate::signals::sweep_portions(&expiring).await;
                }
            }
            started = false;
        }
    });
    if push.as_ref().is_some_and(|p| p.relay.is_some()) {
        // ADR-0023: wake handles sealed for the push relay, one per kind.
        sqlx::raw_sql("CREATE TABLE IF NOT EXISTS ss_push_handles(account TEXT NOT NULL REFERENCES ss_accounts(account),kind TEXT NOT NULL CHECK(kind IN ('message','call')),device TEXT NOT NULL REFERENCES ss_devices(device),handle TEXT NOT NULL CHECK(octet_length(handle) BETWEEN 1 AND 6000),updated BIGINT NOT NULL CHECK(updated>0),PRIMARY KEY(account,kind))")
            .execute(&pool)
            .await?;
        // ADR-0056: the wake key of a `call` handle, additive: the key and
        // the SHA-256 of the handle it was registered with. A binary without
        // it writes its five columns by position and leaves this one, also
        // when it replaces the handle: the key then names another handle and
        // is not used.
        sqlx::raw_sql("ALTER TABLE ss_push_handles ADD COLUMN IF NOT EXISTS wake_key BYTEA CHECK(wake_key IS NULL OR (octet_length(wake_key)=64 AND kind='call'))")
            .execute(&pool)
            .await?;
        // ADR-0102 point 7: the app that registered tells of missed calls.
        // As with the wake key, this is the SHA-256 of the handle it was said
        // with, which an earlier binary leaves behind when it replaces the
        // handle.
        sqlx::raw_sql("ALTER TABLE ss_push_handles ADD COLUMN IF NOT EXISTS missed_calls BYTEA")
            .execute(&pool)
            .await?;
    }
    let (realm, pin): (String, String) =
        sqlx::query_as("SELECT realm,pin FROM ss_meta WHERE id=1 AND version=2")
            .fetch_one(&pool)
            .await?;
    let turn = turn
        .map(|config| config.issuer(&realm, timing.relay_credentials))
        .transpose()?;
    // ADR-0023 point 9: learn which address the relay sees, at start and
    // every ten minutes, before phones are told that push works.
    if let Some(gateway) = push.clone().filter(|g| g.relay.is_some()) {
        let host = realm
            .strip_prefix("https://")
            .and_then(|rest| rest.rsplit_once(':'))
            .map(|(host, _)| host.to_owned())
            .unwrap_or_default();
        tokio::spawn(async move {
            loop {
                if let Some(relay) = &gateway.relay {
                    relay.probe(&host).await;
                }
                tokio::time::sleep(std::time::Duration::from_secs(600)).await;
            }
        });
    }
    // How the wakes went, in numbers alone: never whose.
    if let Some(gateway) = push.clone() {
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(std::time::Duration::from_secs(3600)).await;
                if let Some(totals) = gateway.totals() {
                    println!("push wakes in the last hour: {totals}");
                }
            }
        });
    }
    let s = Arc::new(Service {
        pool,
        timing,
        realm,
        pin,
        epoch: uuid::Uuid::new_v4().to_string(),
        pending: Mutex::new(HashMap::new()),
        devices: Mutex::new(HashMap::new()),
        sessions: Mutex::new(HashMap::new()),
        waiters: crate::waiters::Waiters::noting(timing.looks),
        turn,
        push,
        v3,
        attachments,
        avatars,
        calls,
        live: crate::signals::Live::default(),
        archives: Arc::default(),
    });
    alert_administrator(&s);
    take_up_wakes(&s);
    if s.v3.is_some() {
        // ADR-0099: archives past their time and the records of archives
        // that are gone are deleted at start, every hour, and at once when
        // an archive was deleted.
        let (service, wanted) = (Arc::downgrade(&s), s.archives.clone());
        let sweeps = s.timing.archive_sweeps;
        tokio::spawn(async move {
            if !sweeps {
                return;
            }
            loop {
                let Some(pool) = service.upgrade().map(|s| s.pool.clone()) else {
                    return;
                };
                if let Err(error) = crate::archive::sweep(&pool).await {
                    eprintln!(
                        "archives are not swept, next try within the hour: {}",
                        crate::groups::failure(&error)
                    );
                }
                drop(pool);
                let _ = tokio::time::timeout(Duration::from_secs(3600), wanted.notified()).await;
            }
        });
        // ADR-0089: the accounts of members whose stay has ended are deleted
        // at start and then every ten minutes, and their live sessions end
        // with it: a pass that fails is tried again well within the hour.
        let service = Arc::downgrade(&s);
        tokio::spawn(async move {
            let mut pass = tokio::time::interval(Duration::from_secs(600));
            loop {
                pass.tick().await;
                let Some(s) = service.upgrade() else {
                    return;
                };
                loop {
                    match crate::account_deletion::end_stays(&s.pool).await {
                        Ok(Some(retired)) => {
                            s.retire_all(&retired).await;
                            s.archives.notify_one();
                        }
                        Ok(None) => break,
                        Err(_) => {
                            eprintln!("ended stays are not removed, next try in ten minutes");
                            break;
                        }
                    }
                }
            }
        });
        // ADR-0039: a live signal nobody took leaves memory after its 15
        // seconds also when nothing else is sent.
        let service = Arc::downgrade(&s);
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(5)).await;
                let Some(s) = service.upgrade() else {
                    return;
                };
                s.live.expire();
            }
        });
        // Two tasks: the look at the sessions needs no database and does
        // not wait for the one that does.
        tokio::spawn(sessions_in_calls(
            Arc::downgrade(&s),
            timing.call_sweep,
            timing.call_session,
        ));
        let (service, period) = (Arc::downgrade(&s), timing.call_sweep);
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(period).await;
                // The forwarder stops with the service.
                let Some(s) = service.upgrade() else {
                    return;
                };
                let _ = crate::group_calls::sweep(&s.pool, s.calls.as_ref()).await;
            }
        });
    }
    Ok(s)
}

/// A phone stays in a group call while it holds a session, which it gets
/// only while the registry was read a moment ago
/// (docs/protocol/identity.md): a phone whose nickname moved while the
/// registry cannot be read is out when it has had no session for `grace`.
/// Nothing here asks the database: it holds while the database cannot be
/// reached, or makes a request wait.
/// Whether `account` holds a session that is alive.
fn in_session(s: &Service, account: &str) -> bool {
    let sessions = s
        .sessions
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut alive = sessions.values().filter(|session| session.alive());
    alive.any(|session| session.context.account == account)
}

async fn sessions_in_calls(service: std::sync::Weak<Service>, period: Duration, grace: Duration) {
    // Since when a phone in a call has had no live session.
    let mut without: HashMap<String, Instant> = HashMap::new();
    loop {
        tokio::time::sleep(period).await;
        // The forwarder stops with the service.
        let Some(s) = service.upgrade() else {
            return;
        };
        let Some(calls) = &s.calls else {
            return;
        };
        let mut seen = HashSet::new();
        let everyone = calls.everyone().await;
        if everyone.is_empty() {
            // Nobody is in a call: the sessions are not looked at.
            without.clear();
            continue;
        }
        // One pass over the sessions for all of them.
        let live: HashSet<String> = s
            .sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .values()
            .filter(|session| session.alive())
            .map(|session| session.context.account.clone())
            .collect();
        for (call, names) in everyone {
            for account in names {
                if live.contains(&account) {
                    without.remove(&account);
                    continue;
                }
                let since = *without.entry(account.clone()).or_insert_with(Instant::now);
                // Asked again at this moment: a phone that has opened a
                // session and joined anew since the look above stays.
                if since.elapsed() > grace && !in_session(&s, &account) {
                    calls.expel(&call, &account).await;
                }
                seen.insert(account);
            }
        }
        without.retain(|account, _| seen.contains(account));
    }
}

/// ADR-0028: when the host's monitor finds something new that needs the
/// administrator, wake the administrator's phone as a message would: the
/// same content-free wake, which says nothing about the server. The phone
/// then asks for the status and tells its owner. A phone that is attached
/// to the server right now is not woken; the application asks by itself
/// while it is open.
fn alert_administrator(s: &Arc<Service>) {
    let Some((monitor, admin)) =
        s.v3.as_ref()
            .and_then(|v3| Some((v3.status.clone()?, v3.admin.clone()?)))
    else {
        return;
    };
    let service = Arc::downgrade(s);
    tokio::spawn(async move {
        loop {
            monitor.alert.notified().await;
            let Some(s) = service.upgrade() else {
                return;
            };
            for account in administrator_accounts(&s.pool, &admin).await {
                wake_recipient(&s, account, crate::push_relay::WakeKind::Message);
            }
        }
    });
}

/// The accounts of the administrator's phone on this server: the active
/// membership of the administrator's nickname (`admin` is its record
/// address), on a device that was not retired.
pub(crate) async fn administrator_accounts(pool: &PgPool, admin: &str) -> Vec<String> {
    sqlx::query_scalar("SELECT m.account FROM id_memberships m JOIN id_bindings b ON b.account=m.account AND b.membership=m.membership WHERE m.identity=$1 AND m.state='active' AND NOT b.retired")
        .bind(admin)
        .fetch_all(pool)
        .await
        .unwrap_or_default()
}

/// Whether a request also counts against the per-second login bucket
/// (`Timing::logins_per_second`). Every request counts against the global
/// budget (`Timing::requests_per_second`). RFC-0028: session-signed
/// directory calls stay in the global budget but never starve login.
pub(crate) fn uses_login_bucket(path: &str) -> bool {
    path.starts_with("/v2/auth/")
        || (path.starts_with("/v3/")
            && !path.starts_with("/v3/directory/")
            && !path.starts_with("/v3/avatar")
            && !path.starts_with("/v3/admin/")
            && !matches!(
                path,
                "/v3/routes"
                    | "/v3/archive"
                    | "/v3/devices/list"
                    | "/v3/devices/stop"
                    | "/v3/devices/own"
                    | "/v3/devices/capable"
                    | "/v3/devices/message"
            ))
        || path == "/v2/session"
}

/// Seconds a request may take before it is answered `408 request_timeout`:
/// the one rule of this router and of the layer the binary puts around it.
pub fn request_seconds(method: &Method, path: &str) -> u64 {
    if method == Method::GET && path == "/v2/events" {
        25
    } else if path.starts_with("/v2/attachments/")
        || path.starts_with("/v3/avatar/")
        || path.starts_with("/v3/admin/server/update/")
    {
        // ADR-0019, ADR-0028, ADR-0034: a 1 MiB chunk of an attachment or
        // of a server payload, or a profile photo, over a slow mobile link.
        60
    } else if path == "/v3/admin/server/update" {
        // ADR-0028: the helper's answer to an update, and room for the
        // route around it.
        crate::helper::HANDOVER.as_secs() + 10
    } else {
        10
    }
}

/// Shared transport router. Accounts are created only by the dual-proof identity
/// commit; there is no registration route.
pub(crate) fn routes(
    s: Arc<Service>,
    health: serde_json::Value,
    extra: Router<Arc<Service>>,
) -> Router {
    let budget = Arc::new(crate::ingress::Ingress::new(
        s.timing.requests_per_second,
        s.timing.logins_per_second,
    ));
    // Taken before the body is read and held until the request is answered;
    // other methods of the same routes may carry no body at all.
    let uploads = Arc::new(tokio::sync::Semaphore::new(s.timing.uploads));
    let bounded_upload = move || {
        let uploads = uploads.clone();
        axum::middleware::from_fn(
            move |request: axum::extract::Request, next: axum::middleware::Next| {
                let uploads = uploads.clone();
                async move {
                    use axum::response::IntoResponse;
                    if request.method() != Method::PUT {
                        // Only a PUT carries a body here. Any other request
                        // that announces one is turned away unread, and one
                        // that streams a body without announcing it (HTTP/2)
                        // is answered as if it had none: nothing is buffered
                        // outside the permits.
                        let headers = request.headers();
                        let announced = headers.contains_key(axum::http::header::TRANSFER_ENCODING)
                            || headers
                                .get(axum::http::header::CONTENT_LENGTH)
                                .is_some_and(|length| length.as_bytes() != b"0");
                        if announced {
                            return crate::invalid().into_response();
                        }
                        let request = request.map(|_| axum::body::Body::empty());
                        return next.run(request).await;
                    }
                    let Ok(_permit) = uploads.try_acquire_owned() else {
                        return Failure(StatusCode::TOO_MANY_REQUESTS, "ingress_limit")
                            .into_response();
                    };
                    next.run(request).await
                }
            },
        )
    };
    let live = s.clone();
    let router = Router::new().route(
        "/health",
        axum::routing::get(move || {
            let mut health = health.clone();
            let live = live.clone();
            async move {
                use axum::response::IntoResponse;
                // #439: a trial server names its end as the database holds it
                // now; its administrator may have changed it since the start.
                // A failed read is not «no trial»: the answer is an error.
                if live.v3.is_some() {
                    // ADR-0099: and what it keeps of its members' chats now.
                    let read = match live.pool.acquire().await {
                        Ok(mut conn) => match crate::trial::current(&mut conn).await {
                            Ok(trial) => crate::archive::mode(&mut conn)
                                .await
                                .map(|mode| (trial, mode)),
                            Err(error) => Err(error),
                        },
                        Err(error) => Err(error),
                    };
                    match read {
                        Ok((trial, mode)) => {
                            if let Some(until) = trial {
                                health["trial"] = serde_json::json!({"until": until});
                            }
                            health["archive_mode"] = mode.into();
                        }
                        Err(_) => {
                            return Failure(StatusCode::SERVICE_UNAVAILABLE, "unavailable")
                                .into_response()
                        }
                    }
                }
                Json(health).into_response()
            }
        }),
    );
    router
        // RFC-0027 identity routes accept up to 16 KiB (challenge carries a credential).
        .merge(extra.layer(DefaultBodyLimit::max(16384)))
        .route("/v2/auth/challenge", post(challenge))
        .route("/v2/auth/verify", post(operation))
        .route("/v2/session", post(operation))
        .route("/v2/events", axum::routing::get(session_operation))
        .route(
            "/v2/voice/turn",
            axum::routing::get(session_operation).layer(axum::middleware::from_fn(
                |request: axum::extract::Request, next: axum::middleware::Next| async move {
                    let mut response = next.run(request).await;
                    response.headers_mut().insert(
                        axum::http::header::CACHE_CONTROL,
                        axum::http::HeaderValue::from_static("no-store"),
                    );
                    response
                },
            )),
        )
        .route(
            "/v2/messages",
            post(operation)
                .get(operation)
                // With room for the records that come with a message
                // (ADR-0099); the ciphertext has a limit of its own.
                .layer(DefaultBodyLimit::max(
                    crate::self_service_messages::BODY_LIMIT + crate::archive::BODY_LIMIT,
                )),
        )
        .route(
            "/v2/report",
            post(session_operation).layer(DefaultBodyLimit::max(crate::reports::BODY_LIMIT)),
        )
        .route("/v2/attachments", post(session_operation))
        // Up to 64 signals and 64 acknowledgements (ADR-0039).
        .route(
            "/v2/signals",
            post(session_operation).layer(DefaultBodyLimit::max(crate::signals::BODY_LIMIT)),
        )
        // A membership change with its signer's directory entry, or a frame.
        .route(
            "/v2/groups",
            post(session_operation).layer(DefaultBodyLimit::max(
                crate::groups::BODY_LIMIT + crate::archive::BODY_LIMIT,
            )),
        )
        .route(
            "/v2/attachments/{id}/{index}",
            axum::routing::put(attachment_chunk)
                .get(attachment_chunk)
                .layer(DefaultBodyLimit::max(crate::attachments::BODY_LIMIT))
                .layer(bounded_upload()),
        )
        // A profile photo (ADR-0034), raw bytes: the member's own upload,
        // and one file of a member the caller may see. Refused by the
        // session proof on a server without identity-v3.
        .route(
            "/v3/avatar/{serial}",
            axum::routing::put(avatar_upload)
                .layer(DefaultBodyLimit::max(crate::avatars::BODY_LIMIT))
                .layer(bounded_upload()),
        )
        .route(
            "/v3/avatar/{account}/{kind}",
            axum::routing::get(avatar_file),
        )
        // A piece of a server payload, raw bytes (ADR-0028).
        .route(
            "/v3/admin/server/update/{digest}/{index}",
            axum::routing::put(update_piece)
                .layer(DefaultBodyLimit::max(crate::helper::PIECE + 1024))
                .layer(bounded_upload()),
        )
        // Two wake handles of up to 6000 characters each.
        .route(
            "/v2/push",
            post(session_operation).layer(DefaultBodyLimit::max(16384)),
        )
        .with_state(s)
        .merge(crate::android_updates::router(
            std::env::var_os("PARANOID_ANDROID_UPDATE_ROOT").map(std::path::PathBuf::from),
        ))
        .layer(DefaultBodyLimit::max(8192))
        .layer(axum::middleware::from_fn(
            move |request: axum::extract::Request, next: axum::middleware::Next| {
                let budget = budget.clone();
                async move {
                    use axum::response::IntoResponse;
                    let mut request = request;
                    if !budget.admit_request(&mut request) {
                        return Failure(StatusCode::TOO_MANY_REQUESTS, "ingress_limit")
                            .into_response();
                    }
                    let seconds = request_seconds(request.method(), request.uri().path());
                    match tokio::time::timeout(Duration::from_secs(seconds), next.run(request))
                        .await
                    {
                        Ok(r) => r,
                        Err(_) => {
                            Failure(StatusCode::REQUEST_TIMEOUT, "request_timeout").into_response()
                        }
                    }
                }
            },
        ))
}
fn valid_intent(i: &Intent) -> bool {
    if i.path.len() > 512 || !paranoid_key_protocol::hex32(&i.body) {
        return false;
    }
    match (i.purpose.as_str(), i.method.as_str(), i.path.as_str()) {
        ("status", "POST", "/v2/auth/verify") | ("session", "POST", "/v2/session") => {
            i.body == digest(b"{}")
        }
        ("message", "POST", "/v2/messages") => true,
        ("message", "GET", p) if p == "/v2/messages" || p.starts_with("/v2/messages?") => {
            i.body == digest(b"")
        }
        _ => false,
    }
}
/// ADR-0027: a server that follows the registry opens a session, and reads
/// or stores messages for a device outside of one, only while the registry's
/// changes are known to be applied: a device the words have replaced must
/// get neither. The proof that a device is still what the server holds
/// (`status`) is always answered.
fn registry_followed(s: &Service) -> Result<(), Failure> {
    match s.v3.as_ref().is_some_and(|v3| !v3.registry_followed()) {
        true => Err(Failure(
            StatusCode::SERVICE_UNAVAILABLE,
            "registry_unavailable",
        )),
        false => Ok(()),
    }
}

async fn challenge(
    State(s): State<Arc<Service>>,
    uri: Uri,
    bytes: Bytes,
) -> Result<Json<ChallengeV2>, Failure> {
    let i: Intent = {
        let a: Auth = serde_json::from_slice(&bytes).map_err(|_| denied())?;
        let raw:Option<String>=sqlx::query_scalar("SELECT credential FROM ss_devices JOIN ss_accounts USING(account) WHERE account=$1 AND device=$2 AND fingerprint=$3 AND mode='active'").bind(&a.account).bind(&a.device).bind(&a.credential).fetch_optional(&s.pool).await?;
        Intent {
            credential: serde_json::from_str(&raw.ok_or_else(denied)?).map_err(|_| denied())?,
            purpose: a.purpose,
            method: a.method,
            path: a.path,
            body: a.body,
        }
    };
    if uri.query().is_some() || !valid_intent(&i) {
        return Err(denied());
    }
    // An early answer; what decides is the same check when the challenge is
    // redeemed (`operation`).
    if i.purpose != "status" {
        registry_followed(&s)?;
    }
    i.credential.verify().map_err(|_| denied())?;
    if i.credential.realm != s.realm || i.credential.pin != s.pin {
        return Err(denied());
    }
    let mut nonce = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut nonce);
    let c = &i.credential;
    let ch = ChallengeV2 {
        id: uuid::Uuid::new_v4().to_string(),
        nonce: STANDARD.encode(nonce),
        epoch: s.epoch.clone(),
        expires: now() + 60,
        realm: s.realm.clone(),
        pin: s.pin.clone(),
        account: c.account.clone(),
        device: c.device.clone(),
        credential: c.fingerprint(),
        purpose: i.purpose,
        method: i.method,
        path: i.path,
        body: i.body,
    };
    let mut pending = s.pending.lock().unwrap();
    pending.retain(|_, (_, _, t)| t.elapsed() < Duration::from_secs(60));
    if pending.len() >= s.timing.challenges
        || pending
            .values()
            .filter(|(ch, _, _)| ch.account == c.account)
            .count()
            >= 4
    {
        return Err(Failure(StatusCode::TOO_MANY_REQUESTS, "challenge_capacity"));
    }
    let mut devices = s.devices.lock().unwrap();
    devices.retain(|_, (t, _)| t.elapsed() < Duration::from_secs(1));
    let w = devices
        .entry(c.account.clone())
        .or_insert((Instant::now(), 0));
    if w.1 >= 2 {
        return Err(Failure(StatusCode::TOO_MANY_REQUESTS, "device_rate"));
    }
    w.1 += 1;
    pending.insert(ch.id.clone(), (ch.clone(), i.credential, Instant::now()));
    Ok(Json(ch))
}
async fn operation(
    State(s): State<Arc<Service>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    bytes: Bytes,
) -> Result<Json<serde_json::Value>, Failure> {
    if headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|h| h.starts_with("ParanoidSessionV2 "))
    {
        return session_operation(State(s), method, uri, headers, bytes).await;
    }
    let h = headers
        .get("authorization")
        .and_then(|h| h.to_str().ok())
        .and_then(|h| h.strip_prefix("ParanoidV2 "))
        .ok_or_else(denied)?;
    let (id, sig) = h.split_once('.').ok_or_else(denied)?;
    let (ch, c) = {
        let pending = s.pending.lock().unwrap();
        let (ch, c, t) = pending.get(id).ok_or_else(denied)?;
        if t.elapsed() >= Duration::from_secs(60)
            || ch.expires <= now()
            || ch.method != method.as_str()
            || ch.path
                != uri
                    .path_and_query()
                    .map(|x| x.as_str())
                    .unwrap_or(uri.path())
            || ch.body != digest(&bytes)
        {
            return Err(denied());
        }
        verify(&c.auth, &ch.bytes(), sig).map_err(|_| denied())?;
        (ch.clone(), c.clone())
    };
    if s.pending.lock().unwrap().remove(id).is_none() {
        return Err(denied());
    }
    let mut tx = s.pool.begin().await?;
    sqlx::query("SET LOCAL synchronous_commit=on")
        .execute(&mut *tx)
        .await?;
    sqlx::query("SELECT id FROM ss_meta WHERE id=1 FOR UPDATE")
        .execute(&mut *tx)
        .await?;
    let old:Option<(String,String,String,String,String,String)>=sqlx::query_as("SELECT d.fingerprint,a.mode,d.device,d.auth,d.credential,a.root FROM ss_devices d JOIN ss_accounts a USING(account) WHERE account=$1").bind(&c.account).fetch_optional(&mut *tx).await?;
    let (fp, mode, device, auth, raw, root) = old.ok_or_else(denied)?;
    if fp != c.fingerprint()
        || device != c.device
        || auth != c.auth
        || root != c.root
        || serde_json::from_str::<Credential>(&raw).ok().as_ref() != Some(&c)
        || mode != "active"
    {
        return Err(Failure(StatusCode::CONFLICT, "binding_conflict"));
    }
    // Decided here, when the device is authorized, not when it asked for the
    // challenge: the registry may have stopped being followed in between.
    if ch.purpose != "status" {
        registry_followed(&s)?;
    }
    if ch.purpose == "message" {
        let (mut result, stored) = crate::self_service_messages::messages(
            &mut tx,
            Caller {
                credential: &c,
                v3: s.v3.is_some(),
                archive_disk: None,
            },
            method.as_str(),
            &uri,
            &bytes,
        )
        .await?;
        with_signals(&s, &mut tx, &ch.account, &method, &uri, &mut result).await?;
        if method == Method::POST {
            let sequence = result["sequence"].as_i64();
            commit_submission(&s, tx, &bytes, stored, sequence).await?;
        } else {
            tx.commit().await?;
        }
        return Ok(Json(result));
    }
    // A new session is published while this transaction still holds the ss_meta lock,
    // so a concurrent identity-v3 replacement either precedes it (the binding check above
    // fails) or follows it and then drops it with `retire_sessions` (RFC-0027 review).
    // The account's own oldest sessions that make room for its new one. They
    // go only once the new one is committed, so a failed open leaves the
    // phone the sessions it had.
    let mut evicted: Vec<String> = Vec::new();
    let issued = if ch.purpose == "session" {
        let mut sessions = s.sessions.lock().unwrap();
        sessions.retain(|_, session| session.alive());
        // They belong to earlier processes of the same phone (the session is
        // opened with the device's key), which cannot close them.
        let mut own: Vec<(Instant, String)> = sessions
            .iter()
            .filter(|(_, session)| session.context.account == c.account)
            .map(|(id, session)| (session.issued, id.clone()))
            .collect();
        own.sort();
        let surplus = (own.len() + 1).saturating_sub(s.timing.sessions_per_account.max(1));
        evicted = own.into_iter().take(surplus).map(|(_, id)| id).collect();
        // The host serves so many people at a time: an account that is not
        // connected yet waits until someone's session expires.
        let connected = |sessions: &HashMap<String, Session>| {
            sessions
                .values()
                .map(|session| session.context.account.as_str())
                .collect::<HashSet<_>>()
                .len()
        };
        let newcomer = !sessions
            .values()
            .any(|session| session.context.account == c.account);
        if sessions.len() - evicted.len() >= s.timing.sessions
            || (newcomer && connected(&sessions) >= s.timing.online)
        {
            return Err(Failure(StatusCode::TOO_MANY_REQUESTS, "session_capacity"));
        }
        let context = SessionV2 {
            id: uuid::Uuid::new_v4().to_string(),
            epoch: s.epoch.clone(),
            expires: now() + s.timing.session.as_secs() as i64,
            realm: s.realm.clone(),
            pin: s.pin.clone(),
            account: c.account.clone(),
            device: c.device.clone(),
            credential: c.fingerprint(),
        };
        sessions.insert(
            context.id.clone(),
            Session {
                lifetime: s.timing.session,
                context: context.clone(),
                credential: c.clone(),
                issued: Instant::now(),
                nonces: HashSet::new(),
            },
        );
        Some(context)
    } else {
        None
    };
    // The new session leaves again unless the commit below is seen to
    // succeed: when it fails, and when this request is dropped while it
    // waits for it. Either way the phone keeps the sessions it had.
    let unpublished = issued
        .as_ref()
        .map(|context| Unpublished::new(&s.sessions, &context.id));
    tx.commit().await?;
    if let Some(context) = issued {
        let mut sessions = s.sessions.lock().unwrap();
        for id in &evicted {
            sessions.remove(id);
        }
        drop(sessions);
        if let Some(unpublished) = unpublished {
            unpublished.keep();
        }
        return Ok(Json(serde_json::to_value(context).map_err(|_| denied())?));
    }
    Ok(Json(
        serde_json::json!({"mode":"active","account":ch.account,"device":ch.device,"credential":ch.credential}),
    ))
}

/// An entry put into a shared map before the work that makes it valid is
/// done. Unless `keep` is called, the entry is taken out again when this is
/// dropped: on an error, and also when the request's future is dropped in the
/// middle (its deadline passed, the phone went away).
struct Unpublished<'a, V> {
    map: &'a Mutex<HashMap<String, V>>,
    id: Option<String>,
}
impl<'a, V> Unpublished<'a, V> {
    fn new(map: &'a Mutex<HashMap<String, V>>, id: &str) -> Self {
        Self {
            map,
            id: Some(id.to_owned()),
        }
    }
    /// The entry is valid and stays.
    fn keep(mut self) {
        self.id = None;
    }
}
impl<V> Drop for Unpublished<'_, V> {
    fn drop(&mut self) {
        if let Some(id) = self.id.take() {
            self.map
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .remove(&id);
        }
    }
}

type Binding = (String, String, String, String, String, String);

fn binding_matches(old: Option<Binding>, c: &Credential) -> bool {
    old.is_some_and(|(fingerprint, mode, device, auth, raw, root)| {
        mode == "active"
            && fingerprint == c.fingerprint()
            && device == c.device
            && auth == c.auth
            && root == c.root
            && serde_json::from_str::<Credential>(&raw).ok().as_ref() == Some(c)
    })
}

fn still_live(s: &Service, context: &SessionV2) -> Result<(), Failure> {
    let mut sessions = s.sessions.lock().unwrap();
    if sessions
        .get(&context.id)
        .is_some_and(|session| session.alive() && session.context == *context)
    {
        Ok(())
    } else {
        sessions.remove(&context.id);
        Err(denied())
    }
}

pub(crate) fn session_proof(
    s: &Service,
    method: &Method,
    uri: &Uri,
    headers: &HeaderMap,
    body: &[u8],
) -> Result<(SessionV2, Credential), Failure> {
    let route = uri.path();
    if headers.get_all("authorization").iter().count() != 1
        || !matches!(
            (method.as_str(), route),
            ("GET", "/v2/messages" | "/v2/events" | "/v2/voice/turn")
                | (
                    "POST",
                    "/v2/messages" | "/v2/push" | "/v2/report" | "/v2/attachments"
                )
        ) && !(matches!(method.as_str(), "GET" | "PUT")
            && uri.query().is_none()
            && crate::attachments::chunk_path(route).is_some())
            && !(s.v3.is_some()
                && method == Method::PUT
                && uri.query().is_none()
                && crate::helper::piece_path(route).is_some())
            && !(s.v3.is_some()
                && uri.query().is_none()
                && ((method == Method::PUT && crate::avatars::upload_path(route).is_some())
                    || (method == Method::GET && crate::avatars::file_path(route).is_some())))
            && !(s.v3.is_some()
                && method == Method::POST
                && matches!(
                    route,
                    "/v2/groups"
                        | "/v2/signals"
                        | "/v3/avatar"
                        | "/v3/directory/search"
                        | "/v3/directory/member"
                        | "/v3/directory/visibility"
                        | "/v3/directory/card"
                        | "/v3/directory/listing"
                        | "/v3/directory/own"
                        | "/v3/directory/attest"
                        | "/v3/account/delete"
                        | "/v3/devices/list"
                        | "/v3/devices/stop"
                        | "/v3/devices/own"
                        | "/v3/devices/capable"
                        | "/v3/devices/message"
                        | "/v3/admin/invitation/create"
                        | "/v3/admin/invitation/list"
                        | "/v3/admin/invitation/revoke"
                        | "/v3/admin/member/list"
                        | "/v3/admin/member/remove"
                        | "/v3/admin/trial"
                        | "/v3/admin/archive"
                        | "/v3/archive"
                        | "/v3/routes"
                        | "/v3/admin/routes"
                        | "/v3/admin/server/status"
                        | "/v3/admin/server/history"
                        | "/v3/admin/server/command"
                        | "/v3/admin/server/support"
                        | "/v3/admin/server/reports"
                        | "/v3/admin/server/report/dismiss"
                        | "/v3/admin/server/report/remove"
                        | "/v3/admin/server/update"
                ))
        || (method == Method::POST && uri.query().is_some())
        || (route == "/v2/voice/turn"
            && (uri.query().is_some_and(|query| query != "early=1") || !body.is_empty()))
    {
        return Err(denied());
    }
    let h = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|h| h.strip_prefix("ParanoidSessionV2 "))
        .ok_or_else(denied)?;
    let mut fields = h.split('.');
    let id = fields.next().ok_or_else(denied)?;
    let nonce = fields.next().ok_or_else(denied)?;
    let signature = fields.next().ok_or_else(denied)?;
    if fields.next().is_some() || !session_nonce_valid(nonce) {
        return Err(denied());
    }
    let mut sessions = s.sessions.lock().unwrap();
    let session = sessions.get_mut(id).ok_or_else(denied)?;
    if !session.alive() {
        sessions.remove(id);
        return Err(denied());
    }
    let path = uri.path_and_query().map(|v| v.as_str()).unwrap_or(route);
    verify(
        &session.credential.auth,
        &session
            .context
            .bytes(nonce, method.as_str(), path, &digest(body)),
        signature,
    )
    .map_err(|_| denied())?;
    if session.nonces.contains(nonce) {
        return Err(denied());
    }
    if session.nonces.len() >= s.timing.requests_per_session {
        return Err(Failure(StatusCode::TOO_MANY_REQUESTS, "session_exhausted"));
    }
    session.nonces.insert(nonce.to_owned());
    Ok((session.context.clone(), session.credential.clone()))
}

/// A transaction holding the `ss_meta` lock in which the session is still
/// live and the caller's binding still active.
pub(crate) async fn checked_transaction(
    s: &Arc<Service>,
    context: &SessionV2,
    credential: &Credential,
) -> Result<sqlx::Transaction<'static, sqlx::Postgres>, Failure> {
    let mut tx = s.pool.begin().await?;
    sqlx::query("SET LOCAL synchronous_commit=on")
        .execute(&mut *tx)
        .await?;
    sqlx::query("SELECT id FROM ss_meta WHERE id=1 FOR UPDATE")
        .execute(&mut *tx)
        .await?;
    still_live(s, context)?;
    let old: Option<Binding> = sqlx::query_as("SELECT d.fingerprint,a.mode,d.device,d.auth,d.credential,a.root FROM ss_devices d JOIN ss_accounts a USING(account) WHERE account=$1")
        .bind(&credential.account).fetch_optional(&mut *tx).await?;
    if !binding_matches(old, credential) {
        s.sessions.lock().unwrap().remove(&context.id);
        return Err(denied());
    }
    Ok(tx)
}

/// `PUT /v3/admin/server/update/<digest>/<index>` (ADR-0028): a piece of the
/// server payload the administrator's phone carries, as raw bytes, kept until
/// the order to install it arrives.
async fn update_piece(
    State(s): State<Arc<Service>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<serde_json::Value>, Failure> {
    let (context, credential) = session_proof(&s, &method, &uri, &headers, &body)?;
    let (digest, index) = crate::helper::piece_path(uri.path()).ok_or_else(denied)?;
    let Some(v3) = &s.v3 else {
        return Err(denied());
    };
    let mut tx = checked_transaction(&s, &context, &credential).await?;
    crate::admission::caller(&mut tx, v3.admin.as_deref(), &credential).await?;
    tx.commit().await?;
    let Some(helper) = &v3.helper else {
        return Err(Failure(StatusCode::CONFLICT, "helper_missing"));
    };
    match helper.stage(&digest, index, body.to_vec()) {
        Ok(staged) => Ok(Json(
            serde_json::json!({"digest":digest,"index":index,"staged":staged}),
        )),
        Err(code) => Err(Failure(StatusCode::CONFLICT, code)),
    }
}

/// `PUT` and `GET /v2/attachments/<id>/<index>` (ADR-0019): the chunk
/// travels as raw bytes, not JSON.
async fn attachment_chunk(
    State(s): State<Arc<Service>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Result<axum::response::Response, Failure> {
    use axum::response::IntoResponse;
    let (context, credential) = session_proof(&s, &method, &uri, &headers, &body)?;
    let (id, index) = crate::attachments::chunk_path(uri.path()).ok_or_else(denied)?;
    let mut tx = checked_transaction(&s, &context, &credential).await?;
    if method == Method::PUT {
        let answer =
            crate::attachments::put(&mut tx, &credential.account, &id, index, &body).await?;
        tx.commit().await?;
        return Ok(Json(answer).into_response());
    }
    if !body.is_empty() {
        return Err(crate::invalid());
    }
    let bytes = crate::attachments::get(&mut tx, &credential.account, &id, index).await?;
    tx.commit().await?;
    Ok((
        [
            (axum::http::header::CONTENT_TYPE, "application/octet-stream"),
            (axum::http::header::CACHE_CONTROL, "no-store"),
        ],
        bytes,
    )
        .into_response())
}

/// `PUT /v3/avatar/<serial>` (ADR-0034): the caller's photo, the manifest
/// and both files as raw bytes.
async fn avatar_upload(
    State(s): State<Arc<Service>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<serde_json::Value>, Failure> {
    let (context, credential) = session_proof(&s, &method, &uri, &headers, &body)?;
    let serial = crate::avatars::upload_path(uri.path()).ok_or_else(denied)?;
    // Hashing and walking half a megabyte happens before the lock that
    // every request of the server waits for.
    // Its verdict is given only to a caller that is still a member.
    let photo = crate::avatars::inspect(s.avatars, &body);
    let mut tx = checked_transaction(&s, &context, &credential).await?;
    let answer = crate::avatars::upload(&mut tx, s.avatars, &credential, serial, photo).await?;
    tx.commit().await?;
    Ok(Json(answer))
}

/// `GET /v3/avatar/<account>/<small|large>` (ADR-0034): one file of a photo
/// the caller may see, as raw bytes.
async fn avatar_file(
    State(s): State<Arc<Service>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Result<axum::response::Response, Failure> {
    use axum::response::IntoResponse;
    let (context, credential) = session_proof(&s, &method, &uri, &headers, &body)?;
    let (account, kind) = crate::avatars::file_path(uri.path()).ok_or_else(denied)?;
    if !body.is_empty() {
        return Err(crate::invalid());
    }
    let mut tx = checked_transaction(&s, &context, &credential).await?;
    let bytes = crate::avatars::file(&mut tx, s.avatars, &credential, &account, kind).await?;
    // A file that is not there for this caller is a read like any other.
    tx.commit().await?;
    let Some(bytes) = bytes else {
        return Err(Failure(StatusCode::NOT_FOUND, "avatar_unknown"));
    };
    Ok((
        [
            (axum::http::header::CONTENT_TYPE, "application/octet-stream"),
            (axum::http::header::CACHE_CONTROL, "no-store"),
        ],
        bytes,
    )
        .into_response())
}

async fn session_query(
    s: &Arc<Service>,
    context: &SessionV2,
    credential: &Credential,
    method: &Method,
    uri: &Uri,
    body: &[u8],
) -> Result<serde_json::Value, Failure> {
    if uri.path() == "/v2/attachments" {
        let mut tx = checked_transaction(s, context, credential).await?;
        let answer =
            crate::attachments::control(&mut tx, s.attachments, &credential.account, body).await?;
        tx.commit().await?;
        return Ok(answer);
    }
    if uri.path() == "/v2/signals" {
        // ADR-0039: identity-v3 only; refused by the session proof otherwise.
        let mut tx = checked_transaction(s, context, credential).await?;
        let posted = crate::signals::post(&mut tx, &s.live, &credential.account, body).await?;
        tx.commit().await?;
        // Live signals are seen only once the request is committed. Only a
        // waiting request that asked for signals is woken, and by nothing
        // else than this: a signal never wakes a phone by push.
        for recipient in s
            .live
            .publish(&credential.account, posted.order, posted.live)
        {
            s.waiters.wake(&recipient);
        }
        return Ok(posted.answer);
    }
    if uri.path() == "/v3/avatar" {
        // ADR-0034: identity-v3 only; refused by the session proof otherwise.
        let mut tx = checked_transaction(s, context, credential).await?;
        let answer = crate::avatars::control(&mut tx, s.avatars, credential, body).await?;
        tx.commit().await?;
        return Ok(answer);
    }
    if uri.path() == "/v3/archive" {
        // ADR-0099: identity-v3 only; refused by the session proof otherwise.
        let mut tx = checked_transaction(s, context, credential).await?;
        // Archives whose time is over go first and for good, whatever this
        // request then answers: a refusal rolls back only its own work.
        if crate::archive::lapse(&mut tx).await? {
            let _sweep = s.sweep_archives();
            tx.commit().await?;
            tx = checked_transaction(s, context, credential).await?;
        }
        let place = (s.realm.as_str(), s.pin.as_str());
        let (answer, deleted) =
            crate::archive::control(&mut tx, place, s.archive_disk_full(), credential, body)
                .await?;
        let _sweep = deleted.then(|| s.sweep_archives());
        tx.commit().await?;
        return Ok(answer);
    }
    if uri.path().starts_with("/v3/devices/") {
        // ADR-0069: identity-v3 only; refused by the session proof otherwise.
        return crate::devices::session(s, context, credential, uri.path(), body).await;
    }
    if uri.path() == "/v2/groups" {
        // ADR-0029: identity-v3 only; refused by the session proof otherwise.
        let mut tx = checked_transaction(s, context, credential).await?;
        // A connection it made for a `call_join` is closed again if the
        // request ends before this is committed.
        let calls = s.calls.as_ref();
        let disk = || s.archive_disk_full();
        let mut done =
            crate::groups::control(&mut tx, &s.realm, credential, calls, &disk, body).await?;
        let held = std::mem::take(&mut done.expelled);
        // A refusal has nothing to tell anybody.
        let woken = match done.refused {
            Some(_) => Vec::new(),
            None => std::mem::take(&mut done.wake),
        };
        let kind = done.wake_kind;
        let sequence = done.answer["sequence"].as_i64().map(Stored::Group);
        let service = s.clone();
        // As in `commit_then`: nobody else wakes them before this has.
        let storing = s.push.as_ref().map(|gateway| gateway.hear(&woken));
        // The members the change took out are out of the group's call before
        // the answer: the forwarder alone is asked, with the connections
        // named while the change was made. The commit, the wakes and the
        // closing are one task, which a request given up at any moment does
        // not stop: no change is stored with those connections left open or
        // its recipients not woken.
        let stored = tokio::spawn(async move {
            tx.commit().await?;
            let woken = woken
                .into_iter()
                .map(|account| {
                    let waited = service.waiters.wake(&account);
                    (account, waited)
                })
                .collect();
            wake_stored(&service, woken, kind, None, sequence);
            drop(storing);
            if let Some(calls) = service.calls.clone().filter(|_| !held.is_empty()) {
                calls.close_held(held).await;
            }
            Ok::<_, sqlx::Error>(())
        });
        stored.await.unwrap_or(Err(sqlx::Error::WorkerCrashed))?;
        if let Some(entered) = done.entered.take() {
            entered.keep();
        }
        // A refusal whose request found out something that must stay,
        // such as a call that is over, is answered once that is stored.
        if let Some(refused) = done.refused.take() {
            return Err(refused);
        }
        return Ok(done.answer);
    }
    let mut tx = s.pool.begin().await?;
    sqlx::query("SET LOCAL synchronous_commit=on")
        .execute(&mut *tx)
        .await?;
    let turn_request = uri.path() == "/v2/voice/turn";
    if turn_request {
        let meta: Option<(i16, String, String)> =
            sqlx::query_as("SELECT version,realm,pin FROM ss_meta WHERE id=1 FOR UPDATE")
                .fetch_optional(&mut *tx)
                .await?;
        if !meta
            .is_some_and(|(version, realm, pin)| version == 2 && realm == s.realm && pin == s.pin)
        {
            s.sessions.lock().unwrap().remove(&context.id);
            return Err(denied());
        }
    } else {
        sqlx::query("SELECT id FROM ss_meta WHERE id=1 FOR UPDATE")
            .execute(&mut *tx)
            .await?;
    }
    still_live(s, context)?;
    let old: Option<Binding> = sqlx::query_as("SELECT d.fingerprint,a.mode,d.device,d.auth,d.credential,a.root FROM ss_devices d JOIN ss_accounts a USING(account) WHERE account=$1")
        .bind(&credential.account).fetch_optional(&mut *tx).await?;
    if !binding_matches(old, credential) {
        s.sessions.lock().unwrap().remove(&context.id);
        return Err(denied());
    }
    if uri.path() == "/v3/account/delete" {
        // Issue #162: identity-v3 only; the route is not mounted in v2 mode.
        if s.v3.is_none() {
            return Err(denied());
        }
        let (result, accounts) = crate::account_deletion::delete(&mut tx, credential, body).await?;
        // ADR-0099: the records of the member's archive go now.
        let _sweep = s.sweep_archives();
        s.commit_retiring(tx, accounts).await?;
        return Ok(result);
    }
    if uri.path().starts_with("/v3/directory/") {
        // RFC-0028: identity-v3 only; the route is not mounted in v2 mode.
        if s.v3.is_none() {
            return Err(denied());
        }
        let result = crate::identity_directory::handle(
            &mut tx,
            &s.realm,
            s.timing.directory_searches,
            credential,
            uri.path(),
            body,
        )
        .await?;
        tx.commit().await?;
        return result;
    }
    if uri.path() == "/v3/routes" {
        // ADR-0055: identity-v3 only; the route is not mounted in v2 mode.
        if s.v3.is_none() {
            return Err(denied());
        }
        let answer = crate::route_list::read(&mut tx, &s.realm, &s.pin, body).await?;
        tx.commit().await?;
        return Ok(answer);
    }
    if uri.path().starts_with("/v3/admin/") {
        // ADR-0018: identity-v3 only; the route is not mounted in v2 mode.
        let Some(v3) = &s.v3 else {
            return Err(denied());
        };
        if uri.path() == "/v3/admin/routes" {
            // ADR-0055: the administrator names the server's routes.
            crate::admission::caller(&mut tx, v3.admin.as_deref(), credential).await?;
            let answer = crate::route_list::change(&mut tx, &s.realm, &s.pin, body).await?;
            tx.commit().await?;
            return Ok(answer);
        }
        if uri.path() == "/v3/admin/archive" {
            // ADR-0099: what the server keeps of its members' chats.
            crate::admission::caller(&mut tx, v3.admin.as_deref(), credential).await?;
            // As for a member's request: what is over is gone before the
            // mode can change, also when the change is refused.
            if crate::archive::lapse(&mut tx).await? {
                let _sweep = s.sweep_archives();
                tx.commit().await?;
                tx = checked_transaction(s, context, credential).await?;
                crate::admission::caller(&mut tx, v3.admin.as_deref(), credential).await?;
            }
            let answer = crate::archive::admin(&mut tx, s.archive_disk_full(), body).await?;
            tx.commit().await?;
            return Ok(answer);
        }
        if uri.path().starts_with("/v3/admin/server/") {
            // ADR-0028: the host's state, for the administrator only. Read-only.
            let administrator =
                crate::admission::caller(&mut tx, v3.admin.as_deref(), credential).await?;
            let Some(monitor) = &v3.status else {
                return Err(denied());
            };
            if uri.path() == "/v3/admin/server/update" {
                // The signed order to install the staged payload. The server
                // checks what it can see; the helper checks all of it again,
                // on the bytes it receives, and decides.
                let update: paranoid_key_protocol::admin_command::Update =
                    serde_json::from_slice(body).map_err(|_| crate::invalid())?;
                tx.commit().await?;
                let Some(helper) = &v3.helper else {
                    return Err(Failure(StatusCode::CONFLICT, "helper_missing"));
                };
                update
                    .verify(&helper.key, &s.realm, now())
                    .map_err(|code| Failure(StatusCode::FORBIDDEN, code))?;
                let payload = helper
                    .take(&update)
                    .map_err(|code| Failure(StatusCode::CONFLICT, code))?;
                return match crate::helper::submit_update(&helper.socket, &update, &payload).await {
                    Ok(()) => Ok(serde_json::json!({"state":"accepted","release":update.release})),
                    Err("helper_unavailable") => Err(Failure(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "helper_unavailable",
                    )),
                    Err(code) => Err(Failure(StatusCode::CONFLICT, code)),
                };
            }
            if uri.path() == "/v3/admin/server/command" {
                // A signed command for the root helper of the host. The server
                // refuses what it can see is wrong; the helper checks again and
                // is the one that decides.
                let command: paranoid_key_protocol::admin_command::Command =
                    serde_json::from_slice(body).map_err(|_| crate::invalid())?;
                tx.commit().await?;
                let Some(helper) = &v3.helper else {
                    return Err(Failure(StatusCode::CONFLICT, "helper_missing"));
                };
                command
                    .verify(&helper.key, &s.realm, now())
                    .map_err(|code| Failure(StatusCode::FORBIDDEN, code))?;
                return match crate::helper::submit(&helper.socket, &command).await {
                    Ok(()) => Ok(serde_json::json!({"state":"accepted","command":command.command})),
                    Err("helper_unavailable") => Err(Failure(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "helper_unavailable",
                    )),
                    Err("helper_missing") => Err(Failure(StatusCode::CONFLICT, "helper_missing")),
                    Err(code) => Err(Failure(StatusCode::CONFLICT, code)),
                };
            }
            if uri.path() == "/v3/admin/server/support" {
                // The report for support the helper last left, on the
                // administrator's signed `report` command.
                if body != b"{}" {
                    return Err(crate::invalid());
                }
                tx.commit().await?;
                let Some(helper) = &v3.helper else {
                    return Err(Failure(StatusCode::CONFLICT, "helper_missing"));
                };
                let report = crate::helper::support(&helper.state);
                if report.is_null() {
                    return Err(Failure(StatusCode::NOT_FOUND, "report_missing"));
                }
                return Ok(serde_json::json!({ "report": report }));
            }
            if uri.path() == "/v3/admin/server/reports" {
                // The reports members sent about one another, for the
                // administrator to read and act on in the app.
                let (answer, seen) =
                    crate::reports::admin_list(&mut tx, &administrator, body).await?;
                tx.commit().await?;
                // The newest page was given: the administrator has seen the
                // list up to its first report, and is woken again only for a
                // report after that one.
                if let Some(seen) = seen {
                    monitor.reports_read(seen);
                }
                return Ok(answer);
            }
            if uri.path() == "/v3/admin/server/report/remove" {
                // The member a report is about, removed for good: found by
                // the report, in this transaction, not by a nickname.
                let (answer, accounts) =
                    crate::reports::admin_remove(&mut tx, &administrator, body).await?;
                // The removed member's live sessions end with the commit.
                s.commit_retiring(tx, accounts).await?;
                return Ok(answer);
            }
            if uri.path() == "/v3/admin/server/report/dismiss" {
                let answer = crate::reports::admin_dismiss(&mut tx, body).await?;
                tx.commit().await?;
                return Ok(answer);
            }
            let relay = s.push.as_ref().and_then(|gateway| gateway.relay.as_ref());
            let wake = crate::status::part(relay.is_some(), relay.is_some_and(|r| r.usable()));
            let answer = crate::status::handle(
                &mut tx,
                monitor,
                v3.helper.as_ref(),
                wake,
                (s.online(), s.timing.online, s.timing.capacity),
                uri.path(),
                body,
            )
            .await?;
            tx.commit().await?;
            return Ok(answer);
        }
        let handled =
            crate::admission::handle(&mut tx, v3.admin.as_deref(), credential, uri.path(), body)
                .await?;
        // A removed member's live sessions end with the commit, not at their expiry.
        s.commit_retiring(tx, handled.retired).await?;
        return Ok(handled.answer);
    }
    if turn_request {
        let Some(issuer) = &s.turn else {
            tx.commit().await?;
            return Err(Failure(StatusCode::NOT_FOUND, "turn_disabled"));
        };
        // ADR-0056 point 8: a phone that rings asks early.
        let early = uri.query() == Some("early=1");
        let result = issuer.issue(&credential.account, &credential.device, early)?;
        tx.commit().await?;
        return Ok(result);
    }
    if uri.path() == "/v2/report" {
        let result = crate::reports::handle(&mut tx, &credential.account, body).await;
        if result.is_ok() {
            tx.commit().await?;
        }
        return result;
    }
    if uri.path() == "/v2/push" {
        return register_push(s, tx, credential, body).await;
    }
    let (mut result, stored) = crate::self_service_messages::messages(
        &mut tx,
        Caller {
            credential,
            v3: s.v3.is_some(),
            archive_disk: s.v3.is_some().then_some(&|| s.archive_disk_full()),
        },
        method.as_str(),
        uri,
        body,
    )
    .await?;
    with_signals(s, &mut tx, &credential.account, method, uri, &mut result).await?;
    if method == Method::POST {
        let sequence = result["sequence"].as_i64();
        commit_submission(s, tx, body, stored, sequence).await?;
    } else {
        tx.commit().await?;
    }
    Ok(result)
}

/// Whether a request reads signals with its messages: `signals=1` on
/// `GET /v2/messages` or `/v2/events` of an identity-v3 server (ADR-0039).
fn asks_signals(s: &Service, method: &Method, uri: &Uri) -> bool {
    s.v3.is_some()
        && method == Method::GET
        && axum::extract::Query::<crate::Cursor>::try_from_uri(uri)
            .is_ok_and(|cursor| cursor.0.signals == Some(1))
}

/// Adds the `signals` that wait for `account` to an answer with its
/// messages, when the request asked for them.
async fn with_signals(
    s: &Service,
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    account: &str,
    method: &Method,
    uri: &Uri,
    result: &mut serde_json::Value,
) -> Result<(), Failure> {
    if asks_signals(s, method, uri) {
        result["signals"] = crate::signals::answer(tx, &s.live, account).await?;
    }
    Ok(())
}

/// `POST /v2/push`: this device's legacy FCM token (RFC-0020) or its wake
/// handles for the push relay (ADR-0023). Tokens and handles are opaque here
/// and bind to the authenticated account and device only.
async fn register_push(
    s: &Service,
    mut tx: sqlx::Transaction<'_, sqlx::Postgres>,
    credential: &Credential,
    body: &[u8],
) -> Result<serde_json::Value, Failure> {
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Fcm {
        platform: String,
        token: String,
    }
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Handles {
        /// A handle registers its kind, an empty one unregisters it, and a
        /// kind that is not named is left as it is.
        message: Option<String>,
        call: Option<String>,
        /// The phone's wake key for call hints (ADR-0056 point 3), with a
        /// `call` handle only.
        wake_key: Option<String>,
        /// The app tells of a missed call that it reads late (ADR-0102
        /// point 7). Said with every registration: one without it is of an
        /// app that does not.
        #[serde(default)]
        missed_calls: bool,
    }
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Relay {
        relay: Handles,
    }
    #[derive(serde::Deserialize)]
    #[serde(untagged)]
    enum Push {
        Fcm(Fcm),
        Relay(Relay),
    }
    let p: Push = serde_json::from_slice(body).map_err(|_| crate::invalid())?;
    match p {
        Push::Fcm(p) => {
            if p.platform != "fcm" || !crate::push_fcm::valid_token(&p.token) {
                return Err(crate::invalid());
            }
            // One transport per account. A refused switch keeps what works;
            // an opt-out clears every stored registration even then.
            if !s.push.as_ref().is_some_and(|g| g.has_fcm()) {
                if p.token.is_empty() {
                    drop_rows(&mut tx, "ss_push_tokens", &credential.account).await?;
                    drop_rows(&mut tx, "ss_push_handles", &credential.account).await?;
                }
                tx.commit().await?;
                return Err(Failure(StatusCode::NOT_FOUND, "push_disabled"));
            }
            // A direct token (or a direct opt-out) replaces relay handles.
            drop_rows(&mut tx, "ss_push_handles", &credential.account).await?;
            if p.token.is_empty() {
                sqlx::query("DELETE FROM ss_push_tokens WHERE account=$1")
                    .bind(&credential.account)
                    .execute(&mut *tx)
                    .await?;
            } else {
                sqlx::query("INSERT INTO ss_push_tokens VALUES($1,$2,'fcm',$3,$4) ON CONFLICT(account) DO UPDATE SET device=EXCLUDED.device,token=EXCLUDED.token,updated=EXCLUDED.updated")
                    .bind(&credential.account).bind(&credential.device).bind(&p.token).bind(now())
                    .execute(&mut *tx).await?;
            }
            tx.commit().await?;
            Ok(serde_json::json!({"registered": !p.token.is_empty()}))
        }
        Push::Relay(Relay { relay: h }) => {
            if h.message.is_none() && h.call.is_none() {
                return Err(crate::invalid());
            }
            for handle in [&h.message, &h.call].into_iter().flatten() {
                if !handle.is_empty() && !crate::push_relay::valid_handle(handle) {
                    return Err(crate::invalid());
                }
            }
            // Every kind is unregistered: the phone opts out.
            let opt_out = [&h.message, &h.call]
                .into_iter()
                .all(|handle| handle.as_ref().is_some_and(String::is_empty));
            let wake_key = match &h.wake_key {
                None => None,
                Some(_) if h.call.as_ref().is_none_or(String::is_empty) => {
                    return Err(crate::invalid())
                }
                Some(key) => Some(
                    crate::push_relay::exact::<{ crate::push_relay::WAKE_KEY_LEN }>(key)
                        .ok_or_else(crate::invalid)?
                        .to_vec(),
                ),
            };
            let Some(relay) = s.push.as_ref().and_then(|g| g.relay.as_ref()) else {
                // Relay off: an opt-out still clears every stored
                // registration; a switch is refused and changes nothing.
                if opt_out {
                    drop_rows(&mut tx, "ss_push_tokens", &credential.account).await?;
                    drop_rows(&mut tx, "ss_push_handles", &credential.account).await?;
                }
                tx.commit().await?;
                return Err(Failure(StatusCode::NOT_FOUND, "push_disabled"));
            };
            for (kind, handle) in [("message", &h.message), ("call", &h.call)] {
                // A kind the request does not name stays as it is, with
                // its wake key.
                let Some(handle) = handle else { continue };
                if handle.is_empty() {
                    sqlx::query("DELETE FROM ss_push_handles WHERE account=$1 AND kind=$2")
                        .bind(&credential.account)
                        .bind(kind)
                        .execute(&mut *tx)
                        .await?;
                } else {
                    // A registration without a wake key drops the one
                    // before it: that phone takes no hints now.
                    use sha2::Digest as _;
                    let key = wake_key.as_ref().filter(|_| kind == "call").map(|key| {
                        let mut bound = key.clone();
                        bound.extend_from_slice(&sha2::Sha256::digest(handle.as_bytes()));
                        bound
                    });
                    sqlx::query("INSERT INTO ss_push_handles(account,kind,device,handle,updated,wake_key) VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT(account,kind) DO UPDATE SET device=EXCLUDED.device,handle=EXCLUDED.handle,updated=EXCLUDED.updated,wake_key=EXCLUDED.wake_key")
                        .bind(&credential.account).bind(kind).bind(&credential.device).bind(handle).bind(now()).bind(key)
                        .execute(&mut *tx).await?;
                }
            }
            // The relay replaces a direct FCM token this phone registered before,
            // also one kept while direct FCM is switched off: otherwise one
            // message could wake it twice, and turning notifications off would
            // leave the old path on once FCM comes back. A request that only
            // takes one kind off registers nothing in its place and is no
            // opt-out: the direct token stays.
            let registers = [&h.message, &h.call]
                .into_iter()
                .flatten()
                .any(|handle| !handle.is_empty());
            if registers || opt_out {
                drop_rows(&mut tx, "ss_push_tokens", &credential.account).await?;
            }
            if registers {
                // It is about the app, so it holds for a kind that was left too.
                sqlx::query("UPDATE ss_push_handles SET missed_calls=CASE WHEN $2 THEN sha256(convert_to(handle,'UTF8')) END WHERE account=$1")
                    .bind(&credential.account)
                    .bind(h.missed_calls)
                    .execute(&mut *tx)
                    .await?;
            }
            // A kind that was left may still wake the phone.
            let registered: bool =
                sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM ss_push_handles WHERE account=$1)")
                    .bind(&credential.account)
                    .fetch_one(&mut *tx)
                    .await?;
            tx.commit().await?;
            if let Some(gateway) = &s.push {
                gateway.registered(&credential.account);
            }
            // A relay that refuses this server's address is not named: the
            // phone then keeps the delivery it has without push.
            let mut answer = serde_json::json!({ "registered": registered });
            if relay.usable() {
                answer["relay"] = relay.url.clone().into();
            }
            Ok(answer)
        }
    }
}

/// Delete `account`'s rows of an additive push table, if the table exists.
async fn drop_rows(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    table: &'static str,
    account: &str,
) -> Result<(), Failure> {
    let (probe, delete) = match table {
        "ss_push_tokens" => (
            "SELECT to_regclass('public.ss_push_tokens') IS NOT NULL",
            "DELETE FROM ss_push_tokens WHERE account=$1",
        ),
        _ => (
            "SELECT to_regclass('public.ss_push_handles') IS NOT NULL",
            "DELETE FROM ss_push_handles WHERE account=$1",
        ),
    };
    let exists: bool = sqlx::query_scalar(probe).fetch_one(&mut **tx).await?;
    if exists {
        sqlx::query(delete).bind(account).execute(&mut **tx).await?;
    }
    Ok(())
}

/// Commits `tx` and then runs `then`, in one task that the caller waits for
/// and that goes on when the caller's request is given up. A sender whose
/// connection breaks while its message is being stored leaves it stored: its
/// exact retry stores nothing and wakes nobody, so the wake is sent here, or
/// late, when the mark on the message is found (`take_up_wakes`).
///
/// The marks are seen by others from the commit on, so from before it until
/// `then` has seen to the `recipients` nobody else wakes them.
pub(crate) async fn commit_then(
    s: &Service,
    recipients: &[String],
    tx: sqlx::Transaction<'static, sqlx::Postgres>,
    then: impl FnOnce() + Send + 'static,
) -> Result<(), sqlx::Error> {
    let storing = s.push.as_ref().map(|gateway| gateway.hear(recipients));
    let stored = tokio::spawn(async move {
        let _storing = storing;
        tx.commit().await?;
        then();
        Ok(())
    });
    stored.await.unwrap_or(Err(sqlx::Error::WorkerCrashed))
}

/// Commits a submission (session or one-request proof alike) and, when it was
/// newly `stored`, wakes its recipient with the kind the sender chose. An exact retry of a
/// stored message wakes nobody again.
///
/// The recipient's long poll is woken by the same newly stored message, and
/// only the recipient's: what was stored waits for nobody else, and a retry
/// stored nothing to look for.
async fn commit_submission(
    s: &Arc<Service>,
    tx: sqlx::Transaction<'static, sqlx::Postgres>,
    body: &[u8],
    stored: bool,
    sequence: Option<i64>,
) -> Result<(), sqlx::Error> {
    let new = stored
        .then(|| serde_json::from_slice::<crate::Submission>(body).ok())
        .flatten();
    let recipients: Vec<String> = new.iter().map(|i| i.recipient.clone()).collect();
    let service = s.clone();
    commit_then(s, &recipients, tx, move || {
        if let Some(i) = new {
            // The hint was checked when the submission was stored.
            let hint = i.hint().ok().flatten();
            wake_copy(&service, i.recipient, i.wake, hint, sequence);
        }
    })
    .await
}

/// Wakes the one account a stored 1:1 message, or one copy of it, is for.
pub(crate) fn wake_copy(
    s: &Arc<Service>,
    recipient: String,
    kind: crate::push_relay::WakeKind,
    hint: Option<crate::Hint>,
    sequence: Option<i64>,
) {
    let waited = s.waiters.wake(&recipient);
    wake_stored(
        s,
        vec![(recipient, waited)],
        kind,
        hint,
        sequence.map(Stored::Direct),
    );
}

/// What was stored for the recipients of a wake, by its sequence: a message
/// to one account, or a group message referenced from its members' inboxes.
#[derive(Clone, Copy)]
enum Stored {
    Direct(i64),
    Group(i64),
}

impl Stored {
    fn cause(self) -> Cause {
        match self {
            Stored::Direct(sequence) | Stored::Group(sequence) => Cause::Message(sequence),
        }
    }
}

/// After a committed message: wake its recipients with a content-free wake
/// of the kind the sender chose, unless their phones fetch the message
/// themselves.
///
/// A long poll that waits is not yet a phone that is connected: a phone that
/// left its network or was suspended leaves its request open here until the
/// wait ends, and the answer goes nowhere. Only the phone's next request
/// says that it has the message: its cursor reaches it (`message_store::
/// acknowledge`, `groups::inbox`). So a recipient with a long poll is given
/// `Timing::heard`, and is woken by push after all if this very message
/// still waits for it then; one look at the database answers for all the
/// recipients of the message. A phone that was there and slow gets a wake
/// it did not need.
///
/// Each recipient comes with whether a long poll of it was there when the
/// message woke it (`Waiters::wake`): asked later, a long poll that has
/// answered meanwhile would look like a phone that is not connected.
///
/// `hint` is the call hint of a 1:1 call's wake (ADR-0056): held here, in
/// memory only, until the wake is sent.
fn wake_stored(
    s: &Arc<Service>,
    recipients: Vec<(String, bool)>,
    kind: crate::push_relay::WakeKind,
    hint: Option<crate::Hint>,
    stored: Option<Stored>,
) {
    if s.push.is_none() || kind.column().is_none() {
        return;
    }
    let stored_at = std::time::Instant::now();
    let cause = stored.map(|stored| (stored.cause(), stored_at));
    let mut waiting = Vec::new();
    for (recipient, waited) in recipients {
        if waited {
            waiting.push(recipient);
        } else {
            wake_absent(s, recipient, kind, hint, cause);
        }
    }
    if waiting.is_empty() {
        return;
    }
    let hearing = s.push.as_ref().map(|gateway| gateway.hear(&waiting));
    let s = s.clone();
    tokio::spawn(async move {
        let _hearing = hearing;
        tokio::time::sleep(s.timing.heard).await;
        // Unknown counts as unfetched: a wake too many is a look at the
        // inbox, a wake too few is a missed call.
        let unfetched = match stored {
            Some(stored) => unfetched(&s.pool, stored, &waiting).await.ok(),
            None => None,
        };
        for recipient in unfetched.unwrap_or(waiting) {
            // A wake that went out meanwhile, for something stored later,
            // made the phone read this message too. Only a call must still
            // ring: a message wake rings nothing.
            let covered = kind != crate::push_relay::WakeKind::Call
                && s.push
                    .as_ref()
                    .is_some_and(|gateway| gateway.admitted_since(&recipient, stored_at));
            if !covered {
                wake_absent(&s, recipient, kind, hint, cause);
            } else if let Some((cause, at)) = cause {
                expect(&s, &recipient, cause, at);
            }
        }
    });
}

/// At start and every minute: starts a task for every phone that is still to
/// be woken for something and that no task sees to (ADR-0102 point 3), after a
/// restart, when there was no room, or when the last try was long ago.
fn take_up_wakes(s: &Arc<Service>) {
    if s.push
        .as_ref()
        .is_none_or(|gateway| gateway.relay.is_none())
    {
        return;
    }
    let service = Arc::downgrade(s);
    tokio::spawn(async move {
        let mut minute = tokio::time::interval(Duration::from_secs(60));
        minute.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut cursor = String::new();
        loop {
            minute.tick().await;
            // No phone can sign in and fetch until the registry is followed.
            let s = loop {
                let Some(s) = service.upgrade() else {
                    return;
                };
                if registry_followed(&s).is_ok() {
                    break s;
                }
                drop(s);
                tokio::time::sleep(Duration::from_secs(1)).await;
            };
            let Some(gateway) = &s.push else { return };
            if let Err(error) = take_up_pass(&s, gateway, &mut cursor).await {
                eprintln!(
                    "phones still to be woken are not looked for, next try in a minute: {}",
                    crate::groups::failure(&error)
                );
            }
            gateway.drop_expired(s.timing.remind);
        }
    });
}

/// Once around the accounts with marks, in portions, from where the room of
/// the last pass ran out (`cursor`), so that each has its turn.
async fn take_up_pass(
    s: &Arc<Service>,
    gateway: &crate::push_fcm::Gateway,
    cursor: &mut String,
) -> Result<(), sqlx::Error> {
    let start = cursor.clone();
    // From there to the end, then from the beginning to there.
    for (mut after, upto) in [(start.clone(), ""), (String::new(), start.as_str())] {
        loop {
            let grouped = s.v3.is_some();
            let accounts = crate::wake_marks::accounts(&s.pool, grouped, &after, upto).await?;
            let (due, looked) = gateway.take_up(&accounts);
            for account in due {
                tokio::spawn(keep_waking(s.clone(), account));
            }
            if let Some(last) = accounts[..looked].last() {
                after.clone_from(last);
            }
            if looked < accounts.len() {
                *cursor = after;
                return Ok(());
            }
            if accounts.len() < crate::wake_marks::PORTION {
                break;
            }
        }
        if start.is_empty() {
            break;
        }
    }
    cursor.clear();
    Ok(())
}

/// Those of `accounts` for whom the stored message still waits: no request
/// of their phone has carried a cursor at or past it.
async fn unfetched(
    pool: &PgPool,
    stored: Stored,
    accounts: &[String],
) -> Result<Vec<String>, sqlx::Error> {
    let (query, sequence) = match stored {
        Stored::Direct(sequence) => (
            "SELECT recipient FROM ss_messages WHERE sequence=$1 AND recipient=ANY($2) AND ciphertext IS NOT NULL",
            sequence,
        ),
        Stored::Group(sequence) => (
            "SELECT account FROM gr_inbox WHERE sequence=$1 AND account=ANY($2) AND NOT held",
            sequence,
        ),
    };
    sqlx::query_scalar(query)
        .bind(sequence)
        .bind(accounts)
        .fetch_all(pool)
        .await
}

/// Notes what the phone of `account` is to be woken for, and starts the task
/// that sees to it when none runs.
fn expect(s: &Arc<Service>, account: &str, cause: Cause, at: std::time::Instant) {
    if let Some(gateway) = s.push.as_ref().filter(|gateway| gateway.relay.is_some()) {
        if gateway.expect(account, cause, at) {
            tokio::spawn(keep_waking(s.clone(), account.to_owned()));
        }
    }
}

/// Sees to the phone of one account (ADR-0067, ADR-0102). The first wake is
/// sent at once elsewhere (`wake_absent`); a push that was sent is not yet a
/// message that arrived, and one that failed is not sent at all. So this task
/// looks again: while the relay has taken no wake for the newest of what is
/// owed, after about 10, 20, 40 and then every 80 seconds, and when it took
/// one, `Timing::remind` after the newest message, once.
///
/// What is owed is read from the marks in the database at every look, so no
/// other path has to tell this task that its work is done. It ends when
/// nothing is owed or the phone has no registration. After an hour, and when
/// the relay refuses this server, it ends too and leaves the marks to
/// `take_up_wakes`, not before `Timing::remind`: the memory holds nobody for
/// as long as a message may wait. A task taken up from there ends whenever
/// nothing is due for a minute, also between two failures, which makes room
/// for the next.
async fn keep_waking(s: Arc<Service>, account: String) {
    use crate::{push_fcm::Admission, push_fcm::Step, push_relay::Outcome};
    use std::time::Instant;
    let Some(gateway) = s.push.clone() else {
        return;
    };
    let Some(relay) = &gateway.relay else { return };
    // Later than a trailing wake, which has the first turn.
    let first = crate::push_fcm::MIN_INTERVAL + Duration::from_secs(1);
    let longest = Duration::from_secs(80);
    let remind = s.timing.remind;
    // The longest wait of a task, and between two looks.
    let minute = Duration::from_secs(60);
    // The pause after the next failure, and when the next attempt is due:
    // `None` while there was no failure since the last wake that was taken.
    let mut pause = gateway
        .pending(&account)
        .map_or(first, |pending| pending.pause.max(first));
    let mut due: Option<Instant> = None;
    let mut looked = 0;
    // The turn of this attempt among the retries, held while what is owed is
    // read again.
    let mut turn = None;
    while let Some(pending) = gateway.pending(&account) {
        // Something new does not wait as long as what is old.
        if looked != pending.noted {
            looked = pending.noted;
            // Its first wake was sent elsewhere.
            let soon = pending.at.map(|at| at + first);
            if pending.taken {
                // There is no room for what is new: it must not hold this one.
                due = due.or(soon);
            } else {
                pause = first * 2;
                due = due.min(soon).or(soon);
            }
        }
        let left = due.map(|due| due.saturating_duration_since(Instant::now()));
        if let Some(left) = left.filter(|left| !left.is_zero()) {
            turn = None;
            let later = Some((Instant::now() + left, pause));
            if pending.taken && left > minute && gateway.forget(&account, looked, later) {
                return;
            }
            let _ = tokio::time::timeout(left, pending.news.notified()).await;
            continue;
        }
        let monitor = s.v3.as_ref().and_then(|v3| v3.status.as_ref());
        let unread = monitor.is_some_and(|monitor| monitor.unread());
        // Phones cannot sign in to fetch: only an alert to the administrator
        // goes.
        if registry_followed(&s).is_err() && !pending.alerts(unread, Instant::now()) {
            turn = None;
            due = Some(Instant::now() + first);
            continue;
        }
        let (phone, owed) = match look(&s, &account).await {
            Ok(Some(found)) => found,
            // Removed, replaced, or not registered: its marks stay.
            Ok(None) => {
                if gateway.forget(&account, looked, None) {
                    return;
                }
                continue;
            }
            // The database did not answer: still pending.
            Err(_) => {
                turn = None;
                due = Some(Instant::now() + pause);
                pause = (pause * 2).min(longest);
                continue;
            }
        };
        let now = Instant::now();
        let step = pending.step(&owed, unread, now, remind);
        match step {
            Step::End => {
                if gateway.forget(&account, looked, None) {
                    return;
                }
                continue;
            }
            Step::Rest(rest) => {
                (pause, due, turn) = (first, None, None);
                if pending.taken && rest > minute {
                    if gateway.forget(&account, looked, Some((now + rest, pause))) {
                        return;
                    }
                    continue;
                }
                // Looked at every minute, so that what was fetched makes
                // room; something new may need a wake sooner.
                let wait = rest.min(minute);
                let _ = tokio::time::timeout(wait, pending.news.notified()).await;
                continue;
            }
            Step::Wake | Step::Remind => {}
        }
        // Another path waits for the phone to fetch by itself what was found
        // just now.
        if gateway.hears(&account) {
            turn = None;
            due = Some(Instant::now() + Duration::from_secs(1));
            continue;
        }
        let Some(turn) = turn.take() else {
            // The turn may be long in coming: what is owed is read again.
            turn = Some(gateway.turn().await);
            continue;
        };
        // No later than a ring is over, which is owed a wake of its own.
        let over = owed.next.map(|next| now + Duration::from_secs(next as u64));
        let ring_over = |wait: Duration| {
            let at = Instant::now() + wait;
            over.map_or(at, |over| over.min(at))
        };
        // Another wake went out a moment ago: how it ended is seen next time.
        if gateway.admission_of_turn(&account) != Admission::Admitted {
            if pending.taken {
                due = Some(ring_over(pause));
                pause = (pause * 2).min(longest);
            } else {
                due = Some(ring_over(first));
            }
            continue;
        }
        turn.spend();
        if step == Step::Remind {
            gateway.count("message", "reminder");
        }
        let told = owed.with(gateway.newest(&account));
        let outcome = relay_wake(
            &s,
            &gateway,
            relay,
            &account,
            "message",
            &phone.handle,
            None,
            &told,
        )
        .await;
        let late = match outcome {
            Outcome::Limited | Outcome::Failed => {
                due = Some(ring_over(pause));
                pause = (pause * 2).min(longest);
                pending.age(&owed, now) >= crate::push_fcm::PENDING
            }
            // The next look finds the handle registered in its place, if any.
            Outcome::Gone => {
                (pause, due) = (first, Some(ring_over(first)));
                false
            }
            Outcome::Kept => {
                (pause, due) = (first, None);
                false
            }
            // The marks stay. Before the reminder is due, the next look rests.
            Outcome::Brief => {
                (pause, due) = (first, None);
                owed.age.is_some_and(|age| age >= remind.as_secs() as i64)
            }
            Outcome::Refused => true,
        };
        if late {
            gateway.put_off(&account, now, &told);
            if gateway.forget(&account, looked, Some((ring_over(remind), pause))) {
                return;
            }
        }
    }
}

/// The phone of `account` and what it is owed; `None` for a phone that is not
/// woken: a member removed or replaced, or one without a registration.
async fn look(
    s: &Service,
    account: &str,
) -> Result<Option<(crate::wake_marks::Phone, crate::wake_marks::Owed)>, sqlx::Error> {
    let Some(phone) = crate::wake_marks::phone(&s.pool, account).await? else {
        return Ok(None);
    };
    let ring = s.timing.ring.as_secs() as i64;
    let grouped = s.v3.is_some();
    let told = s.push.as_ref().map_or(0, |push| push.ringing(account));
    let owed = crate::wake_marks::owed(&s.pool, grouped, account, &phone, ring, told).await?;
    Ok(Some((phone, owed)))
}

/// One wake through the relay, and what follows from its answer: it is
/// counted, a message wake the relay took is noted, a dead handle is deleted.
/// `told` is what the database said before the wake is sent: what was stored by
/// then and is older by `Timing::remind` is owed no other wake once the relay
/// keeps this one for long (ADR-0102 point 2).
#[allow(clippy::too_many_arguments)]
async fn relay_wake(
    s: &Service,
    gateway: &crate::push_fcm::Gateway,
    relay: &crate::push_relay::Relay,
    recipient: &str,
    kind: &str,
    handle: &str,
    hint: Option<&str>,
    told: &crate::wake_marks::Owed,
) -> crate::push_relay::Outcome {
    use crate::push_relay::Outcome;
    let sending = std::time::Instant::now();
    let outcome = relay.wake(handle, hint).await;
    gateway.count(kind, outcome.name());
    match outcome {
        Outcome::Kept | Outcome::Brief | Outcome::Refused if kind == "message" => {
            // Said of a handle that was replaced meanwhile, it tells nothing of
            // the new one.
            let current = crate::wake_marks::current(&s.pool, recipient, handle).await;
            match current {
                Ok(true) => {}
                Ok(false) => return Outcome::Gone,
                // Unknown: it is tried again rather than taken for told.
                Err(_) => return Outcome::Failed,
            }
            if outcome == Outcome::Refused {
                gateway.put_off(recipient, sending, told);
            } else {
                gateway.answered(recipient, sending, told);
            }
            if outcome == Outcome::Kept {
                if registry_followed(s).is_err() {
                    // The phone may find nothing it can fetch: the marks stand.
                    return Outcome::Brief;
                }
                let cut = told.now - s.timing.remind.as_secs() as i64;
                let grouped = s.v3.is_some();
                let cleared =
                    crate::wake_marks::clear(&s.pool, grouped, recipient, handle, cut, told.last)
                        .await;
                if cleared.is_err() {
                    // The marks stand, as after a brief wake.
                    return Outcome::Brief;
                }
            }
        }
        Outcome::Gone => {
            let _ = sqlx::query(
                "DELETE FROM ss_push_handles WHERE account=$1 AND kind=$2 AND handle=$3",
            )
            .bind(recipient)
            .bind(kind)
            .bind(handle)
            .execute(&s.pool)
            .await;
        }
        _ => {}
    }
    outcome
}

/// Whether anything stored for `account` has not been fetched.
async fn inbox_waits(s: &Service, account: &str) -> Result<bool, sqlx::Error> {
    let direct: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM ss_messages WHERE recipient=$1 AND ciphertext IS NOT NULL)",
    )
    .bind(account)
    .fetch_one(&s.pool)
    .await?;
    if direct || s.v3.is_none() {
        return Ok(direct);
    }
    crate::groups::waiting(&s.pool, account, 0).await
}

/// Whether the phone of `account` is there and has everything: a long poll
/// of it waits and nothing stored for it is unfetched. A long poll alone
/// can be a phone that is gone (`wake_stored`), which then has not fetched
/// what the long poll answered; unknown counts as unfetched.
async fn up_to_date(s: &Service, account: &str) -> bool {
    s.waiters.waits(account) && !inbox_waits(s, account).await.unwrap_or(true)
}

/// A wake that announces nothing stored (an alert to the administrator):
/// for a phone without a long poll only. One that waits asks by itself.
fn wake_recipient(s: &Arc<Service>, recipient: String, kind: crate::push_relay::WakeKind) {
    if s.waiters.waits(&recipient) {
        return;
    }
    let cause = (Cause::Alert, std::time::Instant::now());
    wake_absent(s, recipient, kind, None, Some(cause));
}

/// A registration a wake can go to: its kind, handle and wake key, whether the
/// account serves, and the database's time when it was read.
type Registered = (String, String, Option<Vec<u8>>, bool, i64);

/// The registration of `account` for a wake of the kind `column`: a phone
/// without a `call` handle gets a message wake for a call. Whether its account
/// is still active: a member removed or replaced while a wake waited
/// (`Timing::heard`) gets a filler in the place of the hint, never a hint it
/// could open.
async fn registered(pool: &PgPool, account: &str, column: &str) -> Option<Registered> {
    sqlx::query_as(
        "SELECT h.kind,h.handle,h.wake_key,a.mode='active',floor(extract(epoch FROM now()))::bigint FROM ss_push_handles h JOIN ss_accounts a USING(account) WHERE h.account=$1 AND h.kind IN ($2,'message') ORDER BY h.kind=$2 DESC LIMIT 1",
    )
    .bind(account)
    .bind(column)
    .fetch_optional(pool)
    .await
    .ok()
    .flatten()
}

/// The wake itself, through the legacy FCM gateway and/or the push relay.
/// Failures never affect the sender. A call wake to a phone's `call` handle
/// that has a wake key carries `hint`, or a filler in its place, while the
/// relay takes hints (ADR-0056 point 3); nothing else carries either.
/// `cause` is what the wake tells of and when that came: `keep_waking` sees to
/// it from here on, after a call wake to what follows it. A trailing wake has
/// none of its own.
fn wake_absent(
    s: &Arc<Service>,
    recipient: String,
    kind: crate::push_relay::WakeKind,
    hint: Option<crate::Hint>,
    cause: Option<(Cause, std::time::Instant)>,
) {
    let Some(gateway) = s.push.clone() else {
        return;
    };
    let Some(column) = kind.column() else {
        return;
    };
    if let Some((cause, at)) = cause {
        let call = kind == crate::push_relay::WakeKind::Call;
        expect(s, &recipient, if call { Cause::Call } else { cause }, at);
    }
    // Relay call wakes are limited by the relay (five a minute per token),
    // not here: a missed call wake is a missed call. Legacy FCM has no
    // limit of its own, so it always keeps the per-account interval.
    let admission = gateway.admission(&recipient);
    let admitted = admission == crate::push_fcm::Admission::Admitted;
    if kind != crate::push_relay::WakeKind::Call && admission == crate::push_fcm::Admission::Full {
        // Not throttled but out of room: no trailing wake, which would only
        // meet the same answer again.
        return;
    }
    if kind != crate::push_relay::WakeKind::Call && !admitted {
        // A message inside the interval gets one trailing wake when it ends:
        // the phone may have fetched the first message before this one came.
        // It fires when the interval of the last admitted wake ends. Every
        // message held back meanwhile moves the mark it must cover; it is
        // dropped only if a wake was admitted after the newest of them.
        if gateway.hold_trailing(&recipient) {
            let s = s.clone();
            let wait = gateway.interval_left(&recipient);
            tokio::spawn(async move {
                tokio::time::sleep(wait).await;
                // The trailing wake stands for whatever was held back
                // meanwhile, a message or an alert to the administrator:
                // only a phone that is there and has everything needs none,
                // or one that was woken for all of it meanwhile.
                if gateway.take_trailing(&recipient)
                    && !gateway.announced(&recipient)
                    && !up_to_date(&s, &recipient).await
                {
                    wake_absent(&s, recipient, kind, None, None);
                }
            });
        }
        return;
    }
    // The two backends run apart: a slow legacy FCM never delays the relay.
    if admitted && gateway.has_fcm() {
        let (gateway, pool, recipient) = (gateway.clone(), s.pool.clone(), recipient.clone());
        tokio::spawn(async move {
            let token: Option<String> =
                sqlx::query_scalar("SELECT token FROM ss_push_tokens WHERE account=$1")
                    .bind(&recipient)
                    .fetch_optional(&pool)
                    .await
                    .ok()
                    .flatten();
            let Some(token) = token else { return };
            if let Ok(false) = gateway.wake(&token).await {
                let _ = sqlx::query("DELETE FROM ss_push_tokens WHERE account=$1 AND token=$2")
                    .bind(&recipient)
                    .bind(&token)
                    .execute(&pool)
                    .await;
            }
        });
    }
    if gateway.relay.is_none() {
        return;
    }
    let service = s.clone();
    tokio::spawn(async move {
        let Some(relay) = &gateway.relay else { return };
        // The database says what a message wake tells of: also of what is not
        // noted yet, or was not for want of room. The registration is read
        // after that, right before the wake, and by one query for every kind.
        let mut owed = None;
        let (kind, handle, wake_key, active, at) = loop {
            let Some(found) = registered(&service.pool, &recipient, column).await else {
                return;
            };
            if found.0 != "message" || owed.is_some() {
                break found;
            }
            let looked = look(&service, &recipient).await.ok().flatten();
            owed = Some(looked.map(|(_, owed)| owed));
        };
        if kind == "message" {
            // A member removed or replaced has nothing to fetch.
            if !active {
                return;
            }
            // A call to a phone without a call handle is told as a message
            // while it rings.
            if let Some((cause, came)) = cause.filter(|_| column == "call") {
                let cause = match cause {
                    Cause::Message(sequence) => Cause::Ring(sequence),
                    other => other,
                };
                expect(&service, &recipient, cause, came);
            }
        }
        let hint = hint.filter(|_| active);
        // Only a `call` handle with a wake key gets a hint, or a filler in
        // the place of a missing one, so that every call wake to that phone
        // looks the same to the relay and the platforms.
        // The key counts only for the handle it was registered with.
        use sha2::Digest as _;
        let sealed = wake_key
            .filter(|_| kind == "call" && relay.takes_hints())
            .and_then(|bound| {
                let (key, digest) = bound.split_at_checked(crate::push_relay::WAKE_KEY_LEN)?;
                (digest == sha2::Sha256::digest(handle.as_bytes()).as_slice())
                    .then(|| <[u8; crate::push_relay::WAKE_KEY_LEN]>::try_from(key).ok())
                    .flatten()
            })
            .map(|key| crate::push_relay::seal_hint(&key, hint.as_ref()));
        // Without an answer only what the memory knows of is told.
        let unknown = crate::wake_marks::Owed {
            now: at,
            ..Default::default()
        };
        let told = owed
            .flatten()
            .unwrap_or(unknown)
            .with(gateway.newest(&recipient));
        relay_wake(
            &service,
            &gateway,
            relay,
            &recipient,
            &kind,
            &handle,
            sealed.as_deref(),
            &told,
        )
        .await;
    });
}

// Unlocked hints only. A true result always leads to the locked authorization
// and inbox query above before any response; idle waiters never lock ss_meta.
async fn wait_needs_query(
    s: &Service,
    context: &SessionV2,
    credential: &Credential,
    after: i64,
) -> Result<bool, Failure> {
    s.timing.note("look", &credential.account);
    still_live(s, context)?;
    let old: Option<Binding> = sqlx::query_as("SELECT d.fingerprint,a.mode,d.device,d.auth,d.credential,a.root FROM ss_devices d JOIN ss_accounts a USING(account) WHERE account=$1")
        .bind(&credential.account).fetch_optional(&s.pool).await?;
    if !binding_matches(old, credential) {
        return Ok(true);
    }
    let available: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM ss_messages WHERE recipient=$1 AND sequence>$2 AND ciphertext IS NOT NULL)",
    )
    .bind(&credential.account)
    .bind(after)
    .fetch_one(&s.pool)
    .await?;
    if !available && s.v3.is_some() {
        return Ok(crate::groups::waiting(&s.pool, &credential.account, after).await?);
    }
    Ok(available)
}

struct WaitGuard(Arc<Service>, String);
impl Drop for WaitGuard {
    fn drop(&mut self) {
        self.0.waiters.leave(&self.1);
    }
}

pub(crate) async fn session_operation(
    State(s): State<Arc<Service>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<serde_json::Value>, Failure> {
    let (context, credential) = session_proof(&s, &method, &uri, &headers, &body)?;
    if uri.path() != "/v2/events" {
        return session_query(&s, &context, &credential, &method, &uri, &body)
            .await
            .map(Json);
    }
    let axum::extract::Query(cursor) =
        axum::extract::Query::<crate::Cursor>::try_from_uri(&uri).map_err(|_| crate::invalid())?;
    if cursor.after < 0
        || !(1..=100).contains(&cursor.limit.unwrap_or(50))
        || !body.is_empty()
        || !cursor.valid_signals()
    {
        return Err(crate::invalid());
    }
    // What wakes this long poll: a message stored for this account, or the
    // end of its sessions; nobody else's messages (`waiters`).
    let Some(woken) = s.waiters.enter(&credential.account, s.timing.waiters) else {
        return Err(Failure(StatusCode::TOO_MANY_REQUESTS, "waiter_busy"));
    };
    let _guard = WaitGuard(s.clone(), credential.account.clone());
    // A live signal for the account ends this wait only if it asked for
    // signals (ADR-0039); a kept note never ends it.
    let listening = asks_signals(&s, &method, &uri);
    let _listening = listening.then(|| s.live.listen(&credential.account));
    let lifetime = {
        let sessions = s.sessions.lock().unwrap();
        let session = sessions.get(&context.id).ok_or_else(denied)?;
        session
            .lifetime
            .saturating_sub(session.issued.elapsed())
            .min(Duration::from_secs(
                context.expires.saturating_sub(now()).max(0) as u64,
            ))
            .min(s.timing.wait)
    };
    let deadline = tokio::time::Instant::now() + lifetime;
    let mut initial = true;
    loop {
        // Arm before every snapshot/probe, so a commit during either cannot be
        // lost. The durable inbox plus the unlocked tick (a second in
        // production) covers a missed notify when the sender future is
        // cancelled after committing, and a change made in the database
        // by something else than a request.
        let notification = woken.notified();
        tokio::pin!(notification);
        notification.as_mut().enable();
        // Live signals are due at most once a second (`signals::LIVE_ANSWERS`):
        // one that comes sooner waits for the tick and joins the next answer.
        if initial
            || tokio::time::Instant::now() >= deadline
            || (listening && s.live.due(&credential.account))
            || wait_needs_query(&s, &context, &credential, cursor.after).await?
        {
            let result = session_query(&s, &context, &credential, &method, &uri, &body).await?;
            if !result["messages"].as_array().is_some_and(Vec::is_empty)
                || crate::signals::carries_live(&result)
                || tokio::time::Instant::now() >= deadline
            {
                return Ok(Json(result));
            }
        }
        initial = false;
        s.timing.note("wait", &credential.account);
        // Live signals that came within a second of the last that were
        // given wake this wait when that second ends, not at the next tick.
        let look = match listening
            .then(|| s.live.due_in(&credential.account))
            .flatten()
        {
            Some(due) => s.timing.tick.min(due.max(Duration::from_millis(10))),
            None => s.timing.tick,
        };
        tokio::select! {
            _ = &mut notification => {},
            _ = tokio::time::sleep_until(deadline) => {},
            _ = tokio::time::sleep(look) => {},
        }
    }
}

#[cfg(test)]
mod tests {
    use super::uses_login_bucket;

    /// A session is put among the live ones before its transaction commits.
    /// If the request is dropped while it waits for the commit, or the commit
    /// fails, the new entry leaves and the others stay; only a commit that
    /// was seen to succeed keeps it.
    #[tokio::test]
    async fn an_entry_whose_request_is_dropped_before_it_is_valid_leaves_again() {
        use super::Unpublished;
        use std::collections::HashMap;
        use std::sync::Mutex;
        let old = ["one", "two", "three", "four"];
        let map: Mutex<HashMap<String, u8>> =
            Mutex::new(old.iter().map(|id| ((*id).to_owned(), 0)).collect());
        let ids = |map: &Mutex<HashMap<String, u8>>| {
            let mut ids: Vec<String> = map.lock().unwrap().keys().cloned().collect();
            ids.sort();
            ids
        };
        let before = ids(&map);
        // The open as the handler does it: the entry goes in, then the commit.
        async fn open(
            map: &Mutex<HashMap<String, u8>>,
            commit: impl std::future::Future<Output = Result<(), ()>>,
        ) -> Result<(), ()> {
            map.lock().unwrap().insert("five".to_owned(), 1);
            let unpublished = Unpublished::new(map, "five");
            commit.await?;
            unpublished.keep();
            Ok(())
        }
        // A commit that never answers, and a request dropped meanwhile.
        let mut waiting = Box::pin(open(&map, std::future::pending()));
        let pending = std::future::poll_fn(|cx| {
            std::task::Poll::Ready(std::future::Future::poll(waiting.as_mut(), cx).is_pending())
        })
        .await;
        assert!(pending);
        assert_eq!(map.lock().unwrap().len(), 5, "published while it commits");
        drop(waiting);
        assert_eq!(ids(&map), before, "a dropped open leaves no session behind");
        // A commit that fails.
        assert_eq!(open(&map, std::future::ready(Err(()))).await, Err(()));
        assert_eq!(ids(&map), before);
        // A commit that succeeds keeps the entry.
        assert_eq!(open(&map, std::future::ready(Ok(()))).await, Ok(()));
        assert_eq!(map.lock().unwrap().len(), 5);
    }

    #[test]
    fn the_limits_follow_the_people_a_host_serves() {
        use crate::capacity::{Capacity, Hardware};
        let host = |cores, speed: f64, gib: u64| Hardware {
            cores,
            speed,
            memory: gib << 30,
            descriptors: 0,
            verifications: speed * crate::capacity::REFERENCE_VERIFICATIONS,
        };
        // The smallest host: 200 people, 300 connected at most, each with a
        // long poll and the sessions of four starts of its app.
        let small = super::Timing::for_capacity(Capacity::of(host(2, 0.5, 2)));
        assert_eq!(
            (small.online, small.waiters, small.sessions),
            (300, 300, 1200)
        );
        assert_eq!(
            (small.requests_per_second, small.logins_per_second),
            (600, 150)
        );
        assert_eq!(small.capacity.map(|c| c.people), Some(200));
        assert_eq!(small.uploads, 75);
        // The limits that were constants keep their values on that host.
        assert_eq!(
            (
                small.directory_searches,
                small.verifications,
                small.verification_burst,
                small.identity_challenges,
                small.verifying,
                small.relay_credentials
            ),
            (600, 8, 8, 64, 2, 32)
        );
        // A large host is not held to a small one's limits.
        let large = super::Timing::for_capacity(Capacity::of(host(16, 1.0, 64)));
        assert_eq!((large.online, large.sessions), (4800, 19200));
        assert_eq!(
            (large.requests_per_second, large.logins_per_second),
            (9600, 2400)
        );
        assert_eq!(
            (
                large.directory_searches,
                large.verifications,
                large.verification_burst,
                large.identity_challenges,
                large.verifying,
                large.relay_credentials
            ),
            (9600, 120, 20, 960, 15, 480)
        );
        // The registry's RPC bounds the logins of the largest host too.
        let huge = super::Timing::for_capacity(Capacity::named(100_000, host(64, 1.0, 256)));
        assert_eq!(
            (huge.verifications, huge.verification_burst, huge.verifying),
            (120, 20, 15)
        );
        // What the largest host sends to a public endpoint in ten seconds
        // stays within what the endpoint gives one address: 100 requests,
        // 40 of one method.
        use crate::identity_v3::{
            FEED_RECORDS, FEED_RECORDS_BESIDE_REGISTRAR, FEED_REQUESTS, LOGIN_REQUESTS,
            REGISTRY_REQUESTS,
        };
        assert!(huge.verification_burst * REGISTRY_REQUESTS <= LOGIN_REQUESTS);
        assert!(huge.verification_burst + FEED_RECORDS <= 40 && FEED_REQUESTS.0 <= 40);
        // A registrar on the same host keeps ten.
        assert!(huge.verification_burst + FEED_RECORDS_BESIDE_REGISTRAR <= 30);
        assert!(FEED_REQUESTS.1 < LOGIN_REQUESTS && LOGIN_REQUESTS <= 100);
        // The logins at their most leave the feed its records.
        let logins = huge.verification_burst * REGISTRY_REQUESTS;
        assert!(logins + FEED_RECORDS * REGISTRY_REQUESTS <= FEED_REQUESTS.1);
        assert_eq!(huge.relay_credentials, 15_000);
        assert_eq!(huge.directory_searches, 300_000);
        // The floors: a tiny host still lets everyone log in at once.
        let tiny = super::Timing::for_capacity(Capacity::named(10, host(1, 0.2, 1)));
        assert_eq!(
            (
                tiny.online,
                tiny.challenges,
                tiny.requests_per_second,
                tiny.logins_per_second
            ),
            (15, 64, 200, 40)
        );
        assert_eq!(
            (
                tiny.directory_searches,
                tiny.verifications,
                tiny.verification_burst,
                tiny.identity_challenges,
                tiny.verifying,
                tiny.relay_credentials
            ),
            (600, 8, 8, 64, 2, 32)
        );
        // The times are the production ones whatever the host.
        assert_eq!(large.session, super::Timing::default().session);
    }

    #[test]
    fn large_bodies_get_the_longer_time() {
        use axum::http::Method;
        for (method, path, seconds) in [
            (Method::GET, "/v2/events", 25),
            (Method::POST, "/v2/events", 10),
            (Method::PUT, "/v2/attachments/abc/0", 60),
            (Method::PUT, "/v3/avatar/7", 60),
            (Method::GET, "/v3/avatar/ab/small", 60),
            (Method::POST, "/v3/avatar", 10),
            (Method::PUT, "/v3/admin/server/update/abc/0", 60),
            (Method::POST, "/v2/messages", 10),
        ] {
            assert_eq!(super::request_seconds(&method, path), seconds, "{path}");
        }
        assert!(super::request_seconds(&Method::POST, "/v3/admin/server/update") > 10);
    }

    #[test]
    fn directory_calls_skip_the_login_bucket() {
        for path in [
            "/v3/directory/search",
            "/v3/directory/member",
            "/v3/directory/visibility",
            "/v3/directory/card",
            "/v3/admin/invitation/create",
            "/v3/admin/invitation/list",
            "/v3/admin/invitation/revoke",
            "/v3/admin/member/list",
            "/v3/admin/member/remove",
            "/v3/routes",
            "/v3/devices/list",
            "/v3/devices/stop",
            "/v3/devices/own",
            "/v3/admin/routes",
            "/v3/admin/server/status",
            "/v3/admin/server/history",
            "/v3/admin/server/command",
            "/v3/admin/server/support",
            "/v3/admin/server/reports",
            "/v3/admin/server/report/dismiss",
            "/v3/admin/server/report/remove",
            "/v3/admin/server/update",
            "/v3/admin/server/update/abababababababababababababababababababababababababababababababab/0",
            "/v2/messages",
            "/v2/events",
            "/v3/archive",
            "/v3/admin/archive",
            "/health",
        ] {
            assert!(!uses_login_bucket(path), "{path}");
        }
        for path in [
            "/v2/auth/challenge",
            "/v2/auth/verify",
            "/v2/session",
            "/v3/identity/challenge",
            "/v3/identity/commit",
            "/v3/devices/challenge",
            "/v3/devices/enrol",
            "/v3/devices/leave",
        ] {
            assert!(uses_login_bucket(path), "{path}");
        }
    }
}
