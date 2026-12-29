//! RFC-0027 identity-login-v3 (draft, private Devnet alpha). See docs/protocol/identity-login-v3.md.
//!
//! Separate runtime mode over an EMPTY database: legacy v2 self-registration is not
//! routed; transport accounts are created only by a dual-proof identity commit. The
//! existing v2 transport (auth proofs, sessions, messages, events, push, TURN) is reused
//! unchanged and enforces retirement through the locked `ss_accounts.mode` check.
pub use crate::admission::administrator;
pub use crate::self_service_http::Timing;
use crate::self_service_http::{routes, service, session_operation, Service};
use crate::Failure;
use axum::{body::Bytes, extract::State, http::StatusCode, routing::post, Json, Router};
use paranoid_key_protocol::identity_v3::{
    base58_encode, ChallengeRequestV3, CheckedRequest, DirectoryProof, IdentityChallengeV3,
    Purpose, CHALLENGE_SECONDS,
};
use paranoid_key_protocol::network::{Network, LOADER};
use paranoid_key_protocol::registry_v2::{name_address, NameRecord};
use serde_json::{json, Value};
use sqlx::{PgConnection, PgPool};
use std::{
    collections::HashMap,
    future::Future,
    pin::Pin,
    sync::{Arc, Mutex},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const RPC_BUDGET: Duration = Duration::from_secs(6);
/// One request of the registry feed. Nobody waits for the feed, so a slow
/// node or a slow name lookup on the host gets the time a login cannot give.
const FEED_BUDGET: Duration = Duration::from_secs(15);
/// How often the feed asks for one thing before its pass fails.
const FEED_ATTEMPTS: u32 = 3;
/// Pause between those attempts.
const FEED_PAUSE: Duration = Duration::from_secs(1);
const FRESHNESS: Duration = Duration::from_secs(2);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegistryFailure {
    /// Network/RPC/size/timeout/genesis/program-artifact uncertainty. Retryable.
    Unavailable,
    /// The finalized registry does not show this name with this device key at this
    /// generation of its record.
    Invalid,
    /// The server has sent the registry's RPC as many requests as it allows
    /// itself in ten seconds (`SolanaRegistry::paced`); this one was not
    /// sent. Retryable.
    Busy,
}

pub type Verification<'a> = Pin<Box<dyn Future<Output = Result<(), RegistryFailure>> + Send + 'a>>;

/// A nickname's name record and its profile (ADR-0034), as one finalized
/// bank holds them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProfileState {
    /// The record's current device key and generation.
    pub device: [u8; 32],
    pub generation: u64,
    /// The profile's serial, 0 when there is none yet.
    pub serial: u64,
    /// The manifest digest the profile names; `None` without a photo.
    pub avatar: Option<[u8; 32]>,
}

pub type ProfileReading<'a> =
    Pin<Box<dyn Future<Output = Result<ProfileState, RegistryFailure>> + Send + 'a>>;

/// Finalized registry proof that the record of `name` holds the device key `device`
/// and is at `generation` (ADR-0027). Implementations must fail closed.
pub trait RegistryVerifier: Send + Sync + 'static {
    fn verify<'a>(&'a self, name: &'a str, device: [u8; 32], generation: u64) -> Verification<'a>;
    /// `verify` from a reading of the registry that is not older than slot
    /// `min_slot`: a registry that is followed proves a login from a state
    /// that holds everything the feed has already applied. A registry
    /// without slots has nothing older to show.
    fn verify_at<'a>(
        &'a self,
        name: &'a str,
        device: [u8; 32],
        generation: u64,
        _min_slot: Option<u64>,
    ) -> Verification<'a> {
        self.verify(name, device, generation)
    }
    /// Whether the registry itself is the one this reader was made for and
    /// can be read now, whatever names it holds: the cluster and the pinned
    /// program binary. `Unavailable` or `Busy` when that could not be
    /// established. A registry without a network, such as a fixed table of a
    /// loopback test, is always ready.
    fn ready(&self) -> Verification<'_> {
        Box::pin(async { Ok(()) })
    }
    /// The registry's history, for following changes of members' records
    /// (`registry_feed`). A registry without one, such as a fixed table of a
    /// loopback test, has no changes to follow.
    fn feed(&self) -> Option<&dyn crate::registry_feed::RegistryFeed> {
        None
    }
    /// The finalized name record of `name` with its profile in the profile
    /// program its network pins (`network::profile`), from one bank.
    /// `Invalid`: the name has no record.
    /// `Unavailable` where the network pins no profile program, or the
    /// profile could not be established. A registry that cannot read
    /// profiles fails closed.
    fn profile<'a>(&'a self, _name: &'a str) -> ProfileReading<'a> {
        Box::pin(async { Err(RegistryFailure::Unavailable) })
    }
}

impl V3State {
    /// Whether the registry's changes are known to be applied: always for a
    /// registry without a history to follow, otherwise while the last
    /// complete pass over it is recent enough (`registry_feed`).
    pub(crate) fn registry_followed(&self) -> bool {
        match (&self.feed, self.registry.feed()) {
            (Some(freshness), Some(source)) => freshness.fresh(source.now()),
            (Some(_), None) => false,
            (None, _) => true,
        }
    }
}

/// A challenge that waits for its proof, with what it was asked for.
pub(crate) enum Waiting {
    Login(Box<(IdentityChallengeV3, CheckedRequest)>),
    /// Of a device that enrols with a link key (`devices`).
    Link(
        Box<(
            paranoid_key_protocol::device_link_v1::LinkChallenge,
            paranoid_key_protocol::Credential,
        )>,
    ),
}

pub(crate) struct V3State {
    /// The challenges of logins and of devices that enrol, within one limit.
    pub(crate) pending: Mutex<crate::pending::Pending<Waiting>>,
    rpc: tokio::sync::Semaphore,
    registry: Arc<dyn RegistryVerifier>,
    /// Registry calls a closed server grants to requests it has not admitted.
    returning: Window,
    /// When the registry's changes were last applied in full; `None` when the
    /// registry has no history to follow.
    pub(crate) feed: Option<Arc<crate::registry_feed::Freshness>>,
    /// The registry network this database was initialized for.
    pub(crate) network: &'static Network,
    /// ADR-0018: the administrator's owner address; with one the server is closed.
    pub(crate) admin: Option<String>,
    /// ADR-0028: the host as the administrator sees it; only a closed server has one.
    pub(crate) status: Option<Arc<crate::status::Monitor>>,
    /// ADR-0028: the root helper of this host, if the installer set one up.
    pub(crate) helper: Option<crate::helper::Helper>,
}

/// At most `limit` grants in every 60 seconds; in memory, lost at restart.
pub(crate) struct Window {
    limit: u32,
    state: Mutex<(Instant, u32)>,
}

impl Window {
    fn new(limit: u32) -> Self {
        Self {
            limit,
            state: Mutex::new((Instant::now(), 0)),
        }
    }
    fn take(&self, now: Instant) -> bool {
        let Ok(mut state) = self.state.lock() else {
            return false;
        };
        if now.duration_since(state.0) >= Duration::from_secs(60) {
            *state = (now, 0);
        }
        if state.1 >= self.limit {
            return false;
        }
        state.1 += 1;
        true
    }
}

/// Requests one verification sends to the registry's RPC: the record with the
/// program and its data (`getMultipleAccounts`), and the cluster
/// (`getGenesisHash`).
pub const REGISTRY_REQUESTS: usize = 2;
/// The interval a public RPC endpoint counts the requests of one address in:
/// it gives 100 requests, 40 of one method.
pub const REGISTRY_INTERVAL: Duration = Duration::from_secs(10);
/// Requests in `REGISTRY_INTERVAL` beyond which a login sends none, whatever
/// sent them; of one method the logins together send no more than the host's
/// `Timing::verification_burst`. Above the feed's, so that a feed that reads
/// every member leaves room for logins.
pub const LOGIN_REQUESTS: usize = 90;
/// Requests of one method, and requests in all, in `REGISTRY_INTERVAL`
/// beyond which the feed waits.
pub const FEED_REQUESTS: (usize, usize) = (30, 80);
/// The same for each of the two methods that read a record, which logins
/// send too: the feed's and the logins' are counted apart, and together they
/// stay within the endpoint's 40.
pub const FEED_RECORDS: usize = 20;
/// The feed's share of those two on a server that is a registrar too. The
/// registrar asks the same endpoint, two `getMultipleAccounts` for a change
/// of a profile, and its requests are not counted: ten stay free for it.
pub const FEED_RECORDS_BESIDE_REGISTRAR: usize = 10;
/// What such a server gives up of its requests in all (`LOGIN_REQUESTS`,
/// `FEED_REQUESTS`), so that the registrar has twenty of the endpoint's 100.
pub const REGISTRAR_RESERVE: usize = 10;

/// The feed's ceiling of one method, `records` being that of the two that
/// read a record.
pub(crate) fn feed_share(method: &str, records: usize) -> usize {
    match method {
        "getMultipleAccounts" | "getGenesisHash" => records,
        _ => FEED_REQUESTS.0,
    }
}

/// Registry calls per minute a closed server grants to logins without admission.
const RETURNING_PER_MINUTE: u32 = 2;

pub(crate) fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}
fn fail(status: StatusCode, code: &'static str) -> Failure {
    Failure(status, code)
}
fn denied() -> Failure {
    fail(StatusCode::UNAUTHORIZED, "unauthorized")
}
fn conflict(code: &'static str) -> Failure {
    fail(StatusCode::CONFLICT, code)
}
fn invalid_identity() -> Failure {
    fail(StatusCode::FORBIDDEN, "identity_invalid")
}

/// Offline initialization of an EMPTY database. Never converts a populated one.
/// Creates the identity-v3 schema for `realm`/`pin`, pinned to the registry
/// network `net` for the life of the database.
pub async fn initialize(
    pool: &PgPool,
    realm: &str,
    pin: &str,
    net: &'static Network,
) -> Result<(), sqlx::Error> {
    if !realm.starts_with("https://") || realm.len() > 512 || !paranoid_key_protocol::hex32(pin) {
        return Err(sqlx::Error::Configuration("invalid realm".into()));
    }
    // Memberships are bound to records of the registry v2 program (ADR-0027).
    let Some(v2) = net.v2.as_ref() else {
        return Err(sqlx::Error::Configuration(
            "the network has no registry v2 deployment".into(),
        ));
    };
    let mut tx = pool.begin().await?;
    // The emptiness check below must see what a transaction that held the
    // lock before has committed (`SCHEMA_LOCK`).
    sqlx::query("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
        .execute(&mut *tx)
        .await?;
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(crate::SCHEMA_LOCK)
        .execute(&mut *tx)
        .await?;
    // Never let a hostile or unexpected search_path place tables outside `public`.
    sqlx::query("SET LOCAL search_path = public")
        .execute(&mut *tx)
        .await?;
    let existing: i64 = sqlx::query_scalar("SELECT (SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='public')+(SELECT count(*) FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='public')+(SELECT count(*) FROM pg_type t JOIN pg_namespace n ON n.oid=t.typnamespace WHERE n.nspname='public' AND t.typrelid=0 AND t.typelem=0)").fetch_one(&mut *tx).await?;
    if existing != 0 {
        return Err(sqlx::Error::Configuration(
            "identity-v3 requires an empty database".into(),
        ));
    }
    sqlx::raw_sql(include_str!("../self-service-schema.sql"))
        .execute(&mut *tx)
        .await?;
    sqlx::query("INSERT INTO ss_meta(id,version,realm,pin) VALUES(1,2,$1,$2)")
        .bind(realm)
        .bind(pin)
        .execute(&mut *tx)
        .await?;
    // Same guard as fresh v2: legacy v0 startup must refuse this database.
    sqlx::raw_sql("CREATE TABLE room_state(id SMALLINT PRIMARY KEY CHECK(id=1),sequence BIGINT NOT NULL CHECK(sequence>=0),used_bytes BIGINT NOT NULL CHECK(used_bytes>=0)); CREATE FUNCTION refuse_v0_room_initialization() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'self-service schema requires v2 startup'; END; $$; CREATE TRIGGER key_schema_startup_guard BEFORE INSERT ON room_state FOR EACH ROW EXECUTE FUNCTION refuse_v0_room_initialization()").execute(&mut *tx).await?;
    sqlx::raw_sql(include_str!("../identity-v3-schema.sql"))
        .execute(&mut *tx)
        .await?;
    sqlx::raw_sql(crate::admission::SCHEMA)
        .execute(&mut *tx)
        .await?;
    sqlx::raw_sql(crate::identity_directory::LISTING_SCHEMA)
        .execute(&mut *tx)
        .await?;
    sqlx::raw_sql(crate::devices::SCHEMA)
        .execute(&mut *tx)
        .await?;
    sqlx::query("INSERT INTO id_meta(id,version,genesis,program) VALUES(1,3,$1,$2)")
        .bind(net.genesis)
        .bind(v2.program)
        .execute(&mut *tx)
        .await?;
    tx.commit().await
}

/// Databases created before ADR-0012 cap the generation at 8 with
/// `CHECK(generation BETWEEN 1 AND 8)`. Replace that check with the current
/// `CHECK(generation >= 1)` of `identity-v3-schema.sql`. Idempotent: a database
/// that already has the current check is not touched.
async fn lift_generation_cap(pool: &PgPool) -> Result<(), sqlx::Error> {
    const CURRENT: &str = "CHECK ((generation >= 1))";
    let mut tx = pool.begin().await?;
    sqlx::query("SET LOCAL search_path = public")
        .execute(&mut *tx)
        .await?;
    for (table, constraint, lift) in [
        (
            "id_memberships",
            "id_memberships_generation_check",
            "ALTER TABLE id_memberships DROP CONSTRAINT IF EXISTS id_memberships_generation_check, ADD CONSTRAINT id_memberships_generation_check CHECK (generation >= 1)",
        ),
        (
            "id_bindings",
            "id_bindings_generation_check",
            "ALTER TABLE id_bindings DROP CONSTRAINT IF EXISTS id_bindings_generation_check, ADD CONSTRAINT id_bindings_generation_check CHECK (generation >= 1)",
        ),
    ] {
        let definition: Option<String> = sqlx::query_scalar(
            "SELECT pg_get_constraintdef(c.oid) FROM pg_constraint c JOIN pg_class t ON t.oid=c.conrelid JOIN pg_namespace n ON n.oid=t.relnamespace WHERE n.nspname='public' AND t.relname=$1 AND c.conname=$2",
        )
        .bind(table)
        .bind(constraint)
        .fetch_optional(&mut *tx)
        .await?;
        if definition.as_deref() != Some(CURRENT) {
            sqlx::raw_sql(lift).execute(&mut *tx).await?;
        }
    }
    tx.commit().await
}

/// Databases created before the limits followed the host's capacity bound three
/// counters of `id_meta` with the limits of that time (`starts` and `successes`
/// to 8, `directory_count` to 600). Replace those checks with the current ones
/// of `identity-v3-schema.sql`, which only keep a counter from being negative.
/// Idempotent: a database that already has the current check is not touched.
async fn lift_counter_caps(pool: &PgPool) -> Result<(), sqlx::Error> {
    let mut tx = pool.begin().await?;
    sqlx::query("SET LOCAL search_path = public")
        .execute(&mut *tx)
        .await?;
    for (constraint, current, lift) in [
        (
            "id_meta_starts_check",
            "CHECK ((starts >= 0))",
            "ALTER TABLE id_meta DROP CONSTRAINT IF EXISTS id_meta_starts_check, ADD CONSTRAINT id_meta_starts_check CHECK (starts >= 0)",
        ),
        (
            "id_meta_successes_check",
            "CHECK ((successes >= 0))",
            "ALTER TABLE id_meta DROP CONSTRAINT IF EXISTS id_meta_successes_check, ADD CONSTRAINT id_meta_successes_check CHECK (successes >= 0)",
        ),
        (
            "id_meta_directory_count_check",
            "CHECK ((directory_count >= 0))",
            "ALTER TABLE id_meta DROP CONSTRAINT IF EXISTS id_meta_directory_count_check, ADD CONSTRAINT id_meta_directory_count_check CHECK (directory_count >= 0)",
        ),
    ] {
        let definition: Option<String> = sqlx::query_scalar(
            "SELECT pg_get_constraintdef(c.oid) FROM pg_constraint c JOIN pg_class t ON t.oid=c.conrelid JOIN pg_namespace n ON n.oid=t.relnamespace WHERE n.nspname='public' AND t.relname='id_meta' AND c.conname=$1",
        )
        .bind(constraint)
        .fetch_optional(&mut *tx)
        .await?;
        if definition.as_deref() != Some(current) {
            sqlx::raw_sql(lift).execute(&mut *tx).await?;
        }
    }
    tx.commit().await
}

/// Databases created before account deletion (issue #162) declare
/// `id_bindings.membership NOT NULL`. A deleted account keeps its bindings as tombstones
/// with `membership = NULL`. Idempotent: a nullable column is not touched.
/// The table of the operations of renewals, as `identity-v3-schema.sql` has
/// it; created on startup in a database from before it.
const OPERATIONS_SCHEMA: &str =
    "CREATE TABLE IF NOT EXISTS public.id_operations (operation TEXT PRIMARY KEY, membership TEXT REFERENCES public.id_memberships(membership) ON DELETE SET NULL)";

async fn allow_deleted_bindings(pool: &PgPool) -> Result<(), sqlx::Error> {
    let mut tx = pool.begin().await?;
    sqlx::query("SET LOCAL search_path = public")
        .execute(&mut *tx)
        .await?;
    let nullable: Option<String> = sqlx::query_scalar(
        "SELECT is_nullable FROM information_schema.columns WHERE table_schema='public' AND table_name='id_bindings' AND column_name='membership'",
    )
    .fetch_optional(&mut *tx)
    .await?;
    if nullable.as_deref() != Some("YES") {
        sqlx::raw_sql("ALTER TABLE id_bindings ALTER COLUMN membership DROP NOT NULL")
            .execute(&mut *tx)
            .await?;
    }
    tx.commit().await
}

pub async fn init_cli() -> Result<(), Box<dyn std::error::Error>> {
    let options: sqlx::postgres::PgConnectOptions =
        std::env::var("PARANOID_DATABASE_URL")?.parse()?;
    if options.get_socket().is_none() || !crate::development_database_allowed(&options, false) {
        return Err("private local database required".into());
    }
    let _guard = crate::self_service::worker_guard(&options)?;
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .connect_with(options)
        .await?;
    initialize(
        &pool,
        &std::env::var("PARANOID_KEY_REALM")?,
        &std::env::var("PARANOID_KEY_PIN")?,
        network_from_env()?,
    )
    .await?;
    println!("Identity-v3 schema initialized offline");
    Ok(())
}

/// The registry network named by `PARANOID_NETWORK`; Mainnet when it is unset.
pub fn network_from_env() -> Result<&'static Network, Box<dyn std::error::Error>> {
    match std::env::var("PARANOID_NETWORK") {
        Err(std::env::VarError::NotPresent) => Ok(&paranoid_key_protocol::network::MAINNET),
        Ok(name) => paranoid_key_protocol::network::named(&name)
            .ok_or_else(|| format!("unknown PARANOID_NETWORK {name:?}").into()),
        Err(_) => Err("invalid PARANOID_NETWORK".into()),
    }
}

/// The registry network an identity-v3 database is pinned to. A database whose
/// pins match no known network is refused.
pub async fn network(pool: &PgPool) -> Result<&'static Network, sqlx::Error> {
    let pinned: Option<(i16, String, String)> =
        sqlx::query_as("SELECT version,genesis,program FROM id_meta WHERE id=1")
            .fetch_optional(pool)
            .await
            .map_err(|_| sqlx::Error::Configuration("identity-v3 database required".into()))?;
    let Some((3, genesis, program)) = pinned else {
        return Err(sqlx::Error::Configuration(
            "identity-v3 database required".into(),
        ));
    };
    paranoid_key_protocol::network::ALL
        .iter()
        .copied()
        .find(|n| n.genesis == genesis && n.v2.as_ref().is_some_and(|v2| v2.program == program))
        .ok_or_else(|| sqlx::Error::Configuration("unknown registry network".into()))
}

pub async fn app(
    pool: PgPool,
    turn: Option<crate::voice_turn::TurnConfig>,
    push: Option<crate::push_fcm::PushConfig>,
    registry: Arc<dyn RegistryVerifier>,
) -> Result<Router, sqlx::Error> {
    app_with_timing(pool, turn, push, registry, Timing::default()).await
}

/// `app` with explicit transport timing; production uses `Timing::default()`.
pub async fn app_with_timing(
    pool: PgPool,
    turn: Option<crate::voice_turn::TurnConfig>,
    push: Option<crate::push_fcm::PushConfig>,
    registry: Arc<dyn RegistryVerifier>,
    timing: Timing,
) -> Result<Router, sqlx::Error> {
    app_with_admission(pool, turn, push, registry, timing, None).await
}

/// `app_with_timing` for a server that may be closed (ADR-0018): with an
/// `administrator` (a canonical base58 owner address, see
/// `identity_v3::administrator`) only that owner and invited owners can enroll.
pub async fn app_with_admission(
    pool: PgPool,
    turn: Option<crate::voice_turn::TurnConfig>,
    push: Option<crate::push_fcm::PushConfig>,
    registry: Arc<dyn RegistryVerifier>,
    timing: Timing,
    administrator: Option<String>,
) -> Result<Router, sqlx::Error> {
    app_with_helper(pool, turn, push, registry, timing, administrator, None).await
}

/// `app_with_admission` for a host with the root helper of ADR-0028: the
/// administrator's signed commands (restart, reboot, cleanup) are handed to it.
/// A helper without an administrator is not used.
pub async fn app_with_helper(
    pool: PgPool,
    turn: Option<crate::voice_turn::TurnConfig>,
    push: Option<crate::push_fcm::PushConfig>,
    registry: Arc<dyn RegistryVerifier>,
    timing: Timing,
    administrator: Option<String>,
    helper: Option<crate::helper::Helper>,
) -> Result<Router, sqlx::Error> {
    app_with_host(
        pool,
        turn,
        push,
        registry,
        timing,
        administrator,
        helper,
        None,
    )
    .await
}

/// `app_with_helper` for a server that watches the host whose files lie
/// under `host.0` and reads it every `host.1`, in place of the machine it
/// runs on read every minute: tests give the host a state and do not wait
/// a minute for the server to see it.
#[allow(clippy::too_many_arguments)]
pub async fn app_with_host(
    pool: PgPool,
    turn: Option<crate::voice_turn::TurnConfig>,
    push: Option<crate::push_fcm::PushConfig>,
    registry: Arc<dyn RegistryVerifier>,
    timing: Timing,
    administrator: Option<String>,
    helper: Option<crate::helper::Helper>,
    host: Option<(std::path::PathBuf, std::time::Duration)>,
) -> Result<Router, sqlx::Error> {
    app_with_trial(
        pool,
        turn,
        push,
        registry,
        timing,
        administrator,
        helper,
        host,
        None,
    )
    .await
}

/// `app_with_host` for a trial server (#439): one that its operator runs for
/// a time only. `/health` names `trial` (until when, in Unix seconds); from
/// then on nobody new is admitted (`403 not_admitted`), and the members keep
/// everything until the operator stops the server.
/// `trial` is the operator's setting: an end in Unix seconds, or 0 for «the
/// trial is over»; the database takes it when it differs from the value it
/// took last (`trial::load`).
#[allow(clippy::too_many_arguments)]
pub async fn app_with_trial(
    pool: PgPool,
    turn: Option<crate::voice_turn::TurnConfig>,
    push: Option<crate::push_fcm::PushConfig>,
    registry: Arc<dyn RegistryVerifier>,
    timing: Timing,
    administrator: Option<String>,
    helper: Option<crate::helper::Helper>,
    host: Option<(std::path::PathBuf, std::time::Duration)>,
    trial: Option<i64>,
) -> Result<Router, sqlx::Error> {
    let network = network(&pool).await?;
    lift_generation_cap(&pool).await?;
    lift_counter_caps(&pool).await?;
    allow_deleted_bindings(&pool).await?;
    // A database created before renewals existed gets the table of their
    // operations here (`identity-v3-schema.sql`).
    sqlx::raw_sql(OPERATIONS_SCHEMA).execute(&pool).await?;
    // ADR-0033: the device signature of a binding and the directory listing,
    // also in a database from before them.
    sqlx::raw_sql(crate::identity_directory::LISTING_SCHEMA)
        .execute(&pool)
        .await?;
    // ADR-0069: linked devices, also in a database from before them.
    sqlx::raw_sql(crate::devices::SCHEMA).execute(&pool).await?;
    // A database created before invitations existed gets their table here.
    sqlx::raw_sql(crate::admission::SCHEMA)
        .execute(&pool)
        .await?;
    // #439: the database holds the trial's end; the operator's setting is
    // only its first value. Open invitations end with it at the latest.
    let trial = crate::trial::load(&pool, trial).await?;
    if let Some(until) = trial {
        crate::trial::shorten(&mut *pool.acquire().await?, until).await?;
    }
    let admission = match &administrator {
        Some(admin) => {
            crate::admission::retire_others(&pool, admin).await?;
            "closed"
        }
        None => "open",
    };
    // ADR-0028: a server with an administrator watches its host for that person.
    let watched = match &administrator {
        Some(_) => {
            sqlx::raw_sql(crate::status::SCHEMA).execute(&pool).await?;
            // The filesystem that holds the database: its data directory, as the
            // database names it. A role that may not read the setting, or a
            // database on another machine, leaves the socket's directory, then `/`.
            let data = sqlx::query_scalar::<_, String>("SELECT current_setting('data_directory')")
                .fetch_one(&pool)
                .await
                .ok()
                .map(std::path::PathBuf::from)
                .filter(|path| path.is_absolute() && path.exists())
                .or_else(|| pool.connect_options().get_socket().map(|p| p.to_path_buf()));
            let (read, every) = match &host {
                Some((root, every)) => (crate::status::Host::at(root), *every),
                None => (
                    crate::status::Host::system(data.as_deref()),
                    crate::status::TICK,
                ),
            };
            let monitor = crate::status::Monitor::new(read, turn.as_ref().map(|t| t.machine()));
            monitor.run(pool.clone(), every);
            Some(monitor)
        }
        None => None,
    };
    let following = registry
        .feed()
        .is_some()
        .then(|| Arc::new(crate::registry_feed::Freshness::default()));
    let followed = registry.clone();
    let closed = administrator.is_some();
    let state = V3State {
        feed: following.clone(),
        admin: administrator,
        status: watched,
        helper: helper.filter(|_| closed),
        pending: Mutex::new(crate::pending::Pending::new(
            timing.identity_challenges,
            Duration::from_secs(CHALLENGE_SECONDS as u64),
        )),
        rpc: tokio::sync::Semaphore::new(timing.verifying),
        registry,
        returning: Window::new(RETURNING_PER_MINUTE),
        network,
    };
    let s = service(pool, turn, push, Some(state), timing).await?;
    // ADR-0055: the routes key and the first list exist before the first
    // request is taken.
    crate::route_list::ensure(&s.pool, &s.realm, &s.pin).await?;
    // ADR-0028: the reports that are there when the server starts are not
    // news to its administrator. Their table is ready now (also on a server
    // that was just updated), and no request has been taken yet: every
    // report accepted from here on is after this mark.
    if let Some(monitor) = s.v3.as_ref().and_then(|v3| v3.status.as_ref()) {
        monitor.reports_baseline(crate::reports::newest(&s.pool).await?);
    }
    if let Some(freshness) = following {
        // Devices the registry no longer names lose their live sessions as
        // soon as their revocation is committed, whether or not the pass
        // that found them then completes.
        let (pool, live) = (s.pool.clone(), Arc::downgrade(&s));
        tokio::spawn(crate::registry_feed::run(
            pool,
            followed,
            freshness,
            timing.registry_period,
            move |account: &str| {
                if let Some(service) = live.upgrade() {
                    service.retire_sessions(account);
                }
            },
        ));
    }
    // ADR-0019: phones send attachments only to a server that announces them.
    let attachments = if s.attachments.member > 0 && s.attachments.server > 0 {
        "attachment-v1"
    } else {
        "off"
    };
    let extra = Router::new()
        .route("/v3/identity/challenge", post(challenge))
        .route("/v3/identity/inspect", post(inspect))
        .route("/v3/identity/status", post(status))
        .route("/v3/identity/commit", post(commit))
        .route("/v3/directory/search", post(session_operation))
        .route("/v3/directory/member", post(session_operation))
        .route("/v3/directory/visibility", post(session_operation))
        .route("/v3/directory/card", post(session_operation))
        .route("/v3/directory/listing", post(session_operation))
        .route("/v3/directory/own", post(session_operation))
        .route("/v3/directory/attest", post(session_operation))
        .route("/v3/avatar", post(session_operation))
        .route("/v3/account/delete", post(session_operation))
        // ADR-0069: the member's devices.
        .route(
            "/v3/devices/list",
            post(session_operation).layer(axum::extract::DefaultBodyLimit::max(
                crate::devices::LIST_LIMIT,
            )),
        )
        .route("/v3/devices/stop", post(session_operation))
        .route("/v3/devices/own", post(session_operation))
        .route("/v3/devices/capable", post(session_operation))
        .route(
            "/v3/devices/message",
            post(crate::device_messages::send).layer(axum::extract::DefaultBodyLimit::max(
                crate::device_messages::BODY_LIMIT,
            )),
        )
        .route("/v3/devices/challenge", post(crate::devices::challenge))
        .route("/v3/devices/enrol", post(crate::devices::enrol))
        .route("/v3/devices/leave", post(crate::devices::leave))
        .route("/v3/admin/server/status", post(session_operation))
        .route("/v3/admin/server/history", post(session_operation))
        .route("/v3/admin/server/command", post(session_operation))
        .route("/v3/admin/server/support", post(session_operation))
        .route("/v3/admin/server/reports", post(session_operation))
        .route("/v3/admin/server/report/dismiss", post(session_operation))
        .route("/v3/admin/server/report/remove", post(session_operation))
        .route("/v3/admin/server/update", post(session_operation))
        .route("/v3/invitation/inspect", post(inspect_invitation))
        .route("/v3/admin/invitation/create", post(session_operation))
        .route("/v3/admin/invitation/list", post(session_operation))
        .route("/v3/admin/invitation/revoke", post(session_operation))
        .route("/v3/admin/member/list", post(session_operation))
        .route("/v3/admin/member/remove", post(session_operation))
        .route("/v3/admin/trial", post(session_operation))
        .route("/v3/routes", post(session_operation))
        .route("/v3/admin/routes", post(session_operation));
    let mut health = json!({"status":"ok","protocol":"paranoid-identity-v3","realtime":"signed-long-poll-v1","admission":admission,
        "wake":"submission-wake-v1","push_keep":"push-keep-v1","attachments":attachments,"groups":"group-v1",
        "group_calls": if s.calls.is_some() { "group-call-v1" } else { "off" },
        "call_groups": if s.calls.is_some() { "call-group-v1" } else { "off" },
        "avatars": if s.avatars.server > 0 { "avatar-v1" } else { "off" },
        "signals": "signals-v1", "devices": crate::devices::ANNOUNCED,
        "device_messages": crate::device_messages::ANNOUNCED,
        "repeats": "repeats-v1", "stays": crate::admission::STAYS});
    // ADR-0056: hints in call wakes, and early relay credentials for a ring.
    // ADR-0065: the facts a reservation may carry, while attachments are on.
    if attachments != "off" {
        health["attachment_facts"] = json!(crate::attachments::FACTS);
        // ADR-0029, Delivery 5: an object may be reserved for a group.
        health["group_attachments"] = crate::attachments::GROUPS.into();
    }
    let (call_hint, turn_early) = s.call_announcements();
    if call_hint {
        health["call_hint"] = crate::push_relay::CALL_HINT.into();
    }
    if turn_early {
        // 2: an early grant leaves two of the phone's four of the minute
        // free (`voice_turn`).
        health["turn_early"] = 2.into();
    }
    // The trial's end is added by the route itself: it changes while the
    // server runs (`self_service_http::routes`).
    Ok(routes(s, health, extra))
}

pub(crate) fn v3(s: &Service) -> &V3State {
    s.v3.as_ref()
        .expect("identity-v3 route in identity-v3 mode")
}

/// The places for waiting challenges one address may hold: an eighth, four
/// at least. A phone holds one or two for the seconds a login takes, so
/// the phones of an office behind one address fit, and no address keeps
/// the others from logging in. The host itself is not held to a share.
pub(crate) fn challenge_share(places: usize) -> usize {
    (places / 8).max(4)
}

/// The address a request came from, unless it is the host itself.
pub(crate) fn client_address(
    client: Option<axum::Extension<crate::ingress::Client>>,
) -> Option<std::net::IpAddr> {
    client
        .map(|client| client.0 .0)
        .filter(|address| !address.is_loopback())
}

async fn challenge(
    State(s): State<Arc<Service>>,
    client: Option<axum::Extension<crate::ingress::Client>>,
    bytes: Bytes,
) -> Result<Json<Value>, Failure> {
    let request: ChallengeRequestV3 =
        serde_json::from_slice(&bytes).map_err(|_| crate::invalid())?;
    // Cheap, membership-independent checks only: no DB, no RPC (RFC-0027 N1/B6).
    let checked = request
        .validate(v3(&s).network, &s.realm, &s.pin)
        .map_err(|_| crate::invalid())?;
    let challenge = IdentityChallengeV3::try_issue(
        &checked,
        &s.realm,
        &s.pin,
        &s.epoch,
        now() + CHALLENGE_SECONDS,
    )
    .map_err(|_| fail(StatusCode::SERVICE_UNAVAILABLE, "randomness_unavailable"))?;
    let owner = client_address(client);
    if !v3(&s).pending.lock().unwrap().insert_for(
        challenge.id.clone(),
        Waiting::Login(Box::new((challenge.clone(), checked))),
        Instant::now(),
        owner,
        challenge_share(s.timing.identity_challenges),
    ) {
        return Err(fail(StatusCode::TOO_MANY_REQUESTS, "challenge_capacity"));
    }
    Ok(Json(
        serde_json::to_value(challenge).map_err(|_| crate::invalid())?,
    ))
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Proof {
    id: String,
    owner_signature: Option<String>,
    device_signature: String,
    /// ADR-0018: the invitation code, on an `enroll` commit of an invited owner.
    #[serde(default)]
    invitation: Option<String>,
}

/// ADR-0089: what an app that knows stays says the person was shown, in the
/// `Paranoid-Shown-Stay` header of an invited enrollment: the days of the
/// stay, or `none`. `None` without the header (an app from before stays);
/// anything else in it is refused.
fn shown_stay(headers: &axum::http::HeaderMap) -> Result<Option<Option<i64>>, Failure> {
    // Once at most: two of them say nothing certain.
    let mut values = headers.get_all("paranoid-shown-stay").iter();
    let Some(value) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err(crate::invalid());
    }
    match value.to_str().map_err(|_| crate::invalid())? {
        "none" => Ok(Some(None)),
        days if !days.is_empty()
            && days.len() <= 3
            && !days.starts_with('0')
            && days.bytes().all(|b| b.is_ascii_digit()) =>
        {
            let days: i64 = days.parse().map_err(|_| crate::invalid())?;
            if days > 365 {
                return Err(crate::invalid());
            }
            Ok(Some(Some(days)))
        }
        _ => Err(crate::invalid()),
    }
}

/// A challenge taken by a valid proof, and what came with the proof.
struct Taken {
    challenge: IdentityChallengeV3,
    checked: CheckedRequest,
    owner_signature: Option<String>,
    /// ADR-0033: kept with the binding, so that the directory can show that the
    /// transport device agreed to it.
    device_signature: String,
    invitation: Option<String>,
}

async fn inspect_invitation(
    State(s): State<Arc<Service>>,
    bytes: Bytes,
) -> Result<Json<Value>, Failure> {
    // After a trial's end a link admits nobody new; the refusal is the one
    // after which an app offers a member to come back (#439), and `/health`
    // tells why.
    let state = v3(&s);
    let mut conn = s.pool.acquire().await?;
    if crate::trial::over(&mut conn).await? {
        return Err(Failure(StatusCode::FORBIDDEN, "not_admitted"));
    }
    Ok(Json(
        crate::admission::inspect(&mut conn, state.admin.as_deref(), &bytes).await?,
    ))
}

/// Verify and atomically consume a stored challenge for exactly this route. Invalid
/// proofs never consume; a valid proof stays consumed whatever happens afterwards.
fn take(s: &Service, path: &str, bytes: &[u8]) -> Result<Taken, Failure> {
    let proof: Proof = serde_json::from_slice(bytes).map_err(|_| denied())?;
    // Only an enrollment may carry an invitation.
    if proof.invitation.is_some() && path != "/v3/identity/commit" {
        return Err(denied());
    }
    let mut pending = v3(s).pending.lock().unwrap();
    let Some(Waiting::Login(waiting)) = pending.get(&proof.id, Instant::now()) else {
        return Err(denied());
    };
    let (ch, checked) = &**waiting;
    if ch.purpose.path() != path || ch.expires <= now() {
        return Err(denied());
    }
    ch.verify_proofs(
        checked,
        proof.owner_signature.as_deref(),
        &proof.device_signature,
    )
    .map_err(|_| denied())?;
    let Some(Waiting::Login(waiting)) = pending.remove(&proof.id) else {
        return Err(denied());
    };
    let (challenge, checked) = *waiting;
    Ok(Taken {
        challenge,
        checked,
        owner_signature: proof.owner_signature,
        device_signature: proof.device_signature,
        invitation: proof.invitation,
    })
}

type MembershipRow = (
    String,
    String,
    i64,
    String,
    String,
    String,
    String,
    String,
    String,
    i64,
    i64,
);

struct Membership {
    id: String,
    state: String,
    generation: i64,
    operation: String,
    intent: String,
    result: String,
    name: String,
    account: String,
    /// The nickname's device key and the generation of its registry record that
    /// the current binding was proved for.
    owner: String,
    record_generation: i64,
    /// The newest generation of the record that the registry feed has seen.
    record_floor: i64,
}

async fn membership(
    conn: &mut PgConnection,
    identity: &str,
) -> Result<Option<Membership>, Failure> {
    let row: Option<MembershipRow> = sqlx::query_as("SELECT membership,state,generation,operation,intent,result,name,account,owner,record_generation,record_floor FROM id_memberships WHERE identity=$1")
        .bind(identity)
        .fetch_optional(&mut *conn)
        .await?;
    Ok(row.map(
        |(
            id,
            state,
            generation,
            operation,
            intent,
            result,
            name,
            account,
            owner,
            record_generation,
            record_floor,
        )| Membership {
            id,
            state,
            generation,
            operation,
            intent,
            result,
            name,
            account,
            owner,
            record_generation,
            record_floor,
        },
    ))
}

async fn inspect(State(s): State<Arc<Service>>, bytes: Bytes) -> Result<Json<Value>, Failure> {
    let checked = take(&s, Purpose::Inspect.path(), &bytes)?.checked;
    // Read-only and lock-free. The record address of a nickname is public, so a
    // membership is shown only to the device key it is bound to; to any other key,
    // which nothing has yet proved to be the nickname's, it does not exist.
    let mut conn = s.pool.acquire().await?;
    let found = membership(&mut conn, &checked.request().identity).await?;
    Ok(Json(match found {
        Some(m) if m.owner == checked.request().owner => {
            json!({"mode": m.state, "generation": m.generation.to_string()})
        }
        _ => json!({"mode":"absent","generation":"0"}),
    }))
}

type StatusRow = (
    i64,
    String,
    bool,
    String,
    i64,
    String,
    String,
    String,
    String,
    i64,
    Option<i64>,
);

async fn status(State(s): State<Arc<Service>>, bytes: Bytes) -> Result<Json<Value>, Failure> {
    let checked = take(&s, Purpose::Status.path(), &bytes)?.checked;
    let r = checked.request();
    let row: Option<StatusRow> = sqlx::query_as("SELECT b.generation,b.operation,b.retired,m.state,m.generation,m.operation,m.identity,m.name,d.credential,m.record_generation,m.leaves FROM id_bindings b JOIN id_memberships m USING(membership) JOIN ss_devices d ON d.account=b.account WHERE b.fingerprint=$1")
        .bind(checked.credential_fingerprint())
        .fetch_optional(&s.pool)
        .await?;
    let exact = row.filter(|(.., identity, name, raw, _, _)| {
        *identity == r.identity
            && *name == r.name
            && serde_json::from_str::<paranoid_key_protocol::Credential>(raw)
                .ok()
                .as_ref()
                == Some(&r.credential_object)
    });
    Ok(Json(match exact {
        // `renews`, in every answer: this server keeps a member whose
        // record grows a generation with the same device key (ADR-0027). A
        // phone asks before it changes its recovery words, and before it
        // joins a server while such a change is under way.
        Some((generation, operation, true, ..)) => {
            json!({"mode":"revoked","generation":generation.to_string(),"operation":operation,
                "renews":true})
        }
        // `record_generation` is the generation of the nickname's registry
        // record that this binding's directory proof was made for: a phone
        // whose record has grown past it renews the proof (`Decision::Renew`).
        // ADR-0089: `leaves` is always there: the time from which the server
        // deletes the account, or null for a membership without an end. An
        // answer without it is a build's from before stays.
        Some((_, _, false, state, generation, operation, _, _, _, proved, leaves)) => {
            json!({"mode":state,"generation":generation.to_string(),"operation":operation,
                "record_generation":proved.to_string(),"leaves":leaves,"renews":true})
        }
        None => json!({"mode":"absent","generation":"0","operation":"","renews":true}),
    }))
}

enum Decision {
    Retry(Value),
    Proceed(Option<Membership>),
    /// The member's own device proves a newer generation of its record: the
    /// recovery words were replaced and the phone is the same (ADR-0027).
    /// Nothing is retired; the directory proof is replaced.
    Renew(Membership),
    /// Nothing can be said before the registry has shown that the request's key is
    /// the nickname's device: a membership bound to another key must look exactly
    /// like no membership.
    Unproven,
}

async fn db_now(conn: &mut PgConnection) -> Result<i64, Failure> {
    Ok(
        sqlx::query_scalar("SELECT floor(extract(epoch FROM clock_timestamp()))::bigint")
            .fetch_one(&mut *conn)
            .await?,
    )
}

/// Decisions that reveal a membership only to the device key it is bound to, or to
/// a key the registry has proved to be the nickname's device now (`proved`). Run as
/// an unlocked hint before RPC with `proved = false`, and again authoritatively
/// under the ss_meta lock after the registry proof.
async fn evaluate(
    conn: &mut PgConnection,
    checked: &CheckedRequest,
    intent: &str,
    proved: bool,
) -> Result<Decision, Failure> {
    let r = checked.request();
    let Some(m) = membership(conn, &r.identity).await? else {
        return match (r.purpose, proved) {
            (Purpose::Enroll, _) => Ok(Decision::Proceed(None)),
            (_, true) => Err(conflict("generation_conflict")),
            (_, false) => Ok(Decision::Unproven),
        };
    };
    let same_key = m.owner == r.owner;
    if !same_key && !proved {
        return Ok(Decision::Unproven);
    }
    // The record address is derived from the name, so this cannot differ.
    if m.name != r.name {
        return Err(conflict("identity_mismatch"));
    }
    if same_key && m.operation == r.operation {
        if m.state == "banned" {
            return Err(fail(StatusCode::FORBIDDEN, "membership_banned"));
        }
        return if m.intent == intent {
            Ok(Decision::Retry(
                serde_json::from_str(&m.result).map_err(|_| crate::invalid())?,
            ))
        } else {
            Err(conflict("operation_conflict"))
        };
    }
    // Own-membership bindings only: the candidate device, or reuse of an old operation.
    let own_device: Option<bool> = sqlx::query_scalar(
        "SELECT retired FROM id_bindings WHERE membership=$1 AND fingerprint=$2",
    )
    .bind(&m.id)
    .bind(checked.credential_fingerprint())
    .fetch_optional(&mut *conn)
    .await?;
    let reused_operation: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM id_bindings WHERE membership=$1 AND operation=$2) OR EXISTS(SELECT 1 FROM public.id_operations WHERE membership=$1 AND operation=$2)",
    )
    .bind(&m.id)
    .bind(&r.operation)
    .fetch_one(&mut *conn)
    .await?;
    let record = checked.record_generation() as i64;
    match own_device {
        Some(true) => return Err(conflict("device_revoked")),
        // The membership's present device, with the nickname's present key,
        // asks to replace itself and names a newer generation of the record
        // than its proof was made for: a renewal. Anything else from a
        // credential that is already bound is a repeat.
        Some(false)
            if same_key
                && r.purpose == Purpose::Replace
                && r.credential_object.account == m.account
                && checked.generation() == m.generation
                && record > m.record_generation
                && record >= m.record_floor
                && !reused_operation =>
        {
            if m.state == "banned" {
                return Err(fail(StatusCode::FORBIDDEN, "membership_banned"));
            }
            return Ok(Decision::Renew(m));
        }
        Some(false) => return Err(conflict("binding_used")),
        None => {}
    }
    if reused_operation || m.operation == r.operation {
        return Err(conflict("operation_conflict"));
    }
    if m.state == "banned" {
        return Err(fail(StatusCode::FORBIDDEN, "membership_banned"));
    }
    // The feed has seen a newer generation of this record than the one this
    // login was proved for: the proof came from a reading that was out of
    // date, whichever key it is for.
    if record < m.record_floor {
        return Err(conflict("record_superseded"));
    }
    if !same_key {
        // The registry has proved another device key for the nickname. The record
        // only moves forward (ADR-0027): a newer generation takes the membership
        // over, whatever the phone knew about it; an older or equal one is a device
        // the words have already replaced.
        return if record > m.record_generation {
            Ok(Decision::Proceed(Some(m)))
        } else {
            Err(conflict("record_superseded"))
        };
    }
    if r.purpose == Purpose::Enroll || checked.generation() != m.generation {
        return Err(conflict("generation_conflict"));
    }
    if record < m.record_generation {
        return Err(conflict("record_superseded"));
    }
    // No cap and no cooldown on replacements (ADR-0012); the request rate
    // limits bound how fast they happen.
    Ok(Decision::Proceed(Some(m)))
}

/// Fixed global window of at most `limit` per 60 s (`Timing::verifications`),
/// persisted; clock rollback denies.
async fn take_window(
    conn: &mut PgConnection,
    successes: bool,
    limit: i64,
) -> Result<bool, Failure> {
    let sql = if successes {
        "UPDATE id_meta SET successes=CASE WHEN t.n-success_window>=60 THEN 1 ELSE successes+1 END, success_window=CASE WHEN t.n-success_window>=60 THEN t.n ELSE success_window END FROM (SELECT floor(extract(epoch FROM clock_timestamp()))::bigint AS n) t WHERE id=1 AND t.n>=success_window AND (successes<$1 OR t.n-success_window>=60) RETURNING successes"
    } else {
        "UPDATE id_meta SET starts=CASE WHEN t.n-start_window>=60 THEN 1 ELSE starts+1 END, start_window=CASE WHEN t.n-start_window>=60 THEN t.n ELSE start_window END FROM (SELECT floor(extract(epoch FROM clock_timestamp()))::bigint AS n) t WHERE id=1 AND t.n>=start_window AND (starts<$1 OR t.n-start_window>=60) RETURNING starts"
    };
    let taken: Option<i64> = sqlx::query_scalar(sql)
        .bind(limit)
        .fetch_optional(&mut *conn)
        .await?;
    Ok(taken.is_some())
}

/// The registry feed's cursor and its slot (`registry_feed`).
async fn feed_position<'e, E>(executor: E) -> Result<(Option<String>, Option<i64>), sqlx::Error>
where
    E: sqlx::Executor<'e, Database = sqlx::Postgres>,
{
    sqlx::query_as("SELECT cursor,slot FROM id_registry_feed WHERE id=1")
        .fetch_one(executor)
        .await
}

/// A transaction that holds the `ss_meta` lock.
pub(crate) async fn locked(
    s: &Service,
) -> Result<sqlx::Transaction<'static, sqlx::Postgres>, sqlx::Error> {
    let mut tx = s.pool.begin().await?;
    sqlx::query("SET LOCAL synchronous_commit=on")
        .execute(&mut *tx)
        .await?;
    sqlx::query("SELECT id FROM ss_meta WHERE id=1 FOR UPDATE")
        .execute(&mut *tx)
        .await?;
    Ok(tx)
}

/// The registry has shown a nickname's device key at a generation of its
/// record: good for a moment, and only while the feed stands still.
pub(crate) struct Proved {
    at: Instant,
    applied: Option<(Option<String>, Option<i64>)>,
}

/// Asks the finalized registry whether the record of `name` holds `device` at
/// `generation`, within the budgets of the logins.
pub(crate) async fn prove(
    s: &Service,
    name: &str,
    device: [u8; 32],
    generation: u64,
) -> Result<Proved, Failure> {
    let state = v3(s);
    // The RPC slot is for the network call only, not for waiting on ss_meta.
    let _permit = state
        .rpc
        .try_acquire()
        .map_err(|_| fail(StatusCode::TOO_MANY_REQUESTS, "verification_budget"))?;
    {
        let mut conn = s.pool.acquire().await?;
        if !take_window(&mut conn, false, s.timing.verifications).await? {
            return Err(fail(StatusCode::TOO_MANY_REQUESTS, "verification_budget"));
        }
    }
    // What the registry feed has applied so far. The proof below is read from
    // a state of the registry that is not older, and it counts only if the
    // feed has applied nothing more by the time the binding is written: a
    // change of the record after the proof is then still ahead of the feed,
    // which will find this binding when it gets there.
    let applied = match &state.feed {
        Some(_) => Some(feed_position(&s.pool).await?),
        None => None,
    };
    let min_slot = applied
        .as_ref()
        .and_then(|(_, slot)| *slot)
        .map(|slot| slot as u64);
    let asked = state.registry.verify_at(name, device, generation, min_slot);
    match tokio::time::timeout(RPC_BUDGET, asked).await {
        Ok(Ok(())) => Ok(Proved {
            at: Instant::now(),
            applied,
        }),
        Ok(Err(RegistryFailure::Invalid)) => Err(invalid_identity()),
        Ok(Err(RegistryFailure::Busy)) => {
            Err(fail(StatusCode::TOO_MANY_REQUESTS, "verification_budget"))
        }
        Ok(Err(RegistryFailure::Unavailable)) | Err(_) => Err(fail(
            StatusCode::SERVICE_UNAVAILABLE,
            "registry_unavailable",
        )),
    }
}

impl Proved {
    /// Whether the proof still counts, under the lock, for a challenge that
    /// ends at `expires`.
    pub(crate) async fn still(&self, conn: &mut PgConnection, expires: i64) -> Result<(), Failure> {
        // The feed moved on while the registry was asked: the proof may be older
        // than what it has applied since. The phone asks again.
        let moved = match &self.applied {
            Some(seen) => feed_position(&mut *conn).await? != *seen,
            None => false,
        };
        if self.at.elapsed() > FRESHNESS || expires <= now() || moved {
            return Err(fail(
                StatusCode::SERVICE_UNAVAILABLE,
                "registry_unavailable",
            ));
        }
        Ok(())
    }
}

/// One change of the devices of members, from the budget of the minute.
pub(crate) async fn take_mutation(s: &Service, conn: &mut PgConnection) -> Result<(), Failure> {
    match take_window(conn, true, s.timing.verifications).await? {
        true => Ok(()),
        false => Err(fail(StatusCode::TOO_MANY_REQUESTS, "mutation_budget")),
    }
}

/// Whether any key of a credential was ever bound here, in whichever role.
pub(crate) async fn credential_used(
    conn: &mut PgConnection,
    c: &paranoid_key_protocol::Credential,
    fingerprint: &str,
) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM ss_accounts WHERE account=$1 OR root IN ($2,$4)) OR EXISTS(SELECT 1 FROM ss_devices WHERE device=$3 OR auth IN ($2,$4) OR fingerprint=$5) OR EXISTS(SELECT 1 FROM id_bindings WHERE account=$1 OR root IN ($2,$4) OR device=$3 OR auth IN ($2,$4) OR fingerprint=$5 OR olm=$6)")
        .bind(&c.account)
        .bind(&c.root)
        .bind(&c.device)
        .bind(&c.auth)
        .bind(fingerprint)
        .bind(&c.olm)
        .fetch_one(&mut *conn)
        .await
}

/// The transport account of a new credential, which serves from here on.
pub(crate) async fn store_account(
    conn: &mut PgConnection,
    c: &paranoid_key_protocol::Credential,
    fingerprint: &str,
) -> Result<(), Failure> {
    let raw = serde_json::to_string(c).map_err(|_| crate::invalid())?;
    sqlx::query("INSERT INTO ss_accounts VALUES($1,$2,'active')")
        .bind(&c.account)
        .bind(&c.root)
        .execute(&mut *conn)
        .await?;
    sqlx::query("INSERT INTO ss_devices VALUES($1,$2,$3,$4,$5)")
        .bind(&c.account)
        .bind(&c.device)
        .bind(&c.auth)
        .bind(fingerprint)
        .bind(&raw)
        .execute(&mut *conn)
        .await?;
    Ok(())
}

async fn commit(
    State(s): State<Arc<Service>>,
    headers: axum::http::HeaderMap,
    bytes: Bytes,
) -> Result<Json<Value>, Failure> {
    let stay = shown_stay(&headers)?;
    let Taken {
        challenge: ch,
        checked,
        owner_signature,
        device_signature,
        invitation,
    } = take(&s, "/v3/identity/commit", &bytes)?;
    let intent = checked.intent_digest();
    let admin = v3(&s).admin.as_deref();
    // Unlocked hint: exact retries and own-identity terminal states need no RPC.
    // ADR-0018: a closed server spends a registry call on somebody it has not
    // admitted only from a small budget of its own, and only because that
    // somebody may be a member who came back with the words on a new device,
    // which nothing can tell from a stranger before the registry is asked.
    let mut unadmitted = false;
    {
        let mut conn = s.pool.acquire().await?;
        match evaluate(&mut conn, &checked, &intent, false).await? {
            Decision::Retry(result) => return Ok(Json(result)),
            Decision::Proceed(Some(_)) | Decision::Renew(_) => {}
            Decision::Proceed(None) | Decision::Unproven => {
                let admitted = crate::admission::admit(
                    &mut conn,
                    admin,
                    &checked.request().identity,
                    invitation.as_deref(),
                    stay,
                    false,
                )
                .await;
                let trial_over = crate::trial::over(&mut conn).await?;
                match admitted {
                    // After a trial's end a link admits nobody: refused before
                    // the registry is asked, as a made-up code is. The engine
                    // then repeats a moved nickname's login without it, and
                    // only a member who came back may enroll, which only the
                    // registry can tell (#439).
                    _ if trial_over && invitation.is_some() => {
                        return Err(Failure(StatusCode::FORBIDDEN, "not_admitted"))
                    }
                    _ if trial_over => unadmitted = true,
                    Ok(_) => {}
                    Err(_) if admin.is_some() && invitation.is_none() => unadmitted = true,
                    Err(refused) => return Err(refused),
                }
            }
        }
    }
    if unadmitted && !v3(&s).returning.take(Instant::now()) {
        return Err(fail(StatusCode::TOO_MANY_REQUESTS, "verification_budget"));
    }
    let r = checked.request();
    let proved = prove(&s, &r.name, *checked.owner(), checked.record_generation())
        .await
        .map_err(|failure| match failure {
            // To somebody a closed server has not admitted, a name that is a member's
            // and a name that is not must look the same.
            Failure(_, "identity_invalid") if unadmitted => {
                fail(StatusCode::FORBIDDEN, "not_admitted")
            }
            failure => failure,
        })?;
    let mut tx = locked(&s).await?;
    proved.still(&mut tx, ch.expires).await?;
    let existing = match evaluate(&mut tx, &checked, &intent, true).await? {
        Decision::Retry(result) => return Ok(Json(result)),
        Decision::Proceed(existing) => existing,
        Decision::Renew(m) => {
            // The registry has shown this device key at the newer generation.
            // The binding, its credential, the contact card and the sessions
            // stay; the proof contacts check is now of this generation. The
            // operation is new to every membership, like any other.
            let c = &r.credential_object;
            let used: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM id_bindings WHERE operation=$1) OR EXISTS(SELECT 1 FROM id_memberships WHERE operation=$1) OR EXISTS(SELECT 1 FROM public.id_operations WHERE operation=$1)")
                .bind(&r.operation)
                .fetch_one(&mut *tx)
                .await?;
            if used {
                return Err(invalid_identity());
            }
            take_mutation(&s, &mut tx).await?;
            let proof = serde_json::to_string(&DirectoryProof {
                challenge: ch.clone(),
                owner_signature: owner_signature.ok_or_else(denied)?,
            })
            .map_err(|_| crate::invalid())?;
            let result = json!({
                "operation": r.operation, "membership": m.id,
                "generation": m.generation.to_string(), "account": c.account,
                "device": c.device,
                "credential_fingerprint": checked.credential_fingerprint(),
                "mode": "active", "renewed": true,
            });
            // The operation, its intent and its answer are the membership's
            // current ones from now on, as after any commit: the same
            // request again gets the same answer, also when the first one
            // was lost on its way to the phone.
            sqlx::query("UPDATE id_memberships SET proof=$2,record_generation=$3,operation=$4,intent=$5,result=$6,device_signature=$7,bound_seq=nextval('id_bound_seq') WHERE membership=$1")
                .bind(&m.id)
                .bind(&proof)
                .bind(checked.record_generation() as i64)
                .bind(&r.operation)
                .bind(&intent)
                .bind(result.to_string())
                .bind(&device_signature)
                .execute(&mut *tx)
                .await?;
            // Used for good, like the operation of a binding: the next
            // renewal or replacement takes its place in the membership.
            sqlx::query("INSERT INTO public.id_operations(operation,membership) VALUES($1,$2)")
                .bind(&r.operation)
                .bind(&m.id)
                .execute(&mut *tx)
                .await?;
            tx.commit().await?;
            return Ok(Json(result));
        }
        Decision::Unproven => return Err(invalid_identity()),
    };
    // ADR-0018: decided under the lock; the invitation row stays locked until it is
    // used up below, in this transaction.
    let admitted = match &existing {
        None if crate::trial::over(&mut tx).await? => {
            return Err(Failure(StatusCode::FORBIDDEN, "not_admitted"))
        }
        None => {
            crate::admission::admit(
                &mut tx,
                admin,
                &r.identity,
                invitation.as_deref(),
                stay,
                true,
            )
            .await?
        }
        Some(_) => crate::admission::Admitted::Freely,
    };
    let c = &r.credential_object;
    let fingerprint = checked.credential_fingerprint();
    // Cross-membership collisions are checked only now, after finalized registry proof,
    // and never identify which foreign field collided (RFC-0027 N1).
    let taken: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM id_bindings WHERE operation=$1) OR EXISTS(SELECT 1 FROM id_memberships WHERE operation=$1 OR ((name=$2 OR owner=$4) AND identity<>$3)) OR EXISTS(SELECT 1 FROM public.id_operations WHERE operation=$1)")
        .bind(&r.operation).bind(&r.name).bind(&r.identity).bind(&r.owner)
        .fetch_one(&mut *tx).await?;
    let taken = taken || credential_used(&mut tx, c, fingerprint).await?;
    if taken {
        return Err(invalid_identity());
    }
    take_mutation(&s, &mut tx).await?;
    let generation = existing.as_ref().map_or(1, |m| m.generation + 1);
    let membership_id = existing
        .as_ref()
        .map_or_else(|| uuid::Uuid::new_v4().to_string(), |m| m.id.clone());
    let result = json!({
        "operation": r.operation, "membership": membership_id,
        "generation": generation.to_string(), "account": c.account, "device": c.device,
        "credential_fingerprint": fingerprint, "mode": "active",
    });
    let stored = result.to_string();
    // RFC-0028: keep the exact verified owner proof of this generation for the directory.
    let proof = serde_json::to_string(&DirectoryProof {
        challenge: ch.clone(),
        owner_signature: owner_signature.ok_or_else(denied)?,
    })
    .map_err(|_| crate::invalid())?;
    store_account(&mut tx, c, fingerprint).await?;
    let retired = match &existing {
        None => {
            sqlx::query(
                "INSERT INTO id_memberships(membership,identity,owner,name,state,generation,account,operation,intent,result,last_replace,proof,record_generation,device_signature,bound_seq) VALUES($1,$2,$3,$4,'active',1,$5,$6,$7,$8,NULL,$9,$10,$11,nextval('id_bound_seq'))",
            )
            .bind(&membership_id)
            .bind(&r.identity)
            .bind(&r.owner)
            .bind(&r.name)
            .bind(&c.account)
            .bind(&r.operation)
            .bind(&intent)
            .bind(&stored)
            .bind(&proof)
            .bind(checked.record_generation() as i64)
            .bind(&device_signature)
            .execute(&mut *tx)
            .await?;
            if let crate::admission::Admitted::Invited(invitation) = &admitted {
                crate::admission::spend(&mut tx, invitation, &membership_id).await?;
            }
            Vec::new()
        }
        Some(m) => {
            // The devices the old phone linked go with it (ADR-0069).
            let mut retired = crate::devices::cut(&mut tx, &m.account).await?;
            sqlx::query("UPDATE ss_accounts SET mode='revoked' WHERE account=$1")
                .bind(&m.account)
                .execute(&mut *tx)
                .await?;
            sqlx::query("UPDATE id_bindings SET retired=true WHERE account=$1")
                .bind(&m.account)
                .execute(&mut *tx)
                .await?;
            let push: bool =
                sqlx::query_scalar("SELECT to_regclass('public.ss_push_tokens') IS NOT NULL")
                    .fetch_one(&mut *tx)
                    .await?;
            if push {
                sqlx::query("DELETE FROM ss_push_tokens WHERE account=$1")
                    .bind(&m.account)
                    .execute(&mut *tx)
                    .await?;
            }
            let handles: bool =
                sqlx::query_scalar("SELECT to_regclass('public.ss_push_handles') IS NOT NULL")
                    .fetch_one(&mut *tx)
                    .await?;
            if handles {
                sqlx::query("DELETE FROM ss_push_handles WHERE account=$1")
                    .bind(&m.account)
                    .execute(&mut *tx)
                    .await?;
            }
            let replaced_at = db_now(&mut tx).await?;
            // The old contact card names the retired credential: drop it with the generation.
            sqlx::query("UPDATE id_memberships SET generation=$2,account=$3,operation=$4,intent=$5,result=$6,last_replace=$7,proof=$8,card=NULL,owner=$9,record_generation=$10,device_signature=$11,bound_seq=nextval('id_bound_seq') WHERE membership=$1")
                .bind(&m.id)
                .bind(generation)
                .bind(&c.account)
                .bind(&r.operation)
                .bind(&intent)
                .bind(&stored)
                .bind(replaced_at)
                .bind(&proof)
                .bind(&r.owner)
                .bind(checked.record_generation() as i64)
                .bind(&device_signature)
                .execute(&mut *tx)
                .await?;
            retired.push(m.account.clone());
            retired
        }
    };
    sqlx::query("INSERT INTO id_bindings VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,false)")
        .bind(&c.account)
        .bind(&membership_id)
        .bind(generation)
        .bind(&r.operation)
        .bind(&c.root)
        .bind(&c.device)
        .bind(&c.auth)
        .bind(fingerprint)
        .bind(&c.olm)
        .execute(&mut *tx)
        .await?;
    s.commit_retiring(tx, retired).await?;
    Ok(Json(result))
}

/// Loopback-test registry: a fixed table from a local JSON file
/// `{"<base58 device key>":"<name>"}`; every generation of a listed pair is accepted. Only `identity-v3-local` may use it (see main.rs);
/// it lets JVM/JNI client tests run the real server without funded chain writes.
pub struct FixtureRegistry {
    names: HashMap<[u8; 32], String>,
}

impl FixtureRegistry {
    pub fn from_json(raw: &str) -> Result<Self, Box<dyn std::error::Error>> {
        let table: HashMap<String, String> = serde_json::from_str(raw)?;
        if table.len() > 64 {
            return Err("fixture too large".into());
        }
        let mut names = HashMap::new();
        for (owner, name) in table {
            paranoid_key_protocol::identity_v3::canonical_name(&name)
                .map_err(|_| "fixture name")?;
            let owner = paranoid_key_protocol::identity_v3::base58_decode32(&owner)
                .map_err(|_| "fixture owner")?;
            names.insert(owner, name);
        }
        Ok(Self { names })
    }
}

impl RegistryVerifier for FixtureRegistry {
    fn verify<'a>(&'a self, name: &'a str, device: [u8; 32], _: u64) -> Verification<'a> {
        let ok = self.names.get(&device).is_some_and(|n| n == name);
        Box::pin(async move {
            if ok {
                Ok(())
            } else {
                Err(RegistryFailure::Invalid)
            }
        })
    }
}

/// One endpoint's answer to a request asked of all (`SolanaRegistry::ask_all`).
type RegistryCall<'a> = Pin<Box<dyn Future<Output = Result<Value, RegistryFailure>> + Send + 'a>>;

/// Whether `url` is plain HTTP to an IPv4 loopback literal without
/// credentials: a local test RPC, never a runtime endpoint.
fn loopback_fixture(url: &str) -> bool {
    let Ok(parsed) = reqwest::Url::parse(url) else {
        return false;
    };
    let loopback = parsed
        .host_str()
        .and_then(|host| host.parse::<std::net::Ipv4Addr>().ok())
        .is_some_and(|ip| ip.is_loopback());
    parsed.scheme() == "http"
        && loopback
        && parsed.username().is_empty()
        && parsed.password().is_none()
}

/// Live reader of one registry network's RPC: the record first, then genesis, then
/// the loader/ProgramData artifact (see `record`). Fails closed.
pub struct SolanaRegistry {
    http: reqwest::Client,
    /// The endpoints: the configured one first, then its mirrors (ADR-0045),
    /// then the instances of the project's registry service (ADR-0053).
    urls: Vec<String>,
    /// The client of each endpoint, in the order of `urls`: each instance of
    /// the service has its own, which accepts only its pinned key.
    clients: Vec<reqwest::Client>,
    /// Where the service's instances begin in `urls`. Together they are one
    /// voice: an account reading one of them shows is taken when a public
    /// endpoint shows the same, never on their word alone.
    voice: usize,
    /// Endpoints that must agree on an account reading.
    quorum: usize,
    net: &'static Network,
    /// Whether the server follows this registry's history (`registry_feed`).
    followed: bool,
    /// The time one request gets, and how often it is made before it fails.
    budget: Duration,
    attempts: u32,
    pause: Duration,
    /// The reader the feed uses: the same connections, `FEED_BUDGET` and
    /// `FEED_ATTEMPTS`. A login reads through the outer one and fails fast.
    feeder: Option<Box<SolanaRegistry>>,
    /// The requests this server has sent to each endpoint lately, in the
    /// order of `urls`, shared by both readers; `None` sends without
    /// counting (tests, loopback).
    dispatches: Option<Vec<Arc<Mutex<crate::pending::Dispatches>>>>,
    /// Requests of one method, and in all, in `REGISTRY_INTERVAL` beyond
    /// which this reader sends none.
    ceiling: (usize, usize),
    /// Whether this reader waits for its turn (the feed) or gives up
    /// (`RegistryFailure::Busy`, a login).
    waits: bool,
    /// The feed's share of the methods that read a record.
    records: usize,
    /// The profile program `profile_record` reads: the one the network pins
    /// (`network::profile`), or none.
    profile: Option<&'static paranoid_key_protocol::network::ProfileProgram>,
}

const PROGRAMDATA_HEADER: usize = 45;
const RESPONSE_CAP: usize = 65_536;
/// One name record in an answer: its 160 bytes in base64 and the JSON around
/// them, about 450 bytes.
const RECORD_CAP: usize = 1024;

/// The pins of one deployed program binary.
#[derive(Clone, Copy)]
pub(crate) struct Artifact<'a> {
    pub(crate) programdata: &'a str,
    pub(crate) authority: &'a str,
    pub(crate) sbf_size: usize,
    /// How many zero bytes may follow the binary in the data account. An
    /// upgrade to a larger binary extends the account, and the loader leaves
    /// the rest of it zero; zero bytes after the binary change nothing in the
    /// program.
    pub(crate) zero_tail: usize,
}

/// Zero bytes tolerated after the registry v2 binary (see `Artifact`).
pub(crate) const V2_ZERO_TAIL: usize = 65_536;

/// Base64 payload of a ProgramData account holding `bytes` of program data,
/// plus a 16 KiB JSON envelope.
pub(crate) fn programdata_cap(bytes: usize) -> usize {
    4 * (PROGRAMDATA_HEADER + bytes).div_ceil(3) + 16_384
}

/// Upgradeable-loader Program = [2,0,0,0]+ProgramData address (36 bytes, executable).
/// ProgramData = [3,0,0,0] + slot u64 LE + Some(authority) tag 1 + 32-byte authority +
/// exactly the pinned ELF (not executable), followed by at most `zero_tail` zero bytes.
/// Any other extension, missing/other authority or ELF change fails; the deployment
/// slot is intentionally not pinned.
pub(crate) fn check_artifact(
    pins: Artifact,
    code: &[u8],
    code_executable: bool,
    meta: &[u8],
    meta_executable: bool,
    elf_sha256: &str,
) -> bool {
    use sha2::{Digest, Sha256};
    let decode = paranoid_key_protocol::identity_v3::base58_decode32;
    let (Ok(programdata), Ok(authority)) = (decode(pins.programdata), decode(pins.authority))
    else {
        return false;
    };
    code_executable
        && !meta_executable
        && code.len() == 36
        && code[..4] == [2, 0, 0, 0]
        && code[4..] == programdata
        && meta.len() >= PROGRAMDATA_HEADER + pins.sbf_size
        && meta.len() <= PROGRAMDATA_HEADER + pins.sbf_size + pins.zero_tail
        && meta[..4] == [3, 0, 0, 0]
        && meta[12] == 1
        && meta[13..PROGRAMDATA_HEADER] == authority
        && meta[PROGRAMDATA_HEADER + pins.sbf_size..]
            .iter()
            .all(|b| *b == 0)
        && format!(
            "{:x}",
            Sha256::digest(&meta[PROGRAMDATA_HEADER..PROGRAMDATA_HEADER + pins.sbf_size])
        ) == elf_sha256
}

impl SolanaRegistry {
    pub fn new(net: &'static Network, url: &str) -> Result<Self, Box<dyn std::error::Error>> {
        if !url.starts_with("https://") {
            return Err("registry RPC must be HTTPS".into());
        }
        Self::build(net, url)
    }

    /// A registry whose history the server does not follow: logins are still
    /// proved against it, but sessions do not wait for its changes. Only for
    /// the loopback test mode, which has no members to protect.
    pub fn unfollowed(mut self) -> Self {
        self.followed = false;
        self.feeder = None;
        self
    }

    /// The feed's pause between attempts, for tests that must not wait.
    pub fn feed_pause(mut self, pause: Duration) -> Self {
        if let Some(feeder) = self.feeder.as_mut() {
            feeder.pause = pause;
        }
        self
    }

    /// Plain-HTTP fixture limited to an IPv4 loopback literal, for local lying-RPC tests.
    /// The runtime only calls `new`, which requires HTTPS.
    pub fn new_loopback_fixture(
        net: &'static Network,
        url: &str,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        if !loopback_fixture(url) {
            return Err("loopback fixture only".into());
        }
        Self::build(net, url)
    }

    fn build(net: &'static Network, url: &str) -> Result<Self, Box<dyn std::error::Error>> {
        // The longest budget bounds the client; each request sets its own.
        let http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(FEED_BUDGET)
            .build()?;
        let feeder = Self {
            http: http.clone(),
            urls: vec![url.into()],
            clients: vec![http.clone()],
            voice: 1,
            quorum: 1,
            net,
            followed: true,
            budget: FEED_BUDGET,
            attempts: FEED_ATTEMPTS,
            pause: FEED_PAUSE,
            feeder: None,
            dispatches: None,
            ceiling: FEED_REQUESTS,
            waits: true,
            records: FEED_RECORDS,
            profile: paranoid_key_protocol::network::profile(net),
        };
        Ok(Self {
            clients: vec![http.clone()],
            voice: 1,
            http,
            urls: vec![url.into()],
            quorum: 1,
            net,
            followed: true,
            budget: RPC_BUDGET,
            attempts: 1,
            pause: FEED_PAUSE,
            feeder: Some(Box::new(feeder)),
            dispatches: None,
            ceiling: (usize::MAX, usize::MAX),
            waits: false,
            records: FEED_RECORDS,
            profile: paranoid_key_protocol::network::profile(net),
        })
    }

    /// Tests only: the profile program `profile_record` reads, for a
    /// stand-in network that `network::profile` does not know.
    #[doc(hidden)]
    pub fn with_profile_pins(
        mut self,
        pins: &'static paranoid_key_protocol::network::ProfileProgram,
    ) -> Self {
        self.profile = Some(pins);
        self
    }

    /// Reads also from `mirrors` (HTTPS), and accepts an account reading
    /// only when two endpoints agree on it (ADR-0045). Before `paced`.
    pub fn with_mirrors(mut self, mirrors: &[&str]) -> Result<Self, Box<dyn std::error::Error>> {
        if self.dispatches.is_some() || self.voice < self.urls.len() {
            return Err("mirrors are added before the service and pacing".into());
        }
        // A loopback fixture's mirrors are loopback fixtures too.
        let fixture = loopback_fixture(&self.urls[0]);
        for url in mirrors {
            if !(url.starts_with("https://") || fixture && loopback_fixture(url)) {
                return Err("registry RPC must be HTTPS".into());
            }
            self.urls.push((*url).into());
            self.clients.push(self.http.clone());
        }
        self.voice = self.urls.len();
        self.quorum = self.urls.len().min(2);
        if let Some(feeder) = self.feeder.as_mut() {
            feeder.urls = self.urls.clone();
            feeder.clients = self.clients.clone();
            feeder.voice = self.voice;
            feeder.quorum = self.quorum;
        }
        Ok(self)
    }

    /// Reads also from the instances of the project's registry service
    /// (ADR-0053, step 6 of #1093), each reached by its name with its pinned
    /// TLS key, as one voice beside the endpoints: an account reading is
    /// taken when one public endpoint shows what the service shows, the
    /// service's `binary` standing for the bytes of a program's ProgramData
    /// (`registry_service::as_answered`), and the public endpoint's own
    /// answer is the one checked and used. Two public endpoints still
    /// suffice without it; the service alone never does, and with a single
    /// public endpoint, which is taken alone, it adds nothing. The feed's
    /// reader asks it too, for the records it reads (ADR-0094); the history
    /// is the first endpoint's alone. After `with_mirrors`, before `paced`.
    pub fn with_service(
        mut self,
        instances: &[paranoid_key_protocol::network::RegistryService],
    ) -> Result<Self, Box<dyn std::error::Error>> {
        if self.dispatches.is_some() {
            return Err("the service is added before pacing".into());
        }
        if self.urls.len() < 2 {
            return Ok(self);
        }
        for instance in instances {
            let url = reqwest::Url::parse(instance.url)?;
            if url.scheme() != "https" || url.host_str().is_none() {
                return Err("the registry service is HTTPS".into());
            }
            self.clients
                .push(crate::pinned_tls::client(instance.pin, FEED_BUDGET)?);
            self.urls.push(instance.url.into());
        }
        if let Some(feeder) = self.feeder.as_mut() {
            feeder.urls = self.urls.clone();
            feeder.clients = self.clients.clone();
        }
        Ok(self)
    }

    /// Keeps what this server sends to each endpoint within what a public
    /// endpoint gives one address in `REGISTRY_INTERVAL`. Every request is
    /// counted when it is sent, a repeated one again. A login sends none
    /// beyond `burst` of its method by logins or `LOGIN_REQUESTS` in all and
    /// fails with `Busy`; the feed waits beyond `FEED_RECORDS` and
    /// `FEED_REQUESTS`.
    pub fn paced(mut self, burst: usize) -> Self {
        let dispatches: Vec<_> = self
            .urls
            .iter()
            .map(|_| {
                Arc::new(Mutex::new(crate::pending::Dispatches::new(
                    REGISTRY_INTERVAL,
                )))
            })
            .collect();
        if let Some(feeder) = self.feeder.as_mut() {
            feeder.dispatches = Some(dispatches.clone());
        }
        self.dispatches = Some(dispatches);
        self.ceiling = (burst, LOGIN_REQUESTS);
        self
    }

    /// Leaves room for the registrar when this server is one: both readers
    /// send less in all, and the feed, for which nobody waits, reads records
    /// at half its pace. After `paced`, which sets the ceilings.
    pub fn beside_registrar(mut self, registrar: bool) -> Self {
        if registrar {
            self.ceiling.1 = LOGIN_REQUESTS - REGISTRAR_RESERVE;
            if let Some(feeder) = self.feeder.as_mut() {
                feeder.ceiling.1 = FEED_REQUESTS.1 - REGISTRAR_RESERVE;
                feeder.records = FEED_RECORDS_BESIDE_REGISTRAR;
            }
        }
        self
    }

    /// Waits for, or is refused, the place of one request among those sent.
    async fn dispatch(&self, endpoint: usize, method: &str) -> Result<(), RegistryFailure> {
        let Some(dispatches) = self.dispatches.as_ref().and_then(|all| all.get(endpoint)) else {
            return Ok(());
        };
        // Logins and the feed each have their own share of a method.
        let (share, of_method) = match self.waits {
            true => ("feed", feed_share(method, self.records)),
            false => ("login", self.ceiling.0),
        };
        let counted = format!("{share} {method}");
        loop {
            let refused = dispatches
                .lock()
                .map_err(|_| RegistryFailure::Unavailable)?
                .take(&counted, of_method, self.ceiling.1, Instant::now());
            match refused {
                Ok(()) => return Ok(()),
                Err(_) if !self.waits => return Err(RegistryFailure::Busy),
                Err(wait) => tokio::time::sleep(wait.max(Duration::from_millis(10))).await,
            }
        }
    }

    /// One JSON-RPC call answered by the network's own endpoint, the first
    /// of `urls` (ADR-0045): the feed's history is not taken from a mirror,
    /// which could leave out a transaction that moves a nickname. The feed's
    /// reader repeats a call that got no usable answer: the public endpoint
    /// refuses some of a server's steady requests, and a pass that fails on
    /// one of them is a pass lost.
    async fn rpc(&self, method: &str, params: Value, cap: usize) -> Result<Value, RegistryFailure> {
        let request = json!({"jsonrpc":"2.0","id":1,"method":method,"params":params});
        let mut attempt = 1;
        loop {
            self.dispatch(0, method).await?;
            let answer = tokio::time::timeout(self.budget, self.ask(0, &request, cap)).await;
            match answer {
                Ok(Ok(value)) => return Ok(value),
                _ if attempt < self.attempts => {
                    attempt += 1;
                    tokio::time::sleep(self.pause).await;
                }
                _ => return Err(RegistryFailure::Unavailable),
            }
        }
    }

    /// One JSON-RPC call to every endpoint at once; `accept` is handed each
    /// answer as it comes, with the endpoint's place in `urls`, and returns
    /// the outcome when it has one. With `public_kept`, which `accept` sets
    /// when it keeps a public endpoint's answer that the service may still
    /// agree with, the service's instances are not waited for once every
    /// public endpoint is done and none was kept: no outcome can rest on
    /// them alone. `Busy`
    /// when there is none and pacing held back a request, `Unavailable`
    /// otherwise. An instance of the service is asked for a reading of
    /// accounts in parts where it names more than the service takes
    /// (`in_parts`).
    async fn ask_all<T>(
        &self,
        method: &str,
        params: Value,
        cap: usize,
        public_kept: Option<&std::sync::atomic::AtomicBool>,
        mut accept: impl FnMut(usize, Value) -> Option<T>,
    ) -> Result<T, RegistryFailure> {
        let voice = self.voice;
        let request = json!({"jsonrpc":"2.0","id":1,"method":method,"params":params});
        let request = &request;
        let parts = match method {
            "getMultipleAccounts" => self.parts(&params),
            _ => None,
        };
        let parts = parts.as_deref();
        // Whether pacing let a request to a public endpoint go. Where the
        // service cannot decide alone, its instances spend nothing of
        // their own pacing until one did. The feed's reader waits for its
        // turn at every endpoint, so there nothing holds an instance back.
        let public_sent = std::sync::atomic::AtomicBool::new(false);
        let public_sent = &public_sent;
        let gated = public_kept.is_some() && !self.waits;
        let params = &params;
        let mut calls: Vec<(usize, RegistryCall<'_>)> = (0..self.urls.len())
            .map(|endpoint| {
                let call = Box::pin(async move {
                    if gated && endpoint >= voice {
                        // Every public endpoint is asked on the first poll,
                        // before this one goes on.
                        tokio::task::yield_now().await;
                        if !public_sent.load(std::sync::atomic::Ordering::Relaxed) {
                            return Err(RegistryFailure::Busy);
                        }
                    }
                    self.dispatch(endpoint, method).await?;
                    if endpoint < voice {
                        public_sent.store(true, std::sync::atomic::Ordering::Relaxed);
                    }
                    let asked = async {
                        match parts {
                            Some(parts) if endpoint >= voice => {
                                self.in_parts(endpoint, params, parts, cap).await
                            }
                            _ => self.ask(endpoint, request, cap).await,
                        }
                    };
                    tokio::time::timeout(self.budget, asked)
                        .await
                        .map_err(|_| RegistryFailure::Unavailable)?
                }) as RegistryCall<'_>;
                (endpoint, call)
            })
            .collect();
        let mut busy = false;
        std::future::poll_fn(move |cx| {
            let mut i = 0;
            while i < calls.len() {
                match calls[i].1.as_mut().poll(cx) {
                    std::task::Poll::Ready(answer) => {
                        let (endpoint, call) = calls.swap_remove(i);
                        drop(call);
                        match answer {
                            Ok(value) => {
                                if let Some(outcome) = accept(endpoint, value) {
                                    return std::task::Poll::Ready(Ok(outcome));
                                }
                            }
                            Err(RegistryFailure::Busy) => busy = true,
                            Err(_) => {}
                        }
                    }
                    std::task::Poll::Pending => i += 1,
                }
            }
            let public_done = !calls.iter().any(|(endpoint, _)| *endpoint < voice);
            let hopeless = public_kept.is_some_and(|kept| {
                public_done && !kept.load(std::sync::atomic::Ordering::Relaxed)
            });
            if calls.is_empty() || hopeless {
                std::task::Poll::Ready(Err(if busy {
                    RegistryFailure::Busy
                } else {
                    RegistryFailure::Unavailable
                }))
            } else {
                std::task::Poll::Pending
            }
        })
        .await
    }

    /// The readings an instance of the service is asked for in place of a
    /// reading of the accounts `params` names, where there are more of them
    /// than it takes at once (`registry_service::ADDRESSES`; a batch of the
    /// feed, ADR-0094): each a list of addresses that ends with those of
    /// the network's programs among the ones asked for, so every part is a
    /// reading of records with their program, as a login's is. The feed's
    /// reader asks an instance in this way for any reading that names a
    /// bank, in one part where one will do: an instance is not told the
    /// bank (`in_parts`). `None` where the reading itself is what an
    /// instance is asked, or the service is not asked.
    fn parts(&self, params: &Value) -> Option<Vec<Vec<Value>>> {
        let limit = crate::registry_service::ADDRESSES;
        let keys = params[0].as_array()?;
        if self.voice == self.urls.len() {
            return None;
        }
        if keys.len() <= limit {
            let named = self.waits && params[1].get("minContextSlot").is_some();
            return named.then(|| vec![keys.clone()]);
        }
        let programs = crate::registry_service::programs(self.net);
        let (pinned, records): (Vec<Value>, Vec<Value>) = keys.iter().cloned().partition(|key| {
            programs
                .iter()
                .any(|pins| key == pins.program || key == pins.programdata)
        });
        if pinned.len() >= limit {
            return None;
        }
        Some(
            records
                .chunks(limit - pinned.len())
                .map(|part| part.iter().chain(&pinned).cloned().collect())
                .collect(),
        )
    }

    /// One instance's answer to a reading of accounts asked in `parts`, in
    /// the form of an answer to the whole: every account as its part shows
    /// it, an account that two parts name as both show it alike, and the
    /// oldest of the parts' banks. The parts may be of different banks; the
    /// answer is only ever compared with a public endpoint's, which is of
    /// one. All parts within the time of one request, counted as one: the
    /// pacing is a public endpoint's, and an instance takes far more. The
    /// feed's reader names no bank to an instance, which would pass a
    /// reading of a bank newer than its copy upstream, within a limit all
    /// who ask it share (ADR-0094): what the copy holds is answered, and an
    /// answer older than asked for is left out by the one who compares.
    async fn in_parts(
        &self,
        endpoint: usize,
        params: &Value,
        parts: &[Vec<Value>],
        cap: usize,
    ) -> Result<Value, RegistryFailure> {
        use RegistryFailure::Unavailable;
        let mut shown: HashMap<&str, Value> = HashMap::new();
        let mut how = params[1].clone();
        let asked = how["minContextSlot"].as_u64();
        if self.waits {
            if let Some(how) = how.as_object_mut() {
                how.remove("minContextSlot");
            }
        }
        let mut slot = u64::MAX;
        // One part after another: a part that cannot count ends the
        // reading before the next is sent.
        for part in parts {
            let request = json!({"jsonrpc":"2.0","id":1,"method":"getMultipleAccounts",
                "params":[part, how]});
            let mut answer = self.ask(endpoint, &request, cap).await?;
            let bank = answer["context"]["slot"].as_u64().ok_or(Unavailable)?;
            if asked.is_some_and(|asked| bank < asked) {
                return Err(Unavailable);
            }
            slot = slot.min(bank);
            let values = answer["value"]
                .as_array_mut()
                .filter(|values| values.len() == part.len())
                .ok_or(Unavailable)?;
            for (key, value) in part.iter().zip(values.drain(..)) {
                let key = key.as_str().ok_or(Unavailable)?;
                match shown.get(key) {
                    Some(other) if *other != value => return Err(Unavailable),
                    Some(_) => {}
                    None => drop(shown.insert(key, value)),
                }
            }
        }
        let value = params[0]
            .as_array()
            .ok_or(Unavailable)?
            .iter()
            .map(|key| key.as_str().and_then(|key| shown.get(key)).cloned())
            .collect::<Option<Vec<Value>>>()
            .ok_or(Unavailable)?;
        Ok(json!({"context":{"slot":slot},"value":value}))
    }

    async fn ask(
        &self,
        endpoint: usize,
        request: &Value,
        cap: usize,
    ) -> Result<Value, RegistryFailure> {
        use RegistryFailure::Unavailable;
        let url = self.urls.get(endpoint).ok_or(Unavailable)?;
        let http = self.clients.get(endpoint).ok_or(Unavailable)?;
        let mut response = http
            .post(url)
            .timeout(self.budget)
            .json(request)
            .send()
            .await
            .map_err(|_| Unavailable)?;
        if !response.status().is_success()
            || response.content_length().is_some_and(|n| n as usize > cap)
        {
            return Err(Unavailable);
        }
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|_| Unavailable)? {
            if body.len() + chunk.len() > cap {
                return Err(Unavailable);
            }
            body.extend_from_slice(&chunk);
        }
        let value: Value = serde_json::from_slice(&body).map_err(|_| Unavailable)?;
        // A missing result (`null`: a transaction the node does not hold, a
        // method it does not serve) is no answer: another endpoint is asked.
        value
            .get("result")
            .filter(|result| !result.is_null())
            .cloned()
            .ok_or(Unavailable)
    }

    /// The accounts at `keys` in one finalized bank, not older than
    /// `min_slot`, as `quorum` endpoints show them alike (each from its own
    /// bank), or as one public endpoint and the service show them
    /// (`with_service`). One endpoint's word alone is not taken where there
    /// are more, and what is taken is always a public endpoint's answer.
    async fn accounts(
        &self,
        keys: &[&str],
        cap: usize,
        min_slot: Option<u64>,
    ) -> Result<Vec<Value>, RegistryFailure> {
        let mut config = json!({"encoding":"base64","commitment":"finalized"});
        if let Some(slot) = min_slot {
            config["minContextSlot"] = json!(slot);
        }
        let quorum = self.quorum.max(1);
        let programs = crate::registry_service::programs(self.net);
        let mut attempt = 1;
        loop {
            // Agreement is sought among the answers of one round: the public
            // endpoints' answers, each with the form the service would give
            // it, and the service's own answers.
            let mut seen: Vec<(Vec<Value>, Option<Vec<Value>>)> = Vec::new();
            let mut voiced: Vec<Vec<Value>> = Vec::new();
            let kept = std::sync::atomic::AtomicBool::new(false);
            let reading = self
                .ask_all(
                    "getMultipleAccounts",
                    json!([keys, config.clone()]),
                    cap,
                    Some(&kept),
                    |endpoint, result| {
                        let values = result["value"]
                            .as_array()
                            .filter(|values| values.len() == keys.len())?;
                        // An answer from a bank older than asked for proves nothing.
                        if min_slot.is_some_and(|min| {
                            result["context"]["slot"]
                                .as_u64()
                                .is_none_or(|slot| slot < min)
                        }) {
                            return None;
                        }
                        if endpoint >= self.voice {
                            // The service: one voice for all its instances,
                            // taken only beside a public endpoint's answer.
                            let shown = seen
                                .iter()
                                .find(|(_, shaped)| shaped.as_ref() == Some(values));
                            if let Some((raw, _)) = shown {
                                return Some(raw.clone());
                            }
                            voiced.push(values.clone());
                            return None;
                        }
                        let agreeing = seen.iter().filter(|(other, _)| other == values).count();
                        if agreeing + 1 >= quorum {
                            return Some(values.clone());
                        }
                        // Put in the service's shape only when there is a
                        // service to compare it with.
                        let shaped = (self.voice < self.urls.len())
                            .then(|| crate::registry_service::as_answered(keys, values, &programs))
                            .flatten();
                        if shaped
                            .as_ref()
                            .is_some_and(|shaped| voiced.contains(shaped))
                        {
                            return Some(values.clone());
                        }
                        // Only an answer in the service's shape may still
                        // be agreed with by the service.
                        if shaped.is_some() {
                            kept.store(true, std::sync::atomic::Ordering::Relaxed);
                        }
                        seen.push((values.clone(), shaped));
                        None
                    },
                )
                .await;
            match reading {
                Err(RegistryFailure::Unavailable) if attempt < self.attempts => {
                    attempt += 1;
                    tokio::time::sleep(self.pause).await;
                }
                reading => return reading,
            }
        }
    }
}

impl SolanaRegistry {
    /// The finalized record of `name` in the registry v2 program of this
    /// network (ADR-0027). `Invalid`: there is no such record, or what is at
    /// its address is not a well-formed record owned by the program.
    /// `Unavailable`: the RPC did not answer, serves another cluster, or the
    /// program there is not the pinned binary. The record, the program
    /// account and its ProgramData are read in one finalized bank, so the
    /// binary that is checked is the one that held the record: an upgrade
    /// changes ProgramData and can leave the program account as it was.
    /// Then the genesis. Fails closed.
    pub async fn record(&self, name: &str) -> Result<NameRecord, RegistryFailure> {
        self.record_at(name, None).await
    }

    /// `record`, read from a bank not older than `min_slot`.
    pub async fn record_at(
        &self,
        name: &str,
        min_slot: Option<u64>,
    ) -> Result<NameRecord, RegistryFailure> {
        let mut records = self.records_at(&[name], min_slot).await?;
        records.pop().unwrap_or(Err(RegistryFailure::Unavailable))
    }

    /// The records of `names` in their order, all read in one request from
    /// one bank with the program and its ProgramData, which are checked once
    /// for all of them, as is the genesis (ADR-0078). What is `Invalid` for
    /// one name is in its place; anything else fails the reading.
    async fn records_at(
        &self,
        names: &[&str],
        min_slot: Option<u64>,
    ) -> Result<Vec<Result<NameRecord, RegistryFailure>>, RegistryFailure> {
        use base64::{engine::general_purpose::STANDARD, Engine};
        use RegistryFailure::{Invalid, Unavailable};
        let v2 = self.net.v2.as_ref().ok_or(Unavailable)?;
        let decode = paranoid_key_protocol::identity_v3::base58_decode32;
        let program = decode(v2.program).map_err(|_| Unavailable)?;
        let addresses = names
            .iter()
            .map(|name| match name_address(&program, name) {
                Ok((address, _)) => Ok(base58_encode(&address)),
                Err(_) => Err(Invalid),
            })
            .collect::<Result<Vec<String>, RegistryFailure>>()?;
        let mut keys: Vec<&str> = addresses.iter().map(String::as_str).collect();
        keys.extend([v2.program, v2.programdata]);
        let data = |account: &Value, expected_owner: &str| -> Result<Vec<u8>, RegistryFailure> {
            if account["owner"] != expected_owner || account["data"][1] != "base64" {
                return Err(Invalid);
            }
            let encoded = account["data"][0].as_str().ok_or(Invalid)?;
            STANDARD.decode(encoded).map_err(|_| Invalid)
        };
        let snapshot = self
            .accounts(
                &keys,
                programdata_cap(v2.sbf_size + V2_ZERO_TAIL) + names.len() * RECORD_CAP,
                min_slot,
            )
            .await?;
        let (accounts, deployed) = snapshot.split_at(names.len());
        let records: Vec<Result<NameRecord, RegistryFailure>> = names
            .iter()
            .zip(accounts)
            .map(|(name, account)| {
                if account.is_null() || account["executable"] != false {
                    return Err(Invalid);
                }
                NameRecord::parse(&program, name, &data(account, v2.program)?).map_err(|_| Invalid)
            })
            .collect();
        // Without a record there is nothing the program has to answer for.
        if records.iter().any(Result::is_ok) {
            self.deployment_of(&deployed[0], &deployed[1]).await?;
        }
        Ok(records)
    }

    /// The finalized profile of `name` (ADR-0034): the name record, its
    /// profile record and both programs with their ProgramData in one
    /// finalized bank, each program the pinned binary, then the genesis.
    /// `Invalid`: the name has no record. `Unavailable`: the network pins
    /// no profile program, the RPC did not answer, serves another cluster,
    /// or a program is not the pinned one. Fails closed.
    pub async fn profile_record(&self, name: &str) -> Result<ProfileState, RegistryFailure> {
        use base64::{engine::general_purpose::STANDARD, Engine};
        use paranoid_key_protocol::profile_v1::{profile_address, Profile};
        use RegistryFailure::{Invalid, Unavailable};
        let v2 = self.net.v2.as_ref().ok_or(Unavailable)?;
        let pins = self.profile.ok_or(Unavailable)?;
        let decode = paranoid_key_protocol::identity_v3::base58_decode32;
        let registry = decode(v2.program).map_err(|_| Unavailable)?;
        let program = decode(pins.program).map_err(|_| Unavailable)?;
        let (record, _) = name_address(&registry, name).map_err(|_| Invalid)?;
        let (address, _) = profile_address(&program, &record).map_err(|_| Unavailable)?;
        let bytes = |account: &Value| -> Result<Vec<u8>, RegistryFailure> {
            if account["data"][1] != "base64" {
                return Err(Unavailable);
            }
            let encoded = account["data"][0].as_str().ok_or(Unavailable)?;
            STANDARD.decode(encoded).map_err(|_| Unavailable)
        };
        let snapshot = self
            .accounts(
                &[
                    &base58_encode(&record),
                    &base58_encode(&address),
                    pins.program,
                    pins.programdata,
                    v2.program,
                    v2.programdata,
                ],
                programdata_cap(pins.sbf_size) + programdata_cap(v2.sbf_size + V2_ZERO_TAIL),
                None,
            )
            .await?;
        let [name_account, profile_account, code, meta, registry_code, registry_meta] =
            &snapshot[..]
        else {
            return Err(Unavailable);
        };
        // Both programs as pinned, in the bank that holds the records.
        let pinned = |code: &Value, meta: &Value, artifact: Artifact, sha256: &str| {
            let (Some(code_executable), Some(meta_executable)) =
                (code["executable"].as_bool(), meta["executable"].as_bool())
            else {
                return Err(Unavailable);
            };
            if code["owner"] != LOADER || meta["owner"] != LOADER {
                return Err(Unavailable);
            }
            check_artifact(
                artifact,
                &bytes(code)?,
                code_executable,
                &bytes(meta)?,
                meta_executable,
                sha256,
            )
            .then_some(())
            .ok_or(Unavailable)
        };
        pinned(
            code,
            meta,
            Artifact {
                programdata: pins.programdata,
                authority: pins.authority,
                sbf_size: pins.sbf_size,
                zero_tail: 0,
            },
            pins.sbf_sha256,
        )?;
        pinned(
            registry_code,
            registry_meta,
            Artifact {
                programdata: v2.programdata,
                authority: v2.authority,
                sbf_size: v2.sbf_size,
                zero_tail: V2_ZERO_TAIL,
            },
            v2.sbf_sha256,
        )?;
        if name_account.is_null()
            || name_account["executable"] != false
            || name_account["owner"] != v2.program
        {
            return Err(Invalid);
        }
        let named =
            NameRecord::parse(&registry, name, &bytes(name_account)?).map_err(|_| Invalid)?;
        let (serial, avatar) = if profile_account.is_null() {
            (0, None)
        } else {
            if profile_account["executable"] != false {
                return Err(Unavailable);
            }
            let data = bytes(profile_account)?;
            // Lamports sent ahead leave a system account without data: no
            // profile, as the program takes it.
            if profile_account["owner"] == base58_encode(&[0u8; 32]) && data.is_empty() {
                (0, None)
            } else if profile_account["owner"] == pins.program {
                let stored = Profile::parse(&program, &record, &data).map_err(|_| Unavailable)?;
                (stored.serial, stored.avatar)
            } else {
                return Err(Unavailable);
            }
        };
        self.genesis().await?;
        Ok(ProfileState {
            device: named.device,
            generation: named.generation,
            serial,
            avatar,
        })
    }

    /// Whether an endpoint serves this reader's cluster: the first answer
    /// that is the pinned genesis hash will do, one that is not proves
    /// nothing. The feed's reader asks again as it does for every request.
    async fn genesis(&self) -> Result<(), RegistryFailure> {
        let mut attempt = 1;
        loop {
            let pinned = self.net.genesis;
            let found = self
                .ask_all(
                    "getGenesisHash",
                    json!([]),
                    RESPONSE_CAP,
                    None,
                    |_, genesis| (genesis == pinned).then_some(()),
                )
                .await;
            match found {
                Err(RegistryFailure::Unavailable) if attempt < self.attempts => {
                    attempt += 1;
                    tokio::time::sleep(self.pause).await;
                }
                found => return found,
            }
        }
    }

    /// Whether this RPC serves the network of this reader and holds the
    /// pinned registry program: what `record` proves besides the record
    /// itself, without asking for any name. `Unavailable` otherwise.
    pub async fn deployment(&self) -> Result<(), RegistryFailure> {
        let v2 = self.net.v2.as_ref().ok_or(RegistryFailure::Unavailable)?;
        let snapshot = self
            .accounts(
                &[v2.program, v2.programdata],
                programdata_cap(v2.sbf_size + V2_ZERO_TAIL),
                None,
            )
            .await?;
        self.deployment_of(&snapshot[0], &snapshot[1]).await
    }

    /// The genesis of the RPC's cluster, then the program account `code` and
    /// its ProgramData `meta` against the pins. Fails closed.
    async fn deployment_of(&self, code: &Value, meta: &Value) -> Result<(), RegistryFailure> {
        use base64::{engine::general_purpose::STANDARD, Engine};
        use RegistryFailure::Unavailable;
        let v2 = self.net.v2.as_ref().ok_or(Unavailable)?;
        let data = |account: &Value| -> Result<Vec<u8>, RegistryFailure> {
            if account["owner"] != LOADER || account["data"][1] != "base64" {
                return Err(Unavailable);
            }
            let encoded = account["data"][0].as_str().ok_or(Unavailable)?;
            STANDARD.decode(encoded).map_err(|_| Unavailable)
        };
        self.genesis().await?;
        let code_bytes = data(code)?;
        let meta_bytes = data(meta)?;
        // Both flags must be stated: a missing or malformed one proves nothing.
        let (Some(code_executable), Some(meta_executable)) =
            (code["executable"].as_bool(), meta["executable"].as_bool())
        else {
            return Err(Unavailable);
        };
        let pins = Artifact {
            programdata: v2.programdata,
            authority: v2.authority,
            sbf_size: v2.sbf_size,
            zero_tail: V2_ZERO_TAIL,
        };
        if check_artifact(
            pins,
            &code_bytes,
            code_executable,
            &meta_bytes,
            meta_executable,
            v2.sbf_sha256,
        ) {
            Ok(())
        } else {
            Err(Unavailable)
        }
    }
}

impl RegistryVerifier for SolanaRegistry {
    fn verify<'a>(&'a self, name: &'a str, device: [u8; 32], generation: u64) -> Verification<'a> {
        self.verify_at(name, device, generation, None)
    }
    fn profile<'a>(&'a self, name: &'a str) -> ProfileReading<'a> {
        Box::pin(self.profile_record(name))
    }
    fn verify_at<'a>(
        &'a self,
        name: &'a str,
        device: [u8; 32],
        generation: u64,
        min_slot: Option<u64>,
    ) -> Verification<'a> {
        Box::pin(async move {
            let record = self.record_at(name, min_slot).await?;
            if record.device == device && record.generation == generation {
                Ok(())
            } else {
                Err(RegistryFailure::Invalid)
            }
        })
    }
    fn ready(&self) -> Verification<'_> {
        Box::pin(self.deployment())
    }
    fn feed(&self) -> Option<&dyn crate::registry_feed::RegistryFeed> {
        match &self.feeder {
            Some(feeder) if self.followed && self.net.v2.is_some() => {
                Some(feeder.as_ref() as &dyn crate::registry_feed::RegistryFeed)
            }
            _ => None,
        }
    }
}

/// One page of signatures. An entry is about 250 bytes, and it carries the
/// memo of its transaction, as long as a transaction can make it: the bound
/// is for a page of the longest.
const HISTORY_CAP: usize = 16 * 1024 * 1024;
/// One transaction that names the registry program, with its metadata: the
/// inner instructions and the log of any other program it called are in it.
const TRANSACTION_CAP: usize = 8 * 1024 * 1024;

impl crate::registry_feed::RegistryFeed for SolanaRegistry {
    fn records(&self) -> usize {
        self.records
    }
    fn page<'a>(
        &'a self,
        before: Option<&'a str>,
    ) -> crate::registry_feed::Reading<'a, Vec<crate::registry_feed::Entry>> {
        Box::pin(async move {
            use RegistryFailure::Unavailable;
            let v2 = self.net.v2.as_ref().ok_or(Unavailable)?;
            let mut config =
                json!({"limit": crate::registry_feed::PAGE, "commitment": "finalized"});
            if let Some(before) = before {
                config["before"] = json!(before);
            }
            let result = self
                .rpc(
                    "getSignaturesForAddress",
                    json!([v2.program, config]),
                    HISTORY_CAP,
                )
                .await?;
            result
                .as_array()
                .ok_or(Unavailable)?
                .iter()
                .map(|entry| {
                    Ok(crate::registry_feed::Entry {
                        signature: entry["signature"].as_str().ok_or(Unavailable)?.to_owned(),
                        slot: entry["slot"].as_u64().ok_or(Unavailable)?,
                        failed: !entry["err"].is_null(),
                    })
                })
                .collect()
        })
    }

    fn accounts<'a>(
        &'a self,
        signature: &'a str,
    ) -> crate::registry_feed::Reading<'a, Vec<String>> {
        Box::pin(async move {
            use RegistryFailure::Unavailable;
            let result = self
                .rpc(
                    "getTransaction",
                    json!([signature, {"encoding":"json","commitment":"finalized",
                        "maxSupportedTransactionVersion":0}]),
                    TRANSACTION_CAP,
                )
                .await?;
            // A finalized signature whose transaction the node cannot show is
            // a gap: the pass must not go on without it.
            let message = &result["transaction"]["message"];
            let mut keys: Vec<String> = Vec::new();
            for list in [
                &message["accountKeys"],
                &result["meta"]["loadedAddresses"]["writable"],
                &result["meta"]["loadedAddresses"]["readonly"],
            ] {
                if let Some(list) = list.as_array() {
                    for key in list {
                        keys.push(key.as_str().ok_or(Unavailable)?.to_owned());
                    }
                }
            }
            if keys.is_empty() {
                return Err(Unavailable);
            }
            Ok(keys)
        })
    }

    fn current<'a>(
        &'a self,
        names: &'a [&'a str],
        min_slot: Option<u64>,
    ) -> crate::registry_feed::Reading<
        'a,
        Vec<Result<crate::registry_feed::Current, RegistryFailure>>,
    > {
        Box::pin(async move {
            let records = self.records_at(names, min_slot).await?;
            Ok(records
                .into_iter()
                .map(|record| {
                    record.map(|record| crate::registry_feed::Current {
                        device: record.device,
                        generation: record.generation,
                    })
                })
                .collect())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::{check_artifact, PROGRAMDATA_HEADER};
    use paranoid_key_protocol::network::DEVNET;

    /// The Devnet deployment's pins, with no zero bytes allowed after the binary.
    fn pins() -> super::Artifact<'static> {
        let v2 = DEVNET.v2.as_ref().unwrap();
        super::Artifact {
            programdata: v2.programdata,
            authority: v2.authority,
            sbf_size: v2.sbf_size,
            zero_tail: 0,
        }
    }

    fn artifact() -> (Vec<u8>, Vec<u8>, String) {
        use sha2::{Digest, Sha256};
        let v2 = DEVNET.v2.as_ref().unwrap();
        let pd = paranoid_key_protocol::identity_v3::base58_decode32(v2.programdata).unwrap();
        let auth = paranoid_key_protocol::identity_v3::base58_decode32(v2.authority).unwrap();
        let code = [&[2u8, 0, 0, 0][..], &pd[..]].concat();
        let elf: Vec<u8> = (0..v2.sbf_size).map(|i| (i % 251) as u8).collect();
        let mut meta = vec![3u8, 0, 0, 0];
        meta.extend_from_slice(&42u64.to_le_bytes());
        meta.push(1);
        meta.extend_from_slice(&auth);
        meta.extend_from_slice(&elf);
        let sha = format!("{:x}", Sha256::digest(&elf));
        (code, meta, sha)
    }

    #[test]
    fn artifact_check_accepts_exact_layout_and_rejects_each_deviation() {
        let (code, meta, sha) = artifact();
        assert!(check_artifact(pins(), &code, true, &meta, false, &sha));
        assert!(
            !check_artifact(pins(), &code, false, &meta, false, &sha),
            "program not executable"
        );
        assert!(
            !check_artifact(pins(), &code, true, &meta, true, &sha),
            "programdata executable"
        );
        let mut c = code.clone();
        c[0] = 3;
        assert!(
            !check_artifact(pins(), &c, true, &meta, false, &sha),
            "program tag"
        );
        let mut c = code.clone();
        c[20] ^= 1;
        assert!(
            !check_artifact(pins(), &c, true, &meta, false, &sha),
            "programdata address"
        );
        let mut c = code.clone();
        c.push(0);
        assert!(
            !check_artifact(pins(), &c, true, &meta, false, &sha),
            "program length"
        );
        for (index, value, why) in [
            (0, 2u8, "programdata tag"),
            (12, 0, "authority removed"),
            (12, 2, "Option tag 2"),
            (13, 0, "authority byte"),
            (PROGRAMDATA_HEADER, 0xff, "elf byte"),
        ] {
            let mut m = meta.clone();
            m[index] = value;
            assert!(
                !check_artifact(pins(), &code, true, &m, false, &sha),
                "{why}"
            );
        }
        let mut m = meta.clone();
        m.push(0);
        assert!(
            !check_artifact(pins(), &code, true, &m, false, &sha),
            "extended allocation"
        );
        assert!(
            !check_artifact(pins(), &code, true, &meta[..meta.len() - 1], false, &sha),
            "short"
        );
        assert!(
            !check_artifact(
                pins(),
                &code,
                true,
                &meta,
                false,
                DEVNET.v2.as_ref().unwrap().sbf_sha256
            ),
            "wrong artifact"
        );
        // The slot field is not pinned: any deployment slot is accepted.
        let mut m = meta.clone();
        m[4..12].copy_from_slice(&7u64.to_le_bytes());
        assert!(check_artifact(pins(), &code, true, &m, false, &sha));
    }

    /// A login whose public endpoints are all refused by pacing does not
    /// wait for the service, whose word alone could prove nothing.
    #[tokio::test]
    async fn a_login_does_not_wait_for_the_service_alone() {
        use super::{RegistryFailure, SolanaRegistry};
        const METHOD: &str = "getMultipleAccounts";
        // Takes connections and never answers.
        let silent = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let net = &paranoid_key_protocol::network::DEVNET;
        let mut registry = SolanaRegistry::new_loopback_fixture(net, "http://127.0.0.1:9/")
            .unwrap()
            .with_mirrors(&["http://127.0.0.1:10/"])
            .unwrap();
        let service = format!("http://{}/", silent.local_addr().unwrap());
        registry.urls.push(service);
        registry.clients.push(registry.http.clone());
        let registry = registry.paced(1).beside_registrar(true);
        assert_eq!(registry.feeder.as_ref().unwrap().records, 10);
        assert_eq!(registry.feeder.as_ref().unwrap().ceiling.1, 70);
        assert_eq!(registry.ceiling, (1, 80));
        // What the feed sends does not spend the logins' share.
        let feeder = registry.feeder.as_ref().unwrap();
        for public in 0..2 {
            assert_eq!(feeder.dispatch(public, METHOD).await, Ok(()));
            assert_eq!(registry.dispatch(public, METHOD).await, Ok(()));
        }
        let started = std::time::Instant::now();
        let refused = registry.record("alice").await.map(|r| r.generation);
        assert_eq!(refused, Err(RegistryFailure::Busy));
        assert!(started.elapsed() < std::time::Duration::from_secs(2));
        // It could have been asked: its own pacing had room.
        assert_eq!(registry.dispatch(2, METHOD).await, Ok(()));
    }

    #[tokio::test]
    async fn fixture_registry_accepts_only_listed_pairs() {
        use super::{FixtureRegistry, RegistryFailure, RegistryVerifier};
        let owner = "n2NGZdM6KZFJE1bBghSapYaMqZM1sb6J1x7CLYei5QJ";
        let r = FixtureRegistry::from_json(&format!("{{\"{owner}\":\"alice_one\"}}")).unwrap();
        let key = paranoid_key_protocol::identity_v3::base58_decode32(owner).unwrap();
        assert_eq!(r.verify("alice_one", key, 1).await, Ok(()));
        assert_eq!(
            r.verify("alice_two", key, 1).await,
            Err(RegistryFailure::Invalid)
        );
        assert!(FixtureRegistry::from_json(&format!("{{\"{owner}\":\"Bad Name\"}}")).is_err());
    }

    #[test]
    fn loopback_fixture_constructor_refuses_remote_hosts() {
        assert!(
            super::SolanaRegistry::new_loopback_fixture(&DEVNET, "http://127.0.0.1:9/").is_ok()
        );
        for bad in [
            "http://api.devnet.solana.com/",
            "http://10.0.0.1/",
            "https://127.0.0.1/",
            "http://127.0.0.1.evil/",
            "http://127.0.0.1:80@evil.com/",
            "http://user@127.0.0.1:9/",
        ] {
            assert!(
                super::SolanaRegistry::new_loopback_fixture(&DEVNET, bad).is_err(),
                "{bad}"
            );
        }
    }

    #[test]
    fn programdata_cap_fits_the_devnet_binary() {
        let size = DEVNET.v2.as_ref().unwrap().sbf_size;
        assert_eq!(super::programdata_cap(size), 116_904 + 16_384);
    }
}
