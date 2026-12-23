//! The registrar of the nickname registry v2 (ADR-0026, ADR-0027).
//!
//! The registry program registers a nickname only when the registrar is the
//! fee payer. This service is that signature: a phone asks for a blockhash,
//! builds the one `Register` message for its master key, name and device key,
//! signs it and sends the signature; the registrar rebuilds the same message
//! from those inputs, checks the master's signature over exactly those bytes,
//! applies its rules and returns its own signature. It never signs bytes
//! supplied by a caller, signs only for blockhashes it handed out itself from
//! the pinned cluster, refuses protected names, and bounds what it spends.
//! What it has signed is kept in a ledger that outlives the process, so a
//! restart does not hand out a fresh budget.
//! Because it rebuilds the message itself, the only message it ever signs is
//! the one in which it is the transaction's fee payer: a transaction paid by
//! anybody else never carries its signature (ADR-0026).
//! The phone assembles and broadcasts the transaction.
use crate::protected_names::protected;
use crate::Failure;
use axum::{extract::State, http::StatusCode, routing::post, Json, Router};
use paranoid_key_protocol::identity_v3::{
    base58_decode32, base58_encode, canonical_name, usable_key,
};
use paranoid_key_protocol::registry_tx;
use ring::signature::{self, Ed25519KeyPair, KeyPair};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// How long a blockhash the registrar handed out is accepted back. A Solana
/// blockhash itself is valid for about a minute.
const BLOCKHASH_SECONDS: u64 = 150;
/// Blockhashes remembered at once; more requests than this in the window are refused.
const BLOCKHASHES: usize = 4096;
/// Distinct transactions one master key may get signed in a day: other names
/// because the first ones were taken, a newer blockhash because the old one
/// expired.
const MAX_SIGNED_PER_MASTER: usize = 6;
/// The ledger forgets what was signed longer ago than this, in seconds.
const DAY: i64 = 86_400;
/// The cluster is checked again when the last check is older than this.
const GENESIS_SECONDS: u64 = 600;

/// What the registrar may spend.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// Signed transactions per rolling hour and per rolling day, all people together.
    pub per_hour: usize,
    pub per_day: usize,
    /// Balance in lamports below which the registrar stops signing.
    pub reserve: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            per_hour: 20,
            per_day: 60,
            reserve: 20_000_000,
        }
    }
}

/// What the registrar may spend on profile photos (ADR-0034): a budget of
/// its own, so that photos never use up registrations and recoveries.
#[derive(Clone, Copy, Debug)]
pub struct ProfileLimits {
    /// `SetProfile` transactions per rolling hour and per rolling day, all
    /// nicknames together.
    pub per_hour: usize,
    pub per_day: usize,
    /// Requests for which the registrar reads the chain in any ten seconds.
    /// Each costs its RPC up to six calls, two of them `getMultipleAccounts`
    /// and one of those with both program binaries; a public RPC counts its
    /// calls by method in such a window, and the rest of the allowance
    /// stays for logins, registrations and the following of the registry.
    pub reads_per_ten_seconds: usize,
}

impl Default for ProfileLimits {
    fn default() -> Self {
        Self {
            per_hour: 20,
            per_day: 100,
            reads_per_ten_seconds: 3,
        }
    }
}

/// A `SetProfile` for the ledger: the nickname's record, the serial the
/// profile gets and whether it sets a photo (not a removal).
#[derive(Clone, Copy, Debug)]
pub struct ProfileCharge<'a> {
    pub record: &'a [u8; 32],
    pub serial: u64,
    pub photo: bool,
    pub digest: &'a [u8; 32],
    /// The last block height at which the message's blockhash is valid, and
    /// the finalized block height now.
    pub last_valid: u64,
    pub height: u64,
}

/// Whether a transaction had been charged before.
#[derive(Debug, PartialEq, Eq)]
pub enum Charge {
    /// This very message was signed before: a lost response, at no new cost.
    Already,
    /// Newly charged against the limits.
    Charged,
}

/// Why the ledger does not charge a transaction.
#[derive(Debug, PartialEq, Eq)]
pub enum Refused {
    /// The master key has had its allowance of signed transactions.
    Used,
    /// The hourly or daily number of all signed transactions is reached.
    Limit,
    /// The ledger cannot be read or written; nothing is signed without it.
    Unavailable,
    /// A `SetProfile` for this nickname and serial was signed for a
    /// blockhash the chain has not left behind yet: it may still land.
    Pending,
}

impl From<Refused> for Failure {
    fn from(refused: Refused) -> Self {
        match refused {
            Refused::Used => Failure(StatusCode::CONFLICT, "registrar_used"),
            Refused::Limit => Failure(StatusCode::TOO_MANY_REQUESTS, "registrar_limit"),
            Refused::Unavailable => unavailable(),
            Refused::Pending => Failure(StatusCode::CONFLICT, "registrar_pending"),
        }
    }
}

/// A `SetProfile` the ledger has charged: the record, the serial, whether
/// it set a photo, when, and the last block height at which its blockhash
/// is valid.
type ProfileRow = (Vec<u8>, i64, bool, i64, i64);

/// The profile rules of the ledger over what it signed for profiles in the
/// last day, and before that as long as its blockhash can still be valid
/// on a chain that stood still: the same message again is free; another message for the same
/// nickname and serial waits until the chain has passed the height at
/// which the first one's blockhash expires (`height` is the finalized block
/// height), so that two of them can never both land; a nickname gets one
/// new photo a day (a removal, and the same serial again, are not a new
/// photo); and all profiles together have their own hourly and daily
/// number.
fn decide_profile(
    rows: &[ProfileRow],
    charge: &ProfileCharge<'_>,
    limits: ProfileLimits,
    now: i64,
) -> Result<(), Refused> {
    let record = charge.record.as_slice();
    let serial = charge.serial as i64;
    let mine = || rows.iter().filter(|(r, ..)| r.as_slice() == record);
    // Whatever its age: a row is kept until the chain has left it behind.
    if mine().any(|(_, s, _, _, last)| *s == serial && *last >= charge.height as i64) {
        return Err(Refused::Pending);
    }
    // The numbers count the last day only.
    let recent = |at: &i64| now - at < DAY;
    if charge.photo && mine().any(|(_, s, photo, at, _)| *photo && *s != serial && recent(at)) {
        return Err(Refused::Used);
    }
    let hour = rows
        .iter()
        .filter(|(_, _, _, at, _)| now - at < 3600)
        .count();
    let day = rows.iter().filter(|(_, _, _, at, _)| recent(at)).count();
    if hour >= limits.per_hour || day >= limits.per_day {
        return Err(Refused::Limit);
    }
    Ok(())
}

/// How long after its answer the registrar sends a completion it signed:
/// a transaction the asker sent at once is in a confirmed bank by then, so
/// the node that checks the registrar's copy sees the request carried out.
const FINISH_AFTER: Duration = Duration::from_secs(5);
/// A completion is signed only while its blockhash has this many blocks of
/// life left, by the height of the confirmed bank: the registrar's own send
/// comes `FINISH_AFTER` later (13 blocks at their fastest) and the node
/// must still pass it on.
const FINISH_BLOCKS: u64 = 40;

/// Whether a blockhash that is valid up to block height `last_valid` leaves
/// a completion signed at block height `height` the time to be sent.
fn lasting(last_valid: u64, height: u64) -> bool {
    last_valid.saturating_sub(height) >= FINISH_BLOCKS
}

pub type Charging<'a> = Pin<Box<dyn Future<Output = Result<Charge, Refused>> + Send + 'a>>;

/// What the registrar has signed in the last day: every distinct message is a
/// transaction that can be broadcast and cost the registrar a fee, so each is
/// charged once, durably, before its signature leaves the registrar.
pub trait Ledger: Send + Sync + 'static {
    /// Charges the message with SHA-256 `digest` for `master`, unless it is
    /// charged already. Refuses with `registrar_used` when the master key has
    /// had its allowance and with `registrar_limit` when the hourly or daily
    /// number of all charges is reached.
    fn charge<'a>(
        &'a self,
        master: &'a [u8; 32],
        digest: &'a [u8; 32],
        limits: Limits,
        now: i64,
    ) -> Charging<'a>;

    /// Charges a `SetProfile` against the profile budget (`decide_profile`),
    /// unless the same message is charged already. A ledger that keeps no
    /// profiles signs none.
    fn charge_profile<'a>(
        &'a self,
        charge: ProfileCharge<'a>,
        limits: ProfileLimits,
        now: i64,
    ) -> Charging<'a> {
        let _ = (charge, limits, now);
        Box::pin(async { Err(Refused::Unavailable) })
    }
}

fn decide(of_master: usize, hour: usize, day: usize, limits: Limits) -> Result<(), Refused> {
    if of_master >= MAX_SIGNED_PER_MASTER {
        return Err(Refused::Used);
    }
    if hour >= limits.per_hour || day >= limits.per_day {
        return Err(Refused::Limit);
    }
    Ok(())
}

/// A ledger in memory, lost with the process: for tests of the rules only.
#[derive(Default)]
pub struct Volatile(Mutex<Vec<Signed>>, Mutex<Vec<ProfileSigned>>);

/// A charged `SetProfile`: the digest of its message, the record, the
/// serial, whether it set a photo, when.
type ProfileSigned = ([u8; 32], ProfileRow);

/// A charged transaction: its master key, the digest of its message, when.
type Signed = ([u8; 32], [u8; 32], i64);

impl Ledger for Volatile {
    fn charge<'a>(
        &'a self,
        master: &'a [u8; 32],
        digest: &'a [u8; 32],
        limits: Limits,
        now: i64,
    ) -> Charging<'a> {
        Box::pin(async move {
            let mut rows = self.0.lock().map_err(|_| Refused::Unavailable)?;
            rows.retain(|(_, _, at)| now - at < DAY);
            if rows.iter().any(|(_, d, _)| d == digest) {
                return Ok(Charge::Already);
            }
            decide(
                rows.iter().filter(|(m, _, _)| m == master).count(),
                rows.iter().filter(|(_, _, at)| now - at < 3600).count(),
                rows.len(),
                limits,
            )?;
            rows.push((*master, *digest, now));
            Ok(Charge::Charged)
        })
    }

    fn charge_profile<'a>(
        &'a self,
        charge: ProfileCharge<'a>,
        limits: ProfileLimits,
        now: i64,
    ) -> Charging<'a> {
        Box::pin(async move {
            let mut rows = self.1.lock().map_err(|_| Refused::Unavailable)?;
            // A row goes when it is a day old and the chain has passed its
            // blockhash: until then it still holds its serial.
            let height = charge.height as i64;
            rows.retain(|(_, (_, _, _, at, last))| now - at < DAY || *last >= height);
            if rows.iter().any(|(d, _)| d == charge.digest) {
                return Ok(Charge::Already);
            }
            let kept: Vec<_> = rows.iter().map(|(_, row)| row.clone()).collect();
            decide_profile(&kept, &charge, limits, now)?;
            rows.push((
                *charge.digest,
                (
                    charge.record.to_vec(),
                    charge.serial as i64,
                    charge.photo,
                    now,
                    charge.last_valid.min(i64::MAX as u64) as i64,
                ),
            ));
            Ok(Charge::Charged)
        })
    }
}

/// The two ledger tables, created where there are none.
pub const LEDGER_SCHEMA: &str = "CREATE TABLE IF NOT EXISTS public.registrar_signed (
       digest TEXT PRIMARY KEY, master TEXT NOT NULL, at BIGINT NOT NULL);
     CREATE INDEX IF NOT EXISTS registrar_signed_master ON public.registrar_signed(master);
     CREATE INDEX IF NOT EXISTS registrar_signed_at ON public.registrar_signed(at);
     CREATE TABLE IF NOT EXISTS public.registrar_profile_signed (
       digest TEXT PRIMARY KEY, record BYTEA NOT NULL, serial BIGINT NOT NULL,
       photo BOOLEAN NOT NULL, at BIGINT NOT NULL, last_valid BIGINT NOT NULL);
     CREATE INDEX IF NOT EXISTS registrar_profile_signed_record
       ON public.registrar_profile_signed(record)";

/// The ledger in the server's database. It uses the database clock, so the
/// windows hold across restarts and do not depend on this process.
pub struct Stored(sqlx::PgPool);

impl Stored {
    /// Uses the ledger in `pool`. With `lay_out` (a chat server's own
    /// registrar) it first creates the ledger tables the database has none
    /// of yet; `paranoid-registrar` never does, its ledger is made once by
    /// `create-ledger`.
    pub async fn open(pool: sqlx::PgPool, lay_out: bool) -> Result<Self, sqlx::Error> {
        if lay_out {
            sqlx::raw_sql(LEDGER_SCHEMA).execute(&pool).await?;
        }
        Ok(Self(pool))
    }
}

fn storage(_: sqlx::Error) -> Refused {
    Refused::Unavailable
}

impl Ledger for Stored {
    fn charge<'a>(
        &'a self,
        master: &'a [u8; 32],
        digest: &'a [u8; 32],
        limits: Limits,
        _: i64,
    ) -> Charging<'a> {
        Box::pin(async move {
            let hex =
                |bytes: &[u8; 32]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
            let (master, digest) = (hex(master), hex(digest));
            let mut tx = self.0.begin().await.map_err(storage)?;
            sqlx::query("SET LOCAL synchronous_commit=on")
                .execute(&mut *tx)
                .await
                .map_err(storage)?;
            // One charge at a time: the counts below and the insert are one decision.
            sqlx::query("SELECT pg_advisory_xact_lock(7265676973747261)")
                .execute(&mut *tx)
                .await
                .map_err(storage)?;
            let now: i64 =
                sqlx::query_scalar("SELECT floor(extract(epoch FROM clock_timestamp()))::bigint")
                    .fetch_one(&mut *tx)
                    .await
                    .map_err(storage)?;
            sqlx::query("DELETE FROM public.registrar_signed WHERE at <= $1")
                .bind(now - DAY)
                .execute(&mut *tx)
                .await
                .map_err(storage)?;
            let known: bool = sqlx::query_scalar(
                "SELECT EXISTS(SELECT 1 FROM public.registrar_signed WHERE digest=$1)",
            )
            .bind(&digest)
            .fetch_one(&mut *tx)
            .await
            .map_err(storage)?;
            if known {
                tx.commit().await.map_err(storage)?;
                return Ok(Charge::Already);
            }
            let (of_master, hour, day): (i64, i64, i64) = sqlx::query_as(
                "SELECT count(*) FILTER (WHERE master=$1), count(*) FILTER (WHERE at > $2), count(*) FROM public.registrar_signed",
            )
            .bind(&master)
            .bind(now - 3600)
            .fetch_one(&mut *tx)
            .await
            .map_err(storage)?;
            decide(of_master as usize, hour as usize, day as usize, limits)?;
            sqlx::query("INSERT INTO public.registrar_signed(digest,master,at) VALUES($1,$2,$3)")
                .bind(&digest)
                .bind(&master)
                .bind(now)
                .execute(&mut *tx)
                .await
                .map_err(storage)?;
            // Durable before the signature is returned.
            tx.commit().await.map_err(storage)?;
            Ok(Charge::Charged)
        })
    }

    fn charge_profile<'a>(
        &'a self,
        charge: ProfileCharge<'a>,
        limits: ProfileLimits,
        _: i64,
    ) -> Charging<'a> {
        Box::pin(async move {
            let digest: String = charge.digest.iter().map(|b| format!("{b:02x}")).collect();
            let mut tx = self.0.begin().await.map_err(storage)?;
            sqlx::query("SET LOCAL synchronous_commit=on")
                .execute(&mut *tx)
                .await
                .map_err(storage)?;
            // The same lock as for the other charges: one decision at a time.
            sqlx::query("SELECT pg_advisory_xact_lock(7265676973747261)")
                .execute(&mut *tx)
                .await
                .map_err(storage)?;
            let now: i64 =
                sqlx::query_scalar("SELECT floor(extract(epoch FROM clock_timestamp()))::bigint")
                    .fetch_one(&mut *tx)
                    .await
                    .map_err(storage)?;
            // A row goes when it is a day old and the chain has passed its
            // blockhash: until then it still holds its serial.
            sqlx::query(
                "DELETE FROM public.registrar_profile_signed WHERE at <= $1 AND last_valid < $2",
            )
            .bind(now - DAY)
            .bind(charge.height.min(i64::MAX as u64) as i64)
            .execute(&mut *tx)
            .await
            .map_err(storage)?;
            let known: bool = sqlx::query_scalar(
                "SELECT EXISTS(SELECT 1 FROM public.registrar_profile_signed WHERE digest=$1)",
            )
            .bind(&digest)
            .fetch_one(&mut *tx)
            .await
            .map_err(storage)?;
            if known {
                tx.commit().await.map_err(storage)?;
                return Ok(Charge::Already);
            }
            // The rows of the last day, at most `per_day`, and the few
            // older ones whose blockhash the chain has not left behind.
            let rows: Vec<ProfileRow> = sqlx::query_as(
                "SELECT record,serial,photo,at,last_valid FROM public.registrar_profile_signed",
            )
            .fetch_all(&mut *tx)
            .await
            .map_err(storage)?;
            decide_profile(&rows, &charge, limits, now)?;
            sqlx::query("INSERT INTO public.registrar_profile_signed(digest,record,serial,photo,at,last_valid) VALUES($1,$2,$3,$4,$5,$6)")
                .bind(&digest)
                .bind(charge.record.as_slice())
                .bind(charge.serial as i64)
                .bind(charge.photo)
                .bind(now)
                .bind(charge.last_valid.min(i64::MAX as u64) as i64)
                .execute(&mut *tx)
                .await
                .map_err(storage)?;
            tx.commit().await.map_err(storage)?;
            Ok(Charge::Charged)
        })
    }
}

#[derive(Default)]
struct State_ {
    /// Blockhashes handed out and when, on the monotonic clock: a step of the
    /// host's wall clock neither revives an old blockhash nor retires a new
    /// one. Not kept across a restart: a phone then simply asks for a new one.
    issued: HashMap<[u8; 32], Instant>,
    /// The last block height at which each of them is valid, as the RPC
    /// said when it was handed out.
    last_valid: HashMap<[u8; 32], u64>,
    /// The completions that are sent or about to be, by their signature,
    /// and when that was noted (`Registrar::plan`).
    planned: HashMap<[u8; 64], Instant>,
    /// When the RPC's cluster was last seen to be the pinned one.
    genesis_checked: Option<Instant>,
    /// When the chain was read for a `SetProfile`, within the last ten
    /// seconds.
    profile_reads: Vec<Instant>,
    /// Set when the operator told the registrar to drain (`drain`): from
    /// then on it hands out no blockhash. The instant is when the window of
    /// the last blockhash it handed out ends.
    draining: Option<Instant>,
}

pub struct Registrar {
    key: Ed25519KeyPair,
    registrar: [u8; 32],
    program: [u8; 32],
    genesis: String,
    rpc: String,
    http: reqwest::Client,
    limits: Limits,
    ledger: Box<dyn Ledger>,
    state: Mutex<State_>,
    /// The profile program the registrar pays `SetProfile` for, where the
    /// network has one (ADR-0034), and the budget for it.
    profile: Option<ProfilePins>,
    profile_limits: ProfileLimits,
    /// How long after its answer the registrar sends a completion it signed
    /// (`complete`): `FINISH_AFTER`, unless a test sets it.
    finish_after: Duration,
    /// Requests that may sign, in progress (`signing`): a draining
    /// registrar is drained only once none is left.
    signing: Arc<AtomicUsize>,
}

/// One request, counted until its answer has been sent
/// (`Registrar::signing`).
struct Signing(Arc<AtomicUsize>);
impl Drop for Signing {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// What the registrar pays `SetProfile` for: the profile program's address
/// and pins, and the pins of the registry program whose records name the
/// device keys.
#[derive(Clone, Copy)]
struct ProfilePins {
    program: [u8; 32],
    pins: &'static paranoid_key_protocol::network::ProfileProgram,
    registry: &'static paranoid_key_protocol::network::RegistryV2,
}

/// Largest RPC answer the registrar reads when it expects no binary.
const SMALL_ANSWER: usize = 65_536;

/// A `SetProfile` a phone asks the registrar to pay for: the nickname's
/// device key sets the digest of its photo's manifest (`None` removes the
/// photo) at the serial the profile gets.
pub(crate) struct ProfileChange<'a> {
    pub(crate) name: &'a str,
    pub(crate) device: [u8; 32],
    pub(crate) avatar: Option<[u8; 32]>,
    pub(crate) serial: u64,
    pub(crate) blockhash: [u8; 32],
    pub(crate) device_signature: [u8; 64],
}

/// A registration a phone asks the registrar to approve.
pub(crate) struct Request<'a> {
    pub(crate) master: [u8; 32],
    pub(crate) name: &'a str,
    pub(crate) device: [u8; 32],
    pub(crate) blockhash: [u8; 32],
    pub(crate) master_signature: [u8; 64],
}

/// A change to an existing nickname that the registrar is asked to pay for.
pub(crate) struct Change<'a> {
    pub(crate) name: &'a str,
    pub(crate) blockhash: [u8; 32],
    pub(crate) kind: Kind,
}

pub(crate) enum Kind {
    /// The master key names a new device; `pending` is the requested master
    /// of a pending request, which the recovery drops.
    Recover {
        master: [u8; 32],
        device: [u8; 32],
        pending: Option<[u8; 32]>,
        master_signature: [u8; 64],
    },
    /// The device key asks for a new master key, which signs as well.
    Request {
        device: [u8; 32],
        new_master: [u8; 32],
        device_signature: [u8; 64],
        new_master_signature: [u8; 64],
    },
    /// The master key cancels the pending request for `new_master`.
    Cancel {
        master: [u8; 32],
        new_master: [u8; 32],
        master_signature: [u8; 64],
    },
    /// Anyone completes a request whose delay has passed.
    Finish {
        old_master: [u8; 32],
        new_master: [u8; 32],
    },
}

fn bad(code: &'static str) -> Failure {
    Failure(StatusCode::BAD_REQUEST, code)
}

impl Registrar {
    /// `keypair_json` is a Solana CLI keypair file: a JSON array of 64 bytes.
    /// Its public key must be `registrar`, the key compiled into the program
    /// at `program`: any other key would sign transactions the program
    /// refuses. Never logged.
    pub fn new(
        keypair_json: &str,
        program: &str,
        registrar: &str,
        genesis: &str,
        rpc: &str,
        limits: Limits,
        ledger: Box<dyn Ledger>,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        if !rpc.starts_with("https://") {
            return Err("registrar RPC must be HTTPS".into());
        }
        Self::build(
            keypair_json,
            program,
            registrar,
            genesis,
            rpc,
            limits,
            ledger,
        )
    }

    /// `new` for a plain-HTTP RPC on an IPv4 loopback literal, for tests that
    /// stand an RPC up locally. The runtime only calls `new`.
    pub fn new_loopback_fixture(
        keypair_json: &str,
        program: &str,
        registrar: &str,
        genesis: &str,
        rpc: &str,
        limits: Limits,
        ledger: Box<dyn Ledger>,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        let parsed = reqwest::Url::parse(rpc)?;
        let loopback = parsed
            .host_str()
            .and_then(|host| host.parse::<std::net::Ipv4Addr>().ok())
            .is_some_and(|ip| ip.is_loopback());
        if parsed.scheme() != "http" || !loopback {
            return Err("loopback fixture only".into());
        }
        Self::build(
            keypair_json,
            program,
            registrar,
            genesis,
            rpc,
            limits,
            ledger,
        )
    }

    fn build(
        keypair_json: &str,
        program: &str,
        registrar: &str,
        genesis: &str,
        rpc: &str,
        limits: Limits,
        ledger: Box<dyn Ledger>,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        let bytes: Vec<u8> =
            serde_json::from_str(keypair_json).map_err(|_| "invalid registrar keypair")?;
        if bytes.len() != 64 {
            return Err("invalid registrar keypair".into());
        }
        let key = Ed25519KeyPair::from_seed_and_public_key(&bytes[..32], &bytes[32..])
            .map_err(|_| "invalid registrar keypair")?;
        let pinned = base58_decode32(registrar).map_err(|_| "invalid registrar pin")?;
        if key.public_key().as_ref() != pinned {
            return Err("the keypair is not the registrar of this program".into());
        }
        Ok(Self {
            key,
            registrar: pinned,
            program: base58_decode32(program).map_err(|_| "invalid program pin")?,
            genesis: genesis.into(),
            rpc: rpc.into(),
            http: reqwest::Client::builder()
                .timeout(Duration::from_secs(10))
                .redirect(reqwest::redirect::Policy::none())
                .build()?,
            limits,
            ledger,
            state: Mutex::new(State_::default()),
            profile: None,
            profile_limits: ProfileLimits::default(),
            finish_after: FINISH_AFTER,
            signing: Arc::new(AtomicUsize::new(0)),
        })
    }

    /// The registrar also pays `SetProfile` of the profile program pinned in
    /// `pins`, within `limits`. `registry` are the pins of the registry
    /// program this registrar is of.
    pub fn with_profile(
        mut self,
        pins: &'static paranoid_key_protocol::network::ProfileProgram,
        registry: &'static paranoid_key_protocol::network::RegistryV2,
        limits: ProfileLimits,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        let program = base58_decode32(pins.program).map_err(|_| "invalid profile program pin")?;
        if program == self.program || program == self.registrar {
            return Err("the profile program must be a program of its own".into());
        }
        if base58_decode32(registry.program).ok() != Some(self.program) {
            return Err("the registry pins are not of this registrar's program".into());
        }
        self.profile = Some(ProfilePins {
            program,
            pins,
            registry,
        });
        self.profile_limits = limits;
        Ok(self)
    }

    pub fn address(&self) -> String {
        base58_encode(&self.registrar)
    }

    /// Stops handing out blockhashes, for good, before the registrar stops
    /// (ADR-0049): `/v4/registrar/prepare` answers `503 registrar_draining`,
    /// while a request with a blockhash handed out before is still signed
    /// within that blockhash's window. Returns how long after now the last
    /// such window ends (nothing when none is still open), or `None` when
    /// the registrar was draining already.
    pub fn drain(&self) -> Option<Duration> {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.draining.is_some() {
            return None;
        }
        let now = Instant::now();
        let last = state
            .issued
            .values()
            .copied()
            .filter(|issued| in_window(*issued, now))
            .max();
        let until = last.map_or(now, |issued| {
            issued + Duration::from_secs(BLOCKHASH_SECONDS)
        });
        state.draining = Some(until);
        Some(until.saturating_duration_since(now))
    }

    /// Counts a request until it ends (`counted`: until its answer has been
    /// sent). Once a draining registrar's last blockhash window has passed,
    /// nothing it handed out can be signed any more, and a new request is
    /// refused at once, so the count only falls from then on.
    fn signing(&self) -> Result<Signing, Failure> {
        self.signing.fetch_add(1, Ordering::SeqCst);
        let signing = Signing(self.signing.clone());
        let drained = self
            .state
            .lock()
            .map_err(|_| unavailable())?
            .draining
            .is_some_and(|until| Instant::now() >= until);
        if drained {
            return Err(draining());
        }
        Ok(signing)
    }

    /// Sends a completion it signed this long after the answer, in place
    /// of `FINISH_AFTER`.
    pub fn finishing_after(mut self, wait: Duration) -> Self {
        self.finish_after = wait;
        self
    }

    /// Notes that the completion with `signature` is to be sent, and tells
    /// whether it was not noted before: the same message asked for again is
    /// the same signature and is sent once. Kept for as long as a blockhash
    /// may be signed for, and not across a restart, after which a message
    /// asked for again is sent once more.
    fn plan(&self, signature: &[u8; 64], now: Instant) -> bool {
        let Ok(mut state) = self.state.lock() else {
            return false;
        };
        state.planned.retain(|_, planned| in_window(*planned, now));
        state.planned.insert(*signature, now).is_none()
    }

    /// Fails with `blockhash_expired` unless `blockhash` leaves a
    /// completion the time to be sent (`lasting`), by the height of the
    /// confirmed bank: the registrar sends a completion itself (`complete`),
    /// and one whose blockhash is near its end would be charged and never
    /// sent. `min_slot` is the newest slot this request has read a bank of.
    /// A blockhash handed out without a height never counts as expired.
    async fn lasts(&self, blockhash: &[u8; 32], at: Instant, min_slot: u64) -> Result<(), Failure> {
        let last_valid = {
            let state = self.state.lock().map_err(|_| unavailable())?;
            // Only for a blockhash the registrar handed out, as `signed`
            // checks again before it charges.
            if !state
                .issued
                .get(blockhash)
                .is_some_and(|issued| in_window(*issued, at))
            {
                return Err(bad("unknown_blockhash"));
            }
            state.last_valid.get(blockhash).copied()
        };
        let Some(last_valid) = last_valid else {
            return Ok(());
        };
        // Not from a bank older than the one this request has already
        // read: a node that lags behind would show the blockhash more life
        // than it has.
        let epoch = self
            .rpc(
                "getEpochInfo",
                json!([{"commitment":"confirmed","minContextSlot":min_slot}]),
            )
            .await?;
        if epoch["absoluteSlot"]
            .as_u64()
            .is_none_or(|slot| slot < min_slot)
        {
            return Err(unavailable());
        }
        let height = epoch["blockHeight"].as_u64().ok_or_else(unavailable)?;
        match lasting(last_valid, height) {
            true => Ok(()),
            false => Err(bad("blockhash_expired")),
        }
    }

    /// Counts what a request that was let in still does after its answer.
    fn continued(&self) -> Signing {
        self.signing.fetch_add(1, Ordering::SeqCst);
        Signing(self.signing.clone())
    }

    /// Requests in progress, their answers included.
    pub fn in_flight(&self) -> usize {
        self.signing.load(Ordering::SeqCst)
    }

    /// Fails while the registrar is draining: it hands out no blockhash,
    /// and asks the RPC for none.
    fn handing_out(&self) -> Result<(), Failure> {
        match self.state.lock().map_err(|_| unavailable())?.draining {
            Some(_) => Err(draining()),
            None => Ok(()),
        }
    }

    /// What needs neither the network nor the ledger: the message of
    /// `change` as the registrar builds it, with itself as fee payer and
    /// one instruction of the pinned profile program, the device key's
    /// signature over exactly those bytes, and a blockhash the registrar
    /// handed out. A request that fails here costs the registrar no RPC
    /// call. Returns the message and the last block height at which its
    /// blockhash is valid.
    pub(crate) fn checked_profile(
        &self,
        change: &ProfileChange<'_>,
        at: Instant,
    ) -> Result<(Vec<u8>, u64), Failure> {
        let Some(ProfilePins { program, .. }) = self.profile else {
            return Err(Failure(StatusCode::NOT_FOUND, "profile_unavailable"));
        };
        canonical_name(change.name).map_err(|_| bad("invalid_name"))?;
        if !usable_key(&change.device) || change.device == self.registrar {
            return Err(bad("invalid_device"));
        }
        let message = paranoid_key_protocol::profile_v1::set_profile(
            &program,
            &self.program,
            &self.registrar,
            &change.device,
            change.name,
            change.avatar.as_ref(),
            change.serial,
            &change.blockhash,
        )
        .map_err(|_| bad("invalid_request"))?;
        signature::UnparsedPublicKey::new(&signature::ED25519, change.device)
            .verify(&message, &change.device_signature)
            .map_err(|_| bad("invalid_signature"))?;
        let state = self.state.lock().map_err(|_| unavailable())?;
        let fresh = state
            .issued
            .get(&change.blockhash)
            .is_some_and(|issued| in_window(*issued, at));
        if !fresh {
            return Err(bad("unknown_blockhash"));
        }
        // A blockhash handed out without a height never counts as expired.
        let last_valid = state
            .last_valid
            .get(&change.blockhash)
            .copied()
            .unwrap_or(u64::MAX);
        Ok((message, last_valid))
    }

    /// The registrar's signature as fee payer of one `SetProfile` (ADR-0034,
    /// point 5): everything `checked_profile` requires, then the charge to
    /// the profile budget of its ledger. `height` is the finalized block
    /// height: a message whose blockhash the chain has already left behind
    /// is refused before anything is charged, and it decides whether an
    /// earlier message for the same serial can still land. That the chain
    /// lets the instruction succeed is checked before (`profile_due`).
    pub(crate) async fn pay_profile(
        &self,
        change: &ProfileChange<'_>,
        at: Instant,
        now: i64,
        height: u64,
    ) -> Result<[u8; 64], Failure> {
        let (message, last_valid) = self.checked_profile(change, at)?;
        if height > last_valid {
            return Err(bad("blockhash_expired"));
        }
        let (record, _) =
            paranoid_key_protocol::registry_v2::name_address(&self.program, change.name)
                .map_err(|_| bad("invalid_name"))?;
        use sha2::{Digest, Sha256};
        let digest: [u8; 32] = Sha256::digest(&message).into();
        self.ledger
            .charge_profile(
                ProfileCharge {
                    record: &record,
                    serial: change.serial,
                    photo: change.avatar.is_some(),
                    digest: &digest,
                    last_valid,
                    height,
                },
                self.profile_limits,
                now,
            )
            .await?;
        Ok(self
            .key
            .sign(&message)
            .as_ref()
            .try_into()
            .expect("Ed25519 signature"))
    }

    /// Takes one of the chain readings for a `SetProfile` that ten seconds
    /// allow, before any RPC call is made for the request.
    pub(crate) fn take_profile_read(&self, at: Instant) -> Result<(), Failure> {
        let mut state = self.state.lock().map_err(|_| unavailable())?;
        state
            .profile_reads
            .retain(|read| at.saturating_duration_since(*read) < Duration::from_secs(10));
        if state.profile_reads.len() >= self.profile_limits.reads_per_ten_seconds {
            return Err(Failure(StatusCode::TOO_MANY_REQUESTS, "registrar_limit"));
        }
        state.profile_reads.push(at);
        Ok(())
    }

    /// Fails unless the finalized chain lets `change` succeed and runs the
    /// pinned code. Returns the finalized block height, read first together
    /// with its slot, and the accounts are required from a bank at least
    /// that new: a `SetProfile` that landed before that height is in what
    /// is read.
    ///
    /// Two readings. The small one names who asks: the name record must
    /// name the request's device key, and the profile record must either
    /// not be there (no account, or lamports somebody sent ahead to the
    /// address) with `change` setting a photo at serial 1, or be there at
    /// the serial before and, for a removal, hold a photo. Only a request
    /// that passes it costs the large one: the same two records together
    /// with both programs and their data accounts, from one answer. The
    /// registry program and the profile program must be exactly their
    /// pinned deployments (address, upgrade authority, binary), and the
    /// records are judged again as that answer has them. The registrar
    /// trusts a device key only from the registry code it knows, and its
    /// signature makes it a writable signer of the profile program, so it
    /// signs only while both are the code it knows.
    async fn profile_due(&self, change: &ProfileChange<'_>) -> Result<u64, Failure> {
        use crate::identity_v3::{check_artifact, programdata_cap, Artifact, V2_ZERO_TAIL};
        use base64::{engine::general_purpose::STANDARD, Engine};
        use paranoid_key_protocol::network::LOADER;
        use paranoid_key_protocol::profile_v1::{profile_address, Profile};
        use paranoid_key_protocol::registry_v2::{name_address, NameRecord};
        let Some(ProfilePins {
            program,
            pins,
            registry,
        }) = self.profile
        else {
            return Err(Failure(StatusCode::NOT_FOUND, "profile_unavailable"));
        };
        let refused = |code| Failure(StatusCode::CONFLICT, code);
        let (record, _) =
            name_address(&self.program, change.name).map_err(|_| bad("invalid_name"))?;
        let (address, _) = profile_address(&program, &record).map_err(|_| bad("invalid_name"))?;
        // The bytes of an account, encoded as asked.
        let raw = |account: &Value| {
            if account["data"][1] != "base64" {
                return Err(unavailable());
            }
            account["data"][0]
                .as_str()
                .and_then(|text| STANDARD.decode(text).ok())
                .ok_or_else(unavailable)
        };
        // The bytes of a record: an account stated not to be executable.
        let data = |account: &Value| {
            if account["executable"] != false {
                return Err(unavailable());
            }
            raw(account)
        };
        let stated = |account: &Value| account["executable"].as_bool().ok_or_else(unavailable);
        // Whether the two records let the instruction succeed.
        let judge = |name_account: &Value, profile_account: &Value| -> Result<(), Failure> {
            if name_account.is_null() || name_account["owner"] != base58_encode(&self.program) {
                return Err(refused("not_current_device"));
            }
            let name = NameRecord::parse(&self.program, change.name, &data(name_account)?)
                .map_err(|_| refused("not_current_device"))?;
            if name.device != change.device {
                return Err(refused("not_current_device"));
            }
            // What the program takes for no profile: no account at the
            // address, or one of the system program without data.
            let vacant = profile_account.is_null()
                || (profile_account["owner"] == base58_encode(&[0u8; 32])
                    && data(profile_account)?.is_empty());
            if vacant {
                return if change.serial == 1 && change.avatar.is_some() {
                    Ok(())
                } else {
                    Err(refused("serial_mismatch"))
                };
            }
            if profile_account["owner"] != base58_encode(&program) {
                return Err(unavailable());
            }
            let stored = Profile::parse(&program, &record, &data(profile_account)?)
                .map_err(|_| unavailable())?;
            if stored.serial.checked_add(1) != Some(change.serial) {
                return Err(refused("serial_mismatch"));
            }
            if change.avatar.is_none() && stored.avatar.is_none() {
                return Err(refused("nothing_to_remove"));
            }
            Ok(())
        };
        // The finalized height and its slot from one answer; both account
        // readings must come from a bank at least that new, whichever node
        // of the RPC answers them.
        let epoch = self
            .rpc("getEpochInfo", json!([{"commitment":"finalized"}]))
            .await?;
        let (Some(height), Some(slot)) = (
            epoch["blockHeight"].as_u64(),
            epoch["absoluteSlot"].as_u64(),
        ) else {
            return Err(unavailable());
        };
        let records = [base58_encode(&record), base58_encode(&address)];
        let options = json!({"commitment":"finalized","encoding":"base64","minContextSlot":slot});
        let fresh = |reply: &Value| reply["context"]["slot"].as_u64().is_some_and(|s| s >= slot);
        let reply = self
            .rpc("getMultipleAccounts", json!([records, options]))
            .await?;
        if !fresh(&reply) {
            return Err(unavailable());
        }
        let [name_account, profile_account] = reply["value"]
            .as_array()
            .map(Vec::as_slice)
            .ok_or_else(unavailable)?
        else {
            return Err(unavailable());
        };
        judge(name_account, profile_account)?;
        // The answer with both binaries is bounded by what the pins allow.
        let cap = programdata_cap(pins.sbf_size)
            + programdata_cap(registry.sbf_size + V2_ZERO_TAIL)
            + SMALL_ANSWER;
        let reply = self
            .rpc_capped(
                "getMultipleAccounts",
                json!([
                    [
                        records[0],
                        records[1],
                        pins.program,
                        pins.programdata,
                        registry.program,
                        registry.programdata
                    ],
                    options
                ]),
                cap,
            )
            .await?;
        if !fresh(&reply) {
            return Err(unavailable());
        }
        let [name_account, profile_account, code, meta, registry_code, registry_meta] = reply
            ["value"]
            .as_array()
            .map(Vec::as_slice)
            .ok_or_else(unavailable)?
        else {
            return Err(unavailable());
        };
        let pinned = |code: &Value, meta: &Value, artifact: Artifact, sha256: &str| {
            Ok::<bool, Failure>(
                code["owner"] == LOADER
                    && meta["owner"] == LOADER
                    && check_artifact(
                        artifact,
                        &raw(code)?,
                        stated(code)?,
                        &raw(meta)?,
                        stated(meta)?,
                        sha256,
                    ),
            )
        };
        let profile_artifact = Artifact {
            programdata: pins.programdata,
            authority: pins.authority,
            sbf_size: pins.sbf_size,
            zero_tail: 0,
        };
        let registry_artifact = Artifact {
            programdata: registry.programdata,
            authority: registry.authority,
            sbf_size: registry.sbf_size,
            zero_tail: V2_ZERO_TAIL,
        };
        if !pinned(code, meta, profile_artifact, pins.sbf_sha256)? {
            return Err(Failure(
                StatusCode::SERVICE_UNAVAILABLE,
                "profile_program_changed",
            ));
        }
        if !pinned(
            registry_code,
            registry_meta,
            registry_artifact,
            registry.sbf_sha256,
        )? {
            return Err(Failure(
                StatusCode::SERVICE_UNAVAILABLE,
                "registry_program_changed",
            ));
        }
        judge(name_account, profile_account)?;
        Ok(height)
    }

    /// Remembers a blockhash the registrar is about to hand out at `at`,
    /// without the height at which it expires: for tests of what does not
    /// depend on it.
    #[cfg(test)]
    pub(crate) fn issue(&self, blockhash: [u8; 32], at: Instant) -> Result<(), Failure> {
        self.issue_until(blockhash, at, u64::MAX)
    }

    /// `issue`, with the last block height at which the blockhash is valid.
    pub(crate) fn issue_until(
        &self,
        blockhash: [u8; 32],
        at: Instant,
        last_valid: u64,
    ) -> Result<(), Failure> {
        let mut state = self.state.lock().map_err(|_| unavailable())?;
        if state.draining.is_some() {
            return Err(draining());
        }
        state.issued.retain(|_, issued| in_window(*issued, at));
        let State_ {
            issued,
            last_valid: heights,
            ..
        } = &mut *state;
        heights.retain(|hash, _| issued.contains_key(hash));
        if issued.len() >= BLOCKHASHES && !issued.contains_key(&blockhash) {
            return Err(Failure(StatusCode::TOO_MANY_REQUESTS, "registrar_limit"));
        }
        issued.entry(blockhash).or_insert(at);
        heights.entry(blockhash).or_insert(last_valid);
        Ok(())
    }

    /// The registrar's signature for `request`, or why it refuses. Touches no
    /// network: every rule here depends only on the request and on what the
    /// registrar itself handed out and signed before. Nothing is charged and
    /// nothing is signed for a request the registry program would refuse.
    /// `at` is the monotonic time that decides whether the blockhash is still
    /// within its window; `now` is Unix time for a ledger without a clock of
    /// its own.
    pub(crate) async fn approve(
        &self,
        request: &Request<'_>,
        at: Instant,
        now: i64,
    ) -> Result<[u8; 64], Failure> {
        canonical_name(request.name).map_err(|_| bad("invalid_name"))?;
        // The program's own rules for the keys of a record: both must be keys
        // a key pair can have, and they must differ.
        if !usable_key(&request.master) || request.master == self.registrar {
            return Err(bad("invalid_master"));
        }
        if !usable_key(&request.device)
            || request.device == request.master
            || request.device == self.registrar
        {
            return Err(bad("invalid_device"));
        }
        let message = registry_tx::register(
            &self.program,
            &self.registrar,
            &request.master,
            request.name,
            &request.device,
            &request.blockhash,
        )
        .map_err(|_| bad("invalid_request"))?;
        signature::UnparsedPublicKey::new(&signature::ED25519, request.master)
            .verify(&message, &request.master_signature)
            .map_err(|_| bad("invalid_master_signature"))?;
        if protected(request.name) {
            return Err(Failure(StatusCode::FORBIDDEN, "name_protected"));
        }
        let fresh = self
            .state
            .lock()
            .map_err(|_| unavailable())?
            .issued
            .get(&request.blockhash)
            .is_some_and(|issued| in_window(*issued, at));
        if !fresh {
            return Err(bad("unknown_blockhash"));
        }
        use sha2::{Digest, Sha256};
        let digest: [u8; 32] = Sha256::digest(&message).into();
        self.ledger
            .charge(&request.master, &digest, self.limits, now)
            .await?;
        Ok(self
            .key
            .sign(&message)
            .as_ref()
            .try_into()
            .expect("Ed25519 signature"))
    }

    /// The message of a change to an existing nickname and the registrar's
    /// signature over it as fee payer: a recovery, a request for new words, its cancellation or its
    /// completion (ADR-0027). The registrar approves nothing here, the program
    /// decides by the nickname's own keys; it only pays, so that a person does
    /// not need SOL to keep a nickname. As for a registration it rebuilds the
    /// message itself with itself as fee payer, requires every other signer's
    /// signature over exactly that message, signs only for a blockhash it
    /// handed out, and charges the transaction to the key that asks.
    async fn signed(
        &self,
        change: &Change<'_>,
        at: Instant,
        now: i64,
    ) -> Result<(Vec<u8>, [u8; 64]), Failure> {
        canonical_name(change.name).map_err(|_| bad("invalid_name"))?;
        let payer = &self.registrar;
        let (message, signed, charged) = match &change.kind {
            Kind::Recover {
                master,
                device,
                pending,
                master_signature,
            } => {
                if !usable_key(device) || device == master {
                    return Err(bad("invalid_device"));
                }
                (
                    registry_tx::recover(
                        &self.program,
                        payer,
                        master,
                        change.name,
                        device,
                        pending.as_ref(),
                        &change.blockhash,
                    ),
                    vec![(*master, *master_signature)],
                    *master,
                )
            }
            Kind::Request {
                device,
                new_master,
                device_signature,
                new_master_signature,
            } => {
                if !usable_key(new_master) || new_master == device {
                    return Err(bad("invalid_master"));
                }
                (
                    registry_tx::request_master(
                        &self.program,
                        payer,
                        device,
                        new_master,
                        change.name,
                        &change.blockhash,
                    ),
                    vec![
                        (*device, *device_signature),
                        (*new_master, *new_master_signature),
                    ],
                    *device,
                )
            }
            Kind::Cancel {
                master,
                new_master,
                master_signature,
            } => (
                registry_tx::cancel(
                    &self.program,
                    payer,
                    master,
                    new_master,
                    change.name,
                    &change.blockhash,
                ),
                vec![(*master, *master_signature)],
                *master,
            ),
            Kind::Finish {
                old_master,
                new_master,
            } => (
                registry_tx::finish_master(
                    &self.program,
                    payer,
                    old_master,
                    new_master,
                    change.name,
                    &change.blockhash,
                ),
                Vec::new(),
                // Nobody signs a completion, so it is charged to no key that
                // somebody else can name: to the record, whose pending request
                // the route has read from the registry (`due`). The allowance
                // of a master key is spent only by its own signature.
                paranoid_key_protocol::registry_v2::name_address(&self.program, change.name)
                    .map_err(|_| bad("invalid_name"))?
                    .0,
            ),
        };
        let message = message.map_err(|_| bad("invalid_request"))?;
        for (key, proof) in &signed {
            if key == payer {
                return Err(bad("invalid_request"));
            }
            signature::UnparsedPublicKey::new(&signature::ED25519, key)
                .verify(&message, proof)
                .map_err(|_| bad("invalid_signature"))?;
        }
        let fresh = self
            .state
            .lock()
            .map_err(|_| unavailable())?
            .issued
            .get(&change.blockhash)
            .is_some_and(|issued| in_window(*issued, at));
        if !fresh {
            return Err(bad("unknown_blockhash"));
        }
        use sha2::{Digest, Sha256};
        let digest: [u8; 32] = Sha256::digest(&message).into();
        self.ledger
            .charge(&charged, &digest, self.limits, now)
            .await?;
        let signature = self
            .key
            .sign(&message)
            .as_ref()
            .try_into()
            .expect("Ed25519 signature");
        Ok((message, signature))
    }

    /// The signature alone.
    #[cfg(test)]
    pub(crate) async fn pay(
        &self,
        change: &Change<'_>,
        at: Instant,
        now: i64,
    ) -> Result<[u8; 64], Failure> {
        Ok(self.signed(change, at, now).await?.1)
    }

    /// Sends a completion the registrar signed. Its own signature is the
    /// only one a `FinishMaster` needs, so the transaction is whole here,
    /// and a completion the registrar paid for does not depend on the asker
    /// sending it. The asker goes first: the registrar waits
    /// `finish_after`. The node checks the transaction against the newest
    /// bank most of the cluster has voted for, which shows a completion
    /// that has landed meanwhile, the asker's copy of this one or another:
    /// the registrar's is then not sent and costs nothing. It is one
    /// attempt for a message, however often the message is asked for
    /// (`plan`): the node sends it on until its blockhash ends, which
    /// `lasts` keeps ahead, and a node that refuses it is not asked again. Only the finalized record says that a completion landed.
    async fn complete(&self, message: &[u8], signature: &[u8; 64]) {
        use base64::{engine::general_purpose::STANDARD, Engine};
        tokio::time::sleep(self.finish_after).await;
        let Ok(transaction) = registry_tx::transaction(message, &[*signature]) else {
            return;
        };
        let _ = self
            .rpc(
                "sendTransaction",
                json!([STANDARD.encode(transaction), {"encoding":"base64",
                    "skipPreflight":false,"preflightCommitment":"confirmed"}]),
            )
            .await;
    }

    /// Fails unless the finalized record of `name` holds `old_master` and a
    /// request for `new_master` whose delay has passed at Unix time `now`:
    /// only then can `FinishMaster` succeed, and only then does the
    /// registrar pay for it. Nobody signs a completion, so without this
    /// anybody could spend the registrar's budget on transactions that fail.
    /// Gives the slot of the bank the record was read from.
    async fn due(
        &self,
        name: &str,
        old_master: &[u8; 32],
        new_master: &[u8; 32],
        now: i64,
    ) -> Result<u64, Failure> {
        use base64::{engine::general_purpose::STANDARD, Engine};
        use paranoid_key_protocol::registry_v2::{name_address, NameRecord};
        let not_due = || Failure(StatusCode::CONFLICT, "request_not_due");
        let (address, _) = name_address(&self.program, name).map_err(|_| bad("invalid_name"))?;
        let reply = self
            .rpc(
                "getAccountInfo",
                json!([base58_encode(&address), {"commitment":"finalized","encoding":"base64"}]),
            )
            .await?;
        let slot = reply["context"]["slot"].as_u64().ok_or_else(unavailable)?;
        let account = &reply["value"];
        if account.is_null() {
            return Err(not_due());
        }
        if account["owner"] != base58_encode(&self.program) {
            return Err(not_due());
        }
        let data = account["data"][0]
            .as_str()
            .and_then(|text| STANDARD.decode(text).ok())
            .ok_or_else(unavailable)?;
        let record = NameRecord::parse(&self.program, name, &data).map_err(|_| not_due())?;
        match record.pending {
            Some(pending)
                if record.master == *old_master
                    && pending.master == *new_master
                    && pending.effective() <= now =>
            {
                Ok(slot)
            }
            _ => Err(not_due()),
        }
    }

    async fn rpc(&self, method: &str, params: Value) -> Result<Value, Failure> {
        self.rpc_capped(method, params, SMALL_ANSWER).await
    }

    /// One RPC call whose answer is read only up to `cap` bytes: a longer
    /// one is not an answer.
    async fn rpc_capped(&self, method: &str, params: Value, cap: usize) -> Result<Value, Failure> {
        let mut response = self
            .http
            .post(&self.rpc)
            .json(&json!({"jsonrpc":"2.0","id":1,"method":method,"params":params}))
            .send()
            .await
            .map_err(|_| unavailable())?;
        if response.content_length().is_some_and(|n| n > cap as u64) {
            return Err(unavailable());
        }
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|_| unavailable())? {
            if body.len() + chunk.len() > cap {
                return Err(unavailable());
            }
            body.extend_from_slice(&chunk);
        }
        let reply: Value = serde_json::from_slice(&body).map_err(|_| unavailable())?;
        if reply.get("error").is_some() {
            return Err(unavailable());
        }
        reply.get("result").cloned().ok_or_else(unavailable)
    }

    /// Fails unless the RPC serves the pinned cluster; asked again when the
    /// last answer is older than `GENESIS_SECONDS`.
    async fn cluster(&self) -> Result<(), Failure> {
        let now = Instant::now();
        let known = self
            .state
            .lock()
            .map_err(|_| unavailable())?
            .genesis_checked
            .is_some_and(|at| now.duration_since(at) < Duration::from_secs(GENESIS_SECONDS));
        if known {
            return Ok(());
        }
        if self.rpc("getGenesisHash", json!([])).await? != self.genesis.as_str() {
            return Err(Failure(StatusCode::SERVICE_UNAVAILABLE, "wrong_cluster"));
        }
        self.state
            .lock()
            .map_err(|_| unavailable())?
            .genesis_checked = Some(now);
        Ok(())
    }
}

/// Whether a blockhash issued at `issued` may still be signed for at `at`:
/// less than `BLOCKHASH_SECONDS` of elapsed time later.
fn in_window(issued: Instant, at: Instant) -> bool {
    at.saturating_duration_since(issued) < Duration::from_secs(BLOCKHASH_SECONDS)
}

fn unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn unavailable() -> Failure {
    Failure(StatusCode::SERVICE_UNAVAILABLE, "registrar_unavailable")
}

fn draining() -> Failure {
    Failure(StatusCode::SERVICE_UNAVAILABLE, "registrar_draining")
}

fn decode64(text: &str) -> Option<[u8; 64]> {
    use base64::{engine::general_purpose::STANDARD, Engine};
    STANDARD.decode(text).ok()?.try_into().ok()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Prepare {
    genesis: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Register {
    master: String,
    name: String,
    device: String,
    blockhash: String,
    /// Base64 of the 64 signature bytes.
    master_signature: String,
}

async fn prepare(
    State(r): State<Arc<Registrar>>,
    Json(body): Json<Prepare>,
) -> Result<Json<Value>, Failure> {
    if body.genesis != r.genesis {
        return Err(bad("wrong_cluster"));
    }
    r.handing_out()?;
    r.cluster().await?;
    let block = r
        .rpc("getLatestBlockhash", json!([{"commitment":"finalized"}]))
        .await?;
    let text = block["value"]["blockhash"]
        .as_str()
        .ok_or_else(unavailable)?;
    let blockhash = base58_decode32(text).map_err(|_| unavailable())?;
    // A blockhash is of no use without the height at which it expires.
    let last_valid_height = block["value"]["lastValidBlockHeight"]
        .as_u64()
        .ok_or_else(unavailable)?;
    r.issue_until(blockhash, Instant::now(), last_valid_height)?;
    Ok(Json(json!({
        "registrar": r.address(),
        "program": base58_encode(&r.program),
        "blockhash": text,
        "last_valid_height": last_valid_height,
    })))
}

async fn register(
    State(r): State<Arc<Registrar>>,
    Json(body): Json<Register>,
) -> Result<Json<Value>, Failure> {
    use base64::{engine::general_purpose::STANDARD, Engine};
    let request = Request {
        master: base58_decode32(&body.master).map_err(|_| bad("invalid_master"))?,
        name: &body.name,
        device: base58_decode32(&body.device).map_err(|_| bad("invalid_device"))?,
        blockhash: base58_decode32(&body.blockhash).map_err(|_| bad("invalid_blockhash"))?,
        master_signature: decode64(&body.master_signature)
            .ok_or(bad("invalid_master_signature"))?,
    };
    r.cluster().await?;
    let balance = r
        .rpc(
            "getBalance",
            json!([r.address(), {"commitment":"confirmed"}]),
        )
        .await?;
    if balance["value"].as_u64().unwrap_or(0) < r.limits.reserve {
        return Err(Failure(StatusCode::SERVICE_UNAVAILABLE, "registrar_empty"));
    }
    let signature = r.approve(&request, Instant::now(), unix()).await?;
    Ok(Json(json!({
        "registrar": r.address(),
        "registrar_signature": STANDARD.encode(signature),
    })))
}

/// The body of `/v4/registrar/pay`: `kind` chooses which of the other
/// fields are required; keys are base58, signatures base64.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Pay {
    kind: String,
    name: String,
    blockhash: String,
    master: Option<String>,
    device: Option<String>,
    pending: Option<String>,
    new_master: Option<String>,
    old_master: Option<String>,
    master_signature: Option<String>,
    device_signature: Option<String>,
    new_master_signature: Option<String>,
}

async fn pay(
    State(r): State<Arc<Registrar>>,
    Json(body): Json<Pay>,
) -> Result<Json<Value>, Failure> {
    use base64::{engine::general_purpose::STANDARD, Engine};
    let key = |field: &Option<String>| -> Result<[u8; 32], Failure> {
        field
            .as_deref()
            .and_then(|text| base58_decode32(text).ok())
            .ok_or(bad("invalid_request"))
    };
    let proof = |field: &Option<String>| -> Result<[u8; 64], Failure> {
        field
            .as_deref()
            .and_then(decode64)
            .ok_or(bad("invalid_signature"))
    };
    // Exactly the fields of the kind, and no others.
    let given = [
        body.master.is_some(),
        body.device.is_some(),
        body.pending.is_some(),
        body.new_master.is_some(),
        body.old_master.is_some(),
        body.master_signature.is_some(),
        body.device_signature.is_some(),
        body.new_master_signature.is_some(),
    ];
    let kind = match (body.kind.as_str(), given) {
        ("recover", [true, true, _, false, false, true, false, false]) => Kind::Recover {
            master: key(&body.master)?,
            device: key(&body.device)?,
            pending: body
                .pending
                .as_ref()
                .map(|_| key(&body.pending))
                .transpose()?,
            master_signature: proof(&body.master_signature)?,
        },
        ("request", [false, true, false, true, false, false, true, true]) => Kind::Request {
            device: key(&body.device)?,
            new_master: key(&body.new_master)?,
            device_signature: proof(&body.device_signature)?,
            new_master_signature: proof(&body.new_master_signature)?,
        },
        ("cancel", [true, false, false, true, false, true, false, false]) => Kind::Cancel {
            master: key(&body.master)?,
            new_master: key(&body.new_master)?,
            master_signature: proof(&body.master_signature)?,
        },
        ("finish", [false, false, false, true, true, false, false, false]) => Kind::Finish {
            old_master: key(&body.old_master)?,
            new_master: key(&body.new_master)?,
        },
        _ => return Err(bad("invalid_request")),
    };
    let change = Change {
        name: &body.name,
        blockhash: base58_decode32(&body.blockhash).map_err(|_| bad("invalid_blockhash"))?,
        kind,
    };
    r.cluster().await?;
    let balance = r
        .rpc(
            "getBalance",
            json!([r.address(), {"commitment":"confirmed"}]),
        )
        .await?;
    if balance["value"].as_u64().unwrap_or(0) < r.limits.reserve {
        return Err(Failure(StatusCode::SERVICE_UNAVAILABLE, "registrar_empty"));
    }
    if let Kind::Finish {
        old_master,
        new_master,
    } = &change.kind
    {
        let record = r.due(change.name, old_master, new_master, unix()).await?;
        // Before anything is charged: asked for again with a new blockhash.
        // The height is asked of a bank no older than the newest this
        // request has read, and a node that names no slot is not trusted
        // with it.
        let seen = balance["context"]["slot"]
            .as_u64()
            .ok_or_else(unavailable)?
            .max(record);
        r.lasts(&change.blockhash, Instant::now(), seen).await?;
    }
    let (message, signature) = r.signed(&change, Instant::now(), unix()).await?;
    if matches!(change.kind, Kind::Finish { .. }) && r.plan(&signature, Instant::now()) {
        // After the answer, not before it: the asker has the signature
        // however long the node takes. It is the rest of this request, which
        // was let in already, and is counted as in progress until it ends,
        // so that a draining registrar waits for it.
        let signing = r.continued();
        let r = r.clone();
        tokio::spawn(async move {
            r.complete(&message, &signature).await;
            drop(signing);
        });
    }
    Ok(Json(json!({
        "registrar": r.address(),
        "registrar_signature": STANDARD.encode(signature),
    })))
}

/// The body of `/v4/registrar/profile` (ADR-0034): keys base58, the
/// signature base64, `avatar` the hex digest of the manifest or `null` for a
/// removal.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SetProfile {
    name: String,
    device: String,
    avatar: Option<String>,
    serial: u64,
    blockhash: String,
    device_signature: String,
}

fn hex32(text: &str) -> Option<[u8; 32]> {
    if !paranoid_key_protocol::hex32(text) {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(out)
}

async fn set_profile(
    State(r): State<Arc<Registrar>>,
    Json(body): Json<SetProfile>,
) -> Result<Json<Value>, Failure> {
    use base64::{engine::general_purpose::STANDARD, Engine};
    let change = ProfileChange {
        name: &body.name,
        device: base58_decode32(&body.device).map_err(|_| bad("invalid_device"))?,
        avatar: body
            .avatar
            .as_deref()
            .map(|text| hex32(text).ok_or(bad("invalid_request")))
            .transpose()?,
        serial: body.serial,
        blockhash: base58_decode32(&body.blockhash).map_err(|_| bad("invalid_blockhash"))?,
        device_signature: decode64(&body.device_signature).ok_or(bad("invalid_signature"))?,
    };
    // First what costs no RPC call: a request without the device key's
    // signature over the message, or for a blockhash that was not handed
    // out, goes no further.
    r.checked_profile(&change, Instant::now())?;
    // Every call to the RPC below is within what ten seconds allow.
    r.take_profile_read(Instant::now())?;
    r.cluster().await?;
    // Then who asks and what the chain holds; the wallet last.
    let height = r.profile_due(&change).await?;
    let balance = r
        .rpc(
            "getBalance",
            json!([r.address(), {"commitment":"confirmed"}]),
        )
        .await?;
    if balance["value"].as_u64().unwrap_or(0) < r.limits.reserve {
        return Err(Failure(StatusCode::SERVICE_UNAVAILABLE, "registrar_empty"));
    }
    // The finalized height lags the chain: the message's own blockhash is
    // asked about on the newest bank just before anything is charged.
    let alive = r
        .rpc(
            "isBlockhashValid",
            json!([body.blockhash, {"commitment":"processed"}]),
        )
        .await?;
    if alive["value"] != true {
        return Err(bad("blockhash_expired"));
    }
    let signature = r
        .pay_profile(&change, Instant::now(), unix(), height)
        .await?;
    Ok(Json(json!({
        "registrar": r.address(),
        "registrar_signature": STANDARD.encode(signature),
    })))
}

pub fn router(registrar: Arc<Registrar>) -> Router {
    Router::new()
        .route("/v4/registrar/prepare", post(prepare))
        .route("/v4/registrar/register", post(register))
        .route("/v4/registrar/pay", post(pay))
        .route("/v4/registrar/profile", post(set_profile))
        .route_layer(axum::middleware::from_fn_with_state(
            registrar.clone(),
            counted,
        ))
        .layer(axum::extract::DefaultBodyLimit::max(4096))
        .with_state(registrar)
}

/// Counts every request of the registrar's routes from before its handler
/// runs until the last byte of its answer is handed to the connection, so
/// that a drain ends only when no signature can still be on its way.
async fn counted(
    State(r): State<Arc<Registrar>>,
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    use axum::response::IntoResponse;
    let signing = match r.signing() {
        Ok(signing) => signing,
        Err(refused) => return refused.into_response(),
    };
    next.run(request).await.map(|inner| {
        axum::body::Body::new(Answer {
            inner,
            _signing: signing,
        })
    })
}

/// An answer that keeps its request counted until it is dropped: after it
/// was sent, or with its connection.
struct Answer {
    inner: axum::body::Body,
    _signing: Signing,
}

impl http_body::Body for Answer {
    type Data = axum::body::Bytes;
    type Error = axum::Error;
    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
        Pin::new(&mut self.inner).poll_frame(cx)
    }
    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }
    fn size_hint(&self) -> http_body::SizeHint {
        self.inner.size_hint()
    }
}

/// One limit of the registrar from the server's settings: `value` is what
/// the environment holds under `name`. `None` keeps the default. A server
/// that is no registrar (`enabled` false) ignores the setting whatever it
/// holds; a registrar refuses one that is not a number.
pub fn configured_limit(
    enabled: bool,
    name: &str,
    value: Result<String, std::env::VarError>,
) -> Result<Option<usize>, String> {
    if !enabled {
        return Ok(None);
    }
    match value {
        Ok(value) => value
            .parse()
            .map(Some)
            .map_err(|_| format!("invalid {name}")),
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(_) => Err(format!("invalid {name}")),
    }
}

/// The registrar of the key at `keypair` (a Solana CLI keypair file). The
/// network must have a registry v2 deployment and the key must be its
/// registrar, or there is none. The ledger of what it signs lives in `pool`.
/// `per_hour` and `per_day` replace the default limits
/// (`PARANOID_REGISTRAR_PER_HOUR`, `PARANOID_REGISTRAR_PER_DAY`).
/// `loopback_rpc` lets `rpc` be plain HTTP on a loopback address, for the
/// local test mode of `paranoid-registrar`; otherwise it must be HTTPS.
#[allow(clippy::too_many_arguments)]
pub async fn open(
    keypair: &std::path::Path,
    net: &'static paranoid_key_protocol::network::Network,
    rpc: &str,
    pool: sqlx::PgPool,
    per_hour: Option<usize>,
    per_day: Option<usize>,
    loopback_rpc: bool,
    lay_out_ledger: bool,
) -> Result<Registrar, Box<dyn std::error::Error>> {
    let v2 = net
        .v2
        .as_ref()
        .ok_or("this network has no registry v2 deployment to be the registrar of")?;
    let defaults = Limits::default();
    let limits = Limits {
        per_hour: per_hour.unwrap_or(defaults.per_hour),
        per_day: per_day.unwrap_or(defaults.per_day),
        reserve: defaults.reserve,
    };
    let keypair = std::fs::read_to_string(keypair)?;
    // What is signed is charged in the database: the limits hold across
    // restarts.
    let ledger = Box::new(Stored::open(pool, lay_out_ledger).await?);
    let registrar = if loopback_rpc && rpc.starts_with("http://") {
        Registrar::new_loopback_fixture(
            &keypair,
            v2.program,
            v2.registrar,
            net.genesis,
            rpc,
            limits,
            ledger,
        )?
    } else {
        Registrar::new(
            &keypair,
            v2.program,
            v2.registrar,
            net.genesis,
            rpc,
            limits,
            ledger,
        )?
    };
    // ADR-0034: where the network has the profile program, the registrar
    // also pays for profile photos, within a budget of their own.
    let registrar = match paranoid_key_protocol::network::profile(net) {
        Some(profile) => registrar.with_profile(profile, v2, ProfileLimits::default())?,
        None => registrar,
    };
    println!(
        "{} nickname registrar enabled: {} ({} per hour, {} per day)",
        net.name,
        registrar.address(),
        limits.per_hour,
        limits.per_day
    );
    Ok(registrar)
}

/// Drains `registrar` when the process receives `SIGUSR1` (ADR-0049): the
/// operator's word, before a stop, that it hands out no more blockhashes.
/// The journal says that the signal is taken (`registrar drains on
/// SIGUSR1`, at start: a process without it would end on the signal), when
/// draining starts, and when no blockhash it handed out can be signed any
/// more and no request that could sign is still in progress, after which
/// stopping it loses nothing.
pub fn drain_on_signal(registrar: Arc<Registrar>) -> std::io::Result<()> {
    use tokio::signal::unix::{signal, SignalKind};
    let mut told = signal(SignalKind::user_defined1())?;
    eprintln!("registrar drains on SIGUSR1");
    tokio::spawn(async move {
        while told.recv().await.is_some() {
            if let Some(window) = registrar.drain() {
                eprintln!(
                    "registrar draining: no new blockhashes; drained in {} s or more",
                    window.as_secs()
                );
                let registrar = registrar.clone();
                tokio::spawn(async move {
                    tokio::time::sleep(window).await;
                    while registrar.in_flight() > 0 {
                        tokio::time::sleep(Duration::from_millis(100)).await;
                    }
                    eprintln!("registrar drained: it signs nothing more and may be stopped");
                    // `paranoid-registrar` stops on `SIGTERM` after the
                    // answers it is sending (`registrar_service`).
                });
            }
        }
    });
    Ok(())
}

/// Adds the registrar routes for the key a chat server is configured with
/// (`keypair`, the path in `PARANOID_REGISTRAR_KEYPAIR_FILE`), with its
/// ledger in `pool`, the server's database (`open`).
pub async fn enable(
    app: Router,
    keypair: Option<&std::path::Path>,
    net: &'static paranoid_key_protocol::network::Network,
    rpc: &str,
    pool: sqlx::PgPool,
    per_hour: Option<usize>,
    per_day: Option<usize>,
) -> Result<Router, Box<dyn std::error::Error>> {
    let Some(keypair) = keypair else {
        return Ok(app);
    };
    let registrar = Arc::new(open(keypair, net, rpc, pool, per_hour, per_day, false, true).await?);
    drain_on_signal(registrar.clone())?;
    Ok(app.merge(router(registrar)))
}

#[cfg(test)]
mod tests {
    use super::*;

    const PROGRAM: &str = "C8e5quz3JqepRZ4Mgj4L6PctGfdFpEo52t66WPBpgvas";
    const NOW: i64 = 1_800_000_000;

    /// The monotonic time of the Unix second `unix` in tests whose two clocks
    /// agree: one fixed instant stands for `NOW`.
    fn mono(unix: i64) -> Instant {
        static START: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
        *START.get_or_init(Instant::now) + Duration::from_secs((unix - NOW) as u64)
    }

    fn pair(seed: u8) -> (Ed25519KeyPair, [u8; 32]) {
        let key = Ed25519KeyPair::from_seed_unchecked(&[seed; 32]).unwrap();
        let public = key.public_key().as_ref().try_into().unwrap();
        (key, public)
    }

    fn keyfile() -> String {
        let (key, _) = pair(9);
        let mut file = vec![9u8; 32];
        file.extend_from_slice(key.public_key().as_ref());
        serde_json::to_string(&file).unwrap()
    }

    fn registrar(limits: Limits) -> Registrar {
        Registrar::new(
            &keyfile(),
            PROGRAM,
            &base58_encode(&pair(9).1),
            "genesis",
            "https://127.0.0.1:9",
            limits,
            Box::new(Volatile::default()),
        )
        .unwrap()
    }

    struct Phone {
        key: Ed25519KeyPair,
        master: [u8; 32],
        device: [u8; 32],
    }

    fn phone(seed: u8) -> Phone {
        let (key, master) = pair(seed);
        Phone {
            key,
            master,
            device: pair(seed + 100).1,
        }
    }

    impl Phone {
        fn request<'a>(&self, r: &Registrar, name: &'a str, blockhash: [u8; 32]) -> Request<'a> {
            let message = registry_tx::register(
                &r.program,
                &r.registrar,
                &self.master,
                name,
                &self.device,
                &blockhash,
            )
            .unwrap();
            Request {
                master: self.master,
                name,
                device: self.device,
                blockhash,
                master_signature: self.key.sign(&message).as_ref().try_into().unwrap(),
            }
        }
        async fn ask(
            &self,
            r: &Registrar,
            name: &str,
            blockhash: [u8; 32],
            now: i64,
        ) -> Result<[u8; 64], u16> {
            let request = self.request(r, name, blockhash);
            let signature = r
                .approve(&request, mono(now), now)
                .await
                .map_err(|f| f.0.as_u16())?;
            // What comes back is the registrar's signature over that very message.
            let message = registry_tx::register(
                &r.program,
                &r.registrar,
                &self.master,
                name,
                &self.device,
                &blockhash,
            )
            .unwrap();
            signature::UnparsedPublicKey::new(&signature::ED25519, r.registrar)
                .verify(&message, &signature)
                .unwrap();
            Ok(signature)
        }
    }

    #[test]
    fn limits_are_read_only_for_a_server_that_is_a_registrar() {
        use std::env::VarError;
        let name = "PARANOID_REGISTRAR_PER_HOUR";
        let unicode = || VarError::NotUnicode("\u{fffd}".into());
        // No registrar: whatever the setting holds, it is not looked at.
        for value in [
            Ok(String::new()),
            Ok("many".into()),
            Ok("7".into()),
            Err(unicode()),
        ] {
            assert_eq!(configured_limit(false, name, value), Ok(None));
        }
        assert_eq!(
            configured_limit(false, name, Err(VarError::NotPresent)),
            Ok(None)
        );
        // A registrar: a number, nothing, or a configuration error.
        assert_eq!(configured_limit(true, name, Ok("7".into())), Ok(Some(7)));
        assert_eq!(
            configured_limit(true, name, Err(VarError::NotPresent)),
            Ok(None)
        );
        for value in [
            Ok(String::new()),
            Ok("many".into()),
            Ok("-1".into()),
            Err(unicode()),
        ] {
            assert_eq!(
                configured_limit(true, name, value),
                Err(format!("invalid {name}"))
            );
        }
    }

    #[test]
    fn a_keypair_that_is_not_the_programs_registrar_or_a_plain_http_rpc_is_refused() {
        let make = |pin: &str, rpc: &str| {
            Registrar::new(
                &keyfile(),
                PROGRAM,
                pin,
                "genesis",
                rpc,
                Limits::default(),
                Box::new(Volatile::default()),
            )
        };
        let own = base58_encode(&pair(9).1);
        assert!(make(&own, "https://127.0.0.1:9").is_ok());
        assert!(make(&base58_encode(&pair(8).1), "https://127.0.0.1:9").is_err());
        assert!(make(&own, "http://api.devnet.solana.com").is_err());
    }

    #[tokio::test]
    async fn a_draining_registrar_hands_out_nothing_and_signs_what_it_handed_out() {
        let p = phone(1);
        let r = registrar(Limits::default());
        let start = Instant::now();
        r.issue([5; 32], start).unwrap();
        // The last window is that of the blockhash handed out at `start`.
        let window = r.drain().unwrap();
        assert!(
            window <= Duration::from_secs(BLOCKHASH_SECONDS),
            "{window:?}"
        );
        assert!(
            window + start.elapsed() + Duration::from_secs(1)
                >= Duration::from_secs(BLOCKHASH_SECONDS),
            "{window:?}"
        );
        // Told twice, it drains once.
        assert_eq!(r.drain(), None);
        // No blockhash is handed out, a new one or the one handed out before.
        for blockhash in [[6; 32], [5; 32]] {
            let refused = r.issue(blockhash, start).unwrap_err();
            assert_eq!(
                (refused.0, refused.1),
                (StatusCode::SERVICE_UNAVAILABLE, "registrar_draining")
            );
        }
        let refused = r.handing_out().unwrap_err();
        assert_eq!(refused.1, "registrar_draining");
        // Requests that may sign are counted while they last, and refused
        // at once when the last window has passed.
        let signing = r.signing().unwrap();
        assert_eq!(r.in_flight(), 1);
        drop(signing);
        assert_eq!(r.in_flight(), 0);
        // A registrar with no blockhash still in its window is drained at
        // once: every request is refused.
        let drained = registrar(Limits::default());
        assert_eq!(drained.drain(), Some(Duration::ZERO));
        assert_eq!(
            drained.signing().err().map(|f| f.1),
            Some("registrar_draining")
        );
        assert_eq!(drained.in_flight(), 0);
        // A request with the blockhash handed out before is still signed
        // within its window, and not after.
        let request = p.request(&r, "alice", [5; 32]);
        r.approve(&request, start + Duration::from_secs(149), NOW)
            .await
            .unwrap();
        let request = p.request(&r, "alice", [5; 32]);
        let late = r
            .approve(
                &request,
                start + Duration::from_secs(BLOCKHASH_SECONDS),
                NOW,
            )
            .await
            .unwrap_err();
        assert_eq!(late.1, "unknown_blockhash");
    }

    #[tokio::test]
    async fn the_blockhash_window_is_elapsed_time_whatever_the_wall_clock_says() {
        let p = phone(1);
        let start = Instant::now();
        let after = |seconds: u64| start + Duration::from_secs(seconds);
        async fn ask(p: &Phone, r: &Registrar, at: Instant, wall: i64) -> Result<(), &'static str> {
            let request = p.request(r, "alice", [5; 32]);
            r.approve(&request, at, wall)
                .await
                .map(|_| ())
                .map_err(|f| f.1)
        }
        // 149 seconds on: still good, with the wall clock set a day back,
        // a day forward, or where it was.
        for wall in [NOW - 86_400, NOW + 86_400, NOW + 149] {
            let r = registrar(Limits::default());
            r.issue([5; 32], start).unwrap();
            assert_eq!(ask(&p, &r, after(149), wall).await, Ok(()), "{wall}");
        }
        // 150 seconds on: expired, also when the wall clock went back to
        // before the blockhash was issued, and nothing is charged for it.
        for wall in [NOW - 86_400, NOW, NOW + 150] {
            let r = registrar(Limits {
                per_hour: 1,
                ..Limits::default()
            });
            r.issue([5; 32], start).unwrap();
            assert_eq!(
                ask(&p, &r, after(150), wall).await,
                Err("unknown_blockhash"),
                "{wall}"
            );
            // The one signature of the hour is still there for a fresh hash.
            r.issue([6; 32], after(150)).unwrap();
            let request = p.request(&r, "alice", [6; 32]);
            r.approve(&request, after(150), wall).await.unwrap();
        }
        // Handing out a new blockhash drops the expired ones and keeps the rest.
        let r = registrar(Limits::default());
        r.issue([5; 32], start).unwrap();
        r.issue([6; 32], after(1)).unwrap();
        r.issue([7; 32], after(150)).unwrap();
        let held = r.state.lock().unwrap().issued.len();
        assert_eq!(held, 2);
        assert_eq!(ask(&p, &r, after(150), NOW).await, Err("unknown_blockhash"));
    }

    #[tokio::test]
    async fn signs_a_registration_for_a_blockhash_it_issued_and_repeats_it() {
        let r = registrar(Limits::default());
        let p = phone(1);
        assert_eq!(
            p.ask(&r, "alice", [5; 32], NOW).await,
            Err(400),
            "blockhash not issued"
        );
        r.issue([5; 32], mono(NOW)).unwrap();
        let first = p.ask(&r, "alice", [5; 32], NOW).await.unwrap();
        assert_eq!(p.ask(&r, "alice", [5; 32], NOW).await.unwrap(), first);
        // After the window the blockhash is not accepted any more.
        let later = NOW + BLOCKHASH_SECONDS as i64;
        assert_eq!(p.ask(&r, "alice", [5; 32], later).await, Err(400));
    }

    #[tokio::test]
    async fn refuses_a_signature_over_anything_but_the_exact_message() {
        let r = registrar(Limits::default());
        r.issue([5; 32], mono(NOW)).unwrap();
        let p = phone(1);
        // The master signed the message of another blockhash.
        let other = p.request(&r, "alice", [6; 32]);
        let request = Request {
            blockhash: [5; 32],
            ..other
        };
        assert_eq!(
            r.approve(&request, mono(NOW), NOW)
                .await
                .unwrap_err()
                .0
                .as_u16(),
            400
        );
        // Somebody else's signature for this master.
        let thief = phone(2);
        let forged = Request {
            master: p.master,
            device: p.device,
            ..thief.request(&r, "alice", [5; 32])
        };
        assert_eq!(
            r.approve(&forged, mono(NOW), NOW)
                .await
                .unwrap_err()
                .0
                .as_u16(),
            400
        );
    }

    #[tokio::test]
    async fn refuses_protected_and_malformed_names() {
        let r = registrar(Limits::default());
        r.issue([5; 32], mono(NOW)).unwrap();
        let p = phone(1);
        assert_eq!(p.ask(&r, "apple", [5; 32], NOW).await, Err(403));
        assert_eq!(p.ask(&r, "app1e_2026", [5; 32], NOW).await, Err(403));
        let malformed = Request {
            master: p.master,
            name: "Alice",
            device: p.device,
            blockhash: [5; 32],
            master_signature: [0; 64],
        };
        assert_eq!(
            r.approve(&malformed, mono(NOW), NOW)
                .await
                .unwrap_err()
                .0
                .as_u16(),
            400
        );
        p.ask(&r, "pineapple", [5; 32], NOW).await.unwrap();
    }

    /// The registry program refuses a record whose keys no key pair can have
    /// or whose device is its master. The registrar refuses the same before it
    /// charges or signs anything.
    #[tokio::test]
    async fn keys_the_program_would_refuse_cost_nothing_and_get_no_signature() {
        let r = registrar(Limits {
            per_hour: 1,
            per_day: 1,
            reserve: 0,
        });
        r.issue([5; 32], mono(NOW)).unwrap();
        let p = phone(1);
        let sign = |device: [u8; 32]| {
            let message = registry_tx::register(
                &r.program,
                &r.registrar,
                &p.master,
                "alice",
                &device,
                &[5; 32],
            )
            .unwrap();
            Request {
                master: p.master,
                name: "alice",
                device,
                blockhash: [5; 32],
                master_signature: p.key.sign(&message).as_ref().try_into().unwrap(),
            }
        };
        // The device is the master; the device is not a point of the curve group
        // a key pair uses (all zero: small order); the device is off the curve.
        let mut off_curve = [0u8; 32];
        off_curve[0] = 2;
        assert!(!usable_key(&off_curve));
        for device in [p.master, [0u8; 32], off_curve] {
            let refused = r.approve(&sign(device), mono(NOW), NOW).await.unwrap_err();
            assert_eq!((refused.0.as_u16(), refused.1), (400, "invalid_device"));
        }
        // The single charge the limits allow is still there for a proper request.
        p.ask(&r, "alice", [5; 32], NOW).await.unwrap();
        assert_eq!(phone(2).ask(&r, "bobby", [5; 32], NOW).await, Err(429));
    }

    #[tokio::test]
    async fn bounds_signed_transactions_per_hour_and_per_day() {
        let limits = Limits {
            per_hour: 2,
            per_day: 3,
            reserve: 0,
        };
        let r = registrar(limits);
        r.issue([5; 32], mono(NOW)).unwrap();
        phone(1).ask(&r, "alice", [5; 32], NOW).await.unwrap();
        phone(2).ask(&r, "bobby", [5; 32], NOW).await.unwrap();
        assert_eq!(
            phone(3).ask(&r, "carol", [5; 32], NOW).await,
            Err(429),
            "hour"
        );
        // A retry of an approved registration is not counted again.
        phone(1).ask(&r, "alice", [5; 32], NOW).await.unwrap();
        let hour = NOW + 3601;
        r.issue([6; 32], mono(hour)).unwrap();
        phone(3).ask(&r, "carol", [6; 32], hour).await.unwrap();
        assert_eq!(
            phone(4).ask(&r, "david", [6; 32], hour).await,
            Err(429),
            "day"
        );
        let day = NOW + DAY + 3601;
        r.issue([7; 32], mono(day)).unwrap();
        phone(4).ask(&r, "david", [7; 32], day).await.unwrap();
    }

    #[tokio::test]
    async fn every_distinct_transaction_is_counted_and_a_master_gets_six() {
        let limits = Limits {
            per_hour: 100,
            per_day: 100,
            reserve: 0,
        };
        let ledger = Arc::new(Volatile::default());
        struct Shared(Arc<Volatile>);
        impl Ledger for Shared {
            fn charge<'a>(
                &'a self,
                master: &'a [u8; 32],
                digest: &'a [u8; 32],
                limits: Limits,
                now: i64,
            ) -> Charging<'a> {
                self.0.charge(master, digest, limits, now)
            }
        }
        let r = Registrar::new(
            &keyfile(),
            PROGRAM,
            &base58_encode(&pair(9).1),
            "genesis",
            "https://127.0.0.1:9",
            limits,
            Box::new(Shared(ledger.clone())),
        )
        .unwrap();
        r.issue([5; 32], mono(NOW)).unwrap();
        r.issue([6; 32], mono(NOW)).unwrap();
        let p = phone(1);
        let spent = || ledger.0.lock().unwrap().len();
        p.ask(&r, "alice", [5; 32], NOW).await.unwrap();
        p.ask(&r, "alice", [5; 32], NOW).await.unwrap();
        assert_eq!(spent(), 1, "the same message again is free");
        // Same master and name, another device or blockhash: new transactions.
        let other_device = Phone {
            key: pair(1).0,
            master: p.master,
            device: pair(77).1,
        };
        other_device.ask(&r, "alice", [5; 32], NOW).await.unwrap();
        p.ask(&r, "alice", [6; 32], NOW).await.unwrap();
        assert_eq!(spent(), 3);
        for name in ["name_a", "name_b", "name_c"] {
            p.ask(&r, name, [5; 32], NOW).await.unwrap();
        }
        assert_eq!(spent(), 6);
        assert_eq!(p.ask(&r, "name_d", [5; 32], NOW).await, Err(409));
        // What was signed before can still be fetched again.
        p.ask(&r, "alice", [5; 32], NOW).await.unwrap();
        assert_eq!(spent(), 6);
    }

    /// ADR-0026: the registrar is the only fee payer of a registration. A
    /// message for the same instruction in which somebody else pays the fee
    /// and the registrar is only an instruction signer gets no signature:
    /// the registrar signs nothing but the message it builds itself.
    #[tokio::test]
    async fn a_transaction_paid_by_somebody_else_gets_no_registrar_signature() {
        let r = registrar(Limits::default());
        r.issue([5; 32], mono(NOW)).unwrap();
        let p = phone(1);
        let own = registry_tx::register(
            &r.program,
            &r.registrar,
            &p.master,
            "alice",
            &p.device,
            &[5; 32],
        )
        .unwrap();
        // The same instruction with the master as account zero (fee payer):
        // swap the first two keys of the message and their header roles.
        let mut other_payer = own.clone();
        let (first, second) = (own[4..36].to_vec(), own[36..68].to_vec());
        other_payer[4..36].copy_from_slice(&second);
        other_payer[36..68].copy_from_slice(&first);
        assert_ne!(other_payer, own);
        assert_eq!(registry_tx::signers(&other_payer).unwrap()[0], p.master);
        let request = Request {
            master: p.master,
            name: "alice",
            device: p.device,
            blockhash: [5; 32],
            master_signature: p.key.sign(&other_payer).as_ref().try_into().unwrap(),
        };
        // The master signed the other-payer message; the registrar does not
        // recognise it and signs nothing.
        assert_eq!(
            r.approve(&request, mono(NOW), NOW)
                .await
                .unwrap_err()
                .0
                .as_u16(),
            400
        );
        // The ordinary registrar-paid message is signed, and the signature
        // does not verify over the other-payer message.
        let signature = p.ask(&r, "alice", [5; 32], NOW).await.unwrap();
        assert!(
            signature::UnparsedPublicKey::new(&signature::ED25519, r.registrar)
                .verify(&other_payer, &signature)
                .is_err()
        );
        assert_eq!(registry_tx::signers(&own).unwrap()[0], r.registrar);
    }

    /// The registrar pays for changes to a nickname and decides nothing about
    /// them: it signs the one message of the change in which it is the fee
    /// payer, when every key the program will ask for has signed that message.
    #[tokio::test]
    async fn pays_for_a_change_only_with_the_signatures_the_program_will_ask_for() {
        let r = registrar(Limits::default());
        r.issue([5; 32], mono(NOW)).unwrap();
        let (master_key, master) = pair(1);
        let (device_key, device) = pair(2);
        let (new_key, new_master) = pair(3);
        let fresh_device = pair(4).1;
        let sig = |key: &Ed25519KeyPair, message: &[u8]| -> [u8; 64] {
            key.sign(message).as_ref().try_into().unwrap()
        };
        let verify = |message: &[u8], signature: [u8; 64]| {
            assert_eq!(registry_tx::signers(message).unwrap()[0], r.registrar);
            signature::UnparsedPublicKey::new(&signature::ED25519, r.registrar)
                .verify(message, &signature)
                .unwrap();
        };
        // Recovery.
        let message = registry_tx::recover(
            &r.program,
            &r.registrar,
            &master,
            "alice",
            &fresh_device,
            None,
            &[5; 32],
        )
        .unwrap();
        let recover = |master_signature| Change {
            name: "alice",
            blockhash: [5; 32],
            kind: Kind::Recover {
                master,
                device: fresh_device,
                pending: None,
                master_signature,
            },
        };
        verify(
            &message,
            r.pay(&recover(sig(&master_key, &message)), mono(NOW), NOW)
                .await
                .unwrap(),
        );
        // Signed by the device instead of the words: no payment.
        let refused = r
            .pay(&recover(sig(&device_key, &message)), mono(NOW), NOW)
            .await;
        assert_eq!(refused.unwrap_err().1, "invalid_signature");
        // A device no key pair can have is refused before anything is charged.
        let unusable = Change {
            name: "alice",
            blockhash: [5; 32],
            kind: Kind::Recover {
                master,
                device: [0; 32],
                pending: None,
                master_signature: [0; 64],
            },
        };
        assert_eq!(
            r.pay(&unusable, mono(NOW), NOW).await.unwrap_err().1,
            "invalid_device"
        );

        // A request for new words needs the device and the new master.
        let message = registry_tx::request_master(
            &r.program,
            &r.registrar,
            &device,
            &new_master,
            "alice",
            &[5; 32],
        )
        .unwrap();
        let request = |device_signature, new_master_signature| Change {
            name: "alice",
            blockhash: [5; 32],
            kind: Kind::Request {
                device,
                new_master,
                device_signature,
                new_master_signature,
            },
        };
        let both = request(sig(&device_key, &message), sig(&new_key, &message));
        verify(&message, r.pay(&both, mono(NOW), NOW).await.unwrap());
        let one = request(sig(&device_key, &message), sig(&device_key, &message));
        assert_eq!(
            r.pay(&one, mono(NOW), NOW).await.unwrap_err().1,
            "invalid_signature"
        );

        // Cancelling and completing.
        let message = registry_tx::cancel(
            &r.program,
            &r.registrar,
            &master,
            &new_master,
            "alice",
            &[5; 32],
        )
        .unwrap();
        let cancel = Change {
            name: "alice",
            blockhash: [5; 32],
            kind: Kind::Cancel {
                master,
                new_master,
                master_signature: sig(&master_key, &message),
            },
        };
        verify(&message, r.pay(&cancel, mono(NOW), NOW).await.unwrap());
        let message = registry_tx::finish_master(
            &r.program,
            &r.registrar,
            &master,
            &new_master,
            "alice",
            &[5; 32],
        )
        .unwrap();
        let finish = |blockhash| Change {
            name: "alice",
            blockhash,
            kind: Kind::Finish {
                old_master: master,
                new_master,
            },
        };
        verify(
            &message,
            r.pay(&finish([5; 32]), mono(NOW), NOW).await.unwrap(),
        );
        // Only for a blockhash the registrar handed out.
        let stale = r.pay(&finish([6; 32]), mono(NOW), NOW).await.unwrap_err();
        assert_eq!(stale.1, "unknown_blockhash");
    }

    #[tokio::test]
    async fn changes_are_charged_like_registrations() {
        let r = registrar(Limits {
            per_hour: 2,
            per_day: 2,
            reserve: 0,
        });
        r.issue([5; 32], mono(NOW)).unwrap();
        r.issue([6; 32], mono(NOW)).unwrap();
        let (master, new_master) = (pair(1).1, pair(3).1);
        let finish = |blockhash| Change {
            name: "alice",
            blockhash,
            kind: Kind::Finish {
                old_master: master,
                new_master,
            },
        };
        let first = r.pay(&finish([5; 32]), mono(NOW), NOW).await.unwrap();
        assert_eq!(
            r.pay(&finish([5; 32]), mono(NOW), NOW).await.unwrap(),
            first,
            "free repeat"
        );
        r.pay(&finish([6; 32]), mono(NOW), NOW).await.unwrap();
        // The hourly number is used up, for changes and registrations alike.
        r.issue([7; 32], mono(NOW)).unwrap();
        assert_eq!(
            r.pay(&finish([7; 32]), mono(NOW), NOW)
                .await
                .unwrap_err()
                .0
                .as_u16(),
            429
        );
        assert_eq!(phone(9 + 1).ask(&r, "bobby", [5; 32], NOW).await, Err(429));
    }

    /// The profile program of the tests: the one pinned for Devnet.
    const PROFILE: &str = paranoid_key_protocol::network::DEVNET_PROFILE.program;

    fn with_profile(limits: Limits, profile: ProfileLimits) -> Registrar {
        registrar(limits)
            .with_profile(
                &paranoid_key_protocol::network::DEVNET_PROFILE,
                registry_pins(),
                profile,
            )
            .unwrap()
    }

    /// Registry pins for the registry program of these tests; nothing here
    /// reads the chain, so only the address matters.
    fn registry_pins() -> &'static paranoid_key_protocol::network::RegistryV2 {
        let devnet = paranoid_key_protocol::network::DEVNET.v2.as_ref().unwrap();
        Box::leak(Box::new(paranoid_key_protocol::network::RegistryV2 {
            program: PROGRAM,
            programdata: devnet.programdata,
            authority: devnet.authority,
            registrar: devnet.registrar,
            sbf_size: devnet.sbf_size,
            sbf_sha256: devnet.sbf_sha256,
        }))
    }

    /// Pins that differ from the Devnet ones in the program address only.
    fn pins_at(program: String) -> &'static paranoid_key_protocol::network::ProfileProgram {
        Box::leak(Box::new(paranoid_key_protocol::network::ProfileProgram {
            program: Box::leak(program.into_boxed_str()),
            ..paranoid_key_protocol::network::DEVNET_PROFILE
        }))
    }

    /// The `SetProfile` of `name` at `serial` signed by `key`, and the bytes
    /// the registrar must have signed.
    fn profile_change<'a>(
        r: &Registrar,
        key: &Ed25519KeyPair,
        name: &'a str,
        avatar: Option<[u8; 32]>,
        serial: u64,
        blockhash: [u8; 32],
    ) -> (ProfileChange<'a>, Vec<u8>) {
        let device: [u8; 32] = key.public_key().as_ref().try_into().unwrap();
        // A request the library refuses to build (a name that is not
        // canonical, a serial of zero) has no message: the registrar
        // refuses it before any signature, so the test signs nothing.
        let message = paranoid_key_protocol::profile_v1::set_profile(
            &base58_decode32(PROFILE).unwrap(),
            &r.program,
            &r.registrar,
            &device,
            name,
            avatar.as_ref(),
            serial,
            &blockhash,
        )
        .unwrap_or_default();
        let device_signature = if message.is_empty() {
            [0u8; 64]
        } else {
            key.sign(&message).as_ref().try_into().unwrap()
        };
        (
            ProfileChange {
                name,
                device,
                avatar,
                serial,
                blockhash,
                device_signature,
            },
            message,
        )
    }

    #[tokio::test]
    async fn pays_for_a_profile_only_with_the_device_signature_over_its_own_message() {
        let r = with_profile(Limits::default(), ProfileLimits::default());
        r.issue([5; 32], mono(NOW)).unwrap();
        let (device_key, _) = pair(2);
        let (other_key, _) = pair(3);
        let (change, message) = profile_change(&r, &device_key, "alice", Some([3; 32]), 1, [5; 32]);
        let signature = r.pay_profile(&change, mono(NOW), NOW, 1).await.unwrap();
        // The registrar signed that very message, and it is its fee payer.
        assert_eq!(registry_tx::signers(&message).unwrap()[0], r.registrar);
        signature::UnparsedPublicKey::new(&signature::ED25519, r.registrar)
            .verify(&message, &signature)
            .unwrap();
        // Another key's signature over the same message: nothing is signed.
        let mut forged = profile_change(&r, &device_key, "bobby", Some([3; 32]), 1, [5; 32]).0;
        let elsewhere = profile_change(&r, &other_key, "bobby", Some([3; 32]), 1, [5; 32]);
        forged.device_signature = elsewhere.0.device_signature;
        assert_eq!(
            r.pay_profile(&forged, mono(NOW), NOW, 1)
                .await
                .unwrap_err()
                .1,
            "invalid_signature"
        );
        // A removal is signed the same way.
        let (removal, message) = profile_change(&r, &device_key, "alice", None, 2, [5; 32]);
        let signature = r.pay_profile(&removal, mono(NOW), NOW, 1).await.unwrap();
        signature::UnparsedPublicKey::new(&signature::ED25519, r.registrar)
            .verify(&message, &signature)
            .unwrap();
        // A device no key pair can have, a name that is not canonical, a
        // serial of zero and a blockhash the registrar did not hand out.
        let mut unusable = profile_change(&r, &device_key, "alice", Some([3; 32]), 3, [5; 32]).0;
        unusable.device = [0; 32];
        assert_eq!(
            r.pay_profile(&unusable, mono(NOW), NOW, 1)
                .await
                .unwrap_err()
                .1,
            "invalid_device"
        );
        let capital = profile_change(&r, &device_key, "Alice", Some([3; 32]), 3, [5; 32]).0;
        assert_eq!(
            r.pay_profile(&capital, mono(NOW), NOW, 1)
                .await
                .unwrap_err()
                .1,
            "invalid_name"
        );
        let zero = profile_change(&r, &device_key, "alice", Some([3; 32]), 0, [5; 32]).0;
        assert_eq!(
            r.pay_profile(&zero, mono(NOW), NOW, 1).await.unwrap_err().1,
            "invalid_request"
        );
        let stale = profile_change(&r, &device_key, "alice", Some([3; 32]), 3, [6; 32]).0;
        assert_eq!(
            r.pay_profile(&stale, mono(NOW), NOW, 1)
                .await
                .unwrap_err()
                .1,
            "unknown_blockhash"
        );
    }

    #[tokio::test]
    async fn a_registrar_without_the_profile_program_pays_for_no_photo() {
        let r = registrar(Limits::default());
        r.issue([5; 32], mono(NOW)).unwrap();
        let (device_key, _) = pair(2);
        // The message cannot even be built without the program, so the
        // change is made against a registrar that has one.
        let with = with_profile(Limits::default(), ProfileLimits::default());
        let (change, _) = profile_change(&with, &device_key, "alice", Some([3; 32]), 1, [5; 32]);
        let refused = r.pay_profile(&change, mono(NOW), NOW, 1).await.unwrap_err();
        assert_eq!(
            (refused.0.as_u16(), refused.1),
            (404, "profile_unavailable")
        );
        // The profile program is a program of its own, never the registry.
        for program in [
            PROGRAM.to_owned(),
            base58_encode(&pair(9).1),
            "not base58".to_owned(),
        ] {
            assert!(registrar(Limits::default())
                .with_profile(pins_at(program), registry_pins(), ProfileLimits::default())
                .is_err());
        }
        // Registry pins of another program than the registrar's own.
        assert!(registrar(Limits::default())
            .with_profile(
                &paranoid_key_protocol::network::DEVNET_PROFILE,
                paranoid_key_protocol::network::DEVNET.v2.as_ref().unwrap(),
                ProfileLimits::default()
            )
            .is_err());
    }

    #[tokio::test]
    async fn photos_have_their_own_budget_and_one_new_photo_a_day_per_nickname() {
        let r = with_profile(
            Limits {
                per_hour: 1,
                per_day: 1,
                reserve: 0,
            },
            ProfileLimits {
                per_hour: 4,
                per_day: 5,
                ..Default::default()
            },
        );
        // Two blockhashes that are valid up to block height 100.
        for h in [5u8, 6] {
            r.issue_until([h; 32], mono(NOW), 100).unwrap();
        }
        let (device_key, _) = pair(2);
        /// The device key asks the registrar to pay for one `SetProfile`
        /// while the finalized chain is at `height`.
        #[allow(clippy::too_many_arguments)]
        async fn ask(
            r: &Registrar,
            key: &Ed25519KeyPair,
            name: &str,
            avatar: Option<[u8; 32]>,
            serial: u64,
            blockhash: [u8; 32],
            now: i64,
            height: u64,
        ) -> Result<(), &'static str> {
            let (change, _) = profile_change(r, key, name, avatar, serial, blockhash);
            r.pay_profile(&change, mono(now), now, height)
                .await
                .map(|_| ())
                .map_err(|f| f.1)
        }
        let k = &device_key;
        let photo = |byte: u8| Some([byte; 32]);
        // The first photo of alice, and the same message again for free.
        assert_eq!(
            ask(&r, k, "alice", photo(3), 1, [5; 32], NOW, 50).await,
            Ok(())
        );
        assert_eq!(
            ask(&r, k, "alice", photo(3), 1, [5; 32], NOW, 50).await,
            Ok(())
        );
        // Another message for the same nickname and serial waits while the
        // first one can still land: up to and including block height 100,
        // however much time has passed.
        for (now, height) in [(NOW, 50), (NOW + 140, 100)] {
            assert_eq!(
                ask(&r, k, "alice", photo(4), 1, [6; 32], now, height).await,
                Err("registrar_pending"),
                "{height}"
            );
        }
        // One block later the first message is dead and the second is paid.
        let later = NOW + 145;
        r.issue_until([9; 32], mono(later), 300).unwrap();
        assert_eq!(
            ask(&r, k, "alice", photo(4), 1, [9; 32], later, 101).await,
            Ok(())
        );
        // A second photo of alice at another serial: one a day.
        assert_eq!(
            ask(&r, k, "alice", photo(5), 2, [9; 32], later, 101).await,
            Err("registrar_used")
        );
        // A removal is not a new photo: it is paid at any time.
        assert_eq!(
            ask(&r, k, "alice", None, 2, [9; 32], later, 101).await,
            Ok(())
        );
        // Another nickname has its own day, and the hourly number of all
        // profiles together is reached after it.
        assert_eq!(
            ask(&r, k, "bobby", photo(3), 1, [9; 32], later, 101).await,
            Ok(())
        );
        assert_eq!(
            ask(&r, k, "carol", photo(3), 1, [9; 32], later, 101).await,
            Err("registrar_limit")
        );
        // An hour on, the hourly number is new and the daily one is reached.
        let hour = later + 3601;
        r.issue_until([11; 32], mono(hour), 9000).unwrap();
        assert_eq!(
            ask(&r, k, "carol", photo(3), 1, [11; 32], hour, 8000).await,
            Ok(())
        );
        assert_eq!(
            ask(&r, k, "david", photo(3), 1, [11; 32], hour, 8000).await,
            Err("registrar_limit")
        );
        // A day on, alice may have a new photo again.
        let day = NOW + DAY + 3602;
        r.issue_until([13; 32], mono(day), 300_000).unwrap();
        assert_eq!(
            ask(&r, k, "alice", photo(6), 3, [13; 32], day, 250_000).await,
            Ok(())
        );
        // None of it touched the budget of registrations, which is one.
        phone(1).ask(&r, "eve", [13; 32], day).await.unwrap();
        assert_eq!(phone(2).ask(&r, "frank", [13; 32], day).await, Err(429));
    }

    #[tokio::test]
    async fn a_serial_stays_taken_while_the_chain_can_still_take_its_message() {
        let r = with_profile(Limits::default(), ProfileLimits::default());
        let (key, _) = pair(2);
        let pay = |change: ProfileChange<'static>, now: i64, height: u64| {
            let r = &r;
            async move {
                r.pay_profile(&change, mono(now), now, height)
                    .await
                    .map(|_| ())
                    .map_err(|f| f.1)
            }
        };
        r.issue_until([5; 32], mono(NOW), 100).unwrap();
        let first = profile_change(&r, &key, "alice", Some([3; 32]), 1, [5; 32]).0;
        assert_eq!(pay(first, NOW, 50).await, Ok(()));
        // A message whose blockhash the chain has left behind is refused,
        // and nothing is charged for it.
        let dead = profile_change(&r, &key, "bobby", Some([3; 32]), 1, [5; 32]).0;
        assert_eq!(pay(dead, NOW, 101).await, Err("blockhash_expired"));
        // Two days on the chain has not moved past block 100 (it stood
        // still): the first message can still land, so another one for the
        // same serial still waits, though it no longer counts as a photo of
        // the last day.
        let stalled = NOW + 2 * DAY;
        r.issue_until([6; 32], mono(stalled), 400).unwrap();
        let second = || profile_change(&r, &key, "alice", Some([4; 32]), 1, [6; 32]).0;
        assert_eq!(pay(second(), stalled, 100).await, Err("registrar_pending"));
        assert_eq!(pay(second(), stalled, 101).await, Ok(()));
    }

    #[test]
    fn the_chain_is_read_for_a_bounded_number_of_profile_requests_in_ten_seconds() {
        let r = with_profile(
            Limits::default(),
            ProfileLimits {
                reads_per_ten_seconds: 3,
                ..Default::default()
            },
        );
        let start = Instant::now();
        let at = |seconds: u64| start + Duration::from_secs(seconds);
        for second in [0, 3, 6] {
            assert!(r.take_profile_read(at(second)).is_ok());
        }
        let refused = r.take_profile_read(at(9)).unwrap_err();
        assert_eq!((refused.0.as_u16(), refused.1), (429, "registrar_limit"));
        // Ten seconds after the first, one is free again.
        assert!(r.take_profile_read(at(10)).is_ok());
        assert!(r.take_profile_read(at(11)).is_err());
    }

    #[test]
    fn a_hex_digest_is_read_strictly() {
        assert_eq!(hex32(&"ab".repeat(32)), Some([0xab; 32]));
        let mut mixed = "00".repeat(31);
        mixed.push_str("ff");
        let mut expected = [0u8; 32];
        expected[31] = 0xff;
        assert_eq!(hex32(&mixed), Some(expected));
        for bad in [
            String::new(),
            "ab".repeat(31),
            "ab".repeat(33),
            "AB".repeat(32),
            format!("{}zz", "ab".repeat(31)),
        ] {
            assert_eq!(hex32(&bad), None, "{bad}");
        }
    }

    #[tokio::test]
    async fn the_registrar_does_not_register_itself() {
        let r = registrar(Limits::default());
        r.issue([5; 32], mono(NOW)).unwrap();
        let (key, master) = pair(9);
        let own = Phone {
            key,
            master,
            device: pair(50).1,
        };
        assert!(own.ask(&r, "alice", [5; 32], NOW).await.is_err());
    }

    #[tokio::test]
    async fn a_completion_needs_a_blockhash_with_life_left_and_is_planned_once() {
        use super::{lasting, BLOCKHASH_SECONDS, FINISH_BLOCKS};
        assert!(lasting(100 + FINISH_BLOCKS, 100));
        assert!(!lasting(99 + FINISH_BLOCKS, 100));
        assert!(!lasting(100, 101));
        let r = registrar(Limits {
            per_hour: 10,
            per_day: 10,
            reserve: 0,
        });
        // The same message is planned for sending once, until no blockhash
        // of that time can be signed for any more.
        let signature = [7u8; 64];
        assert!(r.plan(&signature, mono(NOW)));
        assert!(!r.plan(&signature, mono(NOW + 1)));
        assert!(r.plan(&signature, mono(NOW + BLOCKHASH_SECONDS as i64 + 1)));
    }
}
