//! `paranoid-registry`: the registry service of the project's own
//! (ADR-0053). It keeps a copy of every account of the registry programs
//! (nickname records, profiles, the programs), follows their finalized
//! changes and answers readings of them from that copy.
//!
//! The copy follows through the project's provider; when the provider does
//! not answer, or answers from a bank older than `FRESH`, through the
//! network's public endpoints (ADR-0045), taking from them only what two show
//! alike. Every `TICK` the feed (`Feed::pass`):
//!
//! 1. reads the head: both programs, the first bytes of their program data
//!    (deployment slot and upgrade authority) and the Clock, in one
//!    finalized bank `H0`;
//! 2. reads every account of each program, each program in one finalized
//!    bank not older than `H0`;
//! 3. reads the head again, from a bank not older than any of those, and
//!    publishes nothing when it differs from the first: a program was
//!    upgraded or changed hands during the pass;
//! 4. reads the whole program data again when its deployment slot changed,
//!    and hashes the binary itself.
//!
//! Nothing rests on a node's history of transactions, which may lag behind
//! its banks. The copy is published as of the oldest bank the programs were
//! read from, with the cluster time of `H0`, which is not later. It answers
//! nothing once that time is older than `FRESH` by the host's clock. A
//! reading that asks for a newer bank waits up to `WAIT` for the copy, and is
//! then passed to the upstream; readings of the same accounts from the same
//! bank that wait together are one, and at most `PASSES_PER_SECOND` are
//! passed a second.
//!
//! The service answers `getGenesisHash` and `getMultipleAccounts` of the
//! registry's accounts and nothing else, and writes no address, time or
//! account asked for to its log.
use crate::entrance;
use crate::pending::Dispatches;
use axum::{
    extract::State,
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use paranoid_key_protocol::network::{self, Network};
use serde_json::{json, Map, Value};
use std::{
    collections::{BTreeSet, HashMap},
    env,
    future::Future,
    net::SocketAddr,
    pin::Pin,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::sync::watch;

/// The Clock sysvar, read with the head for the bank's cluster time.
pub const CLOCK_SYSVAR: &str = "SysvarC1ock11111111111111111111111111111111";
const SYSVAR_OWNER: &str = "Sysvar1111111111111111111111111111111111111";
/// Tag, deployment slot, `Some` tag and upgrade authority of a ProgramData
/// account, before the binary.
const HEADER: usize = 45;
/// How often the feed passes. Each pass reads every account of both
/// programs, which a provider counts as ten requests each.
pub const TICK: Duration = Duration::from_secs(15);
/// The age of the copy's bank, by its cluster time, beyond which the service
/// answers nothing.
pub const FRESH: Duration = Duration::from_secs(60);
/// How long a reading of a newer bank than the copy waits for the copy.
pub const WAIT: Duration = Duration::from_secs(1);
/// Readings passed to the upstream in a second, all addresses together.
pub const PASSES_PER_SECOND: u32 = 4;
/// Accounts one reading may ask for: with the programs and the Clock a
/// passed reading stays within the 100 of an RPC node.
pub const ADDRESSES: usize = 64;
/// The time the feed gives one upstream request, the provider and then the
/// public endpoints, and the size of an answer.
const FEED_TIME: Budget = Budget {
    provider: Duration::from_secs(15),
    public: Duration::from_secs(15),
    paced: false,
    rests: true,
};
/// The time one pass may take in all. Its copy carries the time of the bank
/// it began with, so a pass that takes long publishes an older copy. Each
/// reading of a pass gets what is left of it: a provider that does not
/// answer in that time has failed the reading, a public endpoint never
/// rests it.
const PASS_LIMIT: Duration = Duration::from_secs(40);
/// How long the provider is left out after it failed or answered from a
/// stale bank: the readings in between go to the public endpoints at once.
const PROVIDER_REST: Duration = Duration::from_secs(60);
/// Passed readings one public endpoint is sent in `PUBLIC_WINDOW`: half of
/// what such an endpoint gives one address, the rest left to the feed
/// (ADR-0045).
const PUBLIC_PASSES: u32 = 20;
const PUBLIC_WINDOW: Duration = Duration::from_secs(10);
const ANSWER_CAP: usize = 128 * 1024 * 1024;
/// The time a passed reading gives the provider and then the public
/// endpoints: with `WAIT` within the 10 seconds a request gets.
const PASS_TIME: Budget = Budget {
    provider: Duration::from_secs(3),
    public: Duration::from_secs(5),
    paced: true,
    rests: false,
};
/// The size of a request to the service.
const REQUEST_CAP: usize = 16 * 1024;
/// Requests a second the service takes in, all addresses together; one
/// address may bring half of them (`ingress`).
const REQUESTS_PER_SECOND: u32 = 400;
/// Sockets open at once, all addresses together, and from one address.
const SOCKETS: usize = 1024;
const SOCKETS_PER_ADDRESS: usize = 64;
/// The age at which a socket retires.
const SOCKET_SECONDS: u64 = 120;

type Answer<'a> = Pin<Box<dyn Future<Output = Option<Value>> + Send + 'a>>;

/// How long one reading waits for the provider, and then for the public
/// endpoints.
#[derive(Clone, Copy)]
struct Budget {
    provider: Duration,
    public: Duration,
    /// Counted against each public endpoint's `PUBLIC_PASSES`.
    paced: bool,
    /// Whether a provider that fails it rests (`PROVIDER_REST`): the feed's
    /// readings only. A passed reading may ask for a bank the provider has
    /// not reached yet, which is no failure of the provider.
    rests: bool,
}

/// A Solana JSON-RPC endpoint: the `result` of a call, `None` when there is
/// no usable one.
pub trait Upstream: Send + Sync {
    fn call<'a>(&'a self, method: &'a str, params: Value) -> Answer<'a>;

    /// Whether one more passed reading may go to this endpoint now
    /// (`PUBLIC_PASSES`); the feed's own requests are not counted.
    fn admit(&self) -> bool {
        true
    }
}

/// An endpoint over HTTP(S): no proxy, no redirects, a bounded answer. It is
/// used only once it has named the pinned cluster.
pub struct Endpoint {
    url: String,
    client: reqwest::Client,
    genesis: &'static str,
    pinned: AtomicBool,
    /// Passed readings sent in the last `PUBLIC_WINDOW`.
    passed: Mutex<Dispatches>,
}

impl Endpoint {
    /// `url` is HTTPS; `local` also takes plain HTTP on a loopback address,
    /// for tests.
    pub fn new(
        url: &str,
        genesis: &'static str,
        local: bool,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        if !(url.starts_with("https://") || local && loopback(url)) {
            return Err("an upstream is HTTPS".into());
        }
        let client = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(5))
            .timeout(FEED_TIME.provider)
            .build()?;
        Ok(Self {
            url: url.to_owned(),
            client,
            genesis,
            pinned: AtomicBool::new(false),
            passed: Mutex::new(Dispatches::new(PUBLIC_WINDOW)),
        })
    }

    async fn raw(&self, method: &str, params: Value) -> Option<Value> {
        let request = json!({"jsonrpc":"2.0","id":1,"method":method,"params":params});
        let mut response = self
            .client
            .post(&self.url)
            .json(&request)
            .send()
            .await
            .ok()?;
        if !response.status().is_success()
            || response
                .content_length()
                .is_some_and(|n| n as usize > ANSWER_CAP)
        {
            return None;
        }
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.ok()? {
            if body.len() + chunk.len() > ANSWER_CAP {
                return None;
            }
            body.extend_from_slice(&chunk);
        }
        let mut value: Value = serde_json::from_slice(&body).ok()?;
        Some(value.get_mut("result")?.take()).filter(|result| !result.is_null())
    }
}

fn loopback(url: &str) -> bool {
    url.strip_prefix("http://")
        .and_then(|rest| rest.split(['/', '?']).next())
        .and_then(|host| host.parse::<SocketAddr>().ok())
        .is_some_and(|address| address.ip().is_loopback())
}

/// The host of an endpoint's URL as the HTTP client reads it, lowercase and
/// without the final dot of a fully qualified name.
fn host(url: &str) -> Option<String> {
    let url = reqwest::Url::parse(url).ok()?;
    let host = url
        .host_str()?
        .trim_start_matches('[')
        .trim_end_matches(']');
    Some(host.trim_end_matches('.').to_ascii_lowercase()).filter(|h| !h.is_empty())
}

impl Upstream for Endpoint {
    fn admit(&self) -> bool {
        let n = PUBLIC_PASSES as usize;
        self.passed
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take("passed", n, n, Instant::now())
            .is_ok()
    }

    fn call<'a>(&'a self, method: &'a str, params: Value) -> Answer<'a> {
        Box::pin(async move {
            if !self.pinned.load(Ordering::SeqCst) {
                if self.raw("getGenesisHash", json!([])).await? != self.genesis {
                    return None;
                }
                self.pinned.store(true, Ordering::SeqCst);
            }
            self.raw(method, params).await
        })
    }
}

/// What one answer shows, reduced to what two answers must share (`key`),
/// and the bank it is of.
struct Reading {
    key: Value,
    slot: u64,
    time: Option<i64>,
    /// Whether the provider gave it, not two public endpoints.
    from_provider: bool,
}

/// Where the copy follows from: the provider, and two of the public
/// endpoints that show the same when it does not answer (ADR-0053).
pub struct Sources {
    provider: Option<Box<dyn Upstream>>,
    public: Vec<Box<dyn Upstream>>,
    /// When the provider last failed (`PROVIDER_REST`).
    provider_failed: Mutex<Option<Instant>>,
}

impl Sources {
    pub fn new(provider: Option<Box<dyn Upstream>>, public: Vec<Box<dyn Upstream>>) -> Self {
        Self {
            provider,
            public,
            provider_failed: Mutex::new(None),
        }
    }

    /// One reading: the provider's, or else the oldest bank of two public
    /// endpoints that show the same `key`, of which the older slot has no
    /// later time. One public endpoint alone is never taken. Nothing is
    /// waited for past `deadline`, the end of the feed's pass: what the
    /// provider does not answer by then it has failed, and only what it
    /// failed itself rests it.
    async fn read(
        &self,
        method: &str,
        params: Value,
        budget: Budget,
        deadline: Option<tokio::time::Instant>,
        project: impl Fn(&Value) -> Option<Reading>,
    ) -> Option<Reading> {
        let within = |limit: Duration| {
            deadline.map_or(limit, |d| {
                limit.min(d.saturating_duration_since(tokio::time::Instant::now()))
            })
        };
        if self.provider.is_some() && !self.resting() {
            let provider = self.provider.as_deref()?;
            let answer = tokio::time::timeout(
                within(budget.provider),
                provider.call(method, params.clone()),
            );
            if let Some(mut reading) = answer
                .await
                .ok()
                .flatten()
                .and_then(|answer| project(&answer))
            {
                reading.from_provider = true;
                return Some(reading);
            }
            if budget.rests {
                self.rest_provider();
            }
        }
        tokio::time::timeout(
            within(budget.public),
            self.agreed(method, params, budget.paced, project),
        )
        .await
        .ok()
        .flatten()
    }

    /// Whether the provider is left out now (`PROVIDER_REST`).
    fn resting(&self) -> bool {
        self.provider_failed
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_some_and(|failed| failed.elapsed() < PROVIDER_REST)
    }

    /// Leaves the provider out for `PROVIDER_REST`.
    fn rest_provider(&self) {
        *self
            .provider_failed
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some(Instant::now());
    }

    /// Two public endpoints that show the same (`read`).
    async fn agreed(
        &self,
        method: &str,
        params: Value,
        paced: bool,
        project: impl Fn(&Value) -> Option<Reading>,
    ) -> Option<Reading> {
        let mut calls: Vec<Answer<'_>> = self
            .public
            .iter()
            .filter(|endpoint| !paced || endpoint.admit())
            .map(|endpoint| endpoint.call(method, params.clone()))
            .collect();
        let mut seen: Vec<Reading> = Vec::new();
        std::future::poll_fn(move |cx| {
            let mut i = 0;
            while i < calls.len() {
                match calls[i].as_mut().poll(cx) {
                    std::task::Poll::Ready(answer) => {
                        drop(calls.swap_remove(i));
                        let Some(reading) = answer.and_then(|answer| project(&answer)) else {
                            continue;
                        };
                        let ordered = |a: &Reading, b: &Reading| match (a.time, b.time) {
                            (Some(ta), Some(tb)) => {
                                (a.slot <= b.slot && ta <= tb) || (b.slot <= a.slot && tb <= ta)
                            }
                            _ => true,
                        };
                        if let Some(at) = seen
                            .iter()
                            .position(|other| other.key == reading.key && ordered(other, &reading))
                        {
                            let other = seen.swap_remove(at);
                            let older = if (other.slot, other.time) <= (reading.slot, reading.time)
                            {
                                other
                            } else {
                                reading
                            };
                            return std::task::Poll::Ready(Some(older));
                        }
                        seen.push(reading);
                    }
                    std::task::Poll::Pending => i += 1,
                }
            }
            if calls.is_empty() {
                std::task::Poll::Ready(None)
            } else {
                std::task::Poll::Pending
            }
        })
        .await
    }
}

/// A program of the registry the copy keeps: the registry v2 program and,
/// where the network pins one, the profile program.
#[derive(Clone, Copy)]
pub struct ProgramPins {
    pub program: &'static str,
    pub programdata: &'static str,
    /// The pinned binary's size and SHA-256, to tell its zero padding from
    /// the binary.
    pub size: usize,
    pub sha256: &'static str,
}

/// The programs of `network`.
pub fn programs(network: &Network) -> Vec<ProgramPins> {
    let mut programs = Vec::new();
    if let Some(v2) = &network.v2 {
        programs.push(ProgramPins {
            program: v2.program,
            programdata: v2.programdata,
            size: v2.sbf_size,
            sha256: v2.sbf_sha256,
        });
    }
    if let Some(profile) = network::profile(network) {
        programs.push(ProgramPins {
            program: profile.program,
            programdata: profile.programdata,
            size: profile.sbf_size,
            sha256: profile.sbf_sha256,
        });
    }
    programs
}

/// An account as the service answers it: its owner, data and whether it is
/// executable. Lamports are left out: a transfer to an account changes them
/// without running its program, so the copy does not follow them.
fn account(value: &Value) -> Option<Value> {
    if value.is_null() {
        return Some(Value::Null);
    }
    let data = value["data"].as_array()?;
    if data.len() != 2 || data[1] != "base64" || !data[0].is_string() {
        return None;
    }
    Some(json!({
        "owner": value["owner"].as_str()?,
        "executable": value["executable"].as_bool()?,
        "data": [data[0], "base64"],
    }))
}

fn bytes(account: &Value) -> Option<Vec<u8>> {
    STANDARD.decode(account["data"][0].as_str()?).ok()
}

/// The `unix_timestamp` of a Clock sysvar account.
fn clock_time(value: &Value) -> Option<i64> {
    if value["owner"] != SYSVAR_OWNER {
        return None;
    }
    let data = STANDARD.decode(value["data"][0].as_str()?).ok()?;
    Some(i64::from_le_bytes(data.get(32..40)?.try_into().ok()?))
}

/// The deployment slot and the upgrade authority (base58, or null) in the
/// header of a ProgramData account.
fn header(programdata: &[u8]) -> Option<(u64, Value)> {
    if programdata.len() < HEADER || programdata[..4] != [3, 0, 0, 0] {
        return None;
    }
    let deployed = u64::from_le_bytes(programdata[4..12].try_into().ok()?);
    let authority = match programdata[12] {
        0 => Value::Null,
        1 => paranoid_key_protocol::identity_v3::base58_encode(&programdata[13..HEADER]).into(),
        _ => return None,
    };
    Some((deployed, authority))
}

/// What the service answers for a program's ProgramData account instead of
/// its bytes: the hash and size of the binary, the number of zero bytes
/// after it (`padding`), the upgrade authority and the slot of the
/// deployment. The binary is the data after the header without the zero
/// bytes an upgrade to a smaller binary leaves after it: the pinned binary
/// when the data starts with it and only zero bytes follow, else the data
/// with its trailing zero bytes cut. A reader holds `padding` to the zero
/// bytes it allows after that program's binary, as when it reads the bytes.
fn binary(programdata: &[u8], pins: &ProgramPins) -> Option<Value> {
    use sha2::{Digest, Sha256};
    let (deployed, authority) = header(programdata)?;
    let hex = |code: &[u8]| -> String {
        Sha256::digest(code)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    };
    let code = &programdata[HEADER..];
    let pinned = code.len() >= pins.size
        && code[pins.size..].iter().all(|b| *b == 0)
        && hex(&code[..pins.size]) == pins.sha256;
    let code = if pinned {
        &code[..pins.size]
    } else {
        let end = code.iter().rposition(|b| *b != 0).map_or(0, |at| at + 1);
        &code[..end]
    };
    Some(json!({
        "sha256": hex(code),
        "size": code.len(),
        "padding": programdata.len() - HEADER - code.len(),
        "authority": authority,
        "deployed": deployed,
    }))
}

/// The ProgramData account as answered: `binary` in place of `data`.
fn programdata_answer(value: &Value, pins: &ProgramPins) -> Value {
    if value.is_null() {
        return Value::Null;
    }
    let summary = bytes(value).and_then(|data| binary(&data, pins));
    json!({
        "owner": value["owner"],
        "executable": value["executable"],
        "binary": summary,
    })
}

/// The account at `address` as the service answers it, from `value` in the
/// form `account` gives: a program's ProgramData as `binary`, a program
/// account and an account of a program as they are, and anything else as
/// absent: no account of the registry's programs is there.
fn answered(address: &str, value: &Value, programs: &[ProgramPins]) -> Value {
    if let Some(p) = programs.iter().find(|p| p.programdata == address) {
        programdata_answer(value, p)
    } else if programs.iter().any(|p| p.program == address)
        || programs.iter().any(|p| value["owner"] == p.program)
    {
        value.clone()
    } else {
        Value::Null
    }
}

/// A public endpoint's accounts at `addresses` as the service would answer
/// them, so that a chat server can tell whether the service's answer shows
/// the same (ADR-0053, step 6 of #1093). `None` when one of them is no
/// account in the form an RPC node gives: such an answer agrees with no
/// answer of the service.
pub(crate) fn as_answered(
    addresses: &[&str],
    values: &[Value],
    programs: &[ProgramPins],
) -> Option<Vec<Value>> {
    if addresses.len() != values.len() {
        return None;
    }
    addresses
        .iter()
        .zip(values)
        .map(|(address, value)| Some(answered(address, &account(value)?, programs)))
        .collect()
}

/// The copy as of one bank.
pub struct Snapshot {
    pub slot: u64,
    /// The bank's cluster time, Unix seconds.
    pub time: i64,
    /// Every account the programs own, by address.
    accounts: HashMap<String, Value>,
    /// The program accounts and the ProgramData answers, by address.
    programs: HashMap<String, Value>,
    /// The program each program account and ProgramData belongs to.
    program_of: HashMap<String, String>,
    /// The bank each program's accounts were read from, not older than
    /// `slot`.
    slots: HashMap<String, u64>,
}

impl Snapshot {
    /// Whether the bank is within `FRESH` of the host's clock.
    pub fn fresh(&self) -> bool {
        fresh(self.time)
    }

    /// The answer to a reading of `addresses`; `None` when they belong to
    /// two programs, whose accounts the copy may hold from two banks.
    fn answer(&self, addresses: &[String]) -> Option<Value> {
        let value: Vec<Value> = addresses
            .iter()
            .map(|address| {
                self.programs
                    .get(address)
                    .or_else(|| self.accounts.get(address))
                    .cloned()
                    .unwrap_or(Value::Null)
            })
            .collect();
        if !self.settled(addresses) {
            return None;
        }
        let program = one_program(addresses, &value, &self.program_of)?;
        let slot = self.slot_of(program)?;
        Some(json!({"context":{"slot":slot,"time":self.time},"value":value}))
    }

    /// The bank the accounts of `program` were read from. A reading of no
    /// known program, accounts the copy does not hold, has one only when
    /// both programs were read from the same bank: an account may be absent
    /// from one program's bank and present in the other's.
    fn slot_of(&self, program: Option<&str>) -> Option<u64> {
        match program {
            Some(p) => Some(self.slots.get(p).copied().unwrap_or(self.slot)),
            None => self.one_bank(),
        }
    }

    /// The newest bank the copy holds a program from.
    fn newest(&self) -> u64 {
        self.slots.values().copied().max().unwrap_or(self.slot)
    }

    /// The bank both programs were read from, when it is one.
    fn one_bank(&self) -> Option<u64> {
        let mut banks = self.slots.values();
        let first = banks.next().copied().unwrap_or(self.slot);
        banks.all(|slot| *slot == first).then_some(first)
    }

    /// Whether the copy knows the program of every address: an address it
    /// does not hold may hold an account of either program in the bank the
    /// other was read from, unless both were read from one.
    fn settled(&self, addresses: &[String]) -> bool {
        self.one_bank().is_some()
            || addresses
                .iter()
                .all(|a| self.program_of.contains_key(a) || self.accounts.contains_key(a))
    }

    /// The bank a reading of `addresses` is answered from; `None` for one
    /// of two programs (`two_programs`), or of accounts the copy holds
    /// from no one bank (`slot_of`), which is passed to the upstream.
    fn slot_for(&self, addresses: &[String]) -> Option<u64> {
        let value: Vec<Value> = addresses
            .iter()
            .map(|a| self.accounts.get(a).cloned().unwrap_or(Value::Null))
            .collect();
        if !self.settled(addresses) {
            return None;
        }
        one_program(addresses, &value, &self.program_of).and_then(|p| self.slot_of(p))
    }

    /// Whether `addresses` hold accounts of both programs.
    fn two_programs(&self, addresses: &[String]) -> bool {
        let value: Vec<Value> = addresses
            .iter()
            .map(|a| self.accounts.get(a).cloned().unwrap_or(Value::Null))
            .collect();
        one_program(addresses, &value, &self.program_of).is_none()
    }
}

/// Whether the accounts of a reading belong to one program at most: a
/// program account or ProgramData to its program, any other account to its
/// owner.
fn one_program<'a>(
    addresses: &[String],
    values: &'a [Value],
    program_of: &'a HashMap<String, String>,
) -> Option<Option<&'a str>> {
    let mut seen: Option<&str> = None;
    for (address, value) in addresses.iter().zip(values) {
        let program = match program_of.get(address) {
            Some(program) => program.as_str(),
            None => match value["owner"].as_str() {
                Some(owner) => owner,
                None => continue,
            },
        };
        if seen.is_some_and(|other| other != program) {
            return None;
        }
        seen = Some(program);
    }
    Some(seen)
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

fn fresh(time: i64) -> bool {
    now().saturating_sub(time) <= FRESH.as_secs() as i64
}

/// The feed: follows the upstream and publishes the copy.
pub struct Feed {
    sources: Arc<Sources>,
    programs: Vec<ProgramPins>,
    /// Per program, the deployment slot and the ProgramData answer of the
    /// binary last hashed.
    binaries: Vec<Option<(u64, Value)>>,
    /// The newest bank the last published pass read from: every reading of
    /// the next is from a bank not older, so that no account goes back to
    /// what it was before what the copy already showed.
    floor: u64,
    /// The time one pass may take (`PASS_LIMIT`).
    limit: Duration,
    published: watch::Sender<Option<Arc<Snapshot>>>,
}

impl Feed {
    pub fn new(sources: Arc<Sources>, programs: Vec<ProgramPins>) -> Self {
        Self {
            sources,
            binaries: vec![None; programs.len()],
            floor: 0,
            limit: PASS_LIMIT,
            programs,
            published: watch::channel(None).0,
        }
    }

    /// The copy as it is published, now and from now on.
    pub fn copy(&self) -> watch::Receiver<Option<Arc<Snapshot>>> {
        self.published.subscribe()
    }

    /// Passes for ever, every `TICK`.
    pub async fn run(mut self) {
        let mut fresh_before = false;
        loop {
            // `TICK` from the start of one pass to the next: a slow pass
            // does not add to the copy's age.
            let next = tokio::time::Instant::now() + TICK;
            self.pass().await;
            let fresh_now = self
                .published
                .borrow()
                .as_ref()
                .is_some_and(|copy| copy.fresh());
            if fresh_now != fresh_before {
                eprintln!(
                    "registry copy {}",
                    if fresh_now {
                        "fresh"
                    } else {
                        "not fresh: answering nothing"
                    }
                );
                fresh_before = fresh_now;
            }
            tokio::time::sleep_until(next).await;
        }
    }

    /// One pass (module documentation). `Some(slot)` when it published the
    /// copy as of `slot`.
    pub async fn pass(&mut self) -> Option<u64> {
        let deadline = tokio::time::Instant::now() + self.limit;
        let (before, first, time, from_provider) = self.head(self.floor, deadline).await?;
        let mut accounts = HashMap::new();
        let mut slots = HashMap::new();
        let (mut oldest, mut newest) = (u64::MAX, first);
        for pins in &self.programs {
            let (owned, slot) = read_program(&self.sources, pins, first, deadline).await?;
            accounts.extend(owned);
            slots.insert(pins.program.to_owned(), slot);
            oldest = oldest.min(slot);
            newest = newest.max(slot);
        }
        let (after, last, _, _) = self.head(newest, deadline).await?;
        newest = newest.max(last);
        if after != before {
            // Upgraded or handed over during the pass: the next pass.
            return None;
        }
        let mut programs = HashMap::new();
        for (at, (program, programdata)) in before.into_iter().enumerate() {
            let pins = self.programs[at];
            programs.insert(pins.program.to_owned(), program);
            let answer = match bytes(&programdata).as_deref().and_then(header) {
                _ if programdata.is_null() => Value::Null,
                None => json!({"owner": programdata["owner"],
                    "executable": programdata["executable"], "binary": null}),
                Some((deployed, authority)) => {
                    if self.binaries[at]
                        .as_ref()
                        .is_none_or(|(d, _)| *d != deployed)
                    {
                        let (data, slot) =
                            read_programdata(&self.sources, pins.programdata, first, deadline)
                                .await?;
                        newest = newest.max(slot);
                        let answer = programdata_answer(&data, &pins);
                        // Deployed again since the head: the next pass.
                        if answer["binary"]["deployed"] != deployed {
                            return None;
                        }
                        self.binaries[at] = Some((deployed, answer));
                    }
                    let mut answer = self.binaries[at].as_ref().map(|(_, a)| a.clone())?;
                    // The authority as of the head: it changes without a
                    // deployment.
                    answer["binary"]["authority"] = authority;
                    answer
                }
            };
            programs.insert(pins.programdata.to_owned(), answer);
        }
        // A copy that is no longer fresh once read is no copy; when the
        // provider gave its bank, the next pass goes to the public endpoints.
        if !fresh(time) {
            if from_provider {
                self.sources.rest_provider();
            }
            return None;
        }
        // `oldest` is not older than `first`, and `first` not older than
        // any bank the copy published was read from: it never goes back.
        let program_of = self
            .programs
            .iter()
            .flat_map(|p| [(p.program, p.program), (p.programdata, p.program)])
            .map(|(a, p)| (a.to_owned(), p.to_owned()))
            .collect();
        self.published.send_replace(Some(Arc::new(Snapshot {
            slot: oldest,
            time,
            accounts,
            programs,
            program_of,
            slots,
        })));
        self.floor = newest;
        Some(oldest)
    }

    /// The head as of a fresh bank not older than `floor`: per program its
    /// program account and the header of its ProgramData, the bank's slot
    /// and time.
    async fn head(
        &self,
        floor: u64,
        deadline: tokio::time::Instant,
    ) -> Option<(Vec<(Value, Value)>, u64, i64, bool)> {
        let mut keys = Vec::new();
        for p in &self.programs {
            keys.push(p.program);
            keys.push(p.programdata);
        }
        keys.push(CLOCK_SYSVAR);
        let mut how = json!({"commitment":"finalized","encoding":"base64",
            "dataSlice":{"offset":0,"length":HEADER}});
        if floor > 0 {
            how["minContextSlot"] = floor.into();
        }
        let n = self.programs.len();
        let reading = self
            .sources
            .read(
                "getMultipleAccounts",
                json!([keys, how]),
                FEED_TIME,
                Some(deadline),
                |answer| {
                    let slot = answer["context"]["slot"].as_u64().filter(|s| *s >= floor)?;
                    let values = answer["value"]
                        .as_array()
                        .filter(|v| v.len() == 2 * n + 1)?;
                    // A source whose banks are older than the bound is passed
                    // over for one that is not.
                    let time = clock_time(&values[2 * n]).filter(|t| fresh(*t))?;
                    let key: Option<Vec<Value>> = values[..2 * n].iter().map(account).collect();
                    Some(Reading {
                        key: Value::Array(key?),
                        slot,
                        time: Some(time),
                        from_provider: false,
                    })
                },
            )
            .await?;
        let values = reading.key.as_array()?;
        let head = values
            .chunks(2)
            .map(|pair| (pair[0].clone(), pair[1].clone()))
            .collect();
        Some((head, reading.slot, reading.time?, reading.from_provider))
    }
}

/// Every account `program` owns, from one finalized bank not older than
/// `floor`, and that bank's slot.
async fn read_program(
    sources: &Sources,
    pins: &ProgramPins,
    floor: u64,
    deadline: tokio::time::Instant,
) -> Option<(HashMap<String, Value>, u64)> {
    let how = json!({"commitment":"finalized","encoding":"base64","withContext":true,
        "minContextSlot":floor});
    let reading = sources
        .read(
            "getProgramAccounts",
            json!([pins.program, how]),
            FEED_TIME,
            Some(deadline),
            |answer| {
                let slot = answer["context"]["slot"].as_u64().filter(|s| *s >= floor)?;
                let mut accounts = Map::new();
                for entry in answer["value"].as_array()? {
                    let address = entry["pubkey"].as_str()?;
                    let value = account(&entry["account"])?;
                    if value["owner"] != pins.program {
                        return None;
                    }
                    accounts.insert(address.to_owned(), value);
                }
                Some(Reading {
                    key: Value::Object(accounts),
                    slot,
                    time: None,
                    from_provider: false,
                })
            },
        )
        .await?;
    let Value::Object(accounts) = reading.key else {
        return None;
    };
    Some((accounts.into_iter().collect(), reading.slot))
}

/// A program's whole ProgramData from a finalized bank not older than
/// `floor`, and that bank's slot. An answer that is no ProgramData is no
/// reading: the next source is asked.
async fn read_programdata(
    sources: &Sources,
    address: &str,
    floor: u64,
    deadline: tokio::time::Instant,
) -> Option<(Value, u64)> {
    let how = json!({"commitment":"finalized","encoding":"base64","minContextSlot":floor});
    sources
        .read(
            "getMultipleAccounts",
            json!([[address], how]),
            FEED_TIME,
            Some(deadline),
            |answer| {
                let slot = answer["context"]["slot"].as_u64().filter(|s| *s >= floor)?;
                let value = account(answer["value"].get(0)?)?;
                bytes(&value).as_deref().and_then(header)?;
                Some(Reading {
                    key: value,
                    slot,
                    time: None,
                    from_provider: false,
                })
            },
        )
        .await
        .map(|reading| (reading.key, reading.slot))
}

/// The outcome of a reading that waits for a newer bank, once it has come.
type Shared = watch::Receiver<Option<Result<Arc<Value>, &'static str>>>;

/// Readings of a newer bank than the copy: those of the same accounts from
/// the same bank that wait together are one, and at most
/// `PASSES_PER_SECOND` are passed to the upstream a second.
struct Passes {
    window: Mutex<Dispatches>,
    waiting: Mutex<HashMap<String, Shared>>,
}

impl Passes {
    fn new() -> Self {
        Self {
            window: Mutex::new(Dispatches::new(Duration::from_secs(1))),
            waiting: Mutex::new(HashMap::new()),
        }
    }

    /// Whether one more reading may be passed within the last second.
    fn take(&self) -> bool {
        let n = PASSES_PER_SECOND as usize;
        self.window
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take("passed", n, n, Instant::now())
            .is_ok()
    }
}

/// The service's state: the copy, the sources a passed reading goes to.
pub struct Service {
    genesis: &'static str,
    programs: Vec<ProgramPins>,
    sources: Arc<Sources>,
    copy: watch::Receiver<Option<Arc<Snapshot>>>,
    passes: Passes,
}

impl Service {
    pub fn new(
        network: &'static Network,
        sources: Arc<Sources>,
        copy: watch::Receiver<Option<Arc<Snapshot>>>,
    ) -> Self {
        Self {
            genesis: network.genesis,
            programs: programs(network),
            sources,
            copy,
            passes: Passes::new(),
        }
    }

    /// A reading of `addresses` from a bank not older than `min_slot`: from
    /// the copy, or passed to the upstream. `Err` names the refusal.
    pub async fn accounts(
        self: &Arc<Self>,
        addresses: Vec<String>,
        min_slot: Option<u64>,
    ) -> Result<Value, &'static str> {
        let wanted = min_slot.unwrap_or(0);
        let current = self.copy.borrow().clone();
        let Some(copy) = current.filter(|copy| copy.fresh()) else {
            return Err("registry_stale");
        };
        match copy.slot_for(&addresses) {
            None if copy.two_programs(&addresses) => Err("one_program_per_reading"),
            // Passed from no bank older than any the copy holds: the
            // known accounts do not go back.
            None => self.newer(addresses, wanted.max(copy.newest())).await,
            Some(slot) if slot >= wanted => {
                copy.answer(&addresses).ok_or("one_program_per_reading")
            }
            Some(_) => self.newer(addresses, wanted).await,
        }
    }

    /// A reading of a newer bank than the copy (`Passes`): it waits up to
    /// `WAIT` for the copy, and is then passed to the upstream. Readings of
    /// the same accounts from the same bank join the one already waiting.
    async fn newer(
        self: &Arc<Self>,
        addresses: Vec<String>,
        wanted: u64,
    ) -> Result<Value, &'static str> {
        // The same accounts in any order, or named twice, are one reading.
        let asked = addresses;
        let addresses: Vec<String> = asked
            .iter()
            .cloned()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let key = format!("{wanted} {}", addresses.join(" "));
        let mut shared = {
            let mut waiting = self
                .passes
                .waiting
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            match waiting.get(&key) {
                Some(shared) => shared.clone(),
                None => {
                    let (sender, shared) = watch::channel(None);
                    waiting.insert(key.clone(), shared.clone());
                    // It goes on when the one who asked first stops
                    // waiting: others may wait for it.
                    let service = self.clone();
                    let reading = addresses.clone();
                    tokio::spawn(async move {
                        let outcome = service.wait_or_pass(&reading, wanted).await;
                        service
                            .passes
                            .waiting
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .remove(&key);
                        sender.send_replace(Some(outcome.map(Arc::new)));
                    });
                    shared
                }
            }
        };
        let outcome = shared
            .wait_for(Option::is_some)
            .await
            .map_err(|_| "registry_unavailable")?
            .clone();
        let answer = match outcome {
            Some(Ok(answer)) => answer,
            Some(Err(code)) => return Err(code),
            None => return Err("registry_unavailable"),
        };
        // The service answers nothing once its copy is not fresh, though
        // the reading itself came from a fresh bank.
        if !self.copy.borrow().as_ref().is_some_and(|copy| copy.fresh()) {
            return Err("registry_stale");
        }
        // Back to the order and the repeats asked for.
        let values = answer["value"].as_array().ok_or("registry_unavailable")?;
        let value: Vec<Value> = asked
            .iter()
            .map(|a| {
                addresses
                    .binary_search(a)
                    .ok()
                    .and_then(|at| values.get(at))
                    .cloned()
                    .unwrap_or(Value::Null)
            })
            .collect();
        Ok(json!({"context": answer["context"], "value": value}))
    }

    async fn wait_or_pass(&self, addresses: &[String], wanted: u64) -> Result<Value, &'static str> {
        let mut copy = self.copy.clone();
        let reached = tokio::time::timeout(
            WAIT,
            copy.wait_for(|c| {
                c.as_ref().is_some_and(|c| {
                    c.fresh() && c.slot_for(addresses).is_some_and(|slot| slot >= wanted)
                })
            }),
        )
        .await
        .ok()
        .and_then(Result::ok)
        .and_then(|c| c.clone());
        if let Some(copy) = reached {
            return copy.answer(addresses).ok_or("one_program_per_reading");
        }
        if !self.passes.take() {
            return Err("registry_busy");
        }
        self.read_through(addresses, wanted).await
    }

    /// One reading of `addresses` from the upstream, from a finalized bank
    /// not older than `wanted`, with the programs and the Clock of the same
    /// bank, answered as from the copy.
    async fn read_through(&self, addresses: &[String], wanted: u64) -> Result<Value, &'static str> {
        let mut keys: Vec<&str> = addresses.iter().map(String::as_str).collect();
        for p in &self.programs {
            keys.extend([p.program, p.programdata]);
        }
        let mut unique = BTreeSet::new();
        keys.retain(|k| unique.insert(*k) && *k != CLOCK_SYSVAR);
        keys.push(CLOCK_SYSVAR);
        let how = json!({"commitment":"finalized","encoding":"base64","minContextSlot":wanted});
        let n = keys.len();
        let reading = self
            .sources
            .read(
                "getMultipleAccounts",
                json!([keys, how]),
                PASS_TIME,
                None,
                |answer| {
                    let slot = answer["context"]["slot"]
                        .as_u64()
                        .filter(|s| *s >= wanted)?;
                    let values = answer["value"].as_array().filter(|v| v.len() == n)?;
                    // A bank older than the bound is passed over for another.
                    let time = clock_time(&values[n - 1]).filter(|t| fresh(*t))?;
                    let key: Option<Vec<Value>> = values[..n - 1].iter().map(account).collect();
                    Some(Reading {
                        key: Value::Array(key?),
                        slot,
                        time: Some(time),
                        from_provider: false,
                    })
                },
            )
            .await
            .ok_or("registry_unavailable")?;
        // Fresh when it came, and still: the second voice may come late.
        let time = reading
            .time
            .filter(|t| fresh(*t))
            .ok_or("registry_unavailable")?;
        let values = reading.key.as_array().ok_or("registry_unavailable")?;
        let found: HashMap<&str, &Value> = keys.iter().copied().zip(values).collect();
        let value: Vec<Value> = addresses
            .iter()
            .map(|address| {
                let value = found.get(address.as_str()).copied().unwrap_or(&Value::Null);
                answered(address, value, &self.programs)
            })
            .collect();
        let program_of: HashMap<String, String> = self
            .programs
            .iter()
            .flat_map(|p| [(p.program, p.program), (p.programdata, p.program)])
            .map(|(a, p)| (a.to_owned(), p.to_owned()))
            .collect();
        one_program(addresses, &value, &program_of).ok_or("one_program_per_reading")?;
        Ok(json!({"context":{"slot":reading.slot,"time":time},"value":value}))
    }
}

/// A refusal: its status and its code.
fn refusal(status: StatusCode, code: &'static str) -> Response {
    (status, Json(json!({"error": code}))).into_response()
}

fn invalid() -> Response {
    refusal(StatusCode::BAD_REQUEST, "invalid_request")
}

/// The parameters of `getMultipleAccounts` the service takes: up to
/// `ADDRESSES` addresses, and a configuration with at most `commitment`
/// `finalized`, `encoding` `base64` and `minContextSlot`.
fn reading(params: &Value) -> Option<(Vec<String>, Option<u64>)> {
    let params = params.as_array()?;
    if params.is_empty() || params.len() > 2 {
        return None;
    }
    let list = params[0].as_array()?;
    if list.is_empty() || list.len() > ADDRESSES {
        return None;
    }
    let addresses: Option<Vec<String>> = list
        .iter()
        .map(|a| {
            let a = a.as_str()?;
            paranoid_key_protocol::identity_v3::base58_decode32(a).ok()?;
            Some(a.to_owned())
        })
        .collect();
    let mut min_slot = None;
    if let Some(how) = params.get(1) {
        for (name, value) in how.as_object()? {
            match name.as_str() {
                "commitment" if value == "finalized" => {}
                "encoding" if value == "base64" => {}
                "minContextSlot" => min_slot = Some(value.as_u64()?),
                _ => return None,
            }
        }
    }
    Some((addresses?, min_slot))
}

async fn rpc(State(service): State<Arc<Service>>, body: axum::body::Bytes) -> Response {
    if body.len() > REQUEST_CAP {
        return invalid();
    }
    let Ok(call) = serde_json::from_slice::<Value>(&body) else {
        return invalid();
    };
    if call["jsonrpc"] != "2.0" {
        return invalid();
    }
    let id = match &call["id"] {
        id @ (Value::Number(_) | Value::String(_)) => id.clone(),
        _ => return invalid(),
    };
    let result = match call["method"].as_str() {
        // Like every answer, only while the copy is fresh: the service
        // answers nothing, or it would look alive to a phone.
        Some("getGenesisHash") => {
            if !service
                .copy
                .borrow()
                .as_ref()
                .is_some_and(|copy| copy.fresh())
            {
                return refusal(StatusCode::SERVICE_UNAVAILABLE, "registry_stale");
            }
            Value::from(service.genesis)
        }
        Some("getMultipleAccounts") => {
            let Some((addresses, min_slot)) = reading(&call["params"]) else {
                return invalid();
            };
            match service.accounts(addresses, min_slot).await {
                Ok(result) => result,
                Err(code @ "registry_busy") => return refusal(StatusCode::TOO_MANY_REQUESTS, code),
                Err(code @ "one_program_per_reading") => {
                    return refusal(StatusCode::BAD_REQUEST, code)
                }
                Err(code) => return refusal(StatusCode::SERVICE_UNAVAILABLE, code),
            }
        }
        _ => return refusal(StatusCode::BAD_REQUEST, "method_not_served"),
    };
    Json(json!({"jsonrpc":"2.0","id":id,"result":result})).into_response()
}

/// `GET /health`: the copy's bank, and whether the service answers from it.
async fn health(State(service): State<Arc<Service>>) -> Response {
    let copy = service.copy.borrow().clone();
    match copy {
        Some(copy) => {
            let fresh = copy.fresh();
            let status = if fresh {
                StatusCode::OK
            } else {
                StatusCode::SERVICE_UNAVAILABLE
            };
            (
                status,
                Json(json!({"slot":copy.slot,"time":copy.time,"fresh":fresh})),
            )
                .into_response()
        }
        None => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({"slot":null,"time":null,"fresh":false})),
        )
            .into_response(),
    }
}

/// The service's routes: `POST /` (JSON-RPC) and `GET /health`.
pub fn router(service: Arc<Service>) -> Router {
    Router::new()
        .route("/", post(rpc))
        .route("/health", get(health))
        .layer(axum::extract::DefaultBodyLimit::max(REQUEST_CAP))
        .with_state(service)
}

/// A public bind: the operator-reviewed public IPv4 and a port of its own.
pub fn public_bind_allowed(address: SocketAddr, reviewed_ip: Option<&str>) -> bool {
    address.is_ipv4()
        && address.port() != 0
        && !address.ip().is_unspecified()
        && !address.ip().is_multicast()
        && reviewed_ip == Some(address.ip().to_string().as_str())
}

/// The sources of the environment: `PARANOID_REGISTRY_PROVIDER`, when set,
/// and the network's public endpoints (in `registry-local` those of
/// `PARANOID_REGISTRY_PUBLIC`). The provider must not be one of them.
pub fn sources_from_env(
    network: &'static Network,
    local: bool,
) -> Result<Sources, Box<dyn std::error::Error>> {
    let public: Vec<String> = match env::var("PARANOID_REGISTRY_PUBLIC") {
        Ok(list) if local => list.split(',').map(str::to_owned).collect(),
        Ok(_) => return Err("PARANOID_REGISTRY_PUBLIC is for registry-local only".into()),
        Err(_) => std::iter::once(network.rpc)
            .chain(network::mirrors(network).iter().copied())
            .map(str::to_owned)
            .collect(),
    };
    let provider = match env::var("PARANOID_REGISTRY_PROVIDER") {
        Ok(url) if !url.is_empty() => {
            let provider_host = host(&url).ok_or("invalid PARANOID_REGISTRY_PROVIDER")?;
            if public
                .iter()
                .any(|p| host(p).as_deref() == Some(provider_host.as_str()))
            {
                return Err("the provider is one of the public endpoints".into());
            }
            Some(Box::new(Endpoint::new(&url, network.genesis, local)?) as Box<dyn Upstream>)
        }
        _ => None,
    };
    // With no provider, two public endpoints must be there to agree.
    if provider.is_none() && public.len() < 2 {
        return Err("no provider and fewer than two public endpoints".into());
    }
    let public = public
        .iter()
        .map(|url| Ok(Box::new(Endpoint::new(url, network.genesis, local)?) as Box<dyn Upstream>))
        .collect::<Result<Vec<_>, Box<dyn std::error::Error>>>()?;
    Ok(Sources::new(provider, public))
}

/// Runs the service until it fails; the configuration is in the
/// environment (`docs/api/server.md`, `paranoid-registry`).
pub async fn run() -> Result<(), Box<dyn std::error::Error>> {
    if env::args().len() > 1 {
        return Err("paranoid-registry takes no arguments".into());
    }
    let local = match env::var("PARANOID_MODE").as_deref() {
        Ok("registry") => false,
        Ok("registry-local") => true,
        _ => return Err("PARANOID_MODE must be registry or registry-local".into()),
    };
    let mut hangup = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())?;
    let tls = entrance::tls().await?;
    let reloading = tls.clone();
    tokio::spawn(async move {
        while hangup.recv().await.is_some() {
            match entrance::tls().await {
                Ok(fresh) => {
                    reloading.reload_from_config(fresh.get_inner());
                    eprintln!("registry certificate reloaded");
                }
                Err(_) => eprintln!("registry certificate not reloaded: keeping the one in use"),
            }
        }
    });
    let address: SocketAddr = env::var("PARANOID_BIND")?.parse()?;
    let allowed = if local {
        entrance::local_bind_allowed(address)
    } else {
        public_bind_allowed(address, env::var("PARANOID_REVIEWED_IP").ok().as_deref())
    };
    if !allowed {
        return Err("bind address not allowed".into());
    }
    let standard = entrance::bind_standard(address, local)?;
    let network = crate::identity_v3::network_from_env()?;
    let sources = Arc::new(sources_from_env(network, local)?);
    let feed = Feed::new(sources.clone(), programs(network));
    let service = Arc::new(Service::new(network, sources, feed.copy()));
    tokio::spawn(feed.run());
    let app = entrance::admitted(
        router(service),
        crate::ingress::Ingress::new(REQUESTS_PER_SECOND, REQUESTS_PER_SECOND),
    );
    let accept = crate::limited_accept::LimitedAccept::with_limits(
        axum_server::tls_rustls::RustlsAcceptor::new(tls),
        Duration::from_secs(SOCKET_SECONDS),
        SOCKETS,
        SOCKETS_PER_ADDRESS,
    );
    let first = std::net::TcpListener::bind(address)?;
    entrance::serve(app, accept, first, standard, None).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    const V2: &str = "4BQETct7DY1b7NYdBtpdEFQfVXXgdKtn6RVF31SZQzFK";
    const V2_DATA: &str = "BdRwiJtk4ZqHcoAc5oAwtTpEeM8rpzP5VfurrFHxFVMe";
    const RECORD: &str = "7u242ug2X3SJhKs5nuhAqrUz4a9LwM4iZL27nGDBdwng";
    const OTHER: &str = "5X4WTgTmB4YFjbHEiZw4VHC3BweG5R8HaHMwK8FQ9vWp";
    const BINARY: &[u8] = b"the pinned binary";

    fn pins() -> Vec<ProgramPins> {
        vec![ProgramPins {
            program: V2,
            programdata: V2_DATA,
            size: BINARY.len(),
            sha256: hex(BINARY),
        }]
    }

    fn hex(code: &[u8]) -> &'static str {
        use sha2::{Digest, Sha256};
        let digest: String = Sha256::digest(code)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        Box::leak(digest.into_boxed_str())
    }

    fn b64(bytes: &[u8]) -> Value {
        json!([STANDARD.encode(bytes), "base64"])
    }

    fn programdata(deployed: u64, authority: Option<u8>, code: &[u8], padding: usize) -> Value {
        let mut data = vec![3, 0, 0, 0];
        data.extend(deployed.to_le_bytes());
        match authority {
            Some(seed) => {
                data.push(1);
                data.extend([seed; 32]);
            }
            None => data.extend([0; 33]),
        }
        data.extend(code);
        data.extend(vec![0; padding]);
        json!({"owner":"BPFLoaderUpgradeab1e11111111111111111111111","executable":false,
            "lamports":1,"data":b64(&data)})
    }

    /// A stand-in chain: its accounts, its
    /// finalized slot; calls counted by method.
    struct Chain {
        slot: u64,
        time: i64,
        accounts: HashMap<String, Value>,
        /// Each reading of a program's accounts finds the chain one slot on,
        /// with the record changed.
        busy: bool,
    }

    fn chain() -> Arc<Mutex<Chain>> {
        let mut accounts = HashMap::new();
        let mut program = vec![2, 0, 0, 0];
        program.extend(paranoid_key_protocol::identity_v3::base58_decode32(V2_DATA).unwrap());
        accounts.insert(
            V2.to_owned(),
            json!({"owner":"BPFLoaderUpgradeab1e11111111111111111111111","executable":true,
                "lamports":1,"data":b64(&program)}),
        );
        accounts.insert(V2_DATA.to_owned(), programdata(5, Some(7), BINARY, 100));
        accounts.insert(
            RECORD.to_owned(),
            json!({"owner":V2,"executable":false,"lamports":3,"data":b64(b"record one")}),
        );
        Arc::new(Mutex::new(Chain {
            slot: 100,
            time: now() - 5,
            accounts,
            busy: false,
        }))
    }

    struct Fake {
        chain: Arc<Mutex<Chain>>,
        calls: Arc<Mutex<Vec<String>>>,
        down: Arc<AtomicBool>,
        /// Shows every record with other data.
        lies: bool,
        delay: Duration,
    }

    fn fake(chain: &Arc<Mutex<Chain>>) -> Fake {
        Fake {
            chain: chain.clone(),
            calls: Arc::default(),
            down: Arc::default(),
            lies: false,
            delay: Duration::ZERO,
        }
    }

    impl Upstream for Fake {
        fn call<'a>(&'a self, method: &'a str, params: Value) -> Answer<'a> {
            Box::pin(async move {
                self.calls.lock().unwrap().push(method.to_owned());
                tokio::time::sleep(self.delay).await;
                if self.down.load(Ordering::SeqCst) {
                    return None;
                }
                let mut chain = self.chain.lock().unwrap();
                if method == "getProgramAccounts" && chain.busy {
                    chain.slot += 1;
                    let next = format!("record at {}", chain.slot);
                    chain.accounts.get_mut(RECORD).unwrap()["data"] = b64(next.as_bytes());
                }
                let how = &params[1];
                if how["minContextSlot"]
                    .as_u64()
                    .is_some_and(|min| min > chain.slot)
                {
                    return None;
                }
                let shown = |address: &str| -> Value {
                    let mut value = chain.accounts.get(address).cloned().unwrap_or(Value::Null);
                    if self.lies && value["owner"] == V2 {
                        value["data"] = b64(b"forged");
                    }
                    value
                };
                let context = json!({"slot": chain.slot});
                Some(match method {
                    "getMultipleAccounts" => {
                        let value: Vec<Value> = params[0]
                            .as_array()
                            .unwrap()
                            .iter()
                            .map(|a| {
                                let a = a.as_str().unwrap();
                                if a == CLOCK_SYSVAR {
                                    let mut data = vec![0u8; 40];
                                    data[32..].copy_from_slice(&chain.time.to_le_bytes());
                                    return json!({"owner":SYSVAR_OWNER,"executable":false,
                                        "lamports":1,"data":b64(&data)});
                                }
                                let mut value = shown(a);
                                if let Some(length) = how["dataSlice"]["length"].as_u64() {
                                    if !value.is_null() {
                                        let data = bytes(&value).unwrap();
                                        let end = data.len().min(length as usize);
                                        value["data"] = b64(&data[..end]);
                                    }
                                }
                                value
                            })
                            .collect();
                        json!({"context": context, "value": value})
                    }
                    "getProgramAccounts" => {
                        let value: Vec<Value> = chain
                            .accounts
                            .iter()
                            .filter(|(_, v)| v["owner"] == params[0])
                            .map(|(k, _)| json!({"pubkey": k, "account": shown(k)}))
                            .collect();
                        json!({"context": context, "value": value})
                    }
                    _ => return None,
                })
            })
        }
    }

    fn counted(calls: &Arc<Mutex<Vec<String>>>, method: &str) -> usize {
        calls
            .lock()
            .unwrap()
            .iter()
            .filter(|m| *m == method)
            .count()
    }

    #[tokio::test]
    async fn the_copy_answers_records_the_binary_and_the_authority_of_one_bank() {
        let chain = chain();
        let provider = fake(&chain);
        let sources = Arc::new(Sources::new(Some(Box::new(provider)), vec![]));
        let mut feed = Feed::new(sources, pins());
        assert_eq!(feed.pass().await, Some(100));
        let copy = feed.copy().borrow().clone().unwrap();
        let answer = copy
            .answer(&[RECORD.into(), V2_DATA.into(), V2.into(), OTHER.into()])
            .unwrap();
        assert_eq!(answer["context"]["slot"], 100);
        let record = &answer["value"][0];
        assert_eq!(record["data"], b64(b"record one"));
        assert_eq!(record["owner"], V2);
        assert!(record.get("lamports").is_none());
        let summary = &answer["value"][1]["binary"];
        assert_eq!(summary["sha256"], hex(BINARY));
        assert_eq!(summary["size"], BINARY.len());
        assert_eq!(
            summary["authority"],
            paranoid_key_protocol::identity_v3::base58_encode(&[7; 32])
        );
        assert!(answer["value"][1].get("data").is_none());
        assert_eq!(answer["value"][2]["executable"], true);
        assert_eq!(answer["value"][3], Value::Null);
    }

    #[tokio::test]
    async fn every_pass_reads_the_accounts_and_the_copy_never_goes_back() {
        let chain = chain();
        let provider = fake(&chain);
        let calls = provider.calls.clone();
        let sources = Arc::new(Sources::new(Some(Box::new(provider)), vec![]));
        let mut feed = Feed::new(sources, pins());
        feed.pass().await.unwrap();
        {
            let mut c = chain.lock().unwrap();
            c.slot = 120;
            c.accounts.get_mut(RECORD).unwrap()["data"] = b64(b"record two");
            c.accounts.insert(
                OTHER.into(),
                json!({"owner":V2,"executable":false,"lamports":3,"data":b64(b"new")}),
            );
        }
        assert_eq!(feed.pass().await, Some(120));
        assert_eq!(counted(&calls, "getProgramAccounts"), 2);
        let copy = feed.copy().borrow().clone().unwrap();
        let answer = copy.answer(&[RECORD.into(), OTHER.into()]).unwrap();
        assert_eq!(answer["value"][0]["data"], b64(b"record two"));
        assert_eq!(answer["value"][1]["data"], b64(b"new"));
        // A node behind the copy is no reading.
        chain.lock().unwrap().slot = 115;
        assert_eq!(feed.pass().await, None);
        assert_eq!(feed.copy().borrow().as_ref().unwrap().slot, 120);
    }

    #[tokio::test]
    async fn a_registry_that_changes_all_the_time_is_still_published() {
        let chain = chain();
        chain.lock().unwrap().busy = true;
        let sources = Arc::new(Sources::new(Some(Box::new(fake(&chain))), vec![]));
        let mut feed = Feed::new(sources, pins());
        for expected in [101, 102, 103] {
            assert_eq!(feed.pass().await, Some(expected));
            let copy = feed.copy().borrow().clone().unwrap();
            let shown = format!("record at {expected}");
            assert_eq!(
                copy.answer(&[RECORD.into()]).unwrap()["value"][0]["data"],
                b64(shown.as_bytes())
            );
        }
    }

    #[tokio::test]
    async fn a_program_upgraded_during_a_pass_is_published_by_the_next() {
        let chain = chain();
        let provider = fake(&chain);
        let sources = Arc::new(Sources::new(Some(Box::new(provider)), vec![]));
        let mut feed = Feed::new(sources, pins());
        feed.pass().await.unwrap();
        // The second head differs from the first: nothing is published.
        struct Upgrading(Arc<Mutex<Chain>>, Fake);
        impl Upstream for Upgrading {
            fn call<'a>(&'a self, method: &'a str, params: Value) -> Answer<'a> {
                if method == "getProgramAccounts" {
                    let mut c = self.0.lock().unwrap();
                    c.accounts
                        .insert(V2_DATA.into(), programdata(130, None, BINARY, 0));
                    c.slot += 1;
                }
                self.1.call(method, params)
            }
        }
        let mut feed2 = Feed::new(
            Arc::new(Sources::new(
                Some(Box::new(Upgrading(chain.clone(), fake(&chain)))),
                vec![],
            )),
            pins(),
        );
        assert_eq!(feed2.pass().await, None);
        assert_eq!(feed.pass().await, Some(101));
    }

    #[tokio::test]
    async fn an_upgrade_is_hashed_anew_and_the_authority_follows_the_head() {
        let chain = chain();
        let provider = fake(&chain);
        let calls = provider.calls.clone();
        let sources = Arc::new(Sources::new(Some(Box::new(provider)), vec![]));
        let mut feed = Feed::new(sources, pins());
        feed.pass().await.unwrap();
        let whole_reads = || {
            calls
                .lock()
                .unwrap()
                .iter()
                .filter(|m| *m == "getMultipleAccounts")
                .count()
        };
        let before = whole_reads();
        // The authority changes without a deployment: the head shows it.
        {
            let mut c = chain.lock().unwrap();
            c.slot = 101;
            c.accounts
                .insert(V2_DATA.into(), programdata(5, None, BINARY, 100));
        }
        feed.pass().await.unwrap();
        assert_eq!(whole_reads(), before + 2, "the two heads alone");
        let copy = feed.copy().borrow().clone().unwrap();
        assert_eq!(
            copy.answer(&[V2_DATA.into()]).unwrap()["value"][0]["binary"]["authority"],
            Value::Null
        );
        // A deployment: the binary is read and hashed again.
        {
            let mut c = chain.lock().unwrap();
            c.slot = 102;
            c.accounts.insert(
                V2_DATA.into(),
                programdata(101, Some(7), b"another binary!", 3),
            );
        }
        feed.pass().await.unwrap();
        let copy = feed.copy().borrow().clone().unwrap();
        let summary = &copy.answer(&[V2_DATA.into()]).unwrap()["value"][0]["binary"];
        assert_eq!(summary["size"], "another binary!".len());
        assert_eq!(summary["deployed"], 101);
    }

    #[tokio::test]
    async fn without_the_provider_two_public_endpoints_must_agree() {
        let chain = chain();
        let provider = fake(&chain);
        provider.down.store(true, Ordering::SeqCst);
        let mut liar = fake(&chain);
        liar.lies = true;
        let honest = fake(&chain);
        let sources = Arc::new(Sources::new(
            Some(Box::new(provider)),
            vec![Box::new(liar), Box::new(honest)],
        ));
        let mut feed = Feed::new(sources, pins());
        assert_eq!(feed.pass().await, None, "one honest endpoint is no reading");
        assert!(feed.copy().borrow().is_none());

        let second = fake(&chain);
        let mut liar = fake(&chain);
        liar.lies = true;
        let sources = Arc::new(Sources::new(
            None,
            vec![Box::new(liar), Box::new(fake(&chain)), Box::new(second)],
        ));
        let mut feed = Feed::new(sources, pins());
        assert_eq!(feed.pass().await, Some(100));
        let copy = feed.copy().borrow().clone().unwrap();
        assert_eq!(
            copy.answer(&[RECORD.into()]).unwrap()["value"][0]["data"],
            b64(b"record one")
        );
    }

    #[tokio::test]
    async fn only_the_provider_s_own_slowness_rests_it() {
        // Resting, with slow public endpoints: a pass they make run out of
        // time does not keep the provider out longer. (Readings of 110 ms
        // and a pass of 400 ms stand for 11 s and `PASS_LIMIT`.)
        let chain = chain();
        let slow = || {
            let mut endpoint = fake(&chain);
            endpoint.delay = Duration::from_millis(110);
            Box::new(endpoint) as Box<dyn Upstream>
        };
        let sources = Arc::new(Sources::new(
            Some(Box::new(fake(&chain))),
            vec![slow(), slow()],
        ));
        let rested = Instant::now() - Duration::from_secs(30);
        *sources.provider_failed.lock().unwrap() = Some(rested);
        let mut feed = Feed::new(sources.clone(), pins());
        feed.limit = Duration::from_millis(400);
        assert_eq!(
            feed.pass().await,
            None,
            "four readings of 110 ms: out of time"
        );
        assert_eq!(*sources.provider_failed.lock().unwrap(), Some(rested));
        // A provider that answers every reading in 11 s fails the one the
        // pass has no time left for, and rests.
        let sources = Arc::new(Sources::new(Some(slow()), vec![]));
        let mut feed = Feed::new(sources.clone(), pins());
        feed.limit = Duration::from_millis(400);
        assert_eq!(feed.pass().await, None);
        assert!(sources.resting());
    }

    #[tokio::test]
    async fn a_provider_stuck_on_an_old_bank_gives_way_to_the_public_endpoints() {
        let stuck = chain();
        stuck.lock().unwrap().time = now() - FRESH.as_secs() as i64 - 5;
        let live = chain();
        live.lock().unwrap().slot = 150;
        let sources = Arc::new(Sources::new(
            Some(Box::new(fake(&stuck))),
            vec![Box::new(fake(&live)), Box::new(fake(&live))],
        ));
        let mut feed = Feed::new(sources, pins());
        assert_eq!(feed.pass().await, Some(150));
    }

    #[tokio::test]
    async fn a_copy_older_than_the_bound_answers_nothing() {
        let chain = chain();
        chain.lock().unwrap().time = now() - FRESH.as_secs() as i64 - 5;
        let sources = Arc::new(Sources::new(Some(Box::new(fake(&chain))), vec![]));
        let mut feed = Feed::new(sources.clone(), pins());
        assert_eq!(feed.pass().await, None, "a stale source is no reading");
        let service = Arc::new(Service {
            genesis: "g",
            programs: pins(),
            sources,
            copy: feed.copy(),
            passes: Passes::new(),
        });
        assert_eq!(
            service.accounts(vec![RECORD.into()], None).await,
            Err("registry_stale")
        );
        // The provider rests after a stale answer; fresh again once it
        // has moved on and its rest is over.
        {
            let mut c = chain.lock().unwrap();
            c.slot = 101;
            c.time = now();
        }
        assert_eq!(feed.pass().await, None, "resting");
        *service.sources.provider_failed.lock().unwrap() = Some(Instant::now() - PROVIDER_REST);
        feed.pass().await.unwrap();
        let answer = service
            .accounts(vec![RECORD.into()], Some(100))
            .await
            .unwrap();
        assert_eq!(answer["context"]["slot"], 101);
    }

    #[tokio::test]
    async fn a_newer_bank_is_passed_once_for_all_who_wait_and_within_the_limit() {
        let chain = chain();
        let feeder = fake(&chain);
        let mut passer = fake(&chain);
        passer.delay = Duration::from_millis(50);
        let passed = passer.calls.clone();
        let mut feed = Feed::new(
            Arc::new(Sources::new(Some(Box::new(feeder)), vec![])),
            pins(),
        );
        feed.pass().await.unwrap();
        let service = Arc::new(Service {
            genesis: "g",
            programs: pins(),
            sources: Arc::new(Sources::new(Some(Box::new(passer)), vec![])),
            copy: feed.copy(),
            passes: Passes::new(),
        });
        chain.lock().unwrap().slot = 130;
        let (a, b) = tokio::join!(
            service.accounts(vec![RECORD.into(), V2_DATA.into()], Some(125)),
            service.accounts(
                vec![V2_DATA.into(), RECORD.into(), V2_DATA.into()],
                Some(125)
            ),
        );
        let (a, b) = (a.unwrap(), b.unwrap());
        assert_eq!(
            counted(&passed, "getMultipleAccounts"),
            1,
            "one reading in any order"
        );
        assert_eq!(b["value"][0], a["value"][1]);
        assert_eq!(b["value"][1], a["value"][0]);
        assert_eq!(b["value"][2], a["value"][1]);
        // A bank the provider has not reached is no failure of the provider.
        assert!(service.sources.provider_failed.lock().unwrap().is_none());
        assert_eq!(a["context"]["slot"], 130);
        assert_eq!(a["value"][0]["data"], b64(b"record one"));
        assert_eq!(a["value"][1]["binary"]["size"], BINARY.len());
        // Readings of other accounts are passed one by one, up to the limit.
        // The copy moves on meanwhile: no reading waits for it.
        {
            let mut c = chain.lock().unwrap();
            c.slot = 140;
        }
        feed.pass().await.unwrap();
        *service.passes.window.lock().unwrap() = Dispatches::new(Duration::from_secs(1));
        let mut asked = tokio::task::JoinSet::new();
        for i in 0..PASSES_PER_SECOND + 2 {
            let address = paranoid_key_protocol::identity_v3::base58_encode(&[i as u8 + 40; 32]);
            let service = service.clone();
            asked.spawn(async move { service.accounts(vec![address], Some(141)).await });
        }
        let mut refused = 0;
        while let Some(answer) = asked.join_next().await {
            if answer.unwrap() == Err("registry_busy") {
                refused += 1;
            }
        }
        assert_eq!(refused, 2);
        // An account not of the registry's programs is no answer.
        assert_eq!(a["value"].as_array().unwrap().len(), 2);
    }

    #[test]
    fn only_readings_of_finalized_accounts_are_taken() {
        let ok =
            json!([[RECORD], {"commitment":"finalized","encoding":"base64","minContextSlot":7}]);
        assert_eq!(reading(&ok), Some((vec![RECORD.to_owned()], Some(7))));
        assert_eq!(
            reading(&json!([[RECORD]])),
            Some((vec![RECORD.to_owned()], None))
        );
        for bad in [
            json!([[RECORD], {"commitment":"confirmed"}]),
            json!([[RECORD], {"encoding":"jsonParsed"}]),
            json!([[RECORD], {"dataSlice":{"offset":0,"length":1}}]),
            json!([["not base58"]]),
            json!([[]]),
            json!([vec![RECORD; ADDRESSES + 1]]),
            json!([RECORD]),
            json!([]),
        ] {
            assert_eq!(reading(&bad), None, "{bad}");
        }
    }

    #[test]
    fn the_binary_is_without_its_padding() {
        let data = bytes(&programdata(9, Some(1), b"code\0", 10)).unwrap();
        let pins = |size, sha256| ProgramPins {
            program: V2,
            programdata: V2_DATA,
            size,
            sha256,
        };
        let pinned = binary(&data, &pins(5, hex(b"code\0"))).unwrap();
        assert_eq!(
            pinned["size"], 5,
            "the pinned binary keeps its own zero byte"
        );
        assert_eq!(pinned["sha256"], hex(b"code\0"));
        let other = binary(&data, &pins(7, hex(b"code\0\0\0"))).unwrap();
        assert_eq!(other["size"], 7);
        let other = binary(&data, &pins(5, hex(b"other"))).unwrap();
        assert_eq!(
            other["size"], 4,
            "not the pinned binary: trailing zero bytes cut"
        );
        assert_eq!(other["sha256"], hex(b"code"));
        assert_eq!(binary(&data[..44], &pins(5, hex(b"code\0"))), None);
    }

    #[tokio::test]
    async fn an_unsettled_reading_is_passed_from_no_older_bank_than_the_copy_holds() {
        let profile = "7wRtawUrXsCWMkSCXjqSJ6mhV8Jwmui2R2v4pg2CTLqW";
        let absent = paranoid_key_protocol::identity_v3::base58_encode(&[9; 32]);
        let chain = chain();
        chain.lock().unwrap().slot = 105;
        let snapshot = Snapshot {
            slot: 100,
            time: now(),
            accounts: HashMap::from([(RECORD.to_owned(), json!({"owner": V2}))]),
            programs: HashMap::new(),
            program_of: HashMap::new(),
            slots: HashMap::from([(V2.to_owned(), 100), (profile.to_owned(), 110)]),
        };
        let service = Arc::new(Service {
            genesis: "g",
            programs: pins(),
            sources: Arc::new(Sources::new(Some(Box::new(fake(&chain))), vec![])),
            copy: watch::channel(Some(Arc::new(snapshot))).1,
            passes: Passes::new(),
        });
        let asked = vec![RECORD.to_owned(), absent];
        assert_eq!(
            service.accounts(asked.clone(), None).await,
            Err("registry_unavailable"),
            "a bank older than one the copy holds is no answer"
        );
        chain.lock().unwrap().slot = 112;
        let answer = service.accounts(asked, None).await.unwrap();
        assert_eq!(answer["context"]["slot"], 112);
        assert_eq!(answer["value"][0]["data"], b64(b"record one"));
        assert_eq!(answer["value"][1], Value::Null);
    }

    #[tokio::test]
    async fn the_next_pass_reads_no_older_bank_than_the_last_read() {
        let chain = chain();
        chain.lock().unwrap().busy = true;
        let sources = Arc::new(Sources::new(Some(Box::new(fake(&chain))), vec![]));
        let mut feed = Feed::new(sources, pins());
        assert_eq!(feed.pass().await, Some(101));
        assert_eq!(feed.floor, 101);
        // A source that shows an older bank than the last read is no reading,
        // though it is newer than the copy's own slot would ask.
        {
            let mut c = chain.lock().unwrap();
            c.busy = false;
            c.slot = 100;
        }
        assert_eq!(feed.pass().await, None);
    }

    #[test]
    fn a_reading_of_two_programs_is_refused() {
        let profile = "7wRtawUrXsCWMkSCXjqSJ6mhV8Jwmui2R2v4pg2CTLqW";
        let snapshot = Snapshot {
            slot: 1,
            time: now(),
            accounts: HashMap::from([
                (RECORD.to_owned(), json!({"owner": V2})),
                (OTHER.to_owned(), json!({"owner": profile})),
            ]),
            programs: HashMap::new(),
            program_of: HashMap::from([(V2_DATA.to_owned(), V2.to_owned())]),
            slots: HashMap::from([(profile.to_owned(), 5), (V2.to_owned(), 1)]),
        };
        assert_eq!(
            snapshot.answer(&[OTHER.into()]).unwrap()["context"]["slot"],
            5,
            "each program answers from the bank it was read from"
        );
        assert!(snapshot.answer(&[RECORD.into(), V2_DATA.into()]).is_some());
        // An address the copy does not hold, with one it does: absent from
        // the bank of one program, it may be present in the other's.
        assert!(snapshot.answer(&[OTHER.into(), "x".into()]).is_none());
        assert!(snapshot.slot_for(&[OTHER.into(), "x".into()]).is_none());
        assert!(!snapshot.two_programs(&[OTHER.into(), "x".into()]));
        assert!(snapshot.answer(&[RECORD.into(), OTHER.into()]).is_none());
        assert!(snapshot.answer(&[OTHER.into(), V2_DATA.into()]).is_none());
        // An account of neither program, absent from two banks, is no
        // answer of the copy: it is passed to the upstream.
        assert!(snapshot.answer(&["x".into()]).is_none());
        assert!(!snapshot.two_programs(&["x".into()]));
    }

    #[test]
    fn a_public_endpoint_takes_a_bounded_number_of_passed_readings() {
        let endpoint = Endpoint::new("https://rpc.example", "g", false).unwrap();
        let admitted = (0..PUBLIC_PASSES + 5).filter(|_| endpoint.admit()).count();
        assert_eq!(admitted, PUBLIC_PASSES as usize);
    }

    #[test]
    fn hosts_are_compared_without_scheme_port_or_path() {
        assert_eq!(host("https://a.example./x").as_deref(), Some("a.example"));
        assert_eq!(
            host("https://Mainnet.Helius-RPC.com/?api-key=x").as_deref(),
            Some("mainnet.helius-rpc.com")
        );
        assert_eq!(
            host("https://u:p@a.example:8443/x").as_deref(),
            Some("a.example")
        );
        assert_eq!(host("http://[::1]:80/").as_deref(), Some("::1"));
        assert!(loopback("http://127.0.0.1:9/"));
        assert!(!loopback("http://198.51.100.1:9/"));
        assert!(!loopback("https://127.0.0.1:9/"));
        let _ = AtomicUsize::new(0);
    }
}
