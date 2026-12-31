//! FCM wake gateway (RFC-0020). The server holds the only Firebase service-account
//! key; a wake carries no content, only "there is something for you". A device
//! registers an opaque FCM token over its signed session; the token is deleted
//! when FCM reports it unregistered or the device sends an empty token.
//!
//! Boundaries: no message bytes, sender, or call metadata ever reach Google —
//! the push payload is the constant `{"t":"wake"}`. Wakes are rate-limited per
//! account and suppressed while the account holds a live long-poll waiter.
use crate::wake_marks::Owed;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use ring::{rand, signature};
use std::collections::{BTreeMap, HashMap};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const SCOPE: &str = "https://www.googleapis.com/auth/firebase.messaging";
pub(crate) const MIN_INTERVAL: Duration = Duration::from_secs(10);
/// How long after the newest thing it tells of a message wake that failed is
/// tried again soon; later every 15 minutes (`Timing::remind`).
pub(crate) const PENDING: Duration = Duration::from_secs(3600);
/// How many accounts with something new the memory sees to at a time.
const ROOM: usize = 4096;
/// How many more it sees to that were taken up from the database: room of
/// their own, so that neither kind ever waits for the other.
const TAKEN: usize = 2048;
/// How many wakes of phones that no task sees to are remembered: more than the
/// relay takes from one address, 600 in a minute, in `Timing::remind`.
const ANSWERS: usize = 16384;
/// How long an admitted wake is remembered: longer than `MIN_INTERVAL` and
/// `Timing::heard`, for which it matters. At most 4096 are, more than the relay
/// takes from one address in that time, and those that had their `turn`.
const RECENT: Duration = Duration::from_secs(60);
/// Retries and wakes taken up from the database are so far apart: 300 in a
/// minute, half of what the relay takes from one address
/// (docs/api/push-relay.md#limits), so the other half is left to new calls and
/// messages.
const TURN: Duration = Duration::from_millis(200);
pub const MAX_TOKEN: usize = 4096;

/// Push configuration: the legacy FCM gateway (RFC-0020) and/or the push relay
/// (ADR-0023). Deliberately neither Debug nor Serialize.
pub struct PushConfig {
    fcm: Option<FcmConfig>,
    relay: Option<crate::push_relay::RelayConfig>,
}

/// Deliberately neither Debug nor Serialize: owns the service-account private key.
struct FcmConfig {
    project: String,
    email: String,
    token_uri: String,
    key: signature::RsaKeyPair,
    /// Test override for the FCM send endpoint (`{project}` substituted).
    send_url: String,
}

/// Answer of [`Gateway::admission`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Admission {
    Admitted,
    /// Inside the account's interval: a trailing wake will follow.
    Interval,
    /// Too many accounts tracked: the wake is dropped, no trailing wake.
    Full,
}

pub struct Gateway {
    fcm: Option<FcmGateway>,
    pub(crate) relay: Option<crate::push_relay::Relay>,
    recent: Mutex<HashMap<String, Instant>>,
    /// Accounts with a trailing wake scheduled.
    /// Accounts with a trailing wake scheduled, and when the newest message
    /// it must cover was held back.
    trailing: Mutex<HashMap<String, Instant>>,
    phones: Mutex<Phones>,
    /// When the next retry may go (`turn`).
    turns: tokio::sync::Mutex<tokio::time::Instant>,
    /// Relay wakes since `totals` was last asked, by kind and outcome.
    totals: Mutex<BTreeMap<String, u64>>,
}

struct FcmGateway {
    config: FcmConfig,
    http: reqwest::Client,
    access: Mutex<Option<(String, Instant)>>,
}

fn pem_pkcs8(pem: &str) -> Result<Vec<u8>, &'static str> {
    let body: String = pem
        .lines()
        .filter(|line| !line.starts_with("-----"))
        .collect();
    base64::engine::general_purpose::STANDARD
        .decode(body.trim())
        .map_err(|_| "invalid push key")
}

impl PushConfig {
    /// `file` is the Firebase service-account JSON. Environment carries the path only.
    pub fn from_options(
        file: Option<&Path>,
        send_url_override: Option<&str>,
    ) -> Result<Option<Self>, &'static str> {
        let Some(path) = file else { return Ok(None) };
        Ok(Some(Self {
            fcm: Some(FcmConfig::from_file(path, send_url_override)?),
            relay: None,
        }))
    }
    /// Adds the push relay to `config`, or makes a relay-only configuration.
    pub fn with_relay(
        config: Option<Self>,
        relay: Option<crate::push_relay::RelayConfig>,
    ) -> Option<Self> {
        match (config, relay) {
            (Some(mut c), relay) => {
                c.relay = relay;
                Some(c)
            }
            (None, Some(relay)) => Some(Self {
                fcm: None,
                relay: Some(relay),
            }),
            (None, None) => None,
        }
    }
    pub(crate) fn gateway(self) -> Result<Gateway, &'static str> {
        Ok(Gateway {
            fcm: self.fcm.map(FcmConfig::gateway).transpose()?,
            relay: self
                .relay
                .map(crate::push_relay::RelayConfig::client)
                .transpose()?,
            recent: Mutex::new(HashMap::new()),
            trailing: Mutex::new(HashMap::new()),
            phones: Mutex::default(),
            turns: tokio::sync::Mutex::new(tokio::time::Instant::now()),
            totals: Mutex::default(),
        })
    }
}

impl FcmConfig {
    fn from_file(path: &Path, send_url_override: Option<&str>) -> Result<Self, &'static str> {
        let raw = std::fs::read(path).map_err(|_| "unreadable push credential")?;
        let json: serde_json::Value =
            serde_json::from_slice(&raw).map_err(|_| "invalid push credential")?;
        let field = |name: &str| {
            json[name]
                .as_str()
                .filter(|v| !v.is_empty() && v.len() <= 4096)
                .map(str::to_owned)
                .ok_or("invalid push credential")
        };
        let project = field("project_id")?;
        let email = field("client_email")?;
        let token_uri = field("token_uri")?;
        if !(token_uri.starts_with("https://") || token_uri.starts_with("http://127.0.0.1:"))
            || !project
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err("invalid push credential");
        }
        let key = signature::RsaKeyPair::from_pkcs8(&pem_pkcs8(&field("private_key")?)?)
            .map_err(|_| "invalid push key")?;
        let send_url = match send_url_override {
            Some(url) if url.starts_with("http://127.0.0.1:") || url.starts_with("https://") => {
                url.to_owned()
            }
            Some(_) => return Err("invalid push endpoint"),
            None => "https://fcm.googleapis.com/v1/projects/{project}/messages:send".to_owned(),
        };
        Ok(Self {
            project,
            email,
            token_uri,
            key,
            send_url,
        })
    }
    fn gateway(self) -> Result<FcmGateway, &'static str> {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .build()
            .map_err(|_| "push client")?;
        Ok(FcmGateway {
            config: self,
            http,
            access: Mutex::new(None),
        })
    }
}

pub fn valid_token(token: &str) -> bool {
    token.len() <= MAX_TOKEN && token.bytes().all(|b| b.is_ascii_graphic())
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

impl FcmGateway {
    fn jwt(&self) -> Result<String, &'static str> {
        let header = URL_SAFE_NO_PAD.encode(br#"{"alg":"RS256","typ":"JWT"}"#);
        let issued = now();
        let claims = serde_json::json!({
            "iss": self.config.email,
            "scope": SCOPE,
            "aud": self.config.token_uri,
            "iat": issued,
            "exp": issued + 3600,
        });
        let claims = URL_SAFE_NO_PAD.encode(claims.to_string());
        let signing = format!("{header}.{claims}");
        let mut sig = vec![0u8; self.config.key.public().modulus_len()];
        self.config
            .key
            .sign(
                &signature::RSA_PKCS1_SHA256,
                &rand::SystemRandom::new(),
                signing.as_bytes(),
                &mut sig,
            )
            .map_err(|_| "push sign")?;
        Ok(format!("{signing}.{}", URL_SAFE_NO_PAD.encode(sig)))
    }
    async fn access_token(&self) -> Result<String, &'static str> {
        if let Some((token, until)) = self.access.lock().unwrap().clone() {
            if Instant::now() < until {
                return Ok(token);
            }
        }
        let assertion = self.jwt()?;
        let response = self
            .http
            .post(&self.config.token_uri)
            .form(&[
                ("grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer"),
                ("assertion", assertion.as_str()),
            ])
            .send()
            .await
            .map_err(|_| "push oauth")?;
        if !response.status().is_success() {
            return Err("push oauth rejected");
        }
        let body: serde_json::Value = response.json().await.map_err(|_| "push oauth")?;
        let token = body["access_token"]
            .as_str()
            .filter(|t| !t.is_empty() && t.len() <= 4096)
            .ok_or("push oauth")?
            .to_owned();
        let ttl = body["expires_in"].as_u64().unwrap_or(3600).clamp(60, 3600);
        *self.access.lock().unwrap() = Some((
            token.clone(),
            Instant::now() + Duration::from_secs(ttl.saturating_sub(60)),
        ));
        Ok(token)
    }
}

/// What a phone is to be woken for: a stored message, by its sequence, a call,
/// or an alert to the administrator.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Cause {
    Message(i64),
    /// Its own wake is not a message wake; what follows it is
    /// (ADR-0102 point 6).
    Call,
    /// A call told with a message wake, to a phone without a `call` handle, by
    /// its sequence.
    Ring(i64),
    Alert,
}

/// What the memory knows of the phone of one account besides the marks on its
/// messages (`wake_marks`), while a task sees to it.
#[derive(Clone, Debug, Default)]
pub(crate) struct Pending {
    /// The highest sequence of a message noted for it.
    newest: i64,
    /// The highest of a call among them that was told with a message wake.
    ringing: i64,
    /// Every message up to this sequence was stored before a wake that the
    /// relay took was sent.
    told: i64,
    /// The same for the calls whose ring was over by then.
    missed: i64,
    /// When the last of what was noted came: its first wake is sent
    /// elsewhere.
    pub(crate) at: Option<Instant>,
    /// When the newest alert came.
    pub(crate) alert: Option<Instant>,
    /// When the last wake the relay took was sent.
    sent: Option<Instant>,
    /// The last try after which what was owed waits as long as for a reminder,
    /// and what was owed: the relay refused it, or keeps it only briefly, or it
    /// failed after an hour of tries. A registration does not shorten that.
    put_off: Option<(Instant, Owed)>,
    /// Taken up from the database, and nothing new since.
    pub(crate) taken: bool,
    /// The pause after its next failure, kept while it is left to the
    /// database.
    pub(crate) pause: Duration,
    /// Counts what was noted.
    pub(crate) noted: u64,
    /// Signalled when something new comes.
    pub(crate) news: Arc<tokio::sync::Notify>,
}

/// What the task that keeps a [`Pending`] does next.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Step {
    /// No wake was taken since the newest of it came.
    Wake,
    /// One was, but none since the messages are due for their reminder.
    Remind,
    /// Nothing is due for so long.
    Rest(Duration),
    /// Nothing is owed.
    End,
}

impl Pending {
    /// How long ago the newest of what is owed came.
    pub(crate) fn age(&self, owed: &Owed, now: Instant) -> Duration {
        let message = owed.age.map(seconds);
        let alert = self.alert.map(|at| now.saturating_duration_since(at));
        message.into_iter().chain(alert).min().unwrap_or_default()
    }
    /// Whether an alert is owed a wake; `unread`: the administrator has not
    /// read what it is about. It has reminders of its own (`status::Watch`).
    pub(crate) fn alerts(&self, unread: bool, now: Instant) -> bool {
        self.alert.is_some_and(|at| {
            unread
                && self.sent.max(self.put_off.map(|(at, _)| at)) < Some(at)
                && now.saturating_duration_since(at) < PENDING
        })
    }
    /// What to do now; `unread` as in `alerts`.
    pub(crate) fn step(&self, owed: &Owed, unread: bool, now: Instant, remind: Duration) -> Step {
        if self.alerts(unread, now) {
            return Step::Wake;
        }
        let put_off = self
            .put_off
            .filter(|(_, then)| owed.newest <= then.newest && owed.missed <= then.missed)
            .map(|(at, _)| remind.saturating_sub(now.saturating_duration_since(at)))
            .filter(|left| owed.age.is_some() && !left.is_zero());
        if put_off.is_none() && (owed.missed > self.missed || owed.newest > self.told) {
            return Step::Wake;
        }
        let left = put_off.or(owed.age.map(|age| remind.saturating_sub(seconds(age))));
        if left == Some(Duration::ZERO) {
            return Step::Remind;
        }
        let next = owed.next.map(seconds);
        left.into_iter()
            .chain(next)
            .min()
            .map_or(Step::End, Step::Rest)
    }
}

fn seconds(count: i64) -> Duration {
    Duration::from_secs(count.max(0) as u64)
}

/// The accounts whose phones are to be woken.
#[derive(Default)]
struct Phones {
    /// Each kept by one task (`keep_waking`), which alone takes it out again.
    pending: HashMap<String, Pending>,
    /// How many of them are `taken`.
    taken: usize,
    /// Left to the marks in the database, to be taken up from that moment on,
    /// with what is known of the wakes until then.
    later: HashMap<String, (Instant, Pending)>,
    /// Phones that were given time to fetch over a long poll
    /// (`Timing::heard`), and for how many messages at once: the path that
    /// waits for them wakes them after it if need be.
    heard: HashMap<String, usize>,
}

/// While it lives, the phones of `accounts` are given time to fetch by
/// themselves (`Gateway::hear`).
pub(crate) struct Hearing {
    gateway: Arc<Gateway>,
    accounts: Vec<String>,
}

impl Drop for Hearing {
    fn drop(&mut self) {
        let mut phones = self.gateway.phones.lock().unwrap();
        for account in &self.accounts {
            if let Some(count) = phones.heard.get_mut(account) {
                *count -= 1;
                if *count == 0 {
                    phones.heard.remove(account);
                }
            }
        }
    }
}

/// The one retry whose turn it is. Dropped, it leaves the turn to the next.
pub(crate) struct Turn<'a>(tokio::sync::MutexGuard<'a, tokio::time::Instant>);

impl Turn<'_> {
    /// The wake goes now; the next may go `TURN` later.
    pub(crate) fn spend(mut self) {
        *self.0 = tokio::time::Instant::now() + TURN;
    }
}

impl Gateway {
    /// Whether the legacy FCM gateway is configured.
    pub(crate) fn has_fcm(&self) -> bool {
        self.fcm.is_some()
    }
    /// Legacy FCM wake; see [`FcmGateway::wake`].
    pub async fn wake(&self, token: &str) -> Result<bool, &'static str> {
        match &self.fcm {
            Some(fcm) => fcm.wake(token).await,
            None => Err("fcm disabled"),
        }
    }
    /// A message for `account` was held back now. `true`: schedule the
    /// trailing wake; `false`: one is already scheduled and now also covers
    /// this message.
    pub(crate) fn hold_trailing(&self, account: &str) -> bool {
        let mut trailing = self.trailing.lock().unwrap();
        let now = Instant::now();
        if let Some(held) = trailing.get_mut(account) {
            *held = now;
            return false;
        }
        if trailing.len() >= 4096 {
            return false;
        }
        trailing.insert(account.to_owned(), now);
        true
    }
    /// The trailing wake for `account` is due: whether it is still needed,
    /// that is, no wake was admitted after the newest message it covers.
    pub(crate) fn take_trailing(&self, account: &str) -> bool {
        let held = self.trailing.lock().unwrap().remove(account);
        held.is_some_and(|held| !self.admitted_since(account, held))
    }
    /// The phone of `account` is to be woken for `cause`, which came at `at`.
    /// `true`: the caller starts the task that keeps it. Without room for it
    /// the mark on the message is found later (`take_up`).
    pub(crate) fn expect(&self, account: &str, cause: Cause, at: Instant) -> bool {
        let mut phones = self.phones.lock().unwrap();
        let phones = &mut *phones;
        let new = !phones.pending.contains_key(account);
        let room = phones.pending.len() - phones.taken < ROOM;
        if new && !room {
            if let Some((until, _)) = phones.later.get_mut(account) {
                *until = (*until).min(at);
            }
            return false;
        }
        let entry = phones.pending.entry(account.to_owned()).or_insert_with(|| {
            let left = phones.later.remove(account);
            left.map(|(_, left)| left).unwrap_or_default()
        });
        if entry.taken && room {
            entry.taken = false;
            phones.taken -= 1;
        }
        match cause {
            Cause::Message(sequence) => entry.newest = entry.newest.max(sequence),
            Cause::Ring(sequence) => {
                entry.newest = entry.newest.max(sequence);
                entry.ringing = entry.ringing.max(sequence);
            }
            Cause::Call => {}
            Cause::Alert => entry.alert = entry.alert.max(Some(at)),
        }
        entry.at = entry.at.max(Some(at));
        entry.noted += 1;
        entry.news.notify_one();
        new
    }
    /// The database holds marks for `accounts`. Returns those that no task
    /// sees to and that are due, for each of which the caller starts a task,
    /// and how many of `accounts` were looked at: fewer when there is no more
    /// room.
    pub(crate) fn take_up(&self, accounts: &[String]) -> (Vec<String>, usize) {
        let mut phones = self.phones.lock().unwrap();
        let phones = &mut *phones;
        let now = Instant::now();
        let mut due = Vec::new();
        for (looked, account) in accounts.iter().enumerate() {
            if phones.taken >= TAKEN {
                return (due, looked);
            }
            if phones.pending.contains_key(account)
                || matches!(phones.later.get(account), Some((until, _)) if *until > now)
            {
                continue;
            }
            let left = phones.later.remove(account).map(|(_, left)| left);
            let pending = Pending {
                at: None,
                noted: 0,
                taken: true,
                ..left.unwrap_or_default()
            };
            phones.pending.insert(account.clone(), pending);
            phones.taken += 1;
            due.push(account.clone());
        }
        (due, accounts.len())
    }
    /// Once in a pass: forgets the phones whose time came a while ago. A pass
    /// that has no room may take long to reach one of them, so what is known of
    /// its last wake is kept for as long as it counts: `remind` after that wake
    /// everything it told of is due for its reminder anyway. The wakes have
    /// their pace (`turn`, the relay's limit), so they are few.
    pub(crate) fn drop_expired(&self, remind: Duration) {
        let now = Instant::now();
        let mut phones = self.phones.lock().unwrap();
        phones.later.retain(|_, (until, left)| {
            let last = left.sent.max(left.put_off.map(|(at, _)| at));
            now.saturating_duration_since(*until) < 2 * RECENT
                || last.is_some_and(|at| now.saturating_duration_since(at) < remind)
        });
    }
    /// The phone of `account` registered anew: what it is owed may have
    /// changed and is looked at in the next pass.
    pub(crate) fn registered(&self, account: &str) {
        if let Some((until, _)) = self.phones.lock().unwrap().later.get_mut(account) {
            *until = (*until).min(Instant::now());
        }
    }
    /// Another path sees to the phones of `accounts`: something for them is
    /// being stored now, or was, and they have a long poll and may fetch it by
    /// themselves. Until the answer is dropped `keep_waking` leaves them alone.
    pub(crate) fn hear(self: &Arc<Self>, accounts: &[String]) -> Hearing {
        let mut phones = self.phones.lock().unwrap();
        for account in accounts {
            *phones.heard.entry(account.clone()).or_default() += 1;
        }
        Hearing {
            gateway: self.clone(),
            accounts: accounts.to_vec(),
        }
    }
    pub(crate) fn hears(&self, account: &str) -> bool {
        self.phones.lock().unwrap().heard.contains_key(account)
    }
    pub(crate) fn pending(&self, account: &str) -> Option<Pending> {
        self.phones.lock().unwrap().pending.get(account).cloned()
    }
    /// The relay took a message wake for `account` that was sent at `at`, after
    /// `told` was read. Without a task for `account` it is kept for the next
    /// pass.
    pub(crate) fn answered(&self, account: &str, at: Instant, told: &Owed) {
        self.note(account, at, |pending| {
            pending.sent = pending.sent.max(Some(at));
            pending.told = pending.told.max(told.newest);
            pending.missed = pending.missed.max(told.missed);
            // What was put off before has had its wake.
            pending.put_off = pending.put_off.filter(|(before, _)| *before > at);
        });
    }
    /// After the try at `at` what was `owed` waits as long as for a reminder.
    pub(crate) fn put_off(&self, account: &str, at: Instant, owed: &Owed) {
        self.note(account, at, |pending| {
            if pending.put_off.is_none_or(|(before, _)| before <= at) {
                pending.put_off = Some((at, *owed));
            }
        });
    }
    fn note(&self, account: &str, at: Instant, change: impl FnOnce(&mut Pending)) {
        let mut phones = self.phones.lock().unwrap();
        let phones = &mut *phones;
        if let Some(pending) = phones.pending.get_mut(account) {
            return change(pending);
        }
        if phones.later.len() >= ANSWERS && !phones.later.contains_key(account) {
            return;
        }
        let left = phones.later.entry(account.to_owned());
        change(&mut left.or_insert_with(|| (at, Pending::default())).1);
    }
    /// The highest sequence noted for `account`: a wake sent now tells of
    /// everything up to it.
    pub(crate) fn newest(&self, account: &str) -> i64 {
        self.pending(account).map_or(0, |pending| pending.newest)
    }
    /// The highest sequence of a call that `account` was told of with a message
    /// wake by this process.
    pub(crate) fn ringing(&self, account: &str) -> i64 {
        self.pending(account).map_or(0, |pending| pending.ringing)
    }
    /// Whether a wake was taken after the newest message and the newest alert
    /// noted for `account`.
    pub(crate) fn announced(&self, account: &str) -> bool {
        self.pending(account).is_some_and(|pending| {
            pending.sent.is_some()
                && pending.told >= pending.newest
                && pending.sent >= pending.alert
        })
    }
    /// The task of `account` ends, unless something was noted after `noted`,
    /// the last it has looked at: `false` then. With `later` the marks that
    /// are left are taken up from that moment on, with this pause after the
    /// next failure.
    pub(crate) fn forget(
        &self,
        account: &str,
        noted: u64,
        later: Option<(Instant, Duration)>,
    ) -> bool {
        let mut phones = self.phones.lock().unwrap();
        if phones
            .pending
            .get(account)
            .is_some_and(|pending| pending.noted != noted)
        {
            return false;
        }
        if let Some(pending) = phones.pending.remove(account) {
            phones.taken -= usize::from(pending.taken);
            if let Some((until, pause)) = later {
                let left = Pending {
                    taken: false,
                    pause,
                    ..pending
                };
                phones.later.insert(account.to_owned(), (until, left));
            }
        }
        true
    }
    /// Waits for the turn of one retry or one wake taken up from the
    /// database, first come first served. Nobody else has one until it is
    /// spent or dropped.
    pub(crate) async fn turn(&self) -> Turn<'_> {
        let next = self.turns.lock().await;
        tokio::time::sleep_until(*next).await;
        Turn(next)
    }
    /// One relay wake more that ended so; never whose.
    pub(crate) fn count(&self, kind: &str, outcome: &str) {
        let mut totals = self.totals.lock().unwrap();
        *totals.entry(format!("{kind}_{outcome}")).or_default() += 1;
    }
    /// The counts since the last call, which starts them again; `None` when
    /// there was no wake.
    pub(crate) fn totals(&self) -> Option<String> {
        let totals = std::mem::take(&mut *self.totals.lock().unwrap());
        let line: Vec<String> = totals.iter().map(|(k, n)| format!("{k}={n}")).collect();
        (!line.is_empty()).then(|| line.join(" "))
    }
    /// How long until the interval of `account`'s last admitted wake ends.
    pub(crate) fn interval_left(&self, account: &str) -> Duration {
        let recent = self.recent.lock().unwrap();
        recent
            .get(account)
            .map(|at| MIN_INTERVAL.saturating_sub(at.elapsed()))
            .unwrap_or_default()
    }
    /// Whether a wake for `account` was admitted after `instant`.
    pub(crate) fn admitted_since(&self, account: &str, instant: Instant) -> bool {
        self.recent
            .lock()
            .unwrap()
            .get(account)
            .is_some_and(|at| *at > instant)
    }
    /// True when a wake should be attempted now (rate limit per account).
    pub fn admit(&self, account: &str) -> bool {
        self.admission(account) == Admission::Admitted
    }
    /// Whether a wake for `account` may go now, and if not, why.
    pub(crate) fn admission(&self, account: &str) -> Admission {
        self.admission_within(account, 4096)
    }
    /// The same for a wake that has its `turn`: that pace alone bounds these,
    /// so that however many others are woken, they go.
    pub(crate) fn admission_of_turn(&self, account: &str) -> Admission {
        self.admission_within(account, usize::MAX)
    }
    fn admission_within(&self, account: &str, room: usize) -> Admission {
        let mut recent = self.recent.lock().unwrap();
        let now = Instant::now();
        recent.retain(|_, at| now.duration_since(*at) < RECENT);
        match recent.get(account) {
            Some(at) if now.duration_since(*at) < MIN_INTERVAL => Admission::Interval,
            Some(_) => {
                recent.insert(account.to_owned(), now);
                Admission::Admitted
            }
            None if recent.len() >= room => Admission::Full,
            None => {
                recent.insert(account.to_owned(), now);
                Admission::Admitted
            }
        }
    }
}

impl FcmGateway {
    /// Sends the constant wake. `Ok(false)` means FCM reports the token dead
    /// (the caller deletes it); `Ok(true)` accepted; `Err` transient.
    async fn wake(&self, token: &str) -> Result<bool, &'static str> {
        let access = self.access_token().await?;
        let url = self
            .config
            .send_url
            .replace("{project}", &self.config.project);
        let payload = serde_json::json!({"message":{"token":token,"data":{"t":"wake"},
            "android":{"priority":"high","ttl":"60s"}}});
        let response = self
            .http
            .post(url)
            .bearer_auth(access)
            .json(&payload)
            .send()
            .await
            .map_err(|_| "push send")?;
        let status = response.status().as_u16();
        if status == 200 {
            return Ok(true);
        }
        let body = response.text().await.unwrap_or_default();
        if status == 404
            || status == 400 && body.contains("UNREGISTERED")
            || body.contains("UNREGISTERED")
        {
            return Ok(false);
        }
        if status == 401 {
            *self.access.lock().unwrap() = None;
        }
        Err("push rejected")
    }
}

#[cfg(test)]
mod tests {
    use super::PushConfig;
    use crate::push_relay::RelayConfig;

    #[test]
    fn a_trailing_wake_covers_the_newest_held_message() {
        let relay = RelayConfig::from_option(Some("http://127.0.0.1:9"), true).unwrap();
        let gateway = PushConfig::with_relay(None, relay)
            .unwrap()
            .gateway()
            .unwrap();
        assert_eq!(gateway.admission("a"), super::Admission::Admitted);
        assert_eq!(gateway.admission("a"), super::Admission::Interval);
        assert!(gateway.hold_trailing("a"));
        assert!(!gateway.hold_trailing("a"), "one timer per account");
        assert!(gateway.take_trailing("a"), "nothing covered it");
        // Held, then a wake admitted after it: covered.
        assert!(gateway.hold_trailing("a"));
        std::thread::sleep(std::time::Duration::from_millis(2));
        gateway
            .recent
            .lock()
            .unwrap()
            .insert("a".into(), std::time::Instant::now());
        assert!(!gateway.take_trailing("a"));
        // Held, a wake admitted, then a newer message held before the timer
        // ran: the timer must still wake for that one.
        assert!(gateway.hold_trailing("a"));
        std::thread::sleep(std::time::Duration::from_millis(2));
        gateway
            .recent
            .lock()
            .unwrap()
            .insert("a".into(), std::time::Instant::now());
        std::thread::sleep(std::time::Duration::from_millis(2));
        assert!(!gateway.hold_trailing("a"));
        assert!(gateway.take_trailing("a"));
        // A full table is not a throttle.
        {
            let mut recent = gateway.recent.lock().unwrap();
            for i in 0..4096 {
                recent.insert(format!("x{i}"), std::time::Instant::now());
            }
        }
        assert_eq!(gateway.admission("new"), super::Admission::Full);
        // What has its turn goes all the same.
        assert_eq!(gateway.admission_of_turn("b"), super::Admission::Admitted);
        assert_eq!(gateway.admission_of_turn("b"), super::Admission::Interval);
        // It is one for a minute only.
        for at in gateway.recent.lock().unwrap().values_mut() {
            *at -= super::RECENT;
        }
        assert_eq!(gateway.admission("new"), super::Admission::Admitted);
    }

    #[test]
    fn what_is_owed_is_woken_for_and_reminded_of_once() {
        use super::{Owed, Pending, Step};
        use std::time::{Duration, Instant};
        let remind = Duration::from_secs(900);
        let start = Instant::now();
        let at = |seconds: u64| start + Duration::from_secs(seconds);
        let rest = |seconds| Step::Rest(Duration::from_secs(seconds));
        let message = |newest, age| Owed {
            newest,
            age: Some(age),
            ..Default::default()
        };
        let mut pending = Pending::default();
        let step = |pending: &Pending, owed: &Owed, now| pending.step(owed, true, at(now), remind);
        assert_eq!(step(&pending, &message(7, 10), 20), Step::Wake);
        // A wake sent before the newest message came tells nothing of it.
        (pending.sent, pending.told) = (Some(at(20)), 6);
        assert_eq!(step(&pending, &message(7, 11), 21), Step::Wake);
        pending.told = 7;
        assert_eq!(step(&pending, &message(7, 30), 40), rest(870));
        assert_eq!(step(&pending, &message(7, 900), 910), Step::Remind);
        // It is owed for as long as the mark is there.
        assert_eq!(step(&pending, &message(7, 90_000), 90_010), Step::Remind);
        assert_eq!(step(&pending, &Owed::default(), 50), Step::End);

        // An alert is told of, and does not move the messages' reminder.
        pending.alert = Some(at(850));
        assert_eq!(step(&pending, &message(7, 850), 860), Step::Wake);
        let read = pending.step(&message(7, 850), false, at(860), remind);
        assert_eq!(read, rest(50));
        pending.put_off = Some((at(861), message(7, 850)));
        assert_eq!(step(&pending, &Owed::default(), 870), Step::End);
        // What the relay refused waits as long, what came after that does not.
        pending.told = 6;
        assert_eq!(step(&pending, &message(7, 860), 871), rest(890));
        assert_eq!(step(&pending, &message(7, 1750), 1761), Step::Wake);
        assert_eq!(step(&pending, &message(8, 5), 871), Step::Wake);
        (pending.sent, pending.told) = (Some(at(862)), 7);
        pending.put_off = None;
        assert_eq!(step(&pending, &message(7, 900), 910), Step::Remind);
        assert_eq!(step(&pending, &Owed::default(), 850 + 3600), Step::End);

        pending.alert = None;
        // A call whose ring is not over is waited for; then it is owed a wake
        // of its own, whatever was sent while it rang.
        let ringing = Owed {
            next: Some(20),
            ..Default::default()
        };
        assert_eq!(step(&pending, &ringing, 1000), rest(20));
        let both = Owed {
            next: Some(20),
            ..message(7, 100)
        };
        assert_eq!(step(&pending, &both, 1000), rest(20));
        pending.sent = Some(at(1019));
        let missed = |age| Owed {
            missed: 9,
            age: Some(age),
            ..Default::default()
        };
        // However shortly before the end of the ring that wake was sent.
        assert_eq!(step(&pending, &missed(60), 1020), Step::Wake);
        assert_eq!(step(&pending, &missed(70), 1030), Step::Wake);
        pending.missed = 9;
        assert_eq!(step(&pending, &missed(70), 1030), rest(830));
        assert_eq!(step(&pending, &missed(900), 1860), Step::Remind);
        // A reminder that the platform keeps only briefly is not sent again
        // sooner, except for what is new.
        pending.put_off = Some((at(1860), missed(900)));
        assert_eq!(step(&pending, &missed(960), 1920), rest(840));
        assert_eq!(step(&pending, &message(8, 1), 1920), Step::Wake);
        assert_eq!(step(&pending, &missed(1800), 2760), Step::Remind);
    }

    #[test]
    fn what_came_later_is_not_forgotten() {
        use super::{Cause, ROOM, TAKEN};
        use std::time::{Duration, Instant};
        let relay = RelayConfig::from_option(Some("http://127.0.0.1:9"), true).unwrap();
        let gateway = PushConfig::with_relay(None, relay)
            .unwrap()
            .gateway()
            .unwrap();
        let start = Instant::now();
        let at = |seconds: u64| start + Duration::from_secs(seconds);
        let told = |newest| super::Owed {
            newest,
            ..Default::default()
        };
        assert!(gateway.expect("a", Cause::Message(4), at(1)));
        assert!(
            !gateway.expect("a", Cause::Message(9), at(2)),
            "one task per account"
        );
        let take_up = |account: &str| gateway.take_up(&[account.into()]).0.len() == 1;
        assert!(!take_up("a"), "one task per account");
        let looked = gateway.pending("a").unwrap().noted;
        gateway.answered("a", at(3), &told(gateway.newest("a")));
        assert!(gateway.announced("a"));
        // One stored before that wake and noted after it is told too.
        assert!(!gateway.expect("a", Cause::Message(3), at(4)));
        assert!(gateway.announced("a"));
        assert!(!gateway.expect("a", Cause::Message(10), at(4)));
        assert!(!gateway.announced("a"));
        assert!(!gateway.forget("a", looked, None));
        let noted = gateway.pending("a").unwrap().noted;
        assert!(gateway.forget("a", noted, Some((at(900), Duration::ZERO))));
        // Left for later, unless something new comes.
        assert!(!take_up("a"));
        assert!(gateway.expect("a", Cause::Alert, at(5)));
        let known = gateway.pending("a").unwrap();
        assert_eq!(
            (known.newest, known.told),
            (10, 9),
            "what was told is known"
        );
        let noted = gateway.pending("a").unwrap().noted;
        assert!(gateway.forget("a", noted, None));
        assert!(take_up("a"), "the next task may start");
        assert!(gateway.forget("a", 0, None));
        // What comes new and what is taken up have room of their own.
        for i in 0..ROOM {
            assert!(gateway.expect(&format!("new{i}"), Cause::Call, at(6)));
        }
        assert!(!gateway.expect("b", Cause::Call, at(6)));
        // The wake of one without room is known when it is taken up.
        gateway.answered("b", Instant::now(), &told(12));
        assert!(take_up("b"));
        assert_eq!(gateway.pending("b").unwrap().told, 12);
        assert!(gateway.forget("b", 0, None));
        let marked: Vec<String> = (0..TAKEN + 5).map(|i| format!("x{i}")).collect();
        let (due, looked) = gateway.take_up(&marked);
        assert_eq!((&due[..], looked), (&marked[..TAKEN], TAKEN));
        assert_eq!(gateway.take_up(&marked).1, 0, "no room");
        // Whoever left the room for later is passed over until then, or until
        // the phone registers anew, and what was told stays known.
        let soon = (
            Instant::now() + Duration::from_secs(900),
            Duration::from_secs(80),
        );
        gateway.answered("x0", at(7), &told(5));
        assert!(gateway.forget("x0", 0, Some(soon)));
        assert!(gateway.forget("x1", 0, Some(soon)));
        let (due, looked) = gateway.take_up(&marked);
        assert_eq!((&due[..], looked), (&marked[TAKEN..TAKEN + 2], TAKEN + 2));
        assert!(gateway.forget("x2", 0, None));
        gateway.registered("x0");
        gateway.drop_expired(Duration::from_secs(900));
        assert_eq!(gateway.take_up(&marked).0, ["x0"]);
        let known = gateway.pending("x0").unwrap();
        assert_eq!((known.told, known.pause), (5, soon.1));
        // What a wake told is known until the reminder, however long the pass
        // takes to come to the phone, and no longer.
        let ago = |seconds| Instant::now().checked_sub(Duration::from_secs(seconds));
        gateway.answered("late", ago(600).unwrap(), &told(5));
        gateway.answered("old", ago(901).unwrap(), &told(5));
        gateway.drop_expired(Duration::from_secs(900));
        let kept = |account: &str| gateway.phones.lock().unwrap().later.contains_key(account);
        assert!(kept("late") && !kept("old"));
        // What is put off stays so when the phone registers anew, until a wake
        // sent later is taken.
        gateway.put_off("late", at(8), &told(6));
        gateway.registered("late");
        assert_eq!(gateway.take_up(&["late".into()]).1, 0, "no room");
        assert!(gateway.forget("x3", 0, None));
        assert_eq!(gateway.take_up(&["late".into()]).0, ["late"]);
        assert_eq!(gateway.pending("late").unwrap().put_off.unwrap().0, at(8));
        gateway.answered("late", at(7), &told(6));
        assert!(gateway.pending("late").unwrap().put_off.is_some());
        gateway.answered("late", at(9), &told(6));
        assert!(gateway.pending("late").unwrap().put_off.is_none());
        // A phone that is given time to fetch is, until the last wait ends.
        let gateway = std::sync::Arc::new(gateway);
        let first = gateway.hear(&["h".into(), "i".into()]);
        let second = gateway.hear(&["h".into()]);
        drop(first);
        assert!(gateway.hears("h") && !gateway.hears("i"));
        drop(second);
        assert!(!gateway.hears("h"));
        // Something new moves to the room of what is new.
        assert!(gateway.forget("new0", 1, None));
        assert!(!gateway.expect("x100", Cause::Call, at(7)));
        assert_eq!(gateway.take_up(&marked).0.len(), 1);
        gateway.count("message", "failed");
        gateway.count("message", "failed");
        assert_eq!(gateway.totals().as_deref(), Some("message_failed=2"));
        assert_eq!(gateway.totals(), None);
    }

    #[tokio::test]
    async fn retries_take_half_of_the_relays_budget() {
        let gateway = PushConfig::with_relay(
            None,
            RelayConfig::from_option(Some("http://127.0.0.1:9"), true).unwrap(),
        )
        .unwrap()
        .gateway()
        .unwrap();
        let start = tokio::time::Instant::now();
        for _ in 0..11 {
            gateway.turn().await.spend();
        }
        let took = start.elapsed();
        assert!(took >= std::time::Duration::from_secs(2), "{took:?}");
        // One that is not used costs nothing.
        let next = *gateway.turns.lock().await;
        drop(gateway.turn().await);
        assert_eq!(*gateway.turns.lock().await, next);
    }
}
