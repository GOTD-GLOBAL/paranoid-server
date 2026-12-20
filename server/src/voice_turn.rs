//! REQ-CALL-006: optional, volatile coturn REST credentials. No media authority.
use crate::Failure;
use axum::http::StatusCode;
use base64::{engine::general_purpose::STANDARD, Engine};
use rand::RngCore;
use ring::hmac;
use std::{
    collections::{HashMap, VecDeque},
    fs::OpenOptions,
    io::Read,
    net::Ipv4Addr,
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::Path,
    sync::Mutex,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const WINDOW: Duration = Duration::from_secs(60);
const BINDING_LIMIT: usize = 4;
const TTL: u64 = 1200;
/// Early credentials, for phones that ring (ADR-0056 point 8), take at most
/// a quarter of what the server gives in a minute, and never more than this.
const EARLY_LIMIT: usize = 32;
/// The grants of a phone's minute that stay free after an early one: its
/// answer and an ICE restart need them.
const EARLY_KEEPS: usize = 2;

// Deliberately neither Debug nor Serialize: this owns an issuer secret.
pub struct TurnConfig {
    /// The address that credentials name: the realm's (ADR-0057 point 4).
    relay: Ipv4Addr,
    /// Where the relay runs on this machine: the realm's address too, unless
    /// the server moved to another machine under its name (ADR-0057 point 3).
    machine: Ipv4Addr,
    key: hmac::Key,
}

fn public_address(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    !(a == 0
        || a == 10
        || a == 127
        || a >= 224
        || (a == 100 && (64..=127).contains(&b))
        || (a == 169 && b == 254)
        || (a == 172 && (16..=31).contains(&b))
        || (a == 192 && b == 168)
        || (a == 192 && b == 0 && (c == 0 || c == 2))
        || (a == 192 && b == 88 && c == 99)
        || (a == 198 && (b == 18 || b == 19))
        || (a == 198 && b == 51 && c == 100)
        || (a == 203 && b == 0 && c == 113))
}

impl TurnConfig {
    /// The relay's address on this machine: where it listens and sends from.
    pub(crate) fn machine(&self) -> Ipv4Addr {
        self.machine
    }

    /// The relay runs on this machine's address `raw`
    /// (`PARANOID_TURN_MACHINE_IP`), not on the realm's; `None` keeps the
    /// realm's. The same address rules as for the realm's address apply.
    pub fn on_machine(mut self, raw: Option<&str>, local_mode: bool) -> Result<Self, &'static str> {
        let Some(raw) = raw else { return Ok(self) };
        let invalid = "invalid TURN configuration";
        let machine: Ipv4Addr = raw.parse().map_err(|_| invalid)?;
        if machine.to_string() != raw
            || if local_mode {
                !machine.is_loopback()
            } else {
                !public_address(machine)
            }
        {
            return Err(invalid);
        }
        self.machine = machine;
        Ok(self)
    }

    /// Explicit configuration; environment values are paths/IP only, never keys.
    pub fn from_options(
        secret_file: Option<&Path>,
        relay_ip: Option<&str>,
        local_mode: bool,
    ) -> Result<Option<Self>, &'static str> {
        match (secret_file, relay_ip) {
            (None, None) => Ok(None),
            (Some(path), Some(raw)) => {
                let relay: Ipv4Addr = raw.parse().map_err(|_| "invalid TURN configuration")?;
                if relay.to_string() != raw {
                    return Err("invalid TURN configuration");
                }
                Self::load(path, relay, local_mode).map(Some)
            }
            _ => Err("incomplete TURN configuration"),
        }
    }

    pub fn load(path: &Path, relay: Ipv4Addr, local_mode: bool) -> Result<Self, &'static str> {
        let invalid = "invalid TURN configuration";
        if !path.is_absolute()
            || if local_mode {
                !relay.is_loopback()
            } else {
                !public_address(relay)
            }
        {
            return Err(invalid);
        }
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)
            .map_err(|_| invalid)?;
        let meta = file.metadata().map_err(|_| invalid)?;
        // SAFETY: geteuid takes no pointers and has no failure return.
        let uid = unsafe { libc::geteuid() };
        if !meta.is_file()
            || meta.nlink() != 1
            || !matches!(meta.permissions().mode() & 0o7777, 0o400 | 0o600)
            || (meta.uid() != 0 && meta.uid() != uid)
            || meta.len() != 64
        {
            return Err(invalid);
        }
        let mut bytes = Vec::with_capacity(65);
        file.take(65).read_to_end(&mut bytes).map_err(|_| invalid)?;
        if bytes.len() != 64
            || !bytes
                .iter()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b))
        {
            return Err(invalid);
        }
        // Coturn REST interoperates with HMAC-SHA1 keyed by the ASCII secret,
        // not hex-decoded bytes. Identity/media cryptography does not use SHA1.
        Ok(Self {
            relay,
            machine: relay,
            key: hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, &bytes),
        })
    }

    /// `credentials` is how many the whole server gives out in a minute
    /// (`Timing::relay_credentials`).
    pub(crate) fn issuer(self, realm: &str, credentials: usize) -> Result<Issuer, sqlx::Error> {
        let uri: axum::http::Uri = realm.parse().map_err(|_| invalid_realm())?;
        if uri.scheme_str() != Some("https")
            || uri.query().is_some()
            || uri.path() != "/"
            || uri
                .authority()
                .is_none_or(|authority| authority.as_str().contains('@'))
            || uri.host() != Some(self.relay.to_string().as_str())
        {
            return Err(invalid_realm());
        }
        Ok(Issuer {
            key: self.key,
            urls: [
                format!("turn:{}:34781?transport=udp", self.relay),
                format!("turn:{}:34781?transport=tcp", self.relay),
            ],
            budget: Mutex::new(Budget::new(credentials)),
        })
    }
}

fn invalid_realm() -> sqlx::Error {
    sqlx::Error::Configuration("TURN relay must match saved HTTPS realm".into())
}

/// The credentials given out in the last `WINDOW`.
///
/// The grants are kept in the order they were given, each with its phone,
/// and the phones with the number of their live grants: a decision takes
/// the expired grants away from the front and looks at the phone that asks,
/// never at every phone that holds a grant.
struct Budget {
    /// Live grants of each phone (account and device).
    bindings: HashMap<(String, String), usize>,
    /// Every live grant, oldest first.
    global: VecDeque<(Instant, (String, String))>,
    /// Credentials the whole server gives out in one window.
    limit: usize,
    /// When each early grant of the window was given, oldest first.
    early: VecDeque<Instant>,
    /// Grants `allow` has looked at since the budget was made.
    #[cfg(test)]
    visited: usize,
}

impl Budget {
    fn new(limit: usize) -> Self {
        Self {
            bindings: HashMap::new(),
            global: VecDeque::new(),
            limit,
            early: VecDeque::new(),
            #[cfg(test)]
            visited: 0,
        }
    }

    fn prune(&mut self, now: Instant) {
        while let Some((issued, _)) = self.global.front() {
            #[cfg(test)]
            {
                self.visited += 1;
            }
            if now.saturating_duration_since(*issued) < WINDOW {
                break;
            }
            let Some((_, binding)) = self.global.pop_front() else {
                break;
            };
            if let Some(live) = self.bindings.get_mut(&binding) {
                *live -= 1;
                if *live == 0 {
                    self.bindings.remove(&binding);
                }
            }
        }
    }

    /// `early`: for a phone that rings. It is a grant like any other, and is
    /// given only while four times the early grants of the window, this one
    /// counted, are no more than the limit, and they are no more than
    /// `EARLY_LIMIT`: rings never take the rest from answers and restarts.
    /// Nor from the phone's own: after an early grant `EARLY_KEEPS` of its
    /// `BINDING_LIMIT` are still free.
    fn allow(&mut self, account: &str, device: &str, early: bool, now: Instant) -> bool {
        self.prune(now);
        while self
            .early
            .front()
            .is_some_and(|issued| now.saturating_duration_since(*issued) >= WINDOW)
        {
            self.early.pop_front();
        }
        if early {
            let count = self.early.len() + 1;
            if count > EARLY_LIMIT || count.saturating_mul(4) > self.limit {
                return false;
            }
        }
        // Every live grant has its phone, so the phones are never more than
        // the grants, and the grants never more than the limit.
        if self.global.len() >= self.limit {
            return false;
        }
        let binding = (account.to_owned(), device.to_owned());
        let live = self.bindings.get(&binding).copied().unwrap_or(0);
        if live >= BINDING_LIMIT || (early && live + 1 + EARLY_KEEPS > BINDING_LIMIT) {
            return false;
        }
        self.bindings.insert(binding.clone(), live + 1);
        self.global.push_back((now, binding));
        if early {
            self.early.push_back(now);
        }
        true
    }
}

pub(crate) struct Issuer {
    key: hmac::Key,
    urls: [String; 2],
    budget: Mutex<Budget>,
}

impl Issuer {
    pub(crate) fn issue(
        &self,
        account: &str,
        device: &str,
        early: bool,
    ) -> Result<serde_json::Value, Failure> {
        if !self
            .budget
            .lock()
            .unwrap()
            .allow(account, device, early, Instant::now())
        {
            return Err(Failure(StatusCode::TOO_MANY_REQUESTS, "turn_rate"));
        }
        let expires = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()
            .and_then(|time| time.as_secs().checked_add(TTL))
            .ok_or(Failure(StatusCode::SERVICE_UNAVAILABLE, "turn_unavailable"))?;
        let mut random = [0u8; 16];
        rand::rngs::OsRng.fill_bytes(&mut random);
        let suffix: String = random.iter().map(|b| format!("{b:02x}")).collect();
        let username = format!("{expires}:{suffix}");
        let credential = STANDARD.encode(hmac::sign(&self.key, username.as_bytes()).as_ref());
        Ok(serde_json::json!({
            "v":1,"urls":self.urls,"username":username,
            "credential":credential,"expires":expires,"ttl":TTL
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(relay: Ipv4Addr) -> TurnConfig {
        TurnConfig {
            relay,
            machine: relay,
            key: hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, &[0; 64]),
        }
    }

    /// ADR-0057 point 3: credentials name the realm's address; the relay
    /// runs on the machine's, which is the realm's unless named.
    #[test]
    fn the_relay_runs_on_the_machine_and_credentials_name_the_realm() {
        let realm = Ipv4Addr::new(192, 0, 2, 10);
        let kept = config(realm).on_machine(None, false).unwrap();
        assert_eq!((kept.relay, kept.machine()), (realm, realm));
        let moved = config(realm).on_machine(Some("8.8.4.4"), false).unwrap();
        assert_eq!(
            (moved.relay, moved.machine()),
            (realm, Ipv4Addr::new(8, 8, 4, 4))
        );
        let issuer = moved.issuer("https://192.0.2.10:38444/", 32).unwrap();
        assert!(issuer
            .urls
            .iter()
            .all(|url| url.starts_with("turn:192.0.2.10:")));
        // The same address rules as for the realm's: public, or loopback in
        // the loopback mode, and written as it reads.
        for bad in ["10.0.0.1", "127.0.0.2", "8.8.4.04", "8.8.4", ""] {
            assert!(config(realm).on_machine(Some(bad), false).is_err(), "{bad}");
        }
        let local = Ipv4Addr::new(127, 0, 0, 2);
        assert!(config(local).on_machine(Some("127.0.0.3"), true).is_ok());
        assert!(config(local).on_machine(Some("8.8.4.4"), true).is_err());
    }

    #[test]
    fn quota_is_sliding_and_rejecting_does_not_extend_or_erase_live_windows() {
        let t = Instant::now();
        let mut budget = Budget::new(32);
        assert!(budget.allow("a", "d", false, t));
        for _ in 0..3 {
            assert!(budget.allow("a", "d", false, t + Duration::from_secs(30)));
        }
        assert!(!budget.allow("a", "d", false, t + Duration::from_secs(59)));
        assert!(budget.allow("a", "d", false, t + Duration::from_secs(60)));
        assert!(!budget.allow("a", "d", false, t + Duration::from_secs(89)));
        assert!(budget.allow("a", "d", false, t + Duration::from_secs(90)));
        assert_eq!(budget.bindings.len(), 1);
        assert_eq!(budget.global.len(), 2);
    }

    #[test]
    fn a_full_window_evicts_no_live_grant_and_expired_grants_give_their_places_back() {
        let t = Instant::now();
        let mut budget = Budget::new(32);
        for n in 0..32 {
            assert!(budget.allow(&n.to_string(), "d", false, t));
        }
        assert!(!budget.allow("new", "d", false, t));
        assert_eq!(budget.bindings.len(), 32);
        assert!(budget.bindings.contains_key(&("0".into(), "d".into())));
        assert!(budget.allow("new", "d", false, t + WINDOW));
        assert_eq!(budget.bindings.len(), 1);
        assert_eq!(budget.global.len(), 1);
    }

    #[test]
    fn the_server_gives_out_as_many_in_a_minute_as_it_was_told() {
        let t = Instant::now();
        // The smallest host, sixteen reference cores, sixty-four, and the
        // largest host there is: as many distinct phones as the allowance.
        for limit in [32, 480, 1920, 15_000] {
            let mut budget = Budget::new(limit);
            for n in 0..limit {
                assert!(
                    budget.allow(&n.to_string(), "d", false, t),
                    "{n} of {limit}"
                );
            }
            assert_eq!(budget.bindings.len(), limit);
            // Filling the window looked at one grant for each decision, not
            // at every phone that holds one.
            assert!(budget.visited <= limit, "{} for {limit}", budget.visited);
            // Refusals on the full window look at one grant each.
            let before = budget.visited;
            for n in 0..100 {
                assert!(!budget.allow("one more", "d", false, t + Duration::from_secs(59)));
                // A phone that holds a grant gets no further one either.
                assert!(!budget.allow(&n.to_string(), "d", false, t + Duration::from_secs(59)));
            }
            assert_eq!(budget.visited - before, 200, "{limit}");
            // Expiry gives the places back, and looks at what it takes away.
            let before = budget.visited;
            assert!(budget.allow("one more", "d", false, t + WINDOW));
            assert_eq!(budget.visited - before, limit, "{limit}");
            assert_eq!((budget.bindings.len(), budget.global.len()), (1, 1));
        }
        // The four of one phone hold on a large host, and come back one by
        // one as its grants expire.
        let mut budget = Budget::new(1920);
        for n in 0..5 {
            let now = t + Duration::from_secs(n);
            assert_eq!(budget.allow("a", "d", false, now), n < 4, "{n}");
        }
        assert!(budget.allow("a", "d", false, t + WINDOW));
        assert!(!budget.allow("a", "d", false, t + WINDOW));
        assert!(budget.allow("a", "d", false, t + WINDOW + Duration::from_secs(1)));
    }

    #[test]
    fn early_grants_take_a_quarter_at_most_and_never_more_than_32() {
        let t = Instant::now();
        // The smallest server: 32 a minute, so 8 early ones.
        let mut budget = Budget::new(32);
        for n in 0..8 {
            assert!(budget.allow(&n.to_string(), "d", true, t), "{n}");
        }
        assert!(!budget.allow("8", "d", true, t));
        // A refused early request takes nothing; answers still get theirs.
        assert_eq!(budget.global.len(), 8);
        for n in 8..32 {
            assert!(budget.allow(&n.to_string(), "d", false, t), "{n}");
        }
        assert!(!budget.allow("late", "d", false, t));
        // The window frees early places as it frees the others.
        assert!(budget.allow("next", "d", true, t + WINDOW));
        assert_eq!(budget.early.len(), 1);
        // A large server: never more than 32 early ones.
        let mut budget = Budget::new(1920);
        for n in 0..32 {
            assert!(budget.allow(&n.to_string(), "d", true, t), "{n}");
        }
        assert!(!budget.allow("32", "d", true, t));
        assert!(budget.allow("32", "d", false, t));
        // An early grant counts against its phone's four, and is given
        // only while two of them stay free after it.
        let mut budget = Budget::new(1920);
        assert!(budget.allow("a", "d", true, t));
        assert!(budget.allow("a", "d", true, t));
        assert!(!budget.allow("a", "d", true, t));
        assert_eq!(budget.early.len(), 2);
        assert!(budget.allow("a", "d", false, t));
        assert!(budget.allow("a", "d", false, t));
        assert!(!budget.allow("a", "d", false, t));
        // Grants of any kind count: after two answers no ring is early.
        assert!(budget.allow("b", "d", false, t));
        assert!(budget.allow("b", "d", true, t));
        assert!(!budget.allow("b", "d", true, t));
        assert!(budget.allow("b", "d", true, t + WINDOW));
    }
}
