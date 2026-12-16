//! FCM wake gateway (RFC-0020). The server holds the only Firebase service-account
//! key; a wake carries no content, only "there is something for you". A device
//! registers an opaque FCM token over its signed session; the token is deleted
//! when FCM reports it unregistered or the device sends an empty token.
//!
//! Boundaries: no message bytes, sender, or call metadata ever reach Google —
//! the push payload is the constant `{"t":"wake"}`. Wakes are rate-limited per
//! account and suppressed while the account holds a live long-poll waiter.
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use ring::{rand, signature};
use std::collections::HashMap;
use std::path::Path;
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const SCOPE: &str = "https://www.googleapis.com/auth/firebase.messaging";
pub(crate) const MIN_INTERVAL: Duration = Duration::from_secs(10);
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
    /// Accounts whose message wake the relay held back and that are being
    /// retried; one retry loop per account carries every waiting message.
    /// The flag says a newer wake was held back while the loop's request
    /// was in flight, so the loop must go on.
    retrying: Mutex<HashMap<String, bool>>,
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
            retrying: Mutex::new(HashMap::new()),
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
    /// Whether this caller should run the retry loop for `account`. If a
    /// loop already runs, it is told that a newer wake is waiting too.
    pub(crate) fn hold_retry(&self, account: &str) -> bool {
        let mut retrying = self.retrying.lock().unwrap();
        if let Some(again) = retrying.get_mut(account) {
            *again = true;
            return false;
        }
        if retrying.len() >= 4096 {
            return false;
        }
        retrying.insert(account.to_owned(), false);
        true
    }
    pub(crate) fn drop_retry(&self, account: &str) {
        self.retrying.lock().unwrap().remove(account);
    }
    /// The loop for `account` is done with its wake. `true`: a newer wake
    /// was held back meanwhile, and the loop keeps the slot to send it.
    pub(crate) fn finish_retry(&self, account: &str) -> bool {
        let mut retrying = self.retrying.lock().unwrap();
        match retrying.get_mut(account) {
            Some(again) if *again => {
                *again = false;
                true
            }
            _ => {
                retrying.remove(account);
                false
            }
        }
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
        let mut recent = self.recent.lock().unwrap();
        let now = Instant::now();
        recent.retain(|_, at| now.duration_since(*at) < Duration::from_secs(600));
        match recent.get(account) {
            Some(at) if now.duration_since(*at) < MIN_INTERVAL => Admission::Interval,
            Some(_) => {
                recent.insert(account.to_owned(), now);
                Admission::Admitted
            }
            None if recent.len() >= 4096 => Admission::Full,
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
    }

    #[test]
    fn a_wake_held_back_during_a_retry_keeps_the_loop_going() {
        let relay = RelayConfig::from_option(Some("http://127.0.0.1:9"), true).unwrap();
        let gateway = PushConfig::with_relay(None, relay)
            .unwrap()
            .gateway()
            .unwrap();
        assert!(gateway.hold_retry("a"));
        // A second limited wake while the first loop runs joins it.
        assert!(!gateway.hold_retry("a"));
        assert!(gateway.finish_retry("a"), "the newer wake is owed");
        assert!(!gateway.finish_retry("a"));
        // The slot is free again.
        assert!(gateway.hold_retry("a"));
        gateway.drop_retry("a");
        assert!(gateway.hold_retry("a"));
    }
}
