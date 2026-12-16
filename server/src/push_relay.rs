//! Wakes through the push relay (ADR-0023). The server stores wake handles it
//! cannot open and posts them to the relay; it never sees a push token.
use paranoid_key_protocol::push_handle;
use std::time::Duration;

pub const DEFAULT_URL: &str = "https://push.paranoid.global";

/// Wake kind a sender chooses for a submission (`wake` field).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum WakeKind {
    #[default]
    Message,
    Call,
    None,
}

impl WakeKind {
    pub(crate) fn column(self) -> Option<&'static str> {
        match self {
            WakeKind::Message => Some("message"),
            WakeKind::Call => Some("call"),
            WakeKind::None => None,
        }
    }
}

pub struct RelayConfig {
    url: String,
}

impl RelayConfig {
    /// `PARANOID_PUSH_RELAY`: unset means the GoTD Labs relay, `off` turns
    /// wakes through the relay off. Any other value is an `https://` base URL,
    /// or `http://127.0.0.1:<port>` in local mode.
    pub fn from_option(value: Option<&str>, local: bool) -> Result<Option<Self>, &'static str> {
        let url = match value.map(str::trim) {
            None | Some("") => DEFAULT_URL,
            Some("off") => return Ok(None),
            Some(url) => url,
        };
        // The URL is told to every member's phone: only a plain public base
        // URL is accepted, never credentials, a query or a fragment.
        if url.len() > 256 || url.bytes().any(|b| !b.is_ascii_graphic()) {
            return Err("invalid push relay");
        }
        let parsed = reqwest::Url::parse(url).map_err(|_| "invalid push relay")?;
        let local_ok = local
            && parsed.scheme() == "http"
            && parsed.host_str() == Some("127.0.0.1")
            && parsed.port().is_some();
        if !(parsed.scheme() == "https" || local_ok)
            || parsed.host_str().is_none_or(str::is_empty)
            || !parsed.username().is_empty()
            || parsed.password().is_some()
            || parsed.query().is_some()
            || parsed.fragment().is_some()
        {
            return Err("invalid push relay");
        }
        Ok(Some(Self {
            url: parsed.as_str().trim_end_matches('/').to_owned(),
        }))
    }
    pub(crate) fn client(self) -> Result<Relay, &'static str> {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|_| "push relay client")?;
        Ok(Relay {
            url: self.url,
            http,
            refused: std::sync::atomic::AtomicBool::new(false),
            address: std::sync::atomic::AtomicU8::new(0),
        })
    }
}

pub(crate) struct Relay {
    pub(crate) url: String,
    http: reqwest::Client,
    /// The relay's last answer was `refused`: it does not accept wakes from
    /// this server's address (ADR-0023 point 9).
    refused: std::sync::atomic::AtomicBool,
    /// What `GET /v1/address` last said: 0 not asked yet, 1 another
    /// address than the realm's, 2 the realm's.
    address: std::sync::atomic::AtomicU8,
}

/// What the relay said about one handle.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Outcome {
    /// Delete the handle.
    Gone,
    /// Over the relay's interval: worth one more try when it ends.
    Limited,
    /// Accepted by the relay, or refused for this server's address: keep the
    /// handle, nothing more to do for this wake.
    Kept,
    /// The relay could not be reached or failed for now: worth another try
    /// for a wake that is already pending.
    Failed,
}

pub(crate) fn valid_handle(handle: &str) -> bool {
    handle.len() <= push_handle::MAX_HANDLE && push_handle::key_id(handle).is_some()
}

impl Relay {
    pub(crate) async fn wake(&self, handle: &str) -> Outcome {
        let response = self
            .http
            .post(format!("{}/v1/wake", self.url))
            .json(&serde_json::json!({ "handles": [handle] }))
            .send()
            .await;
        let Ok(response) = response else {
            return Outcome::Failed;
        };
        if !response.status().is_success() {
            return Outcome::Failed;
        }
        let Ok(body) = response.json::<serde_json::Value>().await else {
            return Outcome::Failed;
        };
        let result = &body["results"][0];
        if matches!(
            result.as_str(),
            Some("sent" | "gone" | "limited" | "refused")
        ) {
            self.refused
                .store(result == "refused", std::sync::atomic::Ordering::Relaxed);
        }
        match result.as_str() {
            Some("gone") => Outcome::Gone,
            Some("limited") => Outcome::Limited,
            Some("sent" | "refused") => Outcome::Kept,
            _ => Outcome::Failed,
        }
    }

    /// Whether phones may rely on wakes from this server: only once the
    /// relay has seen requests come from the realm's address, and not while
    /// its last answer to a wake was `refused` (ADR-0023 point 9).
    pub(crate) fn usable(&self) -> bool {
        use std::sync::atomic::Ordering::Relaxed;
        self.address.load(Relaxed) == 2 && !self.refused.load(Relaxed)
    }

    /// Ask the relay which address it sees; `realm_host` is the realm's IPv4.
    /// A relay that cannot be asked counts as unknown, so a lasting outage
    /// withdraws push from the replies until it answers again.
    pub(crate) async fn probe(&self, realm_host: &str) {
        let seen = async {
            let response = self
                .http
                .get(format!("{}/v1/address", self.url))
                .send()
                .await
                .ok()?;
            if !response.status().is_success() {
                return None;
            }
            let body = response.json::<serde_json::Value>().await.ok()?;
            body["address"].as_str().map(str::to_owned)
        }
        .await;
        let state = match seen {
            Some(seen) if seen == realm_host => 2,
            Some(_) => 1,
            None => 0,
        };
        self.address
            .store(state, std::sync::atomic::Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::Ordering::Relaxed;

    #[tokio::test]
    async fn an_unreachable_relay_withdraws_push() {
        // Port 9 on loopback: nothing answers.
        let relay = RelayConfig::from_option(Some("http://127.0.0.1:9"), true)
            .unwrap()
            .unwrap()
            .client()
            .unwrap();
        relay.address.store(2, Relaxed);
        assert!(relay.usable());
        relay.probe("127.0.0.1").await;
        assert!(!relay.usable(), "an outage must withdraw push");
    }
}
