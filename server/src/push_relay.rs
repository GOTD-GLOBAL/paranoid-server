//! Wakes through the push relay (ADR-0023). The server stores wake handles it
//! cannot open and posts them to the relay; it never sees a push token.
use paranoid_key_protocol::push_handle;
use std::time::Duration;

pub const DEFAULT_URL: &str = "https://push.paranoid.global";

/// A call hint as a member submits it (ADR-0056 point 1): 80 bytes that only
/// the callee's phone can open. The server checks the length only.
pub(crate) const HINT_LEN: usize = 80;
/// A phone's wake key, registered with its `call` handle (ADR-0056 point 3).
pub(crate) const WAKE_KEY_LEN: usize = 32;
/// What `GET /health` and the relay's `GET /v1/keys` say of call hints.
pub(crate) const CALL_HINT: &str = "call-hint-v1";

/// What the relay is given for a call wake to a phone with a wake key: a
/// random 24-byte nonce, then the hint, or 80 random bytes in place of a
/// missing one, under the XChaCha20 keystream of the wake key and that nonce
/// (counter 0), in standard base64 with padding. The relay never sees the
/// bytes a member chose, so a member cannot mark another account's push.
pub(crate) fn seal_hint(key: &[u8; WAKE_KEY_LEN], hint: Option<&[u8; HINT_LEN]>) -> String {
    use base64::{engine::general_purpose::STANDARD, Engine};
    use chacha20::cipher::{KeyIvInit, StreamCipher};
    use rand::RngCore;
    let mut out = [0u8; 24 + HINT_LEN];
    let (nonce, body) = out.split_at_mut(24);
    rand::rngs::OsRng.fill_bytes(nonce);
    match hint {
        Some(hint) => body.copy_from_slice(hint),
        None => rand::rngs::OsRng.fill_bytes(body),
    }
    let mut cipher = chacha20::XChaCha20::new(key.into(), (&*nonce).into());
    cipher.apply_keystream(body);
    STANDARD.encode(out)
}

/// A value of exactly `N` bytes in canonical standard base64.
pub(crate) fn exact<const N: usize>(text: &str) -> Option<[u8; N]> {
    use base64::{engine::general_purpose::STANDARD, Engine};
    if text.len() != N.div_ceil(3) * 4 {
        return None;
    }
    let bytes = STANDARD.decode(text).ok()?;
    if STANDARD.encode(&bytes) != text {
        return None;
    }
    bytes.try_into().ok()
}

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
            hints: std::sync::atomic::AtomicBool::new(false),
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
    /// The relay's `GET /v1/keys` last said that it takes call hints, and no
    /// wake with a hint was refused for the field since (ADR-0056 point 3).
    hints: std::sync::atomic::AtomicBool,
}

/// What the relay said about one handle.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Outcome {
    /// Delete the handle.
    Gone,
    /// Over the relay's interval: worth one more try when it ends.
    Limited,
    /// Accepted by the relay: nothing more to do for this wake.
    Kept,
    /// Accepted, but kept for 60 seconds only (ADR-0102 point 5): a phone out
    /// of reach for longer gets nothing of it.
    Brief,
    /// Refused for this server's address: keep the handle, and do not try
    /// this wake again.
    Refused,
    /// The relay could not be reached or failed for now: worth another try
    /// for a wake that is already pending.
    Failed,
}

impl Outcome {
    pub(crate) fn name(&self) -> &'static str {
        match self {
            Outcome::Gone => "gone",
            Outcome::Limited => "limited",
            Outcome::Kept => "taken",
            Outcome::Brief => "brief",
            Outcome::Refused => "refused",
            Outcome::Failed => "failed",
        }
    }
}

pub(crate) fn valid_handle(handle: &str) -> bool {
    handle.len() <= push_handle::MAX_HANDLE && push_handle::key_id(handle).is_some()
}

impl Relay {
    /// Whether a call wake may carry a hint: the relay announced hints.
    pub(crate) fn takes_hints(&self) -> bool {
        self.hints.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// One wake; `hint` is what `seal_hint` made, for a call handle only.
    /// A relay that refuses the field (one taken back to an earlier version)
    /// gets the wake once more without it, and no hint until its keys
    /// announce hints again: a call is never lost to a hint.
    pub(crate) async fn wake(&self, handle: &str, hint: Option<&str>) -> Outcome {
        let hint = hint.filter(|_| self.takes_hints());
        let mut body = serde_json::json!({ "handles": [handle] });
        if let Some(hint) = hint {
            body["hints"] = serde_json::json!([hint]);
        }
        let response = self
            .http
            .post(format!("{}/v1/wake", self.url))
            .json(&body)
            .send()
            .await;
        let Ok(response) = response else {
            return Outcome::Failed;
        };
        if hint.is_some() && response.status() == reqwest::StatusCode::UNPROCESSABLE_ENTITY {
            self.hints
                .store(false, std::sync::atomic::Ordering::Relaxed);
            return Box::pin(self.wake(handle, None)).await;
        }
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
            // A relay from before `brief` says nothing of it: kept for long.
            Some("sent") if body["brief"][0] == true => Outcome::Brief,
            Some("sent") => Outcome::Kept,
            Some("refused") => Outcome::Refused,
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
        // Whether it takes call hints is asked beside the address, apart:
        // a slow answer to one never holds back the other.
        let hints = async {
            let known = async {
                let response = self
                    .http
                    .get(format!("{}/v1/keys", self.url))
                    .send()
                    .await
                    .ok()?;
                if !response.status().is_success() {
                    return None;
                }
                let body = response.json::<serde_json::Value>().await.ok()?;
                Some(body["call_hint"] == CALL_HINT)
            }
            .await;
            self.hints
                .store(known.unwrap_or(false), std::sync::atomic::Ordering::Relaxed);
        };
        let address = async {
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
        };
        tokio::join!(hints, address);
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
        assert!(!relay.takes_hints());
    }

    /// The phone takes the layer off with its wake key and the nonce.
    fn open(key: &[u8; WAKE_KEY_LEN], sealed: &str) -> [u8; HINT_LEN] {
        use base64::{engine::general_purpose::STANDARD, Engine};
        use chacha20::cipher::{KeyIvInit, StreamCipher};
        let raw = STANDARD.decode(sealed).unwrap();
        assert_eq!(raw.len(), 104);
        assert_eq!(sealed.len(), 140);
        let (nonce, body) = raw.split_at(24);
        let mut body: [u8; HINT_LEN] = body.try_into().unwrap();
        chacha20::XChaCha20::new(key.into(), nonce.into()).apply_keystream(&mut body);
        body
    }

    #[test]
    fn a_hint_reaches_the_phone_under_its_wake_key_and_the_filler_is_random() {
        let key = [7u8; WAKE_KEY_LEN];
        let hint = [3u8; HINT_LEN];
        let (one, two) = (seal_hint(&key, Some(&hint)), seal_hint(&key, Some(&hint)));
        assert_ne!(one, two, "a fresh nonce every time");
        assert_eq!(open(&key, &one), hint);
        assert_eq!(open(&key, &two), hint);
        assert_ne!(open(&[8u8; WAKE_KEY_LEN], &one), hint);
        let filler = seal_hint(&key, None);
        assert_eq!(filler.len(), one.len());
        assert_ne!(open(&key, &filler), open(&key, &seal_hint(&key, None)));
        // A known vector, so the phones' code can be checked against it:
        // wake key 07…07, nonce 00…00, hint 03…03.
        let mut body = hint;
        use chacha20::cipher::{KeyIvInit, StreamCipher};
        chacha20::XChaCha20::new((&key).into(), (&[0u8; 24]).into()).apply_keystream(&mut body);
        let hex: String = body.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(
            hex,
            "6704965747c789779f80dc26b37217fb19155a8e7e76ca33c10311c961a8bc3d\
             30b194b3413ab654037cc70709665ea7edeba0dab15ba049d7d837797ce61b8d\
             3363edc1752e3d310e65a4261d26ee43"
        );
        use base64::{engine::general_purpose::STANDARD, Engine};
        let mut raw = vec![0u8; 24];
        raw.extend_from_slice(&body);
        assert_eq!(open(&key, &STANDARD.encode(raw)), hint);
    }

    #[test]
    fn only_canonical_values_of_their_length_are_taken() {
        use base64::{engine::general_purpose::STANDARD, Engine};
        let hint = STANDARD.encode([1u8; HINT_LEN]);
        assert_eq!(hint.len(), 108);
        assert_eq!(exact::<HINT_LEN>(&hint), Some([1u8; HINT_LEN]));
        assert!(exact::<HINT_LEN>(&STANDARD.encode([1u8; 79])).is_none());
        assert!(exact::<HINT_LEN>(&STANDARD.encode([1u8; 81])).is_none());
        assert!(exact::<HINT_LEN>(&hint.replace('=', "")).is_none());
        let url = base64::engine::general_purpose::URL_SAFE.encode([0xffu8; HINT_LEN]);
        assert!(exact::<HINT_LEN>(&url).is_none());
        // Non-canonical trailing bits.
        let key = STANDARD.encode([0u8; WAKE_KEY_LEN]);
        assert_eq!(exact::<WAKE_KEY_LEN>(&key), Some([0u8; WAKE_KEY_LEN]));
        let mut odd = key.clone();
        odd.replace_range(42..43, "B");
        assert!(exact::<WAKE_KEY_LEN>(&odd).is_none());
    }
}
