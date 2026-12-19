//! Sign-in to the project's website with a nickname's device key
//! (ADR-0014, docs/protocol/site-login.md).
//!
//! The website issues a short-lived challenge. The phone signs it, together
//! with the nickname it signs in as, with the device key of the nickname's
//! registry record (ADR-0027). The label and the fields differ from every
//! identity-v3 transcript and from a Solana transaction message, so the
//! signature means nothing anywhere else.
use crate::identity_v3::{base58_decode32, base58_encode, canonical_name, parse_record_generation};
use crate::network::Network;
use base64::{
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE_NO_PAD},
    Engine,
};
use serde::{Deserialize, Serialize};

/// First field of the signed transcript.
pub const DOMAIN: &str = "paranoid-site-login-v1";
/// Lifetime of a challenge.
pub const CHALLENGE_SECONDS: i64 = 60;
/// Clock difference a phone tolerates between itself and the website.
pub const CLOCK_SKEW_SECONDS: i64 = 300;
/// Longest origin, in bytes.
pub const MAX_ORIGIN: usize = 255;

/// The website an app build signs in to.
pub const APP_ORIGIN: &str = "https://paranoid.global";

/// Whether an app may sign a challenge of `origin`: only the origin compiled
/// into it. A build for tests (`test-network`) also signs for a loopback
/// account service.
pub fn app_origin(origin: &str) -> bool {
    origin == APP_ORIGIN
        || (cfg!(feature = "test-network")
            && origin.starts_with("http://127.0.0.1:")
            && valid_origin(origin))
}

/// Who receives the session a signature opens.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    /// The phone that signs: it gets a login code and opens its own browser.
    App,
    /// A browser on another device that showed the challenge as a QR code.
    /// The app must ask the person before it signs one of these.
    Browser,
}

impl Kind {
    pub fn name(self) -> &'static str {
        match self {
            Kind::App => "app",
            Kind::Browser => "browser",
        }
    }
}

/// An origin a challenge may name: `https://` and a lowercase host name,
/// with an optional port, nothing after it. With the `test-network` feature
/// a loopback `http://127.0.0.1:<port>` is also one, for tests against a
/// local account service.
pub fn valid_origin(origin: &str) -> bool {
    if origin.len() > MAX_ORIGIN {
        return false;
    }
    let host = match origin.strip_prefix("https://") {
        Some(host) => host,
        #[cfg(feature = "test-network")]
        None => match origin.strip_prefix("http://127.0.0.1:") {
            Some(port) => return valid_port(port),
            None => return false,
        },
        #[cfg(not(feature = "test-network"))]
        None => return false,
    };
    let (name, port) = match host.split_once(':') {
        Some((name, port)) => (name, Some(port)),
        None => (host, None),
    };
    port.is_none_or(valid_port)
        && name.len() <= 253
        && name.contains('.')
        && name.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}

pub(crate) fn valid_port(port: &str) -> bool {
    (1..=5).contains(&port.len())
        && !port.starts_with('0')
        && port.bytes().all(|b| b.is_ascii_digit())
        && port.parse::<u16>().is_ok()
}

pub(crate) fn uuid_v4(value: &str) -> bool {
    uuid::Uuid::parse_str(value).is_ok_and(|u| {
        u.to_string() == value
            && u.get_version_num() == 4
            && u.get_variant() == uuid::Variant::RFC4122
    })
}

/// What the website issues. Encoding it is not acceptance: the phone checks
/// it with `acceptable` before signing, the website keeps its own copy.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SiteChallenge {
    /// UUID v4.
    pub id: String,
    /// 32 random bytes, standard base64 with padding.
    pub nonce: String,
    /// The website the session is for.
    pub origin: String,
    /// Unix time after which the challenge is refused.
    pub expires: i64,
    pub kind: Kind,
}

impl SiteChallenge {
    /// Issue at the wall time `now` with fresh OS randomness. The challenge
    /// expires `CHALLENGE_SECONDS` later: the issuer cannot choose a longer
    /// life.
    pub fn try_issue(origin: &str, kind: Kind, now: i64) -> crate::Result<Self> {
        let expires = now.checked_add(CHALLENGE_SECONDS);
        let (true, false, Some(expires)) = (valid_origin(origin), now < 0, expires) else {
            return Err("invalid_challenge");
        };
        let mut nonce = [0u8; 32];
        let mut id = [0u8; 16];
        getrandom::getrandom(&mut nonce).map_err(|_| "randomness_unavailable")?;
        getrandom::getrandom(&mut id).map_err(|_| "randomness_unavailable")?;
        Ok(Self {
            id: uuid::Builder::from_random_bytes(id).into_uuid().to_string(),
            nonce: STANDARD.encode(nonce),
            origin: origin.into(),
            expires,
            kind,
        })
    }

    /// Path and query name of the link a `browser` challenge is shown as.
    pub const LINK_PATH: &'static str = "/account/in?c=";

    /// The link a website shows, as a QR code or a button, for a `browser`
    /// challenge: `<origin>/account/in?c=<id>.<nonce>.<expires>`, the nonce
    /// in unpadded URL-safe base64. It holds nothing secret. `None` for a
    /// challenge that is not a well-formed `browser` one.
    pub fn browser_link(&self) -> Option<String> {
        if self.kind != Kind::Browser || !self.well_formed() {
            return None;
        }
        let nonce = STANDARD.decode(&self.nonce).ok()?;
        Some(format!(
            "{}{}{}.{}.{}",
            self.origin,
            Self::LINK_PATH,
            self.id,
            URL_SAFE_NO_PAD.encode(nonce),
            self.expires
        ))
    }

    /// The `browser` challenge a link of `browser_link` names. Only the
    /// exact form `browser_link` writes is read; the result is well formed
    /// and still has to pass `acceptable` before anything is signed.
    pub fn from_browser_link(link: &str) -> crate::Result<Self> {
        let (origin, rest) = link.split_once(Self::LINK_PATH).ok_or("invalid_link")?;
        let mut parts = rest.split('.');
        let (Some(id), Some(nonce), Some(expires), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err("invalid_link");
        };
        let nonce = URL_SAFE_NO_PAD.decode(nonce).map_err(|_| "invalid_link")?;
        let expires: i64 = expires.parse().map_err(|_| "invalid_link")?;
        let challenge = Self {
            id: id.into(),
            nonce: STANDARD.encode(nonce),
            origin: origin.into(),
            expires,
            kind: Kind::Browser,
        };
        // One link, one challenge: nothing that reads differently is taken.
        if challenge.browser_link().as_deref() != Some(link) {
            return Err("invalid_link");
        }
        Ok(challenge)
    }

    pub fn well_formed(&self) -> bool {
        uuid_v4(&self.id)
            && STANDARD
                .decode(&self.nonce)
                .is_ok_and(|n| n.len() == 32 && STANDARD.encode(&n) == self.nonce)
            && valid_origin(&self.origin)
            && self.expires >= 0
    }

    /// The phone's check before signing: the challenge is well formed, names
    /// exactly the origin the app asked or was built for and the kind the app
    /// is handling, and its expiry lies within the challenge lifetime of the
    /// phone clock, allowing `CLOCK_SKEW_SECONDS` of difference.
    pub fn acceptable(&self, origin: &str, kind: Kind, now: i64) -> bool {
        self.well_formed()
            && self.origin == origin
            && self.kind == kind
            && self.expires.checked_sub(now).is_some_and(|left| {
                left > -CLOCK_SKEW_SECONDS && left <= CHALLENGE_SECONDS + CLOCK_SKEW_SECONDS
            })
    }
}

/// What the phone sends back: the challenge, the nickname it signs in as and
/// the signature of the nickname's device key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SiteLogin {
    pub challenge: SiteChallenge,
    /// Genesis hash of the registry's cluster.
    pub genesis: String,
    /// The registry v2 program.
    pub program: String,
    /// Address of the nickname's record, Base58.
    pub identity: String,
    /// The device key of the record, Base58. Named as in identity-v3.
    pub owner: String,
    pub name: String,
    /// Generation of the record the phone signs for, canonical decimal.
    pub record_generation: String,
    /// Ed25519 signature of `transcript`, unpadded standard base64.
    pub signature: String,
}

/// The record a verified sign-in claims. The caller compares it with the
/// finalized registry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Claim {
    pub record: [u8; 32],
    pub device: [u8; 32],
    pub generation: u64,
}

impl SiteLogin {
    /// The unsigned statement for `challenge`. The caller signs `transcript`
    /// with the device key and stores the result in `signature`.
    pub fn unsigned(
        challenge: SiteChallenge,
        net: &Network,
        name: &str,
        device: &[u8; 32],
        record_generation: u64,
    ) -> crate::Result<Self> {
        let v2 = net.v2.as_ref().ok_or("invalid_network")?;
        canonical_name(name)?;
        let (record, _) = crate::registry_v2::name_address(&base58_decode32(v2.program)?, name)?;
        Ok(Self {
            challenge,
            genesis: net.genesis.into(),
            program: v2.program.into(),
            identity: base58_encode(&record),
            owner: base58_encode(device),
            name: name.into(),
            record_generation: record_generation.to_string(),
            signature: String::new(),
        })
    }

    /// The bytes the device key signs. An encoding primitive: it validates
    /// nothing.
    pub fn transcript(&self) -> Vec<u8> {
        self.transcript_under(DOMAIN, &[])
    }

    /// The transcript of these fields under another domain, followed by
    /// `more`: for a statement that is no sign-in but names the same
    /// challenge and record (`account_photo_v1`).
    pub(crate) fn transcript_under(&self, domain: &str, more: &[&str]) -> Vec<u8> {
        let expires = self.challenge.expires.to_string();
        let mut fields = vec![
            domain,
            &self.challenge.id,
            &self.challenge.nonce,
            &self.challenge.origin,
            &expires,
            self.challenge.kind.name(),
            &self.genesis,
            &self.program,
            &self.identity,
            &self.owner,
            &self.name,
            &self.record_generation,
        ];
        fields.extend_from_slice(more);
        crate::transcript(&fields)
    }

    /// Check everything that needs no state: the challenge is well formed and
    /// names `origin`, the statement names the registry of `net`, `identity`
    /// is the record address of `name`, `owner` is a usable key and signed
    /// the transcript.
    ///
    /// Still the caller's obligation: the challenge is one the caller issued,
    /// unexpired and unused, and the finalized record at `Claim::record`
    /// holds `Claim::device` at `Claim::generation`.
    pub fn verify(&self, net: &Network, origin: &str) -> crate::Result<Claim> {
        let claim = self.claim(net, origin)?;
        crate::verify(
            &STANDARD_NO_PAD.encode(claim.device),
            &self.transcript(),
            &self.signature,
        )
        .map_err(|_| "invalid_signature")?;
        Ok(claim)
    }

    /// `verify` without the signature, which the caller checks over the
    /// transcript it is about.
    pub(crate) fn claim(&self, net: &Network, origin: &str) -> crate::Result<Claim> {
        if !self.challenge.well_formed() || self.challenge.origin != origin {
            return Err("invalid_challenge");
        }
        let v2 = net.v2.as_ref().ok_or("invalid_network")?;
        if self.genesis != net.genesis || self.program != v2.program {
            return Err("wrong_network");
        }
        canonical_name(&self.name)?;
        let (record, _) =
            crate::registry_v2::name_address(&base58_decode32(v2.program)?, &self.name)?;
        if base58_encode(&record) != self.identity {
            return Err("identity_mismatch");
        }
        let device = base58_decode32(&self.owner)?;
        if base58_encode(&device) != self.owner || !crate::identity_v3::usable_key(&device) {
            return Err("invalid_owner");
        }
        let generation = parse_record_generation(&self.record_generation)?;
        Ok(Claim {
            record,
            device,
            generation,
        })
    }
}
