//! Sign-in to a service of another origin with a nickname's device key
//! (ADR-0058, docs/protocol/service-sign-in.md).
//!
//! A sign-in service on the service's own origin shows a short-lived
//! challenge as a link. The phone signs it, together with the nickname it
//! signs in as, with the device key of the nickname's registry record. The
//! statement has a label and a field list of its own and names the origin
//! it is for: it is no website sign-in (`site_login`), no profile photo
//! statement (`account_photo_v1`), no identity-v3 transcript and no Solana
//! transaction message, and none of those is one of these. The website's own
//! origin is never one a statement here may name.
use crate::identity_v3::{base58_decode32, base58_encode, canonical_name, parse_record_generation};
use crate::network::Network;
use crate::site_login::{uuid_v4, valid_port, Claim, APP_ORIGIN, MAX_ORIGIN};
use base64::{
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE_NO_PAD},
    Engine,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// First field of the signed transcript.
pub const DOMAIN: &str = "paranoid-service-sign-in-v1";
/// First field of the transcript the comparison code is derived from.
pub const CODE_DOMAIN: &str = "paranoid-service-sign-in-code-v1";
/// Lifetime of a challenge.
pub const CHALLENGE_SECONDS: i64 = 60;
/// Clock difference a phone tolerates between itself and the service.
pub const CLOCK_SKEW_SECONDS: i64 = 300;
/// Path and query name of a challenge link, after the origin.
pub const LINK_PATH: &str = "/paranoid/v1/sign-in?c=";

/// Whether `origin` is the canonical origin of a service a statement may
/// name: `https://`, a lowercase ASCII host name of at least two labels
/// whose last label starts with a letter (so no IPv4 address in any form a
/// URL parser reads), a port only
/// when it is not 443, at most `MAX_ORIGIN` bytes, and not the project's
/// website (`site_login::APP_ORIGIN`), and that the WHATWG URL parser
/// (crate `url`) reads back unchanged. With the `test-network` feature a
/// loopback `http://127.0.0.1:<port>` is also one, for tests against a
/// local sign-in service.
pub fn canonical_origin(origin: &str) -> bool {
    if origin.len() > MAX_ORIGIN || origin == APP_ORIGIN {
        return false;
    }
    // The URL parser of the engine's HTTP client reads it back as this very
    // origin: an `xn--` label that is not valid Punycode, a default port, or
    // anything else it would refuse or rewrite, is not canonical.
    let parsed = url::Url::parse(origin)
        .is_ok_and(|url| url.origin().ascii_serialization() == origin && url.path() == "/");
    if !parsed {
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
    let labels: Vec<&str> = name.split('.').collect();
    port.is_none_or(|port| valid_port(port) && port != "443")
        && name.len() <= 253
        && labels.len() >= 2
        // A top-level label that starts with a letter: a URL parser reads a
        // host whose last label is a number (decimal, or `0x` and hex) as an
        // IPv4 address and rewrites it, so such a host would not be the
        // origin the phone shows and posts to.
        && labels
            .last()
            .is_some_and(|top| top.as_bytes().first().is_some_and(u8::is_ascii_lowercase))
        && labels.iter().all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}

/// What the sign-in service issues and shows as a link. Encoding it is not
/// acceptance: the phone checks it with `acceptable` before signing, the
/// service keeps its own copy.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceChallenge {
    /// UUID v4, canonical lowercase.
    pub id: String,
    /// 32 random bytes, standard base64 with padding.
    pub nonce: String,
    /// The service the session is for, canonical (`canonical_origin`).
    pub origin: String,
    /// Unix time after which the challenge is refused.
    pub expires: i64,
}

impl ServiceChallenge {
    /// Issue for `origin` at the wall time `now` with fresh OS randomness.
    /// The challenge expires `CHALLENGE_SECONDS` later: the issuer cannot
    /// choose a longer life.
    pub fn try_issue(origin: &str, now: i64) -> crate::Result<Self> {
        let expires = now.checked_add(CHALLENGE_SECONDS);
        let (true, false, Some(expires)) = (canonical_origin(origin), now < 0, expires) else {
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
        })
    }

    pub fn well_formed(&self) -> bool {
        uuid_v4(&self.id)
            && STANDARD
                .decode(&self.nonce)
                .is_ok_and(|n| n.len() == 32 && STANDARD.encode(&n) == self.nonce)
            && canonical_origin(&self.origin)
            && self.expires >= 0
    }

    /// The link the service shows, as a QR code or behind a button:
    /// `<origin>/paranoid/v1/sign-in?c=<id>.<nonce>.<expires>`, the nonce in
    /// unpadded URL-safe base64. It holds nothing secret. `None` for a
    /// challenge that is not well formed.
    pub fn link(&self) -> Option<String> {
        if !self.well_formed() {
            return None;
        }
        let nonce = STANDARD.decode(&self.nonce).ok()?;
        Some(format!(
            "{}{}{}.{}.{}",
            self.origin,
            LINK_PATH,
            self.id,
            URL_SAFE_NO_PAD.encode(nonce),
            self.expires
        ))
    }

    /// The challenge a link of `link` names. Only the exact form `link`
    /// writes is read: the result is well formed and still has to pass
    /// `acceptable` before anything is signed.
    pub fn from_link(link: &str) -> crate::Result<Self> {
        if link.len() > MAX_ORIGIN + 128 {
            return Err("invalid_link");
        }
        let (origin, rest) = link.split_once(LINK_PATH).ok_or("invalid_link")?;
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
        };
        // One link, one challenge: nothing that reads differently is taken.
        if challenge.link().as_deref() != Some(link) {
            return Err("invalid_link");
        }
        Ok(challenge)
    }

    /// The phone's check before signing: the challenge is well formed (so
    /// its origin is canonical and not the website) and its expiry lies
    /// within the challenge lifetime of the phone clock, allowing
    /// `CLOCK_SKEW_SECONDS` of difference.
    pub fn acceptable(&self, now: i64) -> bool {
        self.well_formed()
            && self.expires.checked_sub(now).is_some_and(|left| {
                left > -CLOCK_SKEW_SECONDS && left <= CHALLENGE_SECONDS + CLOCK_SKEW_SECONDS
            })
    }

    /// The six-digit code the service's page and the phone both show, for
    /// the person to compare. It is derived from the public challenge, so it
    /// catches a mistaken link, not a relayed one. `None` for a challenge
    /// that is not well formed.
    pub fn comparison_code(&self) -> Option<String> {
        if !self.well_formed() {
            return None;
        }
        let expires = self.expires.to_string();
        let digest = Sha256::digest(crate::transcript(&[
            CODE_DOMAIN,
            &self.id,
            &self.nonce,
            &self.origin,
            &expires,
        ]));
        let mut head = [0u8; 8];
        head.copy_from_slice(&digest[..8]);
        Some(format!("{:06}", u64::from_be_bytes(head) % 1_000_000))
    }
}

/// What the phone posts to the service: the challenge, the nickname it signs
/// in as and the signature of the nickname's device key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceSignIn {
    pub challenge: ServiceChallenge,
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

impl ServiceSignIn {
    /// The unsigned statement for `challenge`. The caller signs `transcript`
    /// with the device key and stores the result in `signature`.
    pub fn unsigned(
        challenge: ServiceChallenge,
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
        let expires = self.challenge.expires.to_string();
        crate::transcript(&[
            DOMAIN,
            &self.challenge.id,
            &self.challenge.nonce,
            &self.challenge.origin,
            &expires,
            &self.genesis,
            &self.program,
            &self.identity,
            &self.owner,
            &self.name,
            &self.record_generation,
        ])
    }

    /// Check everything that needs no state: the challenge is well formed
    /// and names `origin`, which is canonical and not the website; the
    /// statement names the registry of `net`; `identity` is the record
    /// address of `name`; `owner` is a usable key and signed the transcript.
    ///
    /// Still the caller's obligation: the challenge is one the caller issued,
    /// unexpired and unused; the finalized record at `Claim::record` holds
    /// `Claim::device` at exactly `Claim::generation`, also when the code is
    /// exchanged; and no higher generation has been seen for that record
    /// (ADR-0058, admission and tokens).
    pub fn verify(&self, net: &Network, origin: &str) -> crate::Result<Claim> {
        if !canonical_origin(origin)
            || !self.challenge.well_formed()
            || self.challenge.origin != origin
        {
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
        crate::verify(
            &STANDARD_NO_PAD.encode(device),
            &self.transcript(),
            &self.signature,
        )
        .map_err(|_| "invalid_signature")?;
        Ok(Claim {
            record,
            device,
            generation,
        })
    }
}
