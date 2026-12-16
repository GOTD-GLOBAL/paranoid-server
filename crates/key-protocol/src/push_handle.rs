//! Wake handles for the push relay (ADR-0023).
//!
//! A phone seals its push token, together with the server the handle is made
//! for, to the relay's X25519 public key. Only the relay can open it; the
//! server stores the handle as opaque text.
//!
//! Layout before base64url (no padding):
//! `version (1) | key id (4, BE) | ephemeral public key (32) | ciphertext+tag`.
//! Key: HKDF-SHA256(ikm = X25519(ephemeral, relay), salt = ephemeral || relay
//! public key, info = `paranoid push handle v1`). The key is used once, so the
//! nonce is zero. The first five bytes are the associated data.
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use chacha20poly1305::{aead::Aead, aead::Payload, ChaCha20Poly1305, KeyInit};
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use x25519_dalek::{PublicKey, StaticSecret};

const VERSION: u8 = 1;
const INFO: &[u8] = b"paranoid push handle v1";
const HEADER: usize = 5;
/// Longest handle the relay and servers accept, in characters.
pub const MAX_HANDLE: usize = 6000;
/// Longest platform token.
pub const MAX_TOKEN: usize = 4096;
/// How long a `direct` handle lives, in seconds (ADR-0036): 30 days.
pub const DIRECT_LIFETIME: u64 = 30 * 24 * 60 * 60;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Platform {
    Apns,
    Fcm,
    /// Huawei Push Kit (ADR-0036 point 9): the token is the one HMS Core
    /// gives the AppGallery build.
    Hms,
    /// The relay's own wake channel (ADR-0036): the token is a channel
    /// identifier.
    Direct,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Environment {
    /// APNs production, FCM or Huawei Push.
    Production,
    /// APNs sandbox (development builds).
    Sandbox,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Message,
    Call,
}

/// What a handle carries. Neither Debug nor Display: the token is private.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WakeTarget {
    pub platform: Platform,
    pub environment: Environment,
    pub kind: Kind,
    pub token: String,
    /// IPv4 address of the server the handle is made for.
    pub server: String,
    /// 16 lowercase hex characters the phone picks per server.
    pub tag: String,
    /// `direct` only: the Unix time, in seconds, after which the handle is
    /// dead. Nothing else tells the relay that a phone is gone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires: Option<u64>,
}

impl WakeTarget {
    pub fn valid(&self) -> bool {
        !self.token.is_empty()
            && self.token.len() <= MAX_TOKEN
            && self.token.bytes().all(|b| b.is_ascii_graphic())
            && self.server.parse::<std::net::Ipv4Addr>().is_ok()
            && valid_tag(&self.tag)
            && !(self.platform != Platform::Apns && self.environment == Environment::Sandbox)
            && match self.platform {
                Platform::Direct => valid_channel(&self.token) && self.expires.is_some(),
                _ => self.expires.is_none(),
            }
    }
}

/// A channel identifier: 64 lowercase hex characters.
pub fn valid_channel(id: &str) -> bool {
    id.len() == 64 && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// The identifier of the wake channel a phone opens with `secret`: the
/// handle names the identifier, the phone proves the secret, so knowing an
/// identifier does not open its channel.
pub fn channel_id(secret: &[u8; 32]) -> String {
    use sha2::Digest;
    let digest = Sha256::new()
        .chain_update(b"paranoid wake channel v1\0")
        .chain_update(secret)
        .finalize();
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn valid_tag(tag: &str) -> bool {
    tag.len() == 16 && tag.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn key(shared: &[u8; 32], ephemeral: &[u8; 32], relay: &[u8; 32]) -> [u8; 32] {
    let mut salt = [0u8; 64];
    salt[..32].copy_from_slice(ephemeral);
    salt[32..].copy_from_slice(relay);
    let mut out = [0u8; 32];
    Hkdf::<Sha256>::new(Some(&salt), shared)
        .expand(INFO, &mut out)
        .expect("32 bytes is a valid HKDF length");
    out
}

/// Seals `target` for the relay key `(key_id, relay_public)`.
pub fn seal(key_id: u32, relay_public: &[u8; 32], target: &WakeTarget) -> crate::Result<String> {
    if !target.valid() {
        return Err("invalid wake target");
    }
    let mut secret = [0u8; 32];
    getrandom::getrandom(&mut secret).map_err(|_| "no randomness")?;
    let ephemeral = StaticSecret::from(secret);
    let ephemeral_public = PublicKey::from(&ephemeral).to_bytes();
    let shared = ephemeral.diffie_hellman(&PublicKey::from(*relay_public));
    if !shared.was_contributory() {
        return Err("invalid relay key");
    }
    let k = key(shared.as_bytes(), &ephemeral_public, relay_public);
    let mut out = Vec::with_capacity(HEADER + 32 + 256);
    out.push(VERSION);
    out.extend_from_slice(&key_id.to_be_bytes());
    let header = out.clone();
    out.extend_from_slice(&ephemeral_public);
    let plain = serde_json::to_vec(target).map_err(|_| "invalid wake target")?;
    let sealed = ChaCha20Poly1305::new(&k.into())
        .encrypt(
            &[0u8; 12].into(),
            Payload {
                msg: &plain,
                aad: &header,
            },
        )
        .map_err(|_| "seal failed")?;
    out.extend_from_slice(&sealed);
    let handle = URL_SAFE_NO_PAD.encode(out);
    if handle.len() > MAX_HANDLE {
        return Err("wake target too long");
    }
    Ok(handle)
}

/// The relay key id a handle names, without opening it.
pub fn key_id(handle: &str) -> Option<u32> {
    if handle.len() > MAX_HANDLE {
        return None;
    }
    let raw = URL_SAFE_NO_PAD.decode(handle).ok()?;
    (raw.len() > HEADER + 32 && raw[0] == VERSION)
        .then(|| u32::from_be_bytes([raw[1], raw[2], raw[3], raw[4]]))
}

/// Opens a handle with the relay secret of the key it names.
pub fn open(relay_secret: &[u8; 32], handle: &str) -> crate::Result<WakeTarget> {
    key_id(handle).ok_or("invalid handle")?;
    let raw = URL_SAFE_NO_PAD
        .decode(handle)
        .map_err(|_| "invalid handle")?;
    let secret = StaticSecret::from(*relay_secret);
    let relay_public = PublicKey::from(&secret).to_bytes();
    let mut ephemeral = [0u8; 32];
    ephemeral.copy_from_slice(&raw[HEADER..HEADER + 32]);
    let shared = secret.diffie_hellman(&PublicKey::from(ephemeral));
    if !shared.was_contributory() {
        return Err("invalid handle");
    }
    let k = key(shared.as_bytes(), &ephemeral, &relay_public);
    let plain = ChaCha20Poly1305::new(&k.into())
        .decrypt(
            &[0u8; 12].into(),
            Payload {
                msg: &raw[HEADER + 32..],
                aad: &raw[..HEADER],
            },
        )
        .map_err(|_| "invalid handle")?;
    let target: WakeTarget = serde_json::from_slice(&plain).map_err(|_| "invalid handle")?;
    if !target.valid() {
        return Err("invalid handle");
    }
    Ok(target)
}

/// The public key for a relay secret.
pub fn public_key(relay_secret: &[u8; 32]) -> [u8; 32] {
    PublicKey::from(&StaticSecret::from(*relay_secret)).to_bytes()
}
