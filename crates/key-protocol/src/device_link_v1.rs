//! ADR-0069: how a linked device joins a server, and how it leaves it
//! (docs/protocol/devices.md).
//!
//! The device proves two keys over one challenge of the server: its link key,
//! which the main phone's list allows (`devices_v1`), and the device-auth key
//! of the credential it brings. Both signatures stay as the proof that a peer
//! checks: the list names the link key, the link key signed the binding.
//!
//! Nothing here asks a server's state, a registry or a clock, except where a
//! function takes the time.
use crate::devices_v1::{link_key, DeviceList};
use crate::identity_v3::{
    base58_decode32, usable_key, uuid_v4, CHALLENGE_SECONDS, CLOCK_SKEW_SECONDS,
};
use crate::network::Network;
use crate::{transcript, Credential, Result};
use base64::{
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD},
    Engine,
};
use serde::{Deserialize, Serialize};

/// What the link key signs.
pub const LINK_DOMAIN: &str = "paranoid-device-link-v1-link";
/// What the device-auth key of the new credential signs.
pub const DEVICE_DOMAIN: &str = "paranoid-device-link-v1-device";
/// What a device signs with its link key when it removes itself.
pub const LEAVE_DOMAIN: &str = "paranoid-device-leave-v1";

/// Which key signs a challenge.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LinkRole {
    Link,
    Device,
}

/// What a device asks a challenge for.
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct LinkRequest {
    pub genesis: String,
    pub program: String,
    /// The address of the nickname's registry record, Base58.
    pub identity: String,
    /// The nickname's device key, Base58: the main phone's.
    pub owner: String,
    /// The main phone's transport account on this server.
    pub main: String,
    /// The device's link key, unpadded base64.
    pub key: String,
    /// The credential the device made for this server.
    pub credential_object: Credential,
}

impl LinkRequest {
    /// The form, the pins and the credential's own signature. Whether a list
    /// allows the key is not asked here.
    pub fn validate(&self, net: &Network, realm: &str, pin: &str) -> Result<()> {
        if self.genesis != net.genesis
            || net.v2.as_ref().is_none_or(|v2| self.program != v2.program)
            || !crate::hex32(&self.main)
            || !link_key(&self.key)
        {
            return Err("link_invalid");
        }
        base58_decode32(&self.identity).map_err(|_| "link_invalid")?;
        let c = &self.credential_object;
        c.verify()?;
        if c.realm != realm || c.pin != pin {
            return Err("wrong_server");
        }
        one_role_each(&self.key, &self.owner, &self.main, c)
    }
}

/// One key has one role: the link key, the main phone's device key and the
/// two signing keys of the credential are four, and the device's account is
/// not the main phone's.
fn one_role_each(key: &str, owner: &str, main: &str, c: &Credential) -> Result<()> {
    let owner = base58_decode32(owner)
        .ok()
        .filter(usable_key)
        .map(|key| STANDARD_NO_PAD.encode(key))
        .ok_or("link_invalid")?;
    if [&c.root, &c.auth]
        .iter()
        .any(|used| **used == key || **used == owner)
        || key == owner
        || c.account == main
    {
        return Err("key_reuse");
    }
    Ok(())
}

/// The server's challenge: what it was asked for, once, for a minute.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct LinkChallenge {
    pub id: String,
    pub nonce: String,
    pub epoch: String,
    pub expires: i64,
    pub realm: String,
    pub pin: String,
    pub genesis: String,
    pub program: String,
    pub identity: String,
    pub owner: String,
    pub main: String,
    pub key: String,
    pub account: String,
    pub device: String,
    pub credential_fingerprint: String,
}

impl LinkChallenge {
    /// A challenge for a request that `validate` accepted, with fresh
    /// randomness of the operating system.
    pub fn try_issue(
        r: &LinkRequest,
        realm: &str,
        pin: &str,
        epoch: &str,
        expires: i64,
    ) -> Result<Self> {
        let mut nonce = [0u8; 32];
        let mut id = [0u8; 16];
        getrandom::getrandom(&mut nonce).map_err(|_| "randomness_unavailable")?;
        getrandom::getrandom(&mut id).map_err(|_| "randomness_unavailable")?;
        Ok(Self {
            id: uuid::Builder::from_random_bytes(id).into_uuid().to_string(),
            nonce: STANDARD.encode(nonce),
            epoch: epoch.into(),
            expires,
            realm: realm.into(),
            pin: pin.into(),
            genesis: r.genesis.clone(),
            program: r.program.clone(),
            identity: r.identity.clone(),
            owner: r.owner.clone(),
            main: r.main.clone(),
            key: r.key.clone(),
            account: r.credential_object.account.clone(),
            device: r.credential_object.device.clone(),
            credential_fingerprint: r.credential_object.fingerprint(),
        })
    }

    fn names(&self, c: &Credential) -> bool {
        self.realm == c.realm
            && self.pin == c.pin
            && self.account == c.account
            && self.device == c.device
            && self.credential_fingerprint == c.fingerprint()
    }

    /// The device's check before it signs: the challenge is for exactly what
    /// it asked, on this server, and expires within its lifetime by a clock
    /// that may differ from the server's by `CLOCK_SKEW_SECONDS`.
    pub fn matches_request(
        &self,
        net: &Network,
        r: &LinkRequest,
        realm: &str,
        pin: &str,
        now: i64,
    ) -> bool {
        r.validate(net, realm, pin).is_ok()
            && uuid_v4(&self.id)
            && uuid_v4(&self.epoch)
            && STANDARD
                .decode(&self.nonce)
                .is_ok_and(|n| n.len() == 32 && STANDARD.encode(&n) == self.nonce)
            && self.names(&r.credential_object)
            && self.genesis == r.genesis
            && self.program == r.program
            && self.identity == r.identity
            && self.owner == r.owner
            && self.main == r.main
            && self.key == r.key
            && self.expires.checked_sub(now).is_some_and(|left| {
                left > -CLOCK_SKEW_SECONDS && left <= CHALLENGE_SECONDS + CLOCK_SKEW_SECONDS
            })
    }

    /// The bytes a key signs. An encoding primitive: it validates nothing.
    pub fn transcript(&self, role: LinkRole) -> Vec<u8> {
        transcript(&[
            match role {
                LinkRole::Link => LINK_DOMAIN,
                LinkRole::Device => DEVICE_DOMAIN,
            },
            &self.id,
            &self.nonce,
            &self.epoch,
            &self.expires.to_string(),
            &self.realm,
            &self.pin,
            &self.genesis,
            &self.program,
            &self.identity,
            &self.owner,
            &self.main,
            &self.key,
            &self.account,
            &self.device,
            &self.credential_fingerprint,
        ])
    }
}

/// The binding of a linked device: the server's challenge with the signature
/// of the link key and that of the credential it brought.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct LinkProof {
    pub challenge: LinkChallenge,
    pub link_signature: String,
    pub device_signature: String,
}

impl LinkProof {
    /// Whether both keys signed the challenge, for exactly `credential`. The
    /// server adds that it issued the challenge and that it has not expired.
    pub fn verify_signatures(&self, credential: &Credential) -> Result<()> {
        let c = &self.challenge;
        credential.verify()?;
        if !link_key(&c.key) || !c.names(credential) {
            return Err("link_mismatch");
        }
        one_role_each(&c.key, &c.owner, &c.main, credential)?;
        crate::verify(&c.key, &c.transcript(LinkRole::Link), &self.link_signature)
            .and_then(|()| {
                crate::verify(
                    &credential.auth,
                    &c.transcript(LinkRole::Device),
                    &self.device_signature,
                )
            })
            .map_err(|_| "link_signature")
    }

    /// A peer's check: `credential` is that of a device which `list` allows.
    /// The challenge's expiry does not count: this is what the device agreed
    /// to when it joined.
    ///
    /// Still the caller's obligation: `list` is verified
    /// ([`DeviceList::verify`]) and the newest one the caller accepted.
    pub fn verify(&self, list: &DeviceList, credential: &Credential) -> Result<()> {
        let c = &self.challenge;
        if c.realm != list.realm
            || c.pin != list.pin
            || c.genesis != list.genesis
            || c.program != list.program
            || c.identity != list.identity
            || c.owner != list.owner
            || c.main != list.account
        {
            return Err("link_mismatch");
        }
        if !list.allows(&c.key) {
            return Err("link_not_listed");
        }
        self.verify_signatures(credential)
    }
}

/// A device removes itself from a server, signed with its link key.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Leave {
    /// The main phone's transport account on the server.
    pub main: String,
    /// The device's link key.
    pub key: String,
    pub signature: String,
}

impl Leave {
    /// The bytes the link key signs for the server `realm` with pin `pin`.
    /// There is no nonce: a device that left is never taken back, so saying
    /// it again changes nothing.
    pub fn transcript(&self, realm: &str, pin: &str) -> Vec<u8> {
        transcript(&[LEAVE_DOMAIN, realm, pin, &self.main, &self.key])
    }

    pub fn verify(&self, realm: &str, pin: &str) -> Result<()> {
        if !crate::hex32(&self.main) || !link_key(&self.key) {
            return Err("link_invalid");
        }
        crate::verify(&self.key, &self.transcript(realm, pin), &self.signature)
            .map_err(|_| "link_signature")
    }
}
