//! ADR-0069: the devices of one person on one server, as the main phone
//! signs them (docs/protocol/devices.md).
//!
//! The main phone is the one the registry names. For each server it signs a
//! list of the link keys that may act for the nickname there, with the
//! nickname's device key. This module is the format of that list, its check
//! and the order of two lists. It decides nothing that needs a registry, a
//! server's state or a clock: those are the caller's obligations, named at
//! each function.
use crate::identity_v3::{base58_decode32, usable_key};
use crate::network::Network;
use crate::{digest, transcript, Result};
use base64::{engine::general_purpose::STANDARD_NO_PAD, Engine};
use serde::de::{value::MapAccessDeserializer, Deserializer, MapAccess, Visitor};
use serde::{Deserialize, Serialize};
use std::cmp::Ordering;

/// Domain of the signed transcript.
pub const DOMAIN: &str = "paranoid-device-list-v1";
/// The most devices a main phone links.
pub const MAX_DEVICES: usize = 4;
/// The most devices a list names, allowed and removed together. A removal is
/// never dropped, so this is how many devices a main phone can link on a
/// server under one transport account; removing one never needs room.
pub const MAX_NAMED: usize = 128;
/// The highest number a list may name: an integer a JSON number carries
/// exactly in every app, and the highest message sequence.
pub const MAX_NUMBER: u64 = (1 << 53) - 1;

/// Defines a struct that is read from a JSON object of exactly its fields.
/// Serde's derived reading, which also takes the values by position, stays
/// inside, on a type nobody else can name.
macro_rules! object {
    ($(#[$meta:meta])* pub struct $name:ident {
        $($(#[$field_meta:meta])* pub $field:ident: $type:ty,)*
    }) => {
        $(#[$meta])*
        #[derive(Clone, Debug, PartialEq, Eq, Serialize)]
        pub struct $name {
            $($(#[$field_meta])* pub $field: $type,)*
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
                #[derive(Deserialize)]
                #[serde(deny_unknown_fields)]
                struct Fields {
                    $($(#[$field_meta])* $field: $type,)*
                }
                struct Object;
                impl<'de> Visitor<'de> for Object {
                    type Value = Fields;
                    fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                        f.write_str(concat!("an object ", stringify!($name)))
                    }
                    fn visit_map<M: MapAccess<'de>>(
                        self,
                        map: M,
                    ) -> std::result::Result<Fields, M::Error> {
                        Fields::deserialize(MapAccessDeserializer::new(map))
                    }
                }
                let Fields { $($field),* } = d.deserialize_map(Object)?;
                Ok(Self { $($field),* })
            }
        }
    };
}

object! {
/// A device the main phone removed.
pub struct Removed {
    /// Its link key.
    pub key: String,
    /// Its transport account on this server, or null if it never enrolled.
    /// The main phone's signature says that the account was this device's,
    /// also to a peer that never saw the proof of its binding. The field is
    /// never absent: null is written out.
    #[serde(deserialize_with = "Option::deserialize")]
    pub account: Option<String>,
    /// The server sequence of the last message of it that counts; 0 if none
    /// does.
    pub through: u64,
}
}

impl Removed {
    /// Whether a message of this device counts that the server gave
    /// `sequence`.
    pub fn counts(&self, sequence: u64) -> bool {
        (1..=self.through).contains(&sequence)
    }
}

object! {
/// A signed list of the devices of one nickname on one server.
pub struct DeviceList {
    pub genesis: String,
    pub program: String,
    /// The address of the nickname's registry record, Base58.
    pub identity: String,
    /// The nickname's device key, Base58: the main phone's, which signs.
    pub owner: String,
    /// The generation of the registry record when the list was signed.
    pub record_generation: u64,
    pub realm: String,
    pub pin: String,
    /// The main phone's transport account on this server.
    pub account: String,
    /// Raised with every new list.
    pub version: u64,
    /// When the main phone signed the list, Unix seconds by its clock.
    pub signed: u64,
    /// The main phone leaves the server, and its devices with it.
    pub leaves: bool,
    /// The link keys of the allowed devices, unpadded base64, sorted.
    pub devices: Vec<String>,
    /// The removed devices, the earliest removal first.
    pub removed: Vec<Removed>,
    /// The signature of `owner` over the transcript, unpadded base64.
    pub signature: String,
}
}

/// A link key: canonical unpadded base64 of a key an Ed25519 pair can have.
pub(crate) fn link_key(text: &str) -> bool {
    STANDARD_NO_PAD
        .decode(text)
        .ok()
        .filter(|bytes| STANDARD_NO_PAD.encode(bytes) == text)
        .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
        .is_some_and(|bytes| usable_key(&bytes))
}

impl DeviceList {
    /// The bytes the nickname's device key signs. An encoding primitive: it
    /// validates nothing.
    pub fn transcript(&self) -> Vec<u8> {
        let numbers = [
            self.record_generation,
            self.version,
            self.signed,
            self.devices.len() as u64,
            self.removed.len() as u64,
        ]
        .map(|n| n.to_string());
        let through: Vec<String> = self.removed.iter().map(|r| r.through.to_string()).collect();
        let mut fields: Vec<&str> = vec![
            DOMAIN,
            &self.genesis,
            &self.program,
            &self.identity,
            &self.owner,
            &numbers[0],
            &self.realm,
            &self.pin,
            &self.account,
            &numbers[1],
            &numbers[2],
            if self.leaves { "leaves" } else { "stays" },
            &numbers[3],
        ];
        fields.extend(self.devices.iter().map(String::as_str));
        fields.push(&numbers[4]);
        for (r, through) in self.removed.iter().zip(&through) {
            fields.extend([r.key.as_str(), r.account.as_deref().unwrap_or(""), through]);
        }
        transcript(&fields)
    }

    /// The digest by which a message names the list: SHA-256 of the
    /// transcript, lowercase hex. The signature is not part of it.
    pub fn digest(&self) -> String {
        digest(&self.transcript())
    }

    /// The rules a list keeps by itself, whoever signed it.
    pub fn shape(&self) -> Result<()> {
        let number = |n: u64| (1..=MAX_NUMBER).contains(&n);
        if !self.realm.starts_with("https://")
            || self.realm.len() > 512
            || !crate::hex32(&self.pin)
            || !crate::hex32(&self.account)
            || !number(self.record_generation)
            || !number(self.version)
            || !number(self.signed)
            || self.devices.len() > MAX_DEVICES
            || self.devices.len() + self.removed.len() > MAX_NAMED
            || (self.leaves && !(self.devices.is_empty() && self.removed.is_empty()))
            || !self.devices.windows(2).all(|w| w[0] < w[1])
        {
            return Err("devices_invalid");
        }
        base58_decode32(&self.identity).map_err(|_| "devices_invalid")?;
        let owner = base58_decode32(&self.owner)
            .ok()
            .filter(usable_key)
            .ok_or("devices_invalid")?;
        // One key has one role: no link key is the nickname's own, and none
        // is named twice.
        let mut keys = vec![STANDARD_NO_PAD.encode(owner)];
        let mut accounts = vec![self.account.as_str()];
        let removed = self.removed.iter().map(|r| &r.key);
        for key in self.devices.iter().chain(removed) {
            if !link_key(key) || keys.contains(key) {
                return Err("devices_invalid");
            }
            keys.push(key.clone());
        }
        for r in &self.removed {
            let fits = match &r.account {
                Some(account) => {
                    let new = crate::hex32(account) && !accounts.contains(&account.as_str());
                    accounts.push(account);
                    new && r.through <= MAX_NUMBER
                }
                // A device that never enrolled wrote nothing.
                None => r.through == 0,
            };
            if !fits {
                return Err("devices_invalid");
            }
        }
        Ok(())
    }

    /// Whether this is a well-formed list of the nickname `identity` on the
    /// server `realm` with pin `pin`, signed by `owner` at the registry
    /// generation `generation` or an earlier one.
    ///
    /// Still the caller's obligation: the finalized registry record at
    /// `identity` names `owner` as its device key today and is at
    /// `generation`; `account` is the transport account that `owner` bound
    /// on this server; and the list is not older than one accepted before
    /// ([`DeviceList::order`]).
    pub fn verify(
        &self,
        net: &Network,
        realm: &str,
        pin: &str,
        identity: &str,
        owner: &str,
        generation: u64,
    ) -> Result<()> {
        self.shape()?;
        self.verify_kept(net, realm, pin, identity, owner, generation)
    }

    /// The same for a list that passed [`DeviceList::verify`] before and was
    /// kept since: everything but [`DeviceList::shape`], which takes the time
    /// of a check of every key named and gives one answer for one signed
    /// list.
    pub fn verify_kept(
        &self,
        net: &Network,
        realm: &str,
        pin: &str,
        identity: &str,
        owner: &str,
        generation: u64,
    ) -> Result<()> {
        if self.realm != realm || self.pin != pin {
            return Err("devices_other_server");
        }
        if self.genesis != net.genesis
            || net.v2.as_ref().is_none_or(|v2| self.program != v2.program)
            || self.identity != identity
            || self.owner != owner
        {
            return Err("devices_other_person");
        }
        // Accepted, it would stand above every list of the generations the
        // registry has yet to reach.
        if self.record_generation > generation {
            return Err("devices_ahead");
        }
        let key = base58_decode32(owner).map_err(|_| "devices_invalid")?;
        crate::verify(
            &STANDARD_NO_PAD.encode(key),
            &self.transcript(),
            &self.signature,
        )
        .map_err(|_| "devices_signature")
    }

    /// Whether this list is newer than `other`, the same or older: by the
    /// generation of the registry record, then by version. Both are verified
    /// lists of one nickname on one server. Two different lists of one
    /// generation and version have no order (`devices_conflict`): the main
    /// phone never signs two.
    pub fn order(&self, other: &DeviceList) -> Result<Ordering> {
        let place = |l: &DeviceList| (l.record_generation, l.version);
        match place(self).cmp(&place(other)) {
            Ordering::Equal if self.digest() != other.digest() => Err("devices_conflict"),
            order => Ok(order),
        }
    }

    /// Whether this list may take the place of `earlier`, which it is newer
    /// than. The server asks this of a list handed in; a peer, which may
    /// have missed the lists between, goes by [`DeviceList::order`] alone.
    ///
    /// While the main phone keeps its transport account, a device leaves the
    /// allowed ones only as removed, a removed one never comes back, and its
    /// account and last sequence stay, except that the sequence may become 0
    /// (the device turned out to be stolen). The version rises also when
    /// new recovery words raise the generation. No removal is ever
    /// dropped, and later ones come after the earlier. Only the list that
    /// leaves the server names nobody. Another account is another main
    /// phone, or the same one after it left the server and joined again:
    /// that list starts anew.
    pub fn follows(&self, earlier: &DeviceList) -> Result<()> {
        if self.order(earlier)? != Ordering::Greater {
            return Err("devices_stale");
        }
        if self.account != earlier.account {
            return Ok(());
        }
        // New recovery words raise the generation, not the main phone, whose
        // versions go on: messages name a list by its version.
        if self.version <= earlier.version {
            return Err("devices_stale");
        }
        // Whoever left a server is back only under a new account.
        if earlier.leaves {
            return Err("devices_left");
        }
        if self.leaves {
            return Ok(());
        }
        if earlier.removed.iter().any(|r| self.allows(&r.key)) {
            return Err("devices_returned");
        }
        // The earlier removals open this list, in their order.
        if self.removed.len() < earlier.removed.len() {
            return Err("devices_missing");
        }
        for (now, before) in self.removed.iter().zip(&earlier.removed) {
            if now.key != before.key {
                return Err("devices_missing");
            }
            let same = now.through == before.through || now.through == 0;
            if now.account != before.account || !same {
                return Err("devices_removal_changed");
            }
        }
        let gone = |key: &&String| !self.allows(key);
        for key in earlier.devices.iter().filter(gone) {
            if !self.removed.iter().any(|r| r.key == *key) {
                return Err("devices_missing");
            }
        }
        Ok(())
    }

    /// Whether the device with link key `key` acts for the person now.
    pub fn allows(&self, key: &str) -> bool {
        self.devices.iter().any(|k| k == key)
    }

    /// The removal of the device whose transport account is `account`.
    pub fn removal(&self, account: &str) -> Option<&Removed> {
        self.removed
            .iter()
            .find(|r| r.account.as_deref() == Some(account))
    }
}
