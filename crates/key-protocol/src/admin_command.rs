//! ADR-0028: a command of the administrator to the host of a server.
//!
//! Restarting, rebooting and cleaning a host need root. The server process
//! has none; it hands such a command to a root helper on the host, and the
//! helper does not take the server's word for it: every command is signed
//! with the administration key, whose public half the installer wrote into
//! the host's root-owned configuration. The key is derived from the
//! recovery words of the administrator's nickname, so a new phone with the
//! same words commands the same servers.
use crate::{transcript, Result};
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use vodozemac::{Ed25519PublicKey, Ed25519SecretKey, Ed25519Signature};

const KEY_INFO: &[u8] = b"paranoid-admin-command-key-v1";
const DOMAIN: &str = "paranoid-admin-command-v1";
const UPDATE_DOMAIN: &str = "paranoid-admin-update-v1";
/// The largest server payload an update may carry, in bytes.
pub const PAYLOAD_LIMIT: u64 = 32 * 1024 * 1024;
/// How far the time of a command may be from the helper's clock, in seconds.
pub const WINDOW: i64 = 600;

/// What the administrator can order. The helper runs nothing else. `report`
/// changes nothing on the host but the report it leaves for the
/// administrator to read.
pub const COMMANDS: [&str; 4] = ["restart", "reboot", "cleanup", "report"];
/// What the administrator can also order over SSH, from the helper started
/// for the administration key's login, when the server does not answer: a
/// look at the host that changes nothing.
pub const REPAIR_COMMANDS: [&str; 1] = ["diagnose"];

/// A signed command as it travels from the phone through the server to the
/// helper.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Command {
    /// One of `COMMANDS`.
    pub command: String,
    /// When the phone signed it, seconds since 1970.
    pub issued: i64,
    /// 32 lowercase hex digits, used once.
    pub nonce: String,
    /// The administration key's signature over the realm and the fields above.
    pub signature: String,
}

fn nonce_valid(nonce: &str) -> bool {
    nonce.len() == 32
        && nonce
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn bytes(realm: &str, command: &str, issued: i64, nonce: &str) -> Vec<u8> {
    transcript(&[DOMAIN, realm, command, &issued.to_string(), nonce])
}

impl Command {
    /// The shape of a command, before any key is involved.
    pub fn check(&self) -> Result<()> {
        if !COMMANDS.contains(&self.command.as_str())
            && !REPAIR_COMMANDS.contains(&self.command.as_str())
        {
            return Err("command_unknown");
        }
        if self.issued <= 0 || !nonce_valid(&self.nonce) {
            return Err("command_invalid");
        }
        Ok(())
    }

    /// Whether `key` (the public administration key, 64 hex digits) signed
    /// this command for the server `realm`, and it is fresh at `now`.
    pub fn verify(&self, key: &str, realm: &str, now: i64) -> Result<()> {
        self.check()?;
        if (now - self.issued).abs() > WINDOW {
            return Err("command_stale");
        }
        let key = public(key).ok_or("command_signature")?;
        let signature =
            Ed25519Signature::from_base64(&self.signature).map_err(|_| "command_signature")?;
        if signature.to_base64() != self.signature {
            return Err("command_signature");
        }
        key.verify(
            &bytes(realm, &self.command, self.issued, &self.nonce),
            &signature,
        )
        .map_err(|_| "command_signature")
    }
}

/// A signed order to install a server payload: the administrator vouches
/// for exactly these bytes as build `release` of the server.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Update {
    /// The build number of the server in the payload (`server/RELEASE`).
    pub release: u32,
    /// SHA-256 of the payload, 64 lowercase hex digits.
    pub digest: String,
    /// The payload's length in bytes.
    pub size: u64,
    /// When the phone signed it, seconds since 1970.
    pub issued: i64,
    /// 32 lowercase hex digits, used once.
    pub nonce: String,
    /// The administration key's signature over the realm and the fields above.
    pub signature: String,
}

fn update_bytes(realm: &str, update: &Update) -> Vec<u8> {
    transcript(&[
        UPDATE_DOMAIN,
        realm,
        &update.release.to_string(),
        &update.digest,
        &update.size.to_string(),
        &update.issued.to_string(),
        &update.nonce,
    ])
}

impl Update {
    /// The shape of an update, before any key is involved.
    pub fn check(&self) -> Result<()> {
        if self.release == 0
            || !crate::hex32(&self.digest)
            || self.size == 0
            || self.size > PAYLOAD_LIMIT
            || self.issued <= 0
            || !nonce_valid(&self.nonce)
        {
            return Err("command_invalid");
        }
        Ok(())
    }

    /// Whether `key` signed this update for the server `realm`, and it is
    /// fresh at `now`.
    pub fn verify(&self, key: &str, realm: &str, now: i64) -> Result<()> {
        self.check()?;
        if (now - self.issued).abs() > WINDOW {
            return Err("command_stale");
        }
        let key = public(key).ok_or("command_signature")?;
        let signature =
            Ed25519Signature::from_base64(&self.signature).map_err(|_| "command_signature")?;
        if signature.to_base64() != self.signature {
            return Err("command_signature");
        }
        key.verify(&update_bytes(realm, self), &signature)
            .map_err(|_| "command_signature")
    }
}

/// The administration key of one set of recovery words.
pub struct AdminKey(Ed25519SecretKey);

impl AdminKey {
    /// Derive the key from the entropy of the recovery words.
    pub fn derive(entropy: &[u8]) -> Result<Self> {
        let mut seed = Self::seed(entropy)?;
        let key = Self::from_seed(&seed);
        seed.fill(0);
        Ok(key)
    }

    /// The 32 secret bytes of the key of these recovery words. A phone keeps
    /// them sealed instead of the words, which it does not keep (ADR-0027).
    pub fn seed(entropy: &[u8]) -> Result<[u8; 32]> {
        if entropy.len() < 16 {
            return Err("invalid_entropy");
        }
        let mut seed = [0u8; 32];
        Hkdf::<Sha256>::new(None, entropy)
            .expand(KEY_INFO, &mut seed)
            .map_err(|_| "invalid_entropy")?;
        Ok(seed)
    }

    /// The key of the secret bytes `seed` gave.
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        Self(Ed25519SecretKey::from_slice(seed))
    }

    /// The public half as 64 lowercase hex digits, as the installer writes it
    /// into the host's configuration.
    pub fn public(&self) -> String {
        self.0
            .public_key()
            .as_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    }

    /// Sign `command` for the server `realm`.
    pub fn sign(&self, realm: &str, command: &str, issued: i64, nonce: &str) -> Result<Command> {
        let mut signed = Command {
            command: command.to_owned(),
            issued,
            nonce: nonce.to_owned(),
            signature: String::new(),
        };
        signed.check()?;
        signed.signature = self
            .0
            .sign(&bytes(realm, command, issued, nonce))
            .to_base64();
        Ok(signed)
    }
}

impl AdminKey {
    /// Sign the order to install the payload with `digest` and `size` as
    /// build `release`, for the server `realm`.
    pub fn sign_update(
        &self,
        realm: &str,
        release: u32,
        digest: &str,
        size: u64,
        issued: i64,
        nonce: &str,
    ) -> Result<Update> {
        let mut signed = Update {
            release,
            digest: digest.to_owned(),
            size,
            issued,
            nonce: nonce.to_owned(),
            signature: String::new(),
        };
        signed.check()?;
        signed.signature = self.0.sign(&update_bytes(realm, &signed)).to_base64();
        Ok(signed)
    }
}

/// The public key behind 64 lowercase hex digits.
fn public(key: &str) -> Option<Ed25519PublicKey> {
    if !crate::hex32(key) {
        return None;
    }
    let mut bytes = [0u8; 32];
    for (i, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&key[2 * i..2 * i + 2], 16).ok()?;
    }
    Ed25519PublicKey::from_slice(&bytes).ok()
}

/// The public administration key `key` (64 hex digits) as OpenSSH writes an
/// Ed25519 key: `ssh-ed25519 <base64>`. The same key signs the
/// administrator's SSH login to the host's helper. `None` for anything that
/// is not such a key.
pub fn ssh_public(key: &str) -> Option<String> {
    use base64::Engine as _;
    let public = public(key)?;
    let mut blob = Vec::with_capacity(51);
    blob.extend_from_slice(&11u32.to_be_bytes());
    blob.extend_from_slice(b"ssh-ed25519");
    blob.extend_from_slice(&32u32.to_be_bytes());
    blob.extend_from_slice(public.as_bytes());
    Some(format!(
        "ssh-ed25519 {}",
        base64::engine::general_purpose::STANDARD.encode(blob)
    ))
}

/// Whether `key` is a public administration key: 64 lowercase hex digits of
/// an Ed25519 public key.
pub fn key_valid(key: &str) -> bool {
    public(key).is_some()
}

#[cfg(test)]
mod tests {
    use super::*;

    const REALM: &str = "https://203.0.113.7:38444";
    const NONCE: &str = "00112233445566778899aabbccddeeff";

    fn key() -> AdminKey {
        AdminKey::derive(&[7u8; 16]).unwrap()
    }

    #[test]
    fn the_same_words_give_the_same_key_and_other_words_another() {
        assert_eq!(key().public(), key().public());
        assert_ne!(
            key().public(),
            AdminKey::derive(&[8u8; 16]).unwrap().public()
        );
        assert!(key_valid(&key().public()));
        assert!(!key_valid("not a key"));
        assert!(!key_valid(&key().public().to_uppercase()));
        assert_eq!(key().public().len(), 64);
        assert!(AdminKey::derive(&[1u8; 8]).is_err());
    }

    /// The key of the BIP39 test words «abandon … about», whose entropy is 16
    /// zero bytes. Every implementation that derives the administration key
    /// from the words' entropy bytes arrives here.
    #[test]
    fn the_key_of_known_words() {
        assert_eq!(
            AdminKey::derive(&[0u8; 16]).unwrap().public(),
            "3e1e7bd40def67f99915c95396ac1964ef5edb862016a122f91cd24ec95730c1"
        );
    }

    #[test]
    fn a_command_is_bound_to_its_server_its_time_and_its_key() {
        let key = key();
        let command = key.sign(REALM, "restart", 1000, NONCE).unwrap();
        assert_eq!(command.verify(&key.public(), REALM, 1000), Ok(()));
        assert_eq!(command.verify(&key.public(), REALM, 1000 + WINDOW), Ok(()));
        assert_eq!(
            command.verify(&key.public(), REALM, 1001 + WINDOW),
            Err("command_stale")
        );
        assert_eq!(
            command.verify(&key.public(), REALM, 999 - WINDOW),
            Err("command_stale")
        );
        // Another server, another key, a changed field.
        assert_eq!(
            command.verify(&key.public(), "https://203.0.113.8:38444", 1000),
            Err("command_signature")
        );
        let other = AdminKey::derive(&[9u8; 16]).unwrap().public();
        assert_eq!(
            command.verify(&other, REALM, 1000),
            Err("command_signature")
        );
        let mut changed = command.clone();
        changed.command = "reboot".into();
        assert_eq!(
            changed.verify(&key.public(), REALM, 1000),
            Err("command_signature")
        );
        let mut changed = command;
        changed.issued = 1001;
        assert_eq!(
            changed.verify(&key.public(), REALM, 1000),
            Err("command_signature")
        );
    }

    #[test]
    fn an_update_is_bound_to_its_bytes_its_release_and_its_server() {
        let key = key();
        let digest = "ab".repeat(32);
        let update = key
            .sign_update(REALM, 4, &digest, 5000, 1000, NONCE)
            .unwrap();
        assert_eq!(update.verify(&key.public(), REALM, 1000), Ok(()));
        assert_eq!(
            update.verify(&key.public(), REALM, 1001 + WINDOW),
            Err("command_stale")
        );
        assert_eq!(
            update.verify(&key.public(), "https://203.0.113.8:38444", 1000),
            Err("command_signature")
        );
        let other = AdminKey::derive(&[9u8; 16]).unwrap().public();
        assert_eq!(update.verify(&other, REALM, 1000), Err("command_signature"));
        // Another payload, another length, another release: not what was signed.
        let mut changed = update.clone();
        changed.digest = "cd".repeat(32);
        assert_eq!(
            changed.verify(&key.public(), REALM, 1000),
            Err("command_signature")
        );
        let mut changed = update.clone();
        changed.size = 5001;
        assert_eq!(
            changed.verify(&key.public(), REALM, 1000),
            Err("command_signature")
        );
        let mut changed = update.clone();
        changed.release = 5;
        assert_eq!(
            changed.verify(&key.public(), REALM, 1000),
            Err("command_signature")
        );
        // A command's signature is no update's, and the other way round: the
        // two are signed under different names.
        let command = key.sign(REALM, "restart", 1000, NONCE).unwrap();
        let mut forged = update;
        forged.signature = command.signature;
        assert_eq!(
            forged.verify(&key.public(), REALM, 1000),
            Err("command_signature")
        );
        for (release, digest, size) in [
            (0, digest.as_str(), 5000),
            (4, "short", 5000),
            (4, digest.as_str(), 0),
            (4, digest.as_str(), PAYLOAD_LIMIT + 1),
        ] {
            assert_eq!(
                key.sign_update(REALM, release, digest, size, 1000, NONCE)
                    .err(),
                Some("command_invalid")
            );
        }
    }

    #[test]
    fn only_the_listed_commands_exist() {
        let key = key();
        for command in COMMANDS {
            assert!(key.sign(REALM, command, 1000, NONCE).is_ok());
        }
        for bad in ["", "shell", "restart; id", "RESTART", "update"] {
            assert_eq!(
                key.sign(REALM, bad, 1000, NONCE).err(),
                Some("command_unknown")
            );
        }
        for nonce in ["", "00", &NONCE.to_uppercase(), &format!("{NONCE}0")] {
            assert_eq!(
                key.sign(REALM, "restart", 1000, nonce).err(),
                Some("command_invalid")
            );
        }
        assert_eq!(
            key.sign(REALM, "restart", 0, NONCE).err(),
            Some("command_invalid")
        );
        // Unknown fields are refused, so nothing rides along unsigned.
        assert!(serde_json::from_str::<Command>(
            r#"{"command":"restart","issued":1,"nonce":"x","signature":"y","arg":"z"}"#
        )
        .is_err());
    }
}
