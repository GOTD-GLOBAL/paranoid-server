//! The website account's copy of a profile photo (ADR-0034, point 9;
//! docs/api/account.md#profile-photo).
//!
//! A phone hands its photo to the account service, or asks for it back, in a
//! statement its device key signs. The statement names a challenge of the
//! service and the nickname's record exactly as a sign-in does
//! (`site_login`), but under a domain of its own: no photo statement is a
//! sign-in, and no sign-in can be taken for a photo statement.
use crate::network::Network;
use crate::site_login::{Claim, Kind, SiteLogin};
use base64::{engine::general_purpose::STANDARD_NO_PAD, Engine};
use serde::{Deserialize, Serialize};

/// Domain of the signed transcript.
pub const DOMAIN: &str = "paranoid-account-photo-v1";

/// What the statement asks for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Op {
    /// Keep the photo whose manifest digest is `avatar` at `serial` of the
    /// profile; the files come with the request.
    Put,
    /// Give back the copy the service keeps.
    Get,
}

impl Op {
    fn name(self) -> &'static str {
        match self {
            Op::Put => "put",
            Op::Get => "get",
        }
    }
}

/// The signed statement. `login` carries the challenge and the record as a
/// sign-in does, with an empty `signature`; `signature` is the device key's
/// signature over `transcript`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountPhoto {
    pub login: SiteLogin,
    pub op: Op,
    /// The profile's serial in decimal, for `put` only.
    pub serial: Option<String>,
    /// The manifest digest in lowercase hex, for `put` only.
    pub avatar: Option<String>,
    pub signature: String,
}

/// What a checked statement asks for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Asked {
    Put { serial: u64, avatar: [u8; 32] },
    Get,
}

fn hex32(text: &str) -> crate::Result<[u8; 32]> {
    if text.len() != 64
        || !text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err("invalid_avatar");
    }
    let mut out = [0u8; 32];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[2 * i..2 * i + 2], 16).map_err(|_| "invalid_avatar")?;
    }
    Ok(out)
}

fn hex(bytes: &[u8; 32]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

impl AccountPhoto {
    /// The unsigned statement for `login` (unsigned, its challenge of kind
    /// `app`) and what it asks for.
    pub fn unsigned(mut login: SiteLogin, asked: &Asked) -> Self {
        login.signature = String::new();
        let (op, serial, avatar) = match asked {
            Asked::Put { serial, avatar } => (Op::Put, Some(serial.to_string()), Some(hex(avatar))),
            Asked::Get => (Op::Get, None, None),
        };
        Self {
            login,
            op,
            serial,
            avatar,
            signature: String::new(),
        }
    }

    /// The bytes the device key signs. An encoding primitive: it validates
    /// nothing.
    pub fn transcript(&self) -> Vec<u8> {
        self.login.transcript_under(
            DOMAIN,
            &[
                self.op.name(),
                self.serial.as_deref().unwrap_or(""),
                self.avatar.as_deref().unwrap_or(""),
            ],
        )
    }

    /// Check everything that needs no state, as `SiteLogin::verify` does,
    /// and that the challenge is of kind `app`, `login` carries no signature
    /// of its own, the fields fit `op`, and the device key signed the
    /// transcript.
    ///
    /// Still the caller's obligation: the challenge is one it issued,
    /// unexpired and unused; the finalized record holds the device key at
    /// the generation; for `Put`, the finalized profile names `avatar` at
    /// `serial`.
    pub fn verify(&self, net: &Network, origin: &str) -> crate::Result<(Claim, Asked)> {
        if self.login.challenge.kind != Kind::App || !self.login.signature.is_empty() {
            return Err("invalid_challenge");
        }
        let claim = self.login.claim(net, origin)?;
        let asked = match (self.op, &self.serial, &self.avatar) {
            (Op::Put, Some(serial), Some(avatar)) => {
                let parsed: u64 = serial.parse().map_err(|_| "invalid_serial")?;
                if parsed == 0 || parsed.to_string() != *serial {
                    return Err("invalid_serial");
                }
                let avatar = hex32(avatar)?;
                if avatar == [0; 32] {
                    return Err("invalid_avatar");
                }
                Asked::Put {
                    serial: parsed,
                    avatar,
                }
            }
            (Op::Get, None, None) => Asked::Get,
            _ => return Err("invalid_request"),
        };
        crate::verify(
            &STANDARD_NO_PAD.encode(claim.device),
            &self.transcript(),
            &self.signature,
        )
        .map_err(|_| "invalid_signature")?;
        Ok((claim, asked))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network::DEVNET;
    use crate::site_login::SiteChallenge;
    use vodozemac::Ed25519SecretKey;

    const ORIGIN: &str = "https://paranoid.global";

    fn signed(key: &Ed25519SecretKey, asked: &Asked, kind: Kind) -> AccountPhoto {
        let device = key.public_key().as_bytes().to_owned();
        let challenge = SiteChallenge::try_issue(ORIGIN, kind, 1_800_000_000).unwrap();
        let login = SiteLogin::unsigned(challenge, &DEVNET, "alice", &device, 3).unwrap();
        let mut photo = AccountPhoto::unsigned(login, asked);
        photo.signature = key.sign(&photo.transcript()).to_base64();
        photo
    }

    #[test]
    fn a_signed_statement_names_its_record_and_what_it_asks() {
        let key = Ed25519SecretKey::new();
        let put = Asked::Put {
            serial: 4,
            avatar: [7; 32],
        };
        for asked in [put, Asked::Get] {
            let (claim, got) = signed(&key, &asked, Kind::App)
                .verify(&DEVNET, ORIGIN)
                .unwrap();
            assert_eq!(got, asked);
            assert_eq!(claim.generation, 3);
            assert_eq!(&claim.device, key.public_key().as_bytes());
        }
    }

    #[test]
    fn a_photo_statement_is_no_sign_in_and_a_sign_in_no_photo_statement() {
        let key = Ed25519SecretKey::new();
        let photo = signed(&key, &Asked::Get, Kind::App);
        // The photo signature does not sign the login in.
        let mut login = photo.login.clone();
        login.signature = photo.signature.clone();
        assert_eq!(login.verify(&DEVNET, ORIGIN), Err("invalid_signature"));
        // A sign-in's signature does not sign a photo statement.
        let mut login = photo.login.clone();
        login.signature = key.sign(&login.transcript()).to_base64();
        let mut forged = AccountPhoto::unsigned(login.clone(), &Asked::Get);
        forged.signature = login.signature.clone();
        assert_eq!(forged.verify(&DEVNET, ORIGIN), Err("invalid_signature"));
        // A login that carries its own signature is refused outright.
        let mut both = photo.clone();
        both.login.signature = login.signature;
        assert_eq!(both.verify(&DEVNET, ORIGIN), Err("invalid_challenge"));
    }

    #[test]
    fn what_is_asked_is_signed_and_must_fit_the_operation() {
        let key = Ed25519SecretKey::new();
        let put = Asked::Put {
            serial: 4,
            avatar: [7; 32],
        };
        let photo = signed(&key, &put, Kind::App);
        let mut changed = photo.clone();
        changed.serial = Some("5".into());
        assert_eq!(changed.verify(&DEVNET, ORIGIN), Err("invalid_signature"));
        let mut changed = photo.clone();
        changed.avatar = Some(hex(&[8; 32]));
        assert_eq!(changed.verify(&DEVNET, ORIGIN), Err("invalid_signature"));
        let mut changed = photo.clone();
        changed.op = Op::Get;
        assert_eq!(changed.verify(&DEVNET, ORIGIN), Err("invalid_request"));
        for (serial, avatar, error) in [
            ("0", hex(&[7; 32]), "invalid_serial"),
            ("04", hex(&[7; 32]), "invalid_serial"),
            ("4", hex(&[0; 32]), "invalid_avatar"),
            ("4", hex(&[0xab; 32]).to_uppercase(), "invalid_avatar"),
        ] {
            let mut bad = photo.clone();
            bad.serial = Some(serial.into());
            bad.avatar = Some(avatar);
            bad.signature = key.sign(&bad.transcript()).to_base64();
            assert_eq!(bad.verify(&DEVNET, ORIGIN), Err(error));
        }
        // Only an `app` challenge.
        let shown = signed(&key, &Asked::Get, Kind::Browser);
        assert_eq!(shown.verify(&DEVNET, ORIGIN), Err("invalid_challenge"));
    }
}
