//! Sealed signals: typing, online and last seen (ADR-0039,
//! docs/protocol/signals.md#sealing).
//!
//! Each phone makes a random 32-byte key for a contact and hands it over in
//! Olm; a signal is sealed with XChaCha20-Poly1305 under the sender's key
//! with a random 24-byte nonce, so no nonce depends on state a crash could
//! lose. Every signal is the same size, a live one and a note alike:
//! `nonce (24) | ciphertext of 24 bytes | tag (16)`, 64 bytes in all.
//!
//! The 24 bytes inside, big-endian, zero where unused:
//! - live: `1 | flags (typing 1, online 2, asking 4) | counter (8) | sent ms (8)`;
//! - note: `2 | version (8) | seen (0 hidden, 1 date, 2 minute) | value (4)`,
//!   the value being days (a date) or minutes (a time) since the Unix epoch;
//! - note with a new photo: `3`, then as a note, then the serial of the
//!   sender's profile (8) that its server now keeps the photo of (ADR-0034).
//!
//! The associated data binds the sender's and the recipient's accounts and
//! whether the signal is kept, so the server can neither move a signal to
//! another pair nor turn a live one into a note.
use crate::transcript;
use chacha20poly1305::{aead::Aead, aead::Payload, KeyInit, XChaCha20Poly1305, XNonce};

/// Length of a signal key.
pub const KEY: usize = 32;
/// Length of every sealed signal.
pub const SEALED: usize = 64;
const NONCE: usize = 24;
const INNER: usize = 24;
/// Highest note version the server takes: 2^53 - 1.
pub const MAX_VERSION: u64 = (1 << 53) - 1;

/// What a note says of the sender's last time in the foreground.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Seen {
    /// Nothing: the sender shows it no longer.
    Hidden,
    /// The day, in days since the Unix epoch (approximate time).
    Date(u32),
    /// The minute, in minutes since the Unix epoch (exact time).
    Minute(u32),
}

/// One signal, as sealed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Signal {
    /// The whole live state toward the recipient (ADR-0039, live kinds).
    Live {
        /// Stored by the sender before it sealed; above every earlier one.
        counter: u64,
        /// The sender's clock, in milliseconds since the epoch.
        sent_ms: u64,
        typing: bool,
        online: bool,
        /// The sender has the recipient's chat or page on the screen.
        asking: bool,
    },
    /// A last seen note; `face` above 0: the sender's server keeps the photo
    /// of the sender's profile at that serial now.
    Note { version: u64, seen: Seen, face: u64 },
}

impl Signal {
    /// A note is kept by the server; a live signal is not.
    pub fn kept(&self) -> bool {
        matches!(self, Signal::Note { .. })
    }

    fn encode(&self) -> crate::Result<[u8; INNER]> {
        let mut out = [0u8; INNER];
        match *self {
            Signal::Live {
                counter,
                sent_ms,
                typing,
                online,
                asking,
            } => {
                if counter == 0 {
                    return Err("invalid_signal");
                }
                out[0] = 1;
                out[1] = u8::from(typing) | u8::from(online) << 1 | u8::from(asking) << 2;
                out[2..10].copy_from_slice(&counter.to_be_bytes());
                out[10..18].copy_from_slice(&sent_ms.to_be_bytes());
            }
            Signal::Note {
                version,
                seen,
                face,
            } => {
                if !(1..=MAX_VERSION).contains(&version) {
                    return Err("invalid_signal");
                }
                out[0] = if face == 0 { 2 } else { 3 };
                out[14..22].copy_from_slice(&face.to_be_bytes());
                out[1..9].copy_from_slice(&version.to_be_bytes());
                let (tag, value) = match seen {
                    Seen::Hidden => (0, 0),
                    Seen::Date(days) => (1, days),
                    Seen::Minute(minutes) => (2, minutes),
                };
                out[9] = tag;
                out[10..14].copy_from_slice(&value.to_be_bytes());
            }
        }
        Ok(out)
    }

    fn decode(inner: &[u8]) -> crate::Result<Self> {
        let bad = Err("invalid_signal");
        if inner.len() != INNER {
            return bad;
        }
        let u64_at = |at: usize| u64::from_be_bytes(inner[at..at + 8].try_into().unwrap());
        match inner[0] {
            1 => {
                let flags = inner[1];
                let counter = u64_at(2);
                if flags & !7 != 0 || counter == 0 || inner[18..].iter().any(|b| *b != 0) {
                    return bad;
                }
                Ok(Signal::Live {
                    counter,
                    sent_ms: u64_at(10),
                    typing: flags & 1 != 0,
                    online: flags & 2 != 0,
                    asking: flags & 4 != 0,
                })
            }
            kind @ (2 | 3) => {
                let version = u64_at(1);
                let value = u32::from_be_bytes(inner[10..14].try_into().unwrap());
                let face = u64_at(14);
                if !(1..=MAX_VERSION).contains(&version)
                    || (kind == 3) != (face > 0)
                    || inner[22..].iter().any(|b| *b != 0)
                {
                    return bad;
                }
                let seen = match (inner[9], value) {
                    (0, 0) => Seen::Hidden,
                    (1, days) => Seen::Date(days),
                    (2, minutes) => Seen::Minute(minutes),
                    _ => return bad,
                };
                Ok(Signal::Note {
                    version,
                    seen,
                    face,
                })
            }
            _ => bad,
        }
    }
}

fn associated(sender: &str, recipient: &str, kept: bool) -> Vec<u8> {
    transcript(&[
        "paranoid-signal-v1",
        sender,
        recipient,
        if kept { "kept" } else { "live" },
    ])
}

/// A new random signal key.
pub fn new_key() -> crate::Result<[u8; KEY]> {
    let mut key = [0u8; KEY];
    getrandom::getrandom(&mut key).map_err(|_| "no randomness")?;
    Ok(key)
}

/// `signal` from `sender` to `recipient` (account IDs), sealed under the
/// sender's key.
pub fn seal(
    key: &[u8; KEY],
    sender: &str,
    recipient: &str,
    signal: &Signal,
) -> crate::Result<Vec<u8>> {
    let inner = signal.encode()?;
    let mut nonce = [0u8; NONCE];
    getrandom::getrandom(&mut nonce).map_err(|_| "no randomness")?;
    let aad = associated(sender, recipient, signal.kept());
    let sealed = XChaCha20Poly1305::new(key.into())
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: &inner,
                aad: &aad,
            },
        )
        .map_err(|_| "seal_failed")?;
    let mut out = nonce.to_vec();
    out.extend(sealed);
    Ok(out)
}

/// Opens a signal from `sender` to `recipient` under the sender's key;
/// `kept` is what the server said of it, and must be what is sealed.
pub fn open(
    key: &[u8; KEY],
    sender: &str,
    recipient: &str,
    kept: bool,
    sealed: &[u8],
) -> crate::Result<Signal> {
    if sealed.len() != SEALED {
        return Err("invalid_signal");
    }
    let aad = associated(sender, recipient, kept);
    let inner = XChaCha20Poly1305::new(key.into())
        .decrypt(
            XNonce::from_slice(&sealed[..NONCE]),
            Payload {
                msg: &sealed[NONCE..],
                aad: &aad,
            },
        )
        .map_err(|_| "invalid_signal")?;
    let signal = Signal::decode(&inner)?;
    if signal.kept() != kept {
        return Err("invalid_signal");
    }
    Ok(signal)
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: &str = "a";
    const B: &str = "b";

    fn live() -> Signal {
        Signal::Live {
            counter: 7,
            sent_ms: 1_765_000_000_000,
            typing: true,
            online: false,
            asking: true,
        }
    }

    #[test]
    fn a_signal_opens_as_it_was_sealed() {
        let key = new_key().unwrap();
        for signal in [
            live(),
            Signal::Note {
                version: MAX_VERSION,
                seen: Seen::Minute(29_000_000),
                face: 0,
            },
            Signal::Note {
                version: 1,
                seen: Seen::Date(20_434),
                face: 0,
            },
            Signal::Note {
                version: 2,
                seen: Seen::Hidden,
                face: 0,
            },
            Signal::Note {
                version: 3,
                seen: Seen::Date(20_434),
                face: u64::MAX,
            },
        ] {
            let sealed = seal(&key, A, B, &signal).unwrap();
            assert_eq!(sealed.len(), SEALED);
            assert_eq!(open(&key, A, B, signal.kept(), &sealed), Ok(signal));
        }
    }

    #[test]
    fn a_signal_opens_only_for_its_pair_kind_and_key() {
        let key = new_key().unwrap();
        let sealed = seal(&key, A, B, &live()).unwrap();
        assert!(open(&key, B, A, false, &sealed).is_err());
        assert!(open(&key, A, "c", false, &sealed).is_err());
        assert!(open(&key, A, B, true, &sealed).is_err());
        assert!(open(&new_key().unwrap(), A, B, false, &sealed).is_err());
        let mut changed = sealed.clone();
        changed[30] ^= 1;
        assert!(open(&key, A, B, false, &changed).is_err());
        assert!(open(&key, A, B, false, &sealed[..63]).is_err());
    }

    #[test]
    fn two_seals_of_one_signal_differ() {
        let key = new_key().unwrap();
        assert_ne!(
            seal(&key, A, B, &live()).unwrap(),
            seal(&key, A, B, &live()).unwrap()
        );
    }

    #[test]
    fn out_of_range_values_are_refused() {
        let key = new_key().unwrap();
        let zero = Signal::Live {
            counter: 0,
            sent_ms: 0,
            typing: false,
            online: false,
            asking: false,
        };
        assert!(seal(&key, A, B, &zero).is_err());
        for version in [0, MAX_VERSION + 1] {
            let note = Signal::Note {
                version,
                seen: Seen::Hidden,
                face: 0,
            };
            assert!(seal(&key, A, B, &note).is_err());
        }
        let mut inner = live().encode().unwrap();
        inner[1] |= 8;
        assert!(Signal::decode(&inner).is_err());
        let mut inner = live().encode().unwrap();
        inner[23] = 1;
        assert!(Signal::decode(&inner).is_err());
        let mut hidden = Signal::Note {
            version: 1,
            seen: Seen::Hidden,
            face: 0,
        }
        .encode()
        .unwrap();
        hidden[13] = 1;
        assert!(Signal::decode(&hidden).is_err());
        // A kind that does not match whether a photo is named, or padding
        // after the serial.
        let mut plain = Signal::Note {
            version: 1,
            seen: Seen::Hidden,
            face: 0,
        }
        .encode()
        .unwrap();
        plain[0] = 3;
        assert!(Signal::decode(&plain).is_err());
        let mut face = Signal::Note {
            version: 1,
            seen: Seen::Hidden,
            face: 5,
        }
        .encode()
        .unwrap();
        face[0] = 2;
        assert!(Signal::decode(&face).is_err());
        face[0] = 3;
        face[22] = 1;
        assert!(Signal::decode(&face).is_err());
    }
}
