//! Call hints (ADR-0056 point 2, docs/protocol/push-wake.md#call-hints):
//! who calls, which call and whether it is a video call, for the callee's
//! phone alone, carried in the call wake.
//!
//! A caller seals a hint under a key derived from the signal key it handed
//! that contact (ADR-0039): HKDF-SHA256 of the signal key, no salt, info
//! `paranoid call hint v1`. XChaCha20-Poly1305 with a random 24-byte nonce:
//! `nonce (24) | ciphertext of 40 bytes | tag (16)`, 80 bytes in all. The
//! associated data is the length-prefixed transcript of
//! `paranoid-call-hint-v1`, the caller's account and the callee's account,
//! so a hint opens only for its pair and its direction.
//!
//! The 40 bytes inside, big-endian: `1 | call ID (16) | knock (14) |
//! flags (video 1) | number (8)`. `knock` is the first 14 bytes of the
//! SHA-256 of the knock's `caller_nonce` as it travels (64 lowercase hex
//! characters); `number` is the knock's `sent_ms`.
use crate::transcript;
use chacha20poly1305::{aead::Aead, aead::Payload, KeyInit, XChaCha20Poly1305, XNonce};
use sha2::{Digest, Sha256};

/// Length of every sealed hint.
pub const SEALED: usize = 80;
/// Length of a signal key, from which the hint key is derived.
pub const KEY: usize = 32;
/// Length of the digest of a knock's `caller_nonce` in a hint.
pub const KNOCK: usize = 14;
const NONCE: usize = 24;
const INNER: usize = 40;
const VIDEO: u8 = 1;

/// What a hint says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Hint {
    /// The call ID, a UUIDv4 as its 16 bytes.
    pub call_id: [u8; 16],
    /// The digest of the knock's whole `caller_nonce` (`knock_digest`).
    pub knock: [u8; KNOCK],
    pub video: bool,
    /// The knock's `sent_ms`; above 0.
    pub number: u64,
}

impl Hint {
    /// The hint of a knock: its call ID (a UUID), its `caller_nonce`, its
    /// `sent_ms` and whether the person placed a video call.
    pub fn of_knock(
        call_id: &str,
        caller_nonce: &str,
        sent_ms: i64,
        video: bool,
    ) -> crate::Result<Self> {
        let id = uuid::Uuid::parse_str(call_id).map_err(|_| "invalid_hint")?;
        let number = u64::try_from(sent_ms).map_err(|_| "invalid_hint")?;
        if number == 0 || !v4(id.as_bytes()) || id.hyphenated().to_string() != call_id {
            return Err("invalid_hint");
        }
        Ok(Self {
            call_id: *id.as_bytes(),
            knock: knock_digest(caller_nonce),
            video,
            number,
        })
    }

    /// The call ID as the controls carry it.
    pub fn call_id_text(&self) -> String {
        uuid::Uuid::from_bytes(self.call_id)
            .hyphenated()
            .to_string()
    }

    fn encode(&self) -> crate::Result<[u8; INNER]> {
        if self.number == 0 || !v4(&self.call_id) {
            return Err("invalid_hint");
        }
        let mut out = [0u8; INNER];
        out[0] = 1;
        out[1..17].copy_from_slice(&self.call_id);
        out[17..31].copy_from_slice(&self.knock);
        out[31] = if self.video { VIDEO } else { 0 };
        out[32..40].copy_from_slice(&self.number.to_be_bytes());
        Ok(out)
    }

    fn decode(inner: &[u8]) -> crate::Result<Self> {
        let bad = Err("invalid_hint");
        if inner.len() != INNER || inner[0] != 1 || inner[31] & !VIDEO != 0 {
            return bad;
        }
        let number = u64::from_be_bytes(inner[32..40].try_into().map_err(|_| "invalid_hint")?);
        let call_id: [u8; 16] = inner[1..17].try_into().map_err(|_| "invalid_hint")?;
        if number == 0 || !v4(&call_id) {
            return bad;
        }
        Ok(Self {
            call_id,
            knock: inner[17..31].try_into().map_err(|_| "invalid_hint")?,
            video: inner[31] & VIDEO != 0,
            number,
        })
    }
}

/// Whether a call ID is a UUIDv4 of the RFC 4122 variant, as every call ID
/// is (docs/protocol/calls.md).
fn v4(id: &[u8; 16]) -> bool {
    let id = uuid::Uuid::from_bytes(*id);
    id.get_version_num() == 4 && id.get_variant() == uuid::Variant::RFC4122
}

/// The first 14 bytes of the SHA-256 of a knock's `caller_nonce` as it
/// travels.
pub fn knock_digest(caller_nonce: &str) -> [u8; KNOCK] {
    let mut out = [0u8; KNOCK];
    out.copy_from_slice(&Sha256::digest(caller_nonce.as_bytes())[..KNOCK]);
    out
}

/// The hint key of a signal key.
fn hint_key(signal_key: &[u8; KEY]) -> [u8; 32] {
    let mut key = [0u8; 32];
    // 32 bytes is always a valid HKDF-SHA256 output length.
    let _ = hkdf::Hkdf::<Sha256>::new(None, signal_key).expand(b"paranoid call hint v1", &mut key);
    key
}

fn associated(caller: &str, callee: &str) -> Vec<u8> {
    transcript(&["paranoid-call-hint-v1", caller, callee])
}

/// `hint` of a call from `caller` to `callee` (account IDs), sealed under
/// the signal key the caller handed the callee.
pub fn seal(
    signal_key: &[u8; KEY],
    caller: &str,
    callee: &str,
    hint: &Hint,
) -> crate::Result<[u8; SEALED]> {
    let mut nonce = [0u8; NONCE];
    getrandom::getrandom(&mut nonce).map_err(|_| "no randomness")?;
    seal_with(signal_key, caller, callee, hint, nonce)
}

fn seal_with(
    signal_key: &[u8; KEY],
    caller: &str,
    callee: &str,
    hint: &Hint,
    nonce: [u8; NONCE],
) -> crate::Result<[u8; SEALED]> {
    let inner = hint.encode()?;
    let aad = associated(caller, callee);
    let sealed = XChaCha20Poly1305::new(&hint_key(signal_key).into())
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: &inner,
                aad: &aad,
            },
        )
        .map_err(|_| "seal_failed")?;
    let mut out = [0u8; SEALED];
    out[..NONCE].copy_from_slice(&nonce);
    out[NONCE..].copy_from_slice(&sealed);
    Ok(out)
}

/// Opens a hint of a call from `caller` to `callee` under the signal key
/// the caller handed the callee. Anything else does not open.
pub fn open(
    signal_key: &[u8; KEY],
    caller: &str,
    callee: &str,
    sealed: &[u8],
) -> crate::Result<Hint> {
    if sealed.len() != SEALED {
        return Err("invalid_hint");
    }
    let aad = associated(caller, callee);
    let inner = XChaCha20Poly1305::new(&hint_key(signal_key).into())
        .decrypt(
            XNonce::from_slice(&sealed[..NONCE]),
            Payload {
                msg: &sealed[NONCE..],
                aad: &aad,
            },
        )
        .map_err(|_| "invalid_hint")?;
    Hint::decode(&inner)
}

/// Length of a phone's wake key (ADR-0056 point 3).
pub const WAKE_KEY: usize = 32;

/// Takes the wake key's layer off the `h` of a call wake: standard base64
/// with its padding of `nonce (24) | (hint or filler) XOR XChaCha20(wake
/// key, nonce, block counter 0)`. What is under it is a sealed hint or 80
/// random bytes, which `open` tells apart. `None` for anything not of that
/// shape.
pub fn unwrap_wake(wake_key: &[u8; WAKE_KEY], h: &str) -> Option<[u8; SEALED]> {
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    use chacha20::cipher::{KeyIvInit, StreamCipher};
    let bytes = STANDARD.decode(h).ok()?;
    if bytes.len() != NONCE + SEALED || STANDARD.encode(&bytes) != h {
        return None;
    }
    let mut body = [0u8; SEALED];
    body.copy_from_slice(&bytes[NONCE..]);
    chacha20::XChaCha20::new(wake_key.into(), bytes[..NONCE].into()).apply_keystream(&mut body);
    Some(body)
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: &str = "aaaa";
    const B: &str = "bbbb";
    const ID: &str = "0b9a4c1e-5f2d-4a8b-9c3e-7d6f5e4a3b2c";

    fn hint() -> Hint {
        Hint::of_knock(ID, &"c".repeat(64), 1_765_000_000_123, true).unwrap()
    }

    #[test]
    fn a_hint_opens_for_its_pair_and_direction_only() {
        let key = [7u8; KEY];
        let sealed = seal(&key, A, B, &hint()).unwrap();
        assert_eq!(sealed.len(), SEALED);
        let opened = open(&key, A, B, &sealed).unwrap();
        assert_eq!(opened, hint());
        assert_eq!(opened.call_id_text(), ID);
        assert!(open(&key, B, A, &sealed).is_err());
        assert!(open(&key, A, "cccc", &sealed).is_err());
        assert!(open(&[8u8; KEY], A, B, &sealed).is_err());
        assert!(open(&key, A, B, &sealed[1..]).is_err());
        let mut changed = sealed;
        changed[40] ^= 1;
        assert!(open(&key, A, B, &changed).is_err());
        // Each seal draws its own nonce.
        assert_ne!(seal(&key, A, B, &hint()).unwrap(), sealed);
    }

    #[test]
    fn the_hint_key_is_derived_and_the_layout_is_fixed() {
        // The signal key itself does not open a hint.
        let key = [7u8; KEY];
        let sealed = seal_with(&key, A, B, &hint(), [0u8; NONCE]).unwrap();
        let inner = XChaCha20Poly1305::new(&hint_key(&key).into())
            .decrypt(
                XNonce::from_slice(&sealed[..NONCE]),
                Payload {
                    msg: &sealed[NONCE..],
                    aad: &associated(A, B),
                },
            )
            .unwrap();
        assert_eq!(inner[0], 1);
        assert_eq!(&inner[1..17], uuid::Uuid::parse_str(ID).unwrap().as_bytes());
        assert_eq!(&inner[17..31], &knock_digest(&"c".repeat(64)));
        assert_eq!(inner[31], 1);
        assert_eq!(&inner[32..40], &1_765_000_000_123u64.to_be_bytes());
        assert!(XChaCha20Poly1305::new(&key.into())
            .decrypt(
                XNonce::from_slice(&sealed[..NONCE]),
                Payload {
                    msg: &sealed[NONCE..],
                    aad: &associated(A, B),
                },
            )
            .is_err());
    }

    #[test]
    fn a_hint_of_a_bad_knock_is_not_made_and_bad_insides_do_not_open() {
        assert!(Hint::of_knock("not-a-uuid", "c", 1, false).is_err());
        assert!(Hint::of_knock(&ID.to_uppercase(), "c", 1, false).is_err());
        assert!(Hint::of_knock(ID, "c", 0, false).is_err());
        assert!(Hint::of_knock(ID, "c", -1, false).is_err());
        // Only a UUIDv4 of the RFC 4122 variant, as every call ID.
        assert!(Hint::of_knock(&uuid::Uuid::nil().to_string(), "c", 1, false).is_err());
        assert!(Hint::of_knock("0b9a4c1e-5f2d-1a8b-9c3e-7d6f5e4a3b2c", "c", 1, false).is_err());
        assert!(Hint::of_knock("0b9a4c1e-5f2d-4a8b-1c3e-7d6f5e4a3b2c", "c", 1, false).is_err());
        let mut inner = hint().encode().unwrap();
        inner[1..17].copy_from_slice(&[0; 16]);
        assert!(Hint::decode(&inner).is_err());
        let mut inner = hint().encode().unwrap();
        assert!(Hint::decode(&inner).is_ok());
        inner[31] = 2;
        assert!(Hint::decode(&inner).is_err());
        let mut inner = hint().encode().unwrap();
        inner[0] = 2;
        assert!(Hint::decode(&inner).is_err());
        let mut inner = hint().encode().unwrap();
        inner[32..40].copy_from_slice(&[0; 8]);
        assert!(Hint::decode(&inner).is_err());
    }

    #[test]
    fn the_wake_layer_comes_off_as_the_protocol_vector_says() {
        use base64::{engine::general_purpose::STANDARD, Engine as _};
        // docs/protocol/push-wake.md#call-hints
        let mut h = vec![0u8; 24];
        h.extend(
            (0..80)
                .map(|i| {
                    u8::from_str_radix(
                        &"6704965747c789779f80dc26b37217fb19155a8e7e76ca33c10311c961a8bc3d30b194b3413ab654037cc70709665ea7edeba0dab15ba049d7d837797ce61b8d3363edc1752e3d310e65a4261d26ee43"[2 * i..2 * i + 2],
                        16,
                    )
                    .unwrap()
                }),
        );
        let h = STANDARD.encode(&h);
        assert_eq!(h.len(), 140);
        assert_eq!(unwrap_wake(&[7u8; WAKE_KEY], &h), Some([3u8; SEALED]));
        assert_ne!(unwrap_wake(&[8u8; WAKE_KEY], &h), Some([3u8; SEALED]));
        // Not of the shape: none.
        assert_eq!(unwrap_wake(&[7u8; WAKE_KEY], &h[..136]), None);
        assert_eq!(unwrap_wake(&[7u8; WAKE_KEY], h.trim_end_matches('=')), None);
    }
}
