//! A key of the wrong length is an error, never a panic: keys come from the
//! network (registrations, bundles, signed frames).

use paranoid_key_protocol::verify;

#[test]
fn a_key_of_another_length_is_refused() {
    let signature = vodozemac::Ed25519SecretKey::new().sign(b"text").to_base64();
    for length in [0usize, 1, 31, 33, 64] {
        let key = vodozemac::base64_encode(vec![7u8; length]);
        assert_eq!(
            verify(&key, b"text", &signature),
            Err("invalid_key"),
            "{length} bytes"
        );
    }
    // 43 characters that are not base64.
    assert!(verify(&"!".repeat(43), b"text", &signature).is_err());
}

#[test]
fn padding_cannot_make_a_short_key_look_whole() {
    // vodozemac's own decoder takes padding in any amount: 43 characters
    // that hold 31 or 30 bytes.
    let signature = vodozemac::Ed25519SecretKey::new().sign(b"text").to_base64();
    for (length, padding) in [(31usize, "="), (30, "==="), (29, "====")] {
        let key = format!("{}{padding}", vodozemac::base64_encode(vec![7u8; length]));
        assert_eq!(key.len(), 43, "{length} bytes");
        assert_eq!(
            verify(&key, b"text", &signature),
            Err("invalid_key"),
            "{length} bytes"
        );
    }
}

#[test]
fn a_key_with_trailing_bits_is_named_noncanonical() {
    let secret = vodozemac::Ed25519SecretKey::new();
    let mut key = secret.public_key().to_base64();
    // The last character carries four bits of the key and two that must be
    // zero; the next character of the alphabet differs only in those.
    let last = key.pop().unwrap();
    const ALPHABET: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let at = ALPHABET.find(last).unwrap();
    assert_eq!(at % 4, 0);
    key.push(ALPHABET.as_bytes()[at + 1] as char);
    let signature = secret.sign(b"text").to_base64();
    assert_eq!(verify(&key, b"text", &signature), Err("noncanonical_key"));
}

#[test]
fn a_key_of_the_right_length_still_verifies() {
    let secret = vodozemac::Ed25519SecretKey::new();
    let key = secret.public_key().to_base64();
    assert_eq!(key.len(), 43);
    let signature = secret.sign(b"text").to_base64();
    assert_eq!(verify(&key, b"text", &signature), Ok(()));
}
