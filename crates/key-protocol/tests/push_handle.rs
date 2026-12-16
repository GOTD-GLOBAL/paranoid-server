use paranoid_key_protocol::push_handle::*;

fn target() -> WakeTarget {
    WakeTarget {
        platform: Platform::Apns,
        environment: Environment::Production,
        kind: Kind::Message,
        token: "a".repeat(64),
        server: "203.0.113.7".into(),
        tag: "0123456789abcdef".into(),
        expires: None,
    }
}

#[test]
fn seal_open_round_trip() {
    let secret = [7u8; 32];
    let handle = seal(3, &public_key(&secret), &target()).unwrap();
    assert_eq!(key_id(&handle), Some(3));
    assert!(open(&secret, &handle).unwrap() == target());
    // Two seals of the same target differ.
    assert_ne!(handle, seal(3, &public_key(&secret), &target()).unwrap());
}

#[test]
fn wrong_key_or_tampering_fails() {
    let secret = [7u8; 32];
    let handle = seal(3, &public_key(&secret), &target()).unwrap();
    assert!(open(&[8u8; 32], &handle).is_err());
    let mut raw = handle.into_bytes();
    let last = raw.len() - 2;
    raw[last] = if raw[last] == b'A' { b'B' } else { b'A' };
    assert!(open(&secret, std::str::from_utf8(&raw).unwrap()).is_err());
    // The key id is authenticated.
    let handle = seal(3, &public_key(&secret), &target()).unwrap();
    let mut raw = base64_decode(&handle);
    raw[4] = 4;
    assert!(open(&secret, &base64_encode(&raw)).is_err());
    assert!(open(&secret, "").is_err());
    assert!(open(&secret, "not base64!").is_err());
}

#[test]
fn invalid_targets_are_refused() {
    let key = public_key(&[7u8; 32]);
    let mut t = target();
    t.server = "example.org".into();
    assert!(seal(1, &key, &t).is_err());
    let mut t = target();
    t.tag = "XYZ".into();
    assert!(seal(1, &key, &t).is_err());
    let mut t = target();
    t.token = String::new();
    assert!(seal(1, &key, &t).is_err());
    let mut t = target();
    t.platform = Platform::Fcm;
    t.environment = Environment::Sandbox;
    assert!(seal(1, &key, &t).is_err());
    let mut t = target();
    t.platform = Platform::Hms;
    t.environment = Environment::Sandbox;
    assert!(seal(1, &key, &t).is_err());
    assert!(seal(1, &[0u8; 32], &target()).is_err());
    // Only a direct handle ends by itself (ADR-0036).
    let mut t = target();
    t.expires = Some(1);
    assert!(seal(1, &key, &t).is_err());
}

#[test]
fn a_huawei_target_round_trips_and_never_ends() {
    let secret = [7u8; 32];
    let mut t = target();
    t.platform = Platform::Hms;
    t.token = "IQAAAACy0abcDEF_huawei-token".into();
    let handle = seal(1, &public_key(&secret), &t).unwrap();
    assert!(open(&secret, &handle).unwrap() == t);
    t.expires = Some(1_900_000_000);
    assert!(seal(1, &public_key(&secret), &t).is_err());
}

#[test]
fn a_direct_target_names_a_channel_and_its_end() {
    let secret = [7u8; 32];
    let channel = [1u8; 32];
    let mut t = target();
    t.platform = Platform::Direct;
    t.token = channel_id(&channel);
    t.expires = Some(1_900_000_000);
    let handle = seal(3, &public_key(&secret), &t).unwrap();
    assert!(open(&secret, &handle).unwrap() == t);
    // The identifier is a hash of the secret, never the secret.
    assert_eq!(
        channel_id(&channel),
        "9d16130ed997c194830e150f5b42ae3f904252bb5babad9bded0930a0d3c9087"
    );
    assert_ne!(channel_id(&channel), channel_id(&[2u8; 32]));
    for broken in [
        WakeTarget {
            expires: None,
            ..t.clone()
        },
        WakeTarget {
            token: "A".repeat(64),
            ..t.clone()
        },
        WakeTarget {
            token: "ab".repeat(31),
            ..t.clone()
        },
        WakeTarget {
            environment: Environment::Sandbox,
            ..t.clone()
        },
    ] {
        assert!(seal(3, &public_key(&secret), &broken).is_err());
    }
}

fn base64_decode(s: &str) -> Vec<u8> {
    use base64::Engine;
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(s)
        .unwrap()
}
fn base64_encode(b: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b)
}
