use paranoid_key_protocol::identity_v3::base58_encode;
use paranoid_key_protocol::network::{DEVNET, MAINNET};
use paranoid_key_protocol::site_login::*;

const ORIGIN: &str = "https://paranoid.global";
const NOW: i64 = 1_800_000_000;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn device(seed: u8) -> vodozemac::Ed25519SecretKey {
    vodozemac::Ed25519SecretKey::from_slice(&[seed; 32])
}

fn public(key: &vodozemac::Ed25519SecretKey) -> [u8; 32] {
    *key.public_key().as_bytes()
}

fn signed(challenge: SiteChallenge, key: &vodozemac::Ed25519SecretKey) -> SiteLogin {
    let mut login = SiteLogin::unsigned(challenge, &MAINNET, "alice_1", &public(key), 3).unwrap();
    login.signature = key.sign(&login.transcript()).to_base64();
    login
}

fn challenge(kind: Kind) -> SiteChallenge {
    SiteChallenge::try_issue(ORIGIN, kind, NOW).unwrap()
}

#[test]
fn a_signed_challenge_verifies_and_names_its_record() {
    let key = device(7);
    let login = signed(challenge(Kind::App), &key);
    let claim = login.verify(&MAINNET, ORIGIN).unwrap();
    assert_eq!(claim.device, public(&key));
    assert_eq!(claim.generation, 3);
    assert_eq!(base58_encode(&claim.record), login.identity);
    // The wire form survives a round trip.
    let wire = serde_json::to_string(&login).unwrap();
    let back: SiteLogin = serde_json::from_str(&wire).unwrap();
    assert_eq!(back, login);
    assert!(wire.contains("\"kind\":\"app\""));
}

#[test]
fn every_signed_field_is_bound() {
    let key = device(7);
    let good = signed(challenge(Kind::App), &key);
    let other = challenge(Kind::App);
    type Edit = Box<dyn Fn(&mut SiteLogin)>;
    let edits: Vec<(&str, Edit)> = vec![
        ("id", Box::new(move |l| l.challenge.id = other.id.clone())),
        (
            "nonce",
            Box::new(|l| l.challenge.nonce = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into()),
        ),
        ("expires", Box::new(|l| l.challenge.expires += 1)),
        ("kind", Box::new(|l| l.challenge.kind = Kind::Browser)),
        ("name", Box::new(|l| l.name = "alice_2".into())),
        ("generation", Box::new(|l| l.record_generation = "4".into())),
        (
            "owner",
            Box::new(|l| l.owner = base58_encode(&public(&device(8)))),
        ),
        (
            "signature",
            Box::new(|l| l.signature = device(8).sign(&l.transcript()).to_base64()),
        ),
    ];
    for (field, edit) in edits {
        let mut login = good.clone();
        edit(&mut login);
        assert!(login.verify(&MAINNET, ORIGIN).is_err(), "{field} not bound");
    }
    // Changing the name without its record address is a mismatch, with it a
    // bad signature.
    let mut login = good.clone();
    login.name = "alice_2".into();
    assert_eq!(login.verify(&MAINNET, ORIGIN), Err("identity_mismatch"));
}

#[test]
fn another_origin_or_network_is_refused() {
    let key = device(7);
    let login = signed(challenge(Kind::App), &key);
    assert_eq!(
        login.verify(&MAINNET, "https://paranoid.example"),
        Err("invalid_challenge")
    );
    assert_eq!(login.verify(&DEVNET, ORIGIN), Err("wrong_network"));
    // A statement made for another network's registry does not verify here
    // even when it is honestly signed.
    let mut devnet =
        SiteLogin::unsigned(challenge(Kind::App), &DEVNET, "alice_1", &public(&key), 3).unwrap();
    devnet.signature = key.sign(&devnet.transcript()).to_base64();
    assert!(devnet.verify(&DEVNET, ORIGIN).is_ok());
    assert_eq!(devnet.verify(&MAINNET, ORIGIN), Err("wrong_network"));
}

#[test]
fn malformed_statements_are_refused() {
    let key = device(7);
    let good = signed(challenge(Kind::App), &key);
    for generation in ["0", "-1", "03", "", "1.0"] {
        let mut login = good.clone();
        login.record_generation = generation.into();
        login.signature = key.sign(&login.transcript()).to_base64();
        assert!(login.verify(&MAINNET, ORIGIN).is_err(), "{generation:?}");
    }
    // The identity point is not a key anyone holds.
    let mut login = good.clone();
    let mut identity = [0u8; 32];
    identity[0] = 1;
    login.owner = base58_encode(&identity);
    assert_eq!(login.verify(&MAINNET, ORIGIN), Err("invalid_owner"));
    // Padded or otherwise non-canonical signatures are refused.
    let mut login = good.clone();
    login.signature.push('=');
    assert_eq!(login.verify(&MAINNET, ORIGIN), Err("invalid_signature"));
    // Unknown fields are refused on the wire.
    let mut wire = serde_json::to_value(&good).unwrap();
    wire["extra"] = 1.into();
    assert!(serde_json::from_value::<SiteLogin>(wire).is_err());
    assert!(
        SiteLogin::unsigned(challenge(Kind::App), &MAINNET, "Alice", &public(&key), 1).is_err()
    );
}

#[test]
fn the_phone_accepts_only_the_challenge_it_expects() {
    let c = challenge(Kind::App);
    assert!(c.acceptable(ORIGIN, Kind::App, NOW));
    assert!(!c.acceptable("https://paranoid.example", Kind::App, NOW));
    assert!(!c.acceptable(ORIGIN, Kind::Browser, NOW));
    // Within the clock tolerance on both sides, not beyond it.
    assert!(c.acceptable(ORIGIN, Kind::App, NOW - CLOCK_SKEW_SECONDS));
    assert!(!c.acceptable(ORIGIN, Kind::App, NOW - CLOCK_SKEW_SECONDS - 1));
    assert!(c.acceptable(
        ORIGIN,
        Kind::App,
        NOW + CHALLENGE_SECONDS + CLOCK_SKEW_SECONDS - 1
    ));
    assert!(!c.acceptable(
        ORIGIN,
        Kind::App,
        NOW + CHALLENGE_SECONDS + CLOCK_SKEW_SECONDS
    ));
    let mut far = c.clone();
    far.expires = i64::MAX;
    assert!(!far.acceptable(ORIGIN, Kind::App, i64::MIN));
    for edit in [
        |c: &mut SiteChallenge| c.id = "not-a-uuid".into(),
        |c: &mut SiteChallenge| c.nonce = "AAAA".into(),
        |c: &mut SiteChallenge| c.nonce.pop().map(|_| ()).unwrap(),
    ] {
        let mut bad = c.clone();
        edit(&mut bad);
        assert!(!bad.acceptable(ORIGIN, Kind::App, NOW));
    }
    // Two challenges never repeat.
    assert_ne!(challenge(Kind::App).nonce, challenge(Kind::App).nonce);
}

#[test]
fn the_issuer_cannot_choose_a_longer_life() {
    // Exactly the protocol's lifetime after the time of issue, whenever that is.
    for now in [0, 1, NOW, i64::MAX - CHALLENGE_SECONDS] {
        let issued = SiteChallenge::try_issue(ORIGIN, Kind::App, now).unwrap();
        assert_eq!(issued.expires, now + CHALLENGE_SECONDS);
        assert!(issued.well_formed());
    }
    // A time of issue whose deadline does not fit, or before the epoch.
    for now in [i64::MAX - CHALLENGE_SECONDS + 1, i64::MAX, -1, i64::MIN] {
        assert_eq!(
            SiteChallenge::try_issue(ORIGIN, Kind::App, now),
            Err("invalid_challenge"),
            "{now}"
        );
    }
    // A phone with an exact clock accepts what the issuer makes, at the
    // moment of issue and until the deadline has passed by its tolerance.
    let issued = SiteChallenge::try_issue(ORIGIN, Kind::App, NOW).unwrap();
    assert!(issued.acceptable(ORIGIN, Kind::App, NOW));
    assert!(issued.acceptable(ORIGIN, Kind::App, NOW + CHALLENGE_SECONDS));
    // A deadline further ahead than the lifetime is one no issuer makes; a
    // service that writes one by hand is refused once it exceeds the
    // phone's own tolerance, which is independent of the issuer's limit.
    let mut long = issued.clone();
    long.expires = NOW + CHALLENGE_SECONDS + CLOCK_SKEW_SECONDS + 1;
    assert!(!long.acceptable(ORIGIN, Kind::App, NOW));
}

#[test]
fn an_app_signs_only_for_its_own_website() {
    assert!(app_origin(APP_ORIGIN));
    assert_eq!(APP_ORIGIN, ORIGIN);
    for foreign in [
        "https://paranoid.global:8443",
        "https://account.paranoid.global",
        "https://paranoid.example",
        "https://paranoid.global/",
        "http://127.0.0.1",
        "http://127.0.0.2:8080",
    ] {
        assert!(!app_origin(foreign), "{foreign}");
    }
    assert_eq!(
        app_origin("http://127.0.0.1:8080"),
        cfg!(feature = "test-network")
    );
}

#[test]
fn origins() {
    for good in [
        "https://paranoid.global",
        "https://account.paranoid.global",
        "https://paranoid.global:8443",
        "https://a-b.example",
    ] {
        assert!(valid_origin(good), "{good}");
    }
    // A loopback address is an origin only in builds for tests.
    assert_eq!(
        valid_origin("http://127.0.0.1:8080"),
        cfg!(feature = "test-network")
    );
    assert!(!valid_origin("http://127.0.0.1"));
    assert!(!valid_origin("http://127.0.0.2:8080"));
    assert!(!valid_origin("http://127.0.0.1:8080/"));
    let long = format!("https://{}.example", "a".repeat(64));
    for bad in [
        "",
        "paranoid.global",
        "http://paranoid.global",
        "https://paranoid.global/",
        "https://paranoid.global/account",
        "https://Paranoid.global",
        "https://paranoid",
        "https://paranoid..global",
        "https://-paranoid.global",
        "https://paranoid.global:",
        "https://paranoid.global:0",
        "https://paranoid.global:080",
        "https://paranoid.global:65536",
        "https://user@paranoid.global",
        "https://paranoid.global?x",
        "https://paranoid.global#x",
        "https://пример.рф",
        long.as_str(),
    ] {
        assert!(!valid_origin(bad), "{bad}");
        assert!(SiteChallenge::try_issue(bad, Kind::App, NOW).is_err());
    }
}

#[test]
fn transcript_matches_the_public_vectors() {
    let vectors: serde_json::Value = serde_json::from_str(include_str!(
        "../../../docs/protocol/site-login-v1-vectors.json"
    ))
    .unwrap();
    let cases = vectors["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 2);
    for case in cases {
        let login: SiteLogin = serde_json::from_value(case["login"].clone()).unwrap();
        let bytes = login.transcript();
        assert_eq!(hex(&bytes), case["transcript_hex"].as_str().unwrap());
        assert_eq!(
            paranoid_key_protocol::digest(&bytes),
            case["sha256"].as_str().unwrap()
        );
        // The vectors are made with the device key of seed [7; 32].
        let key = device(7);
        assert_eq!(base58_encode(&public(&key)), login.owner);
        assert_eq!(key.sign(&bytes).to_base64(), login.signature);
        let net = if case["network"] == "mainnet" {
            &MAINNET
        } else {
            &DEVNET
        };
        let claim = login.verify(net, &login.challenge.origin).unwrap();
        assert_eq!(base58_encode(&claim.record), login.identity);
    }
}

/// Prints the vectors file. Run by hand after a deliberate format change:
/// `cargo test --test site_login print_vectors -- --ignored --nocapture`.
#[test]
#[ignore]
fn print_vectors() {
    let key = device(7);
    let mut cases = Vec::new();
    for (network, net, kind, name, generation, id) in [
        (
            "mainnet",
            &MAINNET,
            Kind::App,
            "alice_1",
            3u64,
            "11111111-1111-4111-8111-111111111111",
        ),
        (
            "devnet",
            &DEVNET,
            Kind::Browser,
            "bob",
            1u64,
            "22222222-2222-4222-8222-222222222222",
        ),
    ] {
        let challenge = SiteChallenge {
            id: id.into(),
            nonce: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into(),
            origin: ORIGIN.into(),
            expires: NOW + CHALLENGE_SECONDS,
            kind,
        };
        let mut login =
            SiteLogin::unsigned(challenge, net, name, &public(&key), generation).unwrap();
        let bytes = login.transcript();
        login.signature = key.sign(&bytes).to_base64();
        cases.push(serde_json::json!({
            "network": network,
            "login": login,
            "transcript_hex": hex(&bytes),
            "sha256": paranoid_key_protocol::digest(&bytes),
        }));
    }
    let file = serde_json::json!({
        "scope": "Transcript and signature primitive only: the device key is the public test key of seed 07 repeated 32 times; the records do not exist in any registry",
        "domain": DOMAIN,
        "fields": ["id", "nonce", "origin", "expires", "kind", "genesis", "program",
                   "identity", "owner", "name", "record_generation"],
        "cases": cases,
    });
    println!("{}", serde_json::to_string_pretty(&file).unwrap());
}

#[test]
fn a_shown_challenge_and_its_link_are_one_thing() {
    // An id with letters, so that another case of it is another text.
    let mut shown = challenge(Kind::Browser);
    shown.id = "1a2b3c4d-1111-4111-8111-11111111abcd".into();
    let link = shown.browser_link().unwrap();
    assert!(link.starts_with("https://paranoid.global/account/in?c="));
    assert!(link.ends_with(&format!(".{}", shown.expires)));
    // No padding, no characters a query would need escaped.
    let query = link.split_once("?c=").unwrap().1;
    assert!(query
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b)));
    assert_eq!(SiteChallenge::from_browser_link(&link).unwrap(), shown);
    // A challenge the phone asks for itself has no link.
    assert_eq!(challenge(Kind::App).browser_link(), None);
    let mut malformed = shown.clone();
    malformed.nonce = "AAAA".into();
    assert_eq!(malformed.browser_link(), None);

    // Only the exact form is read: nothing added, removed or written another way.
    let (id, rest) = query.split_once('.').unwrap();
    let (nonce, expires) = rest.split_once('.').unwrap();
    let origin = "https://paranoid.global/account/in?c=";
    for other in [
        format!("{link}&x=1"),
        format!("{link}#x"),
        format!("{link}.1"),
        format!("{link} "),
        format!("{origin}{id}.{nonce}"),
        format!("{origin}{id}.{nonce}=.{expires}"),
        format!("{origin}{id}.{nonce}.0{expires}"),
        format!("{origin}{id}.{nonce}.+{expires}"),
        format!("{origin}{}.{nonce}.{expires}", id.to_uppercase()),
        format!("https://paranoid.global/account/in?d={query}"),
        format!("https://paranoid.global/account/?c={query}"),
        format!("https://paranoid.global/account/in/?c={query}"),
        String::new(),
    ] {
        assert_eq!(
            SiteChallenge::from_browser_link(&other),
            Err("invalid_link"),
            "{other}"
        );
    }
    // Another website's link reads as that website's challenge: the phone
    // refuses it when it checks the origin it was built for.
    let foreign = link.replace("paranoid.global", "paranoid.example");
    let read = SiteChallenge::from_browser_link(&foreign).unwrap();
    assert!(!read.acceptable(ORIGIN, Kind::Browser, NOW));
    assert!(shown.acceptable(ORIGIN, Kind::Browser, NOW));
    assert!(!shown.acceptable(ORIGIN, Kind::App, NOW));
}
