use paranoid_key_protocol::account_photo_v1::{AccountPhoto, Asked};
use paranoid_key_protocol::identity_v3::base58_encode;
use paranoid_key_protocol::network::{DEVNET, MAINNET};
use paranoid_key_protocol::service_sign_in::*;
use paranoid_key_protocol::site_login::{self, Kind, SiteChallenge, SiteLogin, APP_ORIGIN};

const ORIGIN: &str = "https://console.example";
const NOW: i64 = 1_800_000_000;
const NONCE: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn device(seed: u8) -> vodozemac::Ed25519SecretKey {
    vodozemac::Ed25519SecretKey::from_slice(&[seed; 32])
}

fn public(key: &vodozemac::Ed25519SecretKey) -> [u8; 32] {
    *key.public_key().as_bytes()
}

fn challenge() -> ServiceChallenge {
    ServiceChallenge::try_issue(ORIGIN, NOW).unwrap()
}

fn signed(challenge: ServiceChallenge, key: &vodozemac::Ed25519SecretKey) -> ServiceSignIn {
    let mut s = ServiceSignIn::unsigned(challenge, &MAINNET, "alice_1", &public(key), 3).unwrap();
    s.signature = key.sign(&s.transcript()).to_base64();
    s
}

#[test]
fn a_signed_challenge_verifies_and_names_its_record() {
    let key = device(7);
    let sign_in = signed(challenge(), &key);
    let claim = sign_in.verify(&MAINNET, ORIGIN).unwrap();
    assert_eq!(claim.device, public(&key));
    assert_eq!(claim.generation, 3);
    assert_eq!(base58_encode(&claim.record), sign_in.identity);
    let wire = serde_json::to_string(&sign_in).unwrap();
    let back: ServiceSignIn = serde_json::from_str(&wire).unwrap();
    assert_eq!(back, sign_in);
}

#[test]
fn every_signed_field_is_bound() {
    let key = device(7);
    let good = signed(challenge(), &key);
    let other = challenge();
    type Edit = Box<dyn Fn(&mut ServiceSignIn)>;
    let edits: Vec<(&str, Edit)> = vec![
        ("id", Box::new(move |s| s.challenge.id = other.id.clone())),
        ("nonce", Box::new(|s| s.challenge.nonce = NONCE.into())),
        ("expires", Box::new(|s| s.challenge.expires += 1)),
        ("name", Box::new(|s| s.name = "alice_2".into())),
        ("generation", Box::new(|s| s.record_generation = "4".into())),
        (
            "owner",
            Box::new(|s| s.owner = base58_encode(&public(&device(8)))),
        ),
        (
            "signature",
            Box::new(|s| s.signature = device(8).sign(&s.transcript()).to_base64()),
        ),
    ];
    for (field, edit) in edits {
        let mut s = good.clone();
        edit(&mut s);
        assert!(s.verify(&MAINNET, ORIGIN).is_err(), "{field} not bound");
    }
    // The origin is bound too: the same statement moved to another origin
    // does not verify there.
    let mut moved = good.clone();
    moved.challenge.origin = "https://other.example".into();
    assert_eq!(
        moved.verify(&MAINNET, "https://other.example"),
        Err("invalid_signature")
    );
}

#[test]
fn another_origin_or_network_is_refused() {
    let key = device(7);
    let sign_in = signed(challenge(), &key);
    assert_eq!(
        sign_in.verify(&MAINNET, "https://other.example"),
        Err("invalid_challenge")
    );
    assert_eq!(sign_in.verify(&DEVNET, ORIGIN), Err("wrong_network"));
    let mut devnet =
        ServiceSignIn::unsigned(challenge(), &DEVNET, "alice_1", &public(&key), 3).unwrap();
    devnet.signature = key.sign(&devnet.transcript()).to_base64();
    assert!(devnet.verify(&DEVNET, ORIGIN).is_ok());
    assert_eq!(devnet.verify(&MAINNET, ORIGIN), Err("wrong_network"));
}

#[test]
fn malformed_statements_are_refused() {
    let key = device(7);
    let good = signed(challenge(), &key);
    for generation in ["0", "-1", "03", "", "1.0"] {
        let mut s = good.clone();
        s.record_generation = generation.into();
        s.signature = key.sign(&s.transcript()).to_base64();
        assert!(s.verify(&MAINNET, ORIGIN).is_err(), "{generation:?}");
    }
    let mut s = good.clone();
    let mut identity = [0u8; 32];
    identity[0] = 1;
    s.owner = base58_encode(&identity);
    assert_eq!(s.verify(&MAINNET, ORIGIN), Err("invalid_owner"));
    let mut s = good.clone();
    s.signature.push('=');
    assert_eq!(s.verify(&MAINNET, ORIGIN), Err("invalid_signature"));
    let mut wire = serde_json::to_value(&good).unwrap();
    wire["extra"] = 1.into();
    assert!(serde_json::from_value::<ServiceSignIn>(wire).is_err());
    let mut wire = serde_json::to_value(&good).unwrap();
    wire["challenge"]["kind"] = "browser".into();
    assert!(serde_json::from_value::<ServiceSignIn>(wire).is_err());
    assert!(ServiceSignIn::unsigned(challenge(), &MAINNET, "Alice", &public(&key), 1).is_err());
}

#[test]
fn origins() {
    for good in [
        "https://console.example",
        "https://a-b.example",
        "https://xn--e1afmkfd.xn--p1ai",
        "https://console.example:8443",
        "https://www.paranoid.global",
        "https://paranoid.global:8443",
    ] {
        assert!(canonical_origin(good), "{good}");
        assert!(ServiceChallenge::try_issue(good, NOW).is_ok());
        // The URL parser of the apps' HTTP client reads it as this very
        // origin, and the link as a URL of it.
        let url = url::Url::parse(good).unwrap();
        assert_eq!(url.origin().ascii_serialization(), good, "{good}");
        let link = ServiceChallenge::try_issue(good, NOW)
            .unwrap()
            .link()
            .unwrap();
        let url = url::Url::parse(&link).unwrap();
        assert_eq!(url.as_str(), link);
        assert_eq!(url.origin().ascii_serialization(), good);
        assert_eq!(url.path(), "/paranoid/v1/sign-in");
    }
    assert_eq!(
        canonical_origin("http://127.0.0.1:8080"),
        cfg!(feature = "test-network")
    );
    // Not even in a build for tests: the URL parser drops a default port.
    assert!(!canonical_origin("http://127.0.0.1:80"));
    let long = format!("https://{}.example", "a".repeat(64));
    let longest = format!("https://{}.example", vec!["a".repeat(63); 4].join("."));
    for bad in [
        // The website's origin is never one of these.
        APP_ORIGIN,
        "",
        "console.example",
        "http://console.example",
        "https://console.example/",
        "https://console.example/paranoid",
        "https://Console.example",
        "https://console",
        "https://localhost",
        "https://console..example",
        "https://console.example.",
        "https://-console.example",
        "https://console-.example",
        "https://console.example:",
        "https://console.example:443",
        "https://console.example:0",
        "https://console.example:080",
        "https://console.example:65536",
        "https://user@console.example",
        "https://console.example?x",
        "https://console.example#x",
        "https://192.0.2.1",
        "https://192.0.2.1:8443",
        "https://192.0.2.0x1",
        // Not valid Punycode: the URL parser refuses it.
        "https://xn--0.example",
        "https://console.xn--0",
        "https://192.0.2.0x",
        "https://console.0x10",
        "https://console.1example",
        "https://console.123",
        "https://[::1]",
        "https://пример.рф",
        "https://console_1.example",
        "http://127.0.0.1",
        "http://127.0.0.2:8080",
        long.as_str(),
        longest.as_str(),
    ] {
        assert!(!canonical_origin(bad), "{bad}");
        assert!(ServiceChallenge::try_issue(bad, NOW).is_err(), "{bad}");
    }
}

#[test]
fn the_issuer_cannot_choose_a_longer_life() {
    for now in [0, 1, NOW, i64::MAX - CHALLENGE_SECONDS] {
        let issued = ServiceChallenge::try_issue(ORIGIN, now).unwrap();
        assert_eq!(issued.expires, now + CHALLENGE_SECONDS);
        assert!(issued.well_formed());
    }
    for now in [i64::MAX - CHALLENGE_SECONDS + 1, i64::MAX, -1, i64::MIN] {
        assert_eq!(
            ServiceChallenge::try_issue(ORIGIN, now),
            Err("invalid_challenge"),
            "{now}"
        );
    }
    assert_ne!(challenge().nonce, challenge().nonce);
    assert_ne!(challenge().id, challenge().id);
}

#[test]
fn the_phone_accepts_only_a_fresh_well_formed_challenge() {
    let c = challenge();
    assert!(c.acceptable(NOW));
    assert!(c.acceptable(NOW - CLOCK_SKEW_SECONDS));
    assert!(!c.acceptable(NOW - CLOCK_SKEW_SECONDS - 1));
    assert!(c.acceptable(NOW + CHALLENGE_SECONDS + CLOCK_SKEW_SECONDS - 1));
    assert!(!c.acceptable(NOW + CHALLENGE_SECONDS + CLOCK_SKEW_SECONDS));
    let mut far = c.clone();
    far.expires = i64::MAX;
    assert!(!far.acceptable(i64::MIN));
    let mut website = c.clone();
    website.origin = APP_ORIGIN.into();
    assert!(!website.acceptable(NOW));
    assert_eq!(website.link(), None);
    assert_eq!(website.comparison_code(), None);
    for edit in [
        |c: &mut ServiceChallenge| c.id = "not-a-uuid".into(),
        |c: &mut ServiceChallenge| c.id = "1A2B3C4D-1111-4111-8111-11111111ABCD".into(),
        |c: &mut ServiceChallenge| c.nonce = "AAAA".into(),
        |c: &mut ServiceChallenge| c.nonce.pop().map(|_| ()).unwrap(),
        |c: &mut ServiceChallenge| c.expires = -1,
    ] {
        let mut bad = c.clone();
        edit(&mut bad);
        assert!(!bad.acceptable(NOW));
    }
}

#[test]
fn a_shown_challenge_and_its_link_are_one_thing() {
    let mut shown = challenge();
    shown.id = "1a2b3c4d-1111-4111-8111-11111111abcd".into();
    let link = shown.link().unwrap();
    assert!(link.starts_with("https://console.example/paranoid/v1/sign-in?c="));
    let query = link.split_once("?c=").unwrap().1;
    assert!(query
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b)));
    assert_eq!(ServiceChallenge::from_link(&link).unwrap(), shown);

    let (id, rest) = query.split_once('.').unwrap();
    let (nonce, expires) = rest.split_once('.').unwrap();
    let base = "https://console.example/paranoid/v1/sign-in?c=";
    for other in [
        format!("{link}&x=1"),
        format!("{link}#x"),
        format!("{link}.1"),
        format!("{link} "),
        format!(" {link}"),
        format!("{base}{id}.{nonce}"),
        format!("{base}{id}.{nonce}=.{expires}"),
        format!("{base}{id}.{nonce}.0{expires}"),
        format!("{base}{id}.{nonce}.+{expires}"),
        format!("{base}{}.{nonce}.{expires}", id.to_uppercase()),
        format!("https://console.example/paranoid/v1/sign-in?d={query}"),
        format!("https://console.example/paranoid/sign-in?c={query}"),
        format!("https://console.example/paranoid/v1/sign-in/?c={query}"),
        format!("https://console.example:443/paranoid/v1/sign-in?c={query}"),
        format!("https://CONSOLE.example/paranoid/v1/sign-in?c={query}"),
        format!("https://console.example/x/paranoid/v1/sign-in?c={query}"),
        format!("https://u@console.example/paranoid/v1/sign-in?c={query}"),
        format!("http://console.example/paranoid/v1/sign-in?c={query}"),
        // The website's origin, even in this form.
        format!("{APP_ORIGIN}/paranoid/v1/sign-in?c={query}"),
        // A website link is not one of these, and the other way round.
        format!("https://console.example/account/in?c={query}"),
        "x".repeat(10_000),
        String::new(),
    ] {
        assert_eq!(
            ServiceChallenge::from_link(&other),
            Err("invalid_link"),
            "{other}"
        );
    }
    assert!(SiteChallenge::from_browser_link(&link).is_err());
    let mut site = SiteChallenge::try_issue(APP_ORIGIN, Kind::Browser, NOW).unwrap();
    site.id = shown.id.clone();
    assert_eq!(
        ServiceChallenge::from_link(&site.browser_link().unwrap()),
        Err("invalid_link")
    );
}

#[test]
fn the_comparison_code_is_six_digits_of_the_whole_challenge() {
    let c = challenge();
    let code = c.comparison_code().unwrap();
    assert_eq!(code.len(), 6);
    assert!(code.bytes().all(|b| b.is_ascii_digit()));
    assert_eq!(c.comparison_code().unwrap(), code);
    let read = ServiceChallenge::from_link(&c.link().unwrap()).unwrap();
    assert_eq!(read.comparison_code().unwrap(), code);
    // Different challenges give different codes, apart from rare collisions.
    let codes: std::collections::HashSet<String> = (0..64)
        .map(|_| challenge().comparison_code().unwrap())
        .collect();
    assert!(codes.len() > 60);
}

/// No signature of one kind of statement stands for another: a sign-in at a
/// service, a website sign-in and a profile photo statement each have their
/// own label, so the same key over the same challenge and record makes three
/// different transcripts, and none verifies as another.
#[test]
fn statements_of_other_kinds_are_refused_both_ways() {
    let key = device(7);
    let service = signed(challenge(), &key);

    // A website sign-in that copies every field of the service statement.
    let site_challenge = SiteChallenge {
        id: service.challenge.id.clone(),
        nonce: service.challenge.nonce.clone(),
        origin: APP_ORIGIN.into(),
        expires: service.challenge.expires,
        kind: Kind::Browser,
    };
    let mut site =
        SiteLogin::unsigned(site_challenge, &MAINNET, "alice_1", &public(&key), 3).unwrap();
    site.signature = key.sign(&site.transcript()).to_base64();
    site.verify(&MAINNET, APP_ORIGIN).unwrap();
    assert_ne!(site.transcript(), service.transcript());

    // The service's signature on the website statement, and the other way.
    let mut forged_site = site.clone();
    forged_site.signature = service.signature.clone();
    assert_eq!(
        forged_site.verify(&MAINNET, APP_ORIGIN),
        Err("invalid_signature")
    );
    let mut forged_service = service.clone();
    forged_service.signature = site.signature.clone();
    assert_eq!(
        forged_service.verify(&MAINNET, ORIGIN),
        Err("invalid_signature")
    );
    // Even with the website's origin written in, a service statement is
    // refused before any signature is looked at, and the website does not
    // take the shape of one.
    let mut at_website = service.clone();
    at_website.challenge.origin = APP_ORIGIN.into();
    at_website.signature = key.sign(&at_website.transcript()).to_base64();
    assert_eq!(
        at_website.verify(&MAINNET, APP_ORIGIN),
        Err("invalid_challenge")
    );
    assert!(
        serde_json::from_value::<SiteLogin>(serde_json::to_value(&at_website).unwrap()).is_err()
    );
    assert!(serde_json::from_value::<ServiceSignIn>(serde_json::to_value(&site).unwrap()).is_err());

    // The same for the profile photo statement, both ways.
    let app_challenge = SiteChallenge::try_issue(APP_ORIGIN, Kind::App, NOW).unwrap();
    let login = SiteLogin::unsigned(app_challenge, &MAINNET, "alice_1", &public(&key), 3).unwrap();
    let mut photo = AccountPhoto::unsigned(login, &Asked::Get);
    photo.signature = key.sign(&photo.transcript()).to_base64();
    photo.verify(&MAINNET, APP_ORIGIN).unwrap();
    let mut forged_photo = photo.clone();
    forged_photo.signature = service.signature.clone();
    assert!(forged_photo.verify(&MAINNET, APP_ORIGIN).is_err());
    let mut from_photo = service.clone();
    from_photo.signature = photo.signature.clone();
    assert_eq!(
        from_photo.verify(&MAINNET, ORIGIN),
        Err("invalid_signature")
    );

    // The labels themselves differ, and none is a prefix of another.
    for (a, b) in [
        (DOMAIN, site_login::DOMAIN),
        (DOMAIN, paranoid_key_protocol::account_photo_v1::DOMAIN),
        (DOMAIN, CODE_DOMAIN),
    ] {
        assert_ne!(a, b);
    }
    // The transcript opens with the length of the label: its first byte is
    // zero, which no Solana message begins with (a message needs a signer).
    assert_eq!(service.transcript()[0], 0);
}

#[test]
fn transcript_matches_the_public_vectors() {
    let vectors: serde_json::Value = serde_json::from_str(include_str!(
        "../../../docs/protocol/service-sign-in-v1-vectors.json"
    ))
    .unwrap();
    assert_eq!(vectors["domain"], DOMAIN);
    assert_eq!(vectors["code_domain"], CODE_DOMAIN);
    let cases = vectors["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 2);
    let key = device(7);
    for case in cases {
        let sign_in: ServiceSignIn = serde_json::from_value(case["sign_in"].clone()).unwrap();
        let bytes = sign_in.transcript();
        assert_eq!(hex(&bytes), case["transcript_hex"].as_str().unwrap());
        assert_eq!(
            paranoid_key_protocol::digest(&bytes),
            case["sha256"].as_str().unwrap()
        );
        assert_eq!(base58_encode(&public(&key)), sign_in.owner);
        assert_eq!(key.sign(&bytes).to_base64(), sign_in.signature);
        assert_eq!(
            sign_in.challenge.link().unwrap(),
            case["link"].as_str().unwrap()
        );
        assert_eq!(
            ServiceChallenge::from_link(case["link"].as_str().unwrap()).unwrap(),
            sign_in.challenge
        );
        assert_eq!(
            sign_in.challenge.comparison_code().unwrap(),
            case["comparison_code"].as_str().unwrap()
        );
        let net = if case["network"] == "mainnet" {
            &MAINNET
        } else {
            &DEVNET
        };
        let claim = sign_in.verify(net, &sign_in.challenge.origin).unwrap();
        assert_eq!(base58_encode(&claim.record), sign_in.identity);
    }
}

/// Prints the vectors file. Run by hand after a deliberate format change:
/// `cargo test --test service_sign_in print_vectors -- --ignored --nocapture`.
#[test]
#[ignore]
fn print_vectors() {
    let key = device(7);
    let mut cases = Vec::new();
    for (network, net, origin, name, generation, id) in [
        (
            "mainnet",
            &MAINNET,
            "https://console.example",
            "alice_1",
            3u64,
            "11111111-1111-4111-8111-111111111111",
        ),
        (
            "devnet",
            &DEVNET,
            "https://xn--e1afmkfd.example:8443",
            "bob",
            1u64,
            "22222222-2222-4222-8222-222222222222",
        ),
    ] {
        let challenge = ServiceChallenge {
            id: id.into(),
            nonce: NONCE.into(),
            origin: origin.into(),
            expires: NOW + CHALLENGE_SECONDS,
        };
        let mut sign_in =
            ServiceSignIn::unsigned(challenge, net, name, &public(&key), generation).unwrap();
        let bytes = sign_in.transcript();
        sign_in.signature = key.sign(&bytes).to_base64();
        cases.push(serde_json::json!({
            "network": network,
            "link": sign_in.challenge.link().unwrap(),
            "comparison_code": sign_in.challenge.comparison_code().unwrap(),
            "sign_in": sign_in,
            "transcript_hex": hex(&bytes),
            "sha256": paranoid_key_protocol::digest(&bytes),
        }));
    }
    let file = serde_json::json!({
        "scope": "Transcript, link, comparison code and signature primitive only: the device key is the public test key of seed 07 repeated 32 times; the origins and records do not exist",
        "domain": DOMAIN,
        "code_domain": CODE_DOMAIN,
        "fields": ["id", "nonce", "origin", "expires", "genesis", "program",
                   "identity", "owner", "name", "record_generation"],
        "cases": cases,
    });
    println!("{}", serde_json::to_string_pretty(&file).unwrap());
}
