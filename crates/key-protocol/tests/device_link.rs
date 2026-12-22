//! The binding of a linked device (docs/protocol/devices.md).
use paranoid_key_protocol::device_link_v1::*;
use paranoid_key_protocol::devices_v1::DeviceList;
use paranoid_key_protocol::identity_v3::{base58_decode32, base58_encode};
use paranoid_key_protocol::network::MAINNET;
use paranoid_key_protocol::registry_v2::name_address;
use paranoid_key_protocol::{digest, Identity};
use vodozemac::Ed25519SecretKey;

const REALM: &str = "https://203.0.113.7:38444";
const PIN: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const NOW: i64 = 1_800_000_000;

fn key(seed: u8) -> Ed25519SecretKey {
    Ed25519SecretKey::from_slice(&[seed; 32])
}

fn device() -> Identity {
    Identity::create(REALM, PIN, "curve", "prekey").unwrap()
}

fn request(d: &Identity) -> LinkRequest {
    let program = MAINNET.v2.as_ref().unwrap().program;
    let record = name_address(&base58_decode32(program).unwrap(), "alice_1").unwrap();
    LinkRequest {
        genesis: MAINNET.genesis.into(),
        program: program.into(),
        identity: base58_encode(&record.0),
        owner: base58_encode(key(7).public_key().as_bytes()),
        main: "1".repeat(64),
        key: key(8).public_key().to_base64(),
        credential_object: d.credential.clone(),
    }
}

fn issue(r: &LinkRequest) -> LinkChallenge {
    let epoch = uuid::Uuid::new_v4().to_string();
    LinkChallenge::try_issue(r, REALM, PIN, &epoch, NOW + 60).unwrap()
}

fn prove(challenge: LinkChallenge, link: &Ed25519SecretKey, d: &Identity) -> LinkProof {
    let auth = Ed25519SecretKey::from_base64(&d.auth_secret).unwrap();
    LinkProof {
        link_signature: link.sign(&challenge.transcript(LinkRole::Link)).to_base64(),
        device_signature: auth
            .sign(&challenge.transcript(LinkRole::Device))
            .to_base64(),
        challenge,
    }
}

fn list(r: &LinkRequest, devices: Vec<String>) -> DeviceList {
    DeviceList {
        genesis: r.genesis.clone(),
        program: r.program.clone(),
        identity: r.identity.clone(),
        owner: r.owner.clone(),
        record_generation: 1,
        realm: REALM.into(),
        pin: PIN.into(),
        account: r.main.clone(),
        version: 1,
        signed: NOW as u64,
        leaves: false,
        devices,
        removed: vec![],
        signature: String::new(),
    }
}

#[test]
fn a_binding_holds_for_the_listed_key_and_the_credential_it_names() {
    let d = device();
    let r = request(&d);
    assert_eq!(r.validate(&MAINNET, REALM, PIN), Ok(()));
    let ch = issue(&r);
    assert!(ch.matches_request(&MAINNET, &r, REALM, PIN, NOW));
    let proof = prove(ch.clone(), &key(8), &d);
    let allowed = list(&r, vec![r.key.clone()]);
    assert_eq!(proof.verify(&allowed, &d.credential), Ok(()));
    let text = serde_json::to_string(&proof).unwrap();
    assert_eq!(serde_json::from_str::<LinkProof>(&text).unwrap(), proof);

    assert_eq!(
        proof.verify(&list(&r, vec![]), &d.credential),
        Err("link_not_listed")
    );
    assert_eq!(
        proof.verify(&allowed, &device().credential),
        Err("link_mismatch")
    );
    // Neither key stands in for the other, nor a stranger's for either.
    let mut swapped = proof.clone();
    std::mem::swap(&mut swapped.link_signature, &mut swapped.device_signature);
    assert_eq!(
        swapped.verify(&allowed, &d.credential),
        Err("link_signature")
    );
    assert_eq!(
        prove(ch, &key(9), &d).verify(&allowed, &d.credential),
        Err("link_signature")
    );
    // One key in two roles, though every signature holds.
    let auth = Ed25519SecretKey::from_base64(&d.auth_secret).unwrap();
    let mut both = issue(&r);
    both.key = d.credential.auth.clone();
    let reused = prove(both, &auth, &d);
    assert_eq!(
        reused.verify(&list(&r, vec![d.credential.auth.clone()]), &d.credential),
        Err("key_reuse")
    );
    // A list of another person, server or main phone.
    type Change = fn(&mut DeviceList);
    let changes: [Change; 5] = [
        |l| l.account = "2".repeat(64),
        |l| l.owner = l.identity.clone(),
        |l| l.identity = l.owner.clone(),
        |l| l.realm.push('1'),
        |l| l.pin = "b".repeat(64),
    ];
    for change in changes {
        let mut other = allowed.clone();
        change(&mut other);
        assert_eq!(proof.verify(&other, &d.credential), Err("link_mismatch"));
    }
}

#[test]
fn every_field_of_the_challenge_is_signed_and_checked() {
    let d = device();
    let r = request(&d);
    let ch = issue(&r);
    let good = prove(ch.clone(), &key(8), &d);
    let value = serde_json::to_value(&ch).unwrap();
    for (field, old) in value.as_object().unwrap() {
        let mut other = value.clone();
        other[field] = match old.as_i64() {
            Some(n) => (n + 1).into(),
            None => format!("{}x", old.as_str().unwrap()).into(),
        };
        let other: LinkChallenge = serde_json::from_value(other).unwrap();
        for role in [LinkRole::Link, LinkRole::Device] {
            assert_ne!(other.transcript(role), ch.transcript(role), "{field}");
        }
        // The expiry is the server's to choose, within its lifetime.
        if field != "expires" {
            assert!(
                !other.matches_request(&MAINNET, &r, REALM, PIN, NOW),
                "{field}"
            );
        }
        let forged = LinkProof {
            challenge: other,
            ..good.clone()
        };
        assert!(forged.verify_signatures(&d.credential).is_err(), "{field}");
    }
    assert!(!ch.matches_request(&MAINNET, &r, REALM, PIN, NOW - 1000));
    assert!(!ch.matches_request(&MAINNET, &r, REALM, PIN, NOW + 1000));
}

#[test]
fn a_request_with_a_key_in_two_roles_or_foreign_pins_is_refused() {
    let d = device();
    type Change = fn(&mut LinkRequest);
    let refused: [(&str, Change); 9] = [
        ("key_reuse", |r| r.key = r.credential_object.auth.clone()),
        ("key_reuse", |r| r.key = r.credential_object.root.clone()),
        ("key_reuse", |r| r.key = key(7).public_key().to_base64()),
        ("key_reuse", |r| {
            r.main = r.credential_object.account.clone()
        }),
        ("link_invalid", |r| r.key.push('=')),
        ("link_invalid", |r| r.main = "1".into()),
        ("link_invalid", |r| r.genesis = r.program.clone()),
        ("link_invalid", |r| r.owner = "1".repeat(32)),
        ("invalid_credential", |r| {
            r.credential_object.device = "x".into()
        }),
    ];
    for (code, change) in refused {
        let mut r = request(&d);
        change(&mut r);
        assert_eq!(r.validate(&MAINNET, REALM, PIN), Err(code));
    }
    assert_eq!(
        request(&d).validate(&MAINNET, "https://203.0.113.8:1", PIN),
        Err("wrong_server")
    );
}

#[test]
fn a_device_leaves_one_main_phone_on_one_server() {
    let mut leave = Leave {
        main: "1".repeat(64),
        key: key(8).public_key().to_base64(),
        signature: String::new(),
    };
    leave.signature = key(8).sign(&leave.transcript(REALM, PIN)).to_base64();
    assert_eq!(leave.verify(REALM, PIN), Ok(()));
    assert!(leave.verify(REALM, &"b".repeat(64)).is_err());
    assert!(leave.verify("https://203.0.113.8:1", PIN).is_err());
    let mut other = leave.clone();
    other.main = "2".repeat(64);
    assert_eq!(other.verify(REALM, PIN), Err("link_signature"));
    let mut other = leave;
    other.key = key(9).public_key().to_base64();
    assert_eq!(other.verify(REALM, PIN), Err("link_signature"));
}

/// The bytes other implementations have to produce.
#[test]
fn the_transcripts_do_not_change() {
    let c = LinkChallenge {
        id: "id".into(),
        nonce: "nonce".into(),
        epoch: "epoch".into(),
        expires: 60,
        realm: "realm".into(),
        pin: "pin".into(),
        genesis: "genesis".into(),
        program: "program".into(),
        identity: "identity".into(),
        owner: "owner".into(),
        main: "main".into(),
        key: "key".into(),
        account: "account".into(),
        device: "device".into(),
        credential_fingerprint: "fingerprint".into(),
    };
    let leave = Leave {
        main: "main".into(),
        key: "key".into(),
        signature: String::new(),
    };
    assert_eq!(
        [
            digest(&c.transcript(LinkRole::Link)),
            digest(&c.transcript(LinkRole::Device)),
            digest(&leave.transcript("realm", "pin")),
        ],
        [
            "12455db79ff5d86cf386a3e53568f8e920855d1ae40d835ff21dee71d3867a08",
            "bdca0ca863a8f9e7d1ce0e4202c15684d9db1cb3a9499337f6a11724c520d025",
            "77ce8a0a3c55ea088775b1ba065ce654c831bb8e7c8a9f95e83c00f56372b769"
        ]
    );
}
