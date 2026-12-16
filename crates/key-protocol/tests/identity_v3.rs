use paranoid_key_protocol::identity_v3::{
    base58_decode32, base58_encode, parse_generation, ChallengeRequestV3, IdentityChallengeV3,
    ProofRole, Purpose,
};
use paranoid_key_protocol::network::DEVNET;
use paranoid_key_protocol::Identity;
const GENESIS: &str = DEVNET.genesis;
/// A program that is not the registry: the first registry program of Devnet.
const PROGRAM: &str = "C8e5quz3JqepRZ4Mgj4L6PctGfdFpEo52t66WPBpgvas";

/// Address of the name's record in the Devnet registry v2 program.
fn record_of(name: &str) -> String {
    let program = base58_decode32(DEVNET.v2.as_ref().unwrap().program).unwrap();
    base58_encode(
        &paranoid_key_protocol::registry_v2::name_address(&program, name)
            .unwrap()
            .0,
    )
}

const REALM: &str = "https://auth-fixture.invalid:38444";

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn generation_is_canonical_bounded_decimal() {
    assert_eq!(parse_generation("0"), Ok(0));
    assert_eq!(parse_generation("1"), Ok(1));
    assert_eq!(parse_generation("9223372036854775807"), Ok(i64::MAX));
    for invalid in [
        "",
        "00",
        "01",
        "+1",
        "-1",
        " 1",
        "1 ",
        "1.0",
        "1e0",
        "１",
        "9223372036854775808",
        "99999999999999999999",
    ] {
        assert!(parse_generation(invalid).is_err(), "accepted {invalid:?}");
    }
}

#[test]
fn transcript_matches_independent_public_vectors() {
    let vectors: serde_json::Value = serde_json::from_str(include_str!(
        "../../../docs/protocol/identity-login-v3-vectors.json"
    ))
    .unwrap();
    for case in vectors["cases"].as_array().unwrap() {
        let mut data = case["challenge"].clone();
        data["expires"] = data["expires"]
            .as_str()
            .unwrap()
            .parse::<i64>()
            .unwrap()
            .into();
        let challenge: IdentityChallengeV3 = serde_json::from_value(data).unwrap();
        let role = if case["role"] == "owner" {
            ProofRole::Owner
        } else {
            ProofRole::Device
        };
        let bytes = challenge.transcript(role).unwrap();
        assert_eq!(hex(&bytes), case["transcript_hex"].as_str().unwrap());
        assert_eq!(
            paranoid_key_protocol::digest(&bytes),
            case["sha256"].as_str().unwrap()
        );
        paranoid_key_protocol::verify(
            case["public_key"].as_str().unwrap(),
            &bytes,
            case["signature"].as_str().unwrap(),
        )
        .unwrap();
    }
}

#[test]
fn base58_is_exact_32_byte_canonical() {
    for text in [PROGRAM, GENESIS, "11111111111111111111111111111111"] {
        assert_eq!(base58_encode(&base58_decode32(text).unwrap()), text);
    }
    for bad in [
        "",
        "0",
        "O",
        "I",
        "l",
        "1111111111111111111111111111111",
        "111111111111111111111111111111111",
        "C8e5quz3JqepRZ4Mgj4L6PctGfdFpEo52t66WPBpgvas1",
    ] {
        assert!(base58_decode32(bad).is_err(), "accepted {bad:?}");
    }
}

struct Fixture {
    owner: vodozemac::Ed25519SecretKey,
    device: Identity,
}

fn fixture() -> Fixture {
    let owner = vodozemac::Ed25519SecretKey::new();
    let device = Identity::create(REALM, &"a".repeat(64), "curve", "prekey").unwrap();
    Fixture { owner, device }
}

fn request(f: &Fixture, purpose: Purpose, generation: &str) -> ChallengeRequestV3 {
    let owner = base58_encode(f.owner.public_key().as_bytes());
    ChallengeRequestV3 {
        purpose,
        operation: uuid::Uuid::new_v4().to_string(),
        genesis: GENESIS.into(),
        program: DEVNET.v2.as_ref().unwrap().program.into(),
        identity: record_of("alice_test"),
        owner,
        name: "alice_test".into(),
        credential_object: f.device.credential.clone(),
        expected_generation: generation.into(),
        record_generation: "1".into(),
    }
}

#[test]
fn request_validation_is_strict_and_context_bound() {
    let f = fixture();
    let pin = "a".repeat(64);
    for (purpose, generation) in [
        (Purpose::Inspect, "0"),
        (Purpose::Status, "0"),
        (Purpose::Enroll, "0"),
        (Purpose::Replace, "1"),
        (Purpose::Replace, "9223372036854775806"),
    ] {
        request(&f, purpose, generation)
            .validate(&DEVNET, REALM, &pin)
            .unwrap();
    }
    for (purpose, generation) in [
        (Purpose::Inspect, "1"),
        (Purpose::Status, "2"),
        (Purpose::Enroll, "1"),
        (Purpose::Replace, "0"),
        (Purpose::Replace, "9223372036854775807"),
        (Purpose::Replace, "01"),
    ] {
        assert!(request(&f, purpose, generation)
            .validate(&DEVNET, REALM, &pin)
            .is_err());
    }
    type Mutation = fn(&mut ChallengeRequestV3);
    let mutations: [Mutation; 16] = [
        // The v1 program is not accepted any more.
        |r| r.program = PROGRAM.into(),
        |r| r.record_generation = "0".into(),
        |r| r.record_generation = "01".into(),
        |r| r.record_generation = "".into(),
        // The record address of another name.
        |r| r.identity = record_of("alice_tesu"),
        |r| r.genesis = PROGRAM.into(),
        |r| r.program = GENESIS.into(),
        |r| r.identity = PROGRAM.into(),
        |r| r.name = "Alice_test".into(),
        |r| r.name = "ab".into(),
        |r| r.name = "alice test".into(),
        |r| r.operation = r.operation.to_uppercase(),
        |r| r.operation = "00000000-0000-0000-0000-000000000000".into(),
        |r| r.credential_object.realm = "https://other.invalid".into(),
        |r| {
            let s = &mut r.credential_object.signature;
            let first = if s.starts_with('A') { "B" } else { "A" };
            s.replace_range(0..1, first);
        },
        |r| r.owner = "11111111111111111111111111111111".into(),
    ];
    for (index, mutate) in mutations.iter().enumerate() {
        let mut r = request(&f, Purpose::Enroll, "0");
        mutate(&mut r);
        assert!(
            r.validate(&DEVNET, REALM, &pin).is_err(),
            "mutation {index} accepted"
        );
    }
    assert!(request(&f, Purpose::Enroll, "0")
        .validate(&DEVNET, REALM, &"b".repeat(64))
        .is_err());
    // The identity is the record of the name: another name needs its own address.
    let mut other_name = request(&f, Purpose::Enroll, "0");
    other_name.name = "alice_tesu".into();
    assert!(other_name.validate(&DEVNET, REALM, &pin).is_err());
    other_name.identity = record_of("alice_tesu");
    assert!(other_name.validate(&DEVNET, REALM, &pin).is_ok());
    // Any later generation of the record is syntactically fine; which one is
    // current is decided by the finalized record.
    let mut later = request(&f, Purpose::Enroll, "0");
    later.record_generation = "7".into();
    let checked = later.validate(&DEVNET, REALM, &pin).unwrap();
    assert_eq!(checked.record_generation(), 7);
    assert_eq!(base58_encode(checked.record()), record_of("alice_test"));
    let mut same_key = request(&f, Purpose::Enroll, "0");
    let root = base64_32(&f.device.credential.root);
    same_key.owner = base58_encode(&root);
    assert!(same_key.validate(&DEVNET, REALM, &pin).is_err());
}

fn base64_32(text: &str) -> [u8; 32] {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD_NO_PAD
        .decode(text)
        .unwrap()
        .try_into()
        .unwrap()
}

#[test]
fn issued_challenge_proofs_are_role_purpose_and_request_bound() {
    let f = fixture();
    let pin = "a".repeat(64);
    let r = request(&f, Purpose::Enroll, "0");
    let checked = r.validate(&DEVNET, REALM, &pin).unwrap();
    let challenge = IdentityChallengeV3::issue(&checked, REALM, &pin, &epoch(), 100);
    assert!(challenge.matches_request(&DEVNET, &r, REALM, &pin, 90));
    // Phone clock skew (issued at server time 40, expires 100): a phone behind or ahead of
    // the server within CLOCK_SKEW_SECONDS still signs; beyond it the challenge is refused.
    use paranoid_key_protocol::identity_v3::{CHALLENGE_SECONDS, CLOCK_SKEW_SECONDS};
    assert!(challenge.matches_request(&DEVNET, &r, REALM, &pin, 100)); // phone ahead, at expiry
    assert!(challenge.matches_request(&DEVNET, &r, REALM, &pin, 30)); // phone 10 s behind
    assert!(challenge.matches_request(
        &DEVNET,
        &r,
        REALM,
        &pin,
        100 - CHALLENGE_SECONDS - CLOCK_SKEW_SECONDS
    ));
    assert!(!challenge.matches_request(
        &DEVNET,
        &r,
        REALM,
        &pin,
        100 - CHALLENGE_SECONDS - CLOCK_SKEW_SECONDS - 1
    ));
    assert!(challenge.matches_request(&DEVNET, &r, REALM, &pin, 100 + CLOCK_SKEW_SECONDS - 1));
    assert!(!challenge.matches_request(&DEVNET, &r, REALM, &pin, 100 + CLOCK_SKEW_SECONDS));
    let mut other = r.clone();
    other.name = "alice_tesu".into();
    assert!(!challenge.matches_request(&DEVNET, &other, REALM, &pin, 90));
    let owner_sig = f
        .owner
        .sign(&challenge.transcript(ProofRole::Owner).unwrap())
        .to_base64();
    let device = vodozemac::Ed25519SecretKey::from_base64(&f.device.auth_secret).unwrap();
    let device_sig = device
        .sign(&challenge.transcript(ProofRole::Device).unwrap())
        .to_base64();
    challenge
        .verify_proofs(&checked, Some(&owner_sig), &device_sig)
        .unwrap();
    assert!(challenge
        .verify_proofs(&checked, Some(&device_sig), &owner_sig)
        .is_err());
    assert!(challenge
        .verify_proofs(&checked, None, &device_sig)
        .is_err());
    let mut replay = challenge.clone();
    replay.purpose = Purpose::Replace;
    replay.expected_generation = "1".into();
    assert!(replay
        .verify_proofs(&checked, Some(&owner_sig), &device_sig)
        .is_err());
    let status = request(&f, Purpose::Status, "0");
    let checked_status = status.validate(&DEVNET, REALM, &pin).unwrap();
    let status_challenge = IdentityChallengeV3::issue(&checked_status, REALM, &pin, &epoch(), 100);
    let status_sig = device
        .sign(&status_challenge.transcript(ProofRole::Device).unwrap())
        .to_base64();
    status_challenge
        .verify_proofs(&checked_status, None, &status_sig)
        .unwrap();
    assert!(status_challenge
        .verify_proofs(&checked_status, Some(&owner_sig), &status_sig)
        .is_err());
    assert!(status_challenge
        .verify_proofs(&checked_status, None, &device_sig)
        .is_err());
}

#[test]
fn owner_keys_must_be_canonical_prime_order_points() {
    use curve25519_dalek::{constants::EIGHT_TORSION, edwards::CompressedEdwardsY};
    let f = fixture();
    let pin = "a".repeat(64);
    let valid = f.owner.public_key();
    let point = CompressedEdwardsY(*valid.as_bytes()).decompress().unwrap();
    // Mixed order: a valid key plus an order-8 torsion component.
    let mixed = (point + EIGHT_TORSION[1]).compress().to_bytes();
    // Non-canonical y (y + p) for a point with small canonical y.
    let p_minus = |y: u8| {
        let mut b = [0xffu8; 32];
        b[31] = 0x7f;
        b[0] = 0xed + y; // p = 2^255 - 19 = ed ff .. ff 7f; y + p for y <= 18
        b
    };
    let noncanonical = (2u8..=18)
        .map(p_minus)
        .find(|b| {
            CompressedEdwardsY(*b)
                .decompress()
                .is_some_and(|q| !q.is_small_order())
        })
        .expect("a decompressible non-canonical encoding");
    for bad in [mixed, noncanonical] {
        let mut r = request(&f, Purpose::Enroll, "0");
        r.owner = base58_encode(&bad);
        assert!(
            r.validate(&DEVNET, REALM, &pin).is_err(),
            "accepted {}",
            r.owner
        );
    }
}

#[test]
fn hostile_expiry_does_not_overflow() {
    let f = fixture();
    let pin = "a".repeat(64);
    let r = request(&f, Purpose::Enroll, "0");
    let mut c = IdentityChallengeV3::issue(
        &r.validate(&DEVNET, REALM, &pin).unwrap(),
        REALM,
        &pin,
        &epoch(),
        100,
    );
    c.expires = i64::MAX;
    assert!(!c.matches_request(&DEVNET, &r, REALM, &pin, i64::MIN));
    assert!(!c.matches_request(&DEVNET, &r, REALM, &pin, -1));
}

#[test]
fn intent_digest_binds_intent_and_excludes_ephemeral_challenge() {
    let f = fixture();
    let pin = "a".repeat(64);
    let r = request(&f, Purpose::Replace, "3");
    let checked = r.validate(&DEVNET, REALM, &pin).unwrap();
    let a = IdentityChallengeV3::issue(&checked, REALM, &pin, &epoch(), 100);
    let b = IdentityChallengeV3::issue(&checked, REALM, &pin, &epoch(), 200);
    assert_ne!(a.id, b.id);
    assert_eq!(a.intent_digest(), b.intent_digest());
    assert_eq!(a.intent_digest(), checked.intent_digest());
    let mut changed = r.clone();
    changed.expected_generation = "4".into();
    assert_ne!(
        changed
            .validate(&DEVNET, REALM, &pin)
            .unwrap()
            .intent_digest(),
        a.intent_digest()
    );
}

fn epoch() -> String {
    uuid::Uuid::new_v4().to_string()
}

/// RFC-0028: a stored enroll/replace owner proof binds name, owner, identity, server and
/// the exact transport credential; expiry is intentionally not checked.
#[test]
fn directory_proof_binds_server_identity_and_exact_credential() {
    use paranoid_key_protocol::identity_v3::DirectoryProof;
    let f = fixture();
    let pin = "a".repeat(64);
    let r = request(&f, Purpose::Enroll, "0");
    let checked = r.validate(&DEVNET, REALM, &pin).unwrap();
    // Long expired: historical proofs stay valid.
    let challenge =
        IdentityChallengeV3::issue(&checked, REALM, &pin, &uuid::Uuid::new_v4().to_string(), 1);
    let owner_signature = f
        .owner
        .sign(&challenge.transcript(ProofRole::Owner).unwrap())
        .to_base64();
    let proof = DirectoryProof {
        challenge,
        owner_signature,
    };
    let c = &f.device.credential;
    let ok =
        |p: &DirectoryProof, realm: &str, pin: &str, name: &str, owner: &str, identity: &str, c| {
            p.verify(&DEVNET, realm, pin, name, owner, identity, c)
        };
    assert_eq!(
        ok(&proof, REALM, &pin, &r.name, &r.owner, &r.identity, c),
        Ok(())
    );
    assert!(ok(
        &proof,
        "https://other.invalid:1",
        &pin,
        &r.name,
        &r.owner,
        &r.identity,
        c
    )
    .is_err());
    assert!(ok(
        &proof,
        REALM,
        &"b".repeat(64),
        &r.name,
        &r.owner,
        &r.identity,
        c
    )
    .is_err());
    assert!(ok(&proof, REALM, &pin, "mallory_x", &r.owner, &r.identity, c).is_err());
    let other = base58_encode(vodozemac::Ed25519SecretKey::new().public_key().as_bytes());
    assert!(ok(&proof, REALM, &pin, &r.name, &other, &r.identity, c).is_err());
    let substitute = Identity::create(REALM, &pin, "curve", "other").unwrap();
    assert!(ok(
        &proof,
        REALM,
        &pin,
        &r.name,
        &r.owner,
        &r.identity,
        &substitute.credential
    )
    .is_err());
    let mut tampered = proof.clone();
    tampered.owner_signature = f.owner.sign(b"other").to_base64();
    assert!(ok(&tampered, REALM, &pin, &r.name, &r.owner, &r.identity, c).is_err());
    let mut tampered = proof.clone();
    tampered.challenge.nonce = proof.challenge.id.clone();
    assert!(ok(&tampered, REALM, &pin, &r.name, &r.owner, &r.identity, c).is_err());
    // A status (device-only) challenge is never an owner proof.
    let mut status = proof.clone();
    status.challenge.purpose = Purpose::Status;
    assert!(ok(&status, REALM, &pin, &r.name, &r.owner, &r.identity, c).is_err());
    // A replace proof for the same owner is accepted.
    let rr = request(&f, Purpose::Replace, "1");
    let ch = IdentityChallengeV3::issue(
        &rr.validate(&DEVNET, REALM, &pin).unwrap(),
        REALM,
        &pin,
        &uuid::Uuid::new_v4().to_string(),
        5,
    );
    let sig = f
        .owner
        .sign(&ch.transcript(ProofRole::Owner).unwrap())
        .to_base64();
    let replace = DirectoryProof {
        challenge: ch,
        owner_signature: sig,
    };
    assert_eq!(
        ok(&replace, REALM, &pin, &rr.name, &rr.owner, &rr.identity, c),
        Ok(())
    );
}
