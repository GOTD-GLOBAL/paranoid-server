use paranoid_key_protocol::devices_v1::*;
use paranoid_key_protocol::identity_v3::base58_encode;
use paranoid_key_protocol::network::{Network, DEVNET, MAINNET};
use paranoid_key_protocol::registry_v2::name_address;
use serde::Deserialize;
use std::cmp::Ordering;
use vodozemac::Ed25519SecretKey;

const REALM: &str = "https://203.0.113.7:38444";
const PIN: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const OWNER: u8 = 7;

fn key(seed: u8) -> Ed25519SecretKey {
    Ed25519SecretKey::from_slice(&[seed; 32])
}

fn link(seed: u8) -> String {
    key(seed).public_key().to_base64()
}

fn links(seeds: &[u8]) -> Vec<String> {
    let mut keys: Vec<String> = seeds.iter().map(|s| link(*s)).collect();
    keys.sort();
    keys
}

fn account(digit: char) -> String {
    digit.to_string().repeat(64)
}

fn owner(seed: u8) -> String {
    base58_encode(key(seed).public_key().as_bytes())
}

fn identity(net: &Network) -> String {
    let program = net.v2.as_ref().unwrap().program;
    let program = paranoid_key_protocol::identity_v3::base58_decode32(program).unwrap();
    base58_encode(&name_address(&program, "alice_1").unwrap().0)
}

fn sign(mut list: DeviceList) -> DeviceList {
    list.signature = key(OWNER).sign(&list.transcript()).to_base64();
    list
}

fn list(version: u64, devices: &[u8], removed: Vec<Removed>) -> DeviceList {
    sign(DeviceList {
        genesis: MAINNET.genesis.into(),
        program: MAINNET.v2.as_ref().unwrap().program.into(),
        identity: identity(&MAINNET),
        owner: owner(OWNER),
        record_generation: 3,
        realm: REALM.into(),
        pin: PIN.into(),
        account: account('1'),
        version,
        signed: 1_800_000_000,
        leaves: false,
        devices: links(devices),
        removed,
        signature: String::new(),
    })
}

fn removed(seed: u8, digit: char, through: u64) -> Removed {
    Removed {
        key: link(seed),
        account: Some(account(digit)),
        through,
    }
}

/// Removals of devices that never enrolled.
fn many(count: usize) -> Vec<Removed> {
    (0..count as u8)
        .map(|i| Removed {
            key: link(100 + i),
            account: None,
            through: 0,
        })
        .collect()
}

fn check(list: &DeviceList) -> Result<(), &'static str> {
    list.verify(&MAINNET, REALM, PIN, &identity(&MAINNET), &owner(OWNER), 3)
}

fn edited(good: &DeviceList, edit: impl Fn(&mut DeviceList)) -> DeviceList {
    let mut list = good.clone();
    edit(&mut list);
    list
}

#[test]
fn a_signed_list_verifies_for_its_person_and_server_only() {
    let good = list(5, &[21, 22], vec![removed(23, '2', 40)]);
    check(&good).unwrap();
    // The wire form survives a round trip and takes nothing more.
    let wire = serde_json::to_string(&good).unwrap();
    assert_eq!(serde_json::from_str::<DeviceList>(&wire).unwrap(), good);
    let more = wire.replacen('{', "{\"extra\":1,", 1);
    assert!(serde_json::from_str::<DeviceList>(&more).is_err());
    let (me, mine) = (identity(&MAINNET), owner(OWNER));
    for (result, error) in [
        (
            good.verify(&MAINNET, "https://203.0.113.8:38444", PIN, &me, &mine, 3),
            "devices_other_server",
        ),
        (
            good.verify(&MAINNET, REALM, &"b".repeat(64), &me, &mine, 3),
            "devices_other_server",
        ),
        (
            good.verify(&DEVNET, REALM, PIN, &me, &mine, 3),
            "devices_other_person",
        ),
        (
            good.verify(&MAINNET, REALM, PIN, &identity(&DEVNET), &mine, 3),
            "devices_other_person",
        ),
        (
            good.verify(&MAINNET, REALM, PIN, &me, &owner(8), 3),
            "devices_other_person",
        ),
    ] {
        assert_eq!(result, Err(error));
    }
    // It counts at a later generation of the record, never before its own.
    good.verify(&MAINNET, REALM, PIN, &me, &mine, 4).unwrap();
    assert_eq!(
        good.verify(&MAINNET, REALM, PIN, &me, &mine, 2),
        Err("devices_ahead")
    );
    // A device that never enrolled says so with a null written out.
    let never = list(
        5,
        &[],
        vec![Removed {
            key: link(24),
            account: None,
            through: 0,
        }],
    );
    let wire = serde_json::to_string(&never).unwrap();
    assert_eq!(serde_json::from_str::<DeviceList>(&wire).unwrap(), never);
    let absent = wire.replace("\"account\":null,", "");
    assert_ne!(absent, wire);
    assert!(serde_json::from_str::<DeviceList>(&absent).is_err());
    // An object of named fields, never their values by position.
    let by_position = |object: &serde_json::Value, names: &[&str]| {
        serde_json::Value::Array(names.iter().map(|n| object[*n].clone()).collect())
    };
    let mut value = serde_json::to_value(&good).unwrap();
    let whole = by_position(
        &value,
        &[
            "genesis",
            "program",
            "identity",
            "owner",
            "record_generation",
            "realm",
            "pin",
            "account",
            "version",
            "signed",
            "leaves",
            "devices",
            "removed",
            "signature",
        ],
    );
    assert!(serde_json::from_value::<DeviceList>(whole.clone()).is_err());
    assert!(serde_json::from_str::<DeviceList>(&whole.to_string()).is_err());
    // Nor by the type's own name, where a method would hide the trait's.
    assert!(DeviceList::deserialize(&whole).is_err());
    assert!(Removed::deserialize(&serde_json::json!([link(24), null, 0])).is_err());
    value["removed"][0] = by_position(&value["removed"][0], &["key", "account", "through"]);
    assert!(serde_json::from_value::<DeviceList>(value.clone()).is_err());
    assert!(serde_json::from_str::<DeviceList>(&value.to_string()).is_err());
    // A list that names another key as its owner is not signed by it.
    let forged = edited(&good, |l| l.owner = owner(8));
    assert_eq!(
        forged.verify(&MAINNET, REALM, PIN, &me, &owner(8), 3),
        Err("devices_signature")
    );
}

#[test]
fn every_field_is_signed_and_in_the_digest() {
    let good = list(5, &[21, 22], vec![removed(23, '2', 40)]);
    type Edit = fn(&mut DeviceList);
    let edits: [(&str, Edit); 10] = [
        ("record_generation", |l| l.record_generation -= 1),
        ("account", |l| l.account = account('9')),
        ("version", |l| l.version += 1),
        ("signed", |l| l.signed += 1),
        ("devices", |l| {
            l.devices.pop();
        }),
        ("another device", |l| l.devices = links(&[21, 24])),
        ("removed", |l| l.removed.clear()),
        ("removed key", |l| l.removed[0].key = link(24)),
        ("removed account", |l| {
            l.removed[0].account = Some(account('9'))
        }),
        ("through", |l| l.removed[0].through += 1),
    ];
    for (field, edit) in edits {
        let changed = edited(&good, edit);
        assert_eq!(check(&changed), Err("devices_signature"), "{field}");
        assert_ne!(changed.digest(), good.digest(), "{field}");
    }
    // The fields `verify` compares are in the transcript too.
    let more: [(&str, Edit); 7] = [
        ("genesis", |l| l.genesis = DEVNET.genesis.into()),
        ("program", |l| {
            l.program = DEVNET.v2.as_ref().unwrap().program.into()
        }),
        ("identity", |l| l.identity = identity(&DEVNET)),
        ("owner", |l| l.owner = owner(8)),
        ("realm", |l| l.realm.push('1')),
        ("pin", |l| l.pin = "b".repeat(64)),
        ("leaves", |l| l.leaves = true),
    ];
    for (field, edit) in more {
        assert_ne!(
            edited(&good, edit).transcript(),
            good.transcript(),
            "{field}"
        );
    }
}

#[test]
fn a_list_out_of_shape_is_refused_whoever_signed_it() {
    let good = list(5, &[21, 22], vec![removed(23, '2', 40)]);
    type Edit = fn(&mut DeviceList);
    let edits: [(&str, Edit); 22] = [
        ("generation 0", |l| l.record_generation = 0),
        ("version 0", |l| l.version = 0),
        ("version too high", |l| l.version = MAX_NUMBER + 1),
        ("signed 0", |l| l.signed = 0),
        ("realm", |l| l.realm = "http://203.0.113.7:38444".into()),
        ("pin", |l| l.pin = "A".repeat(64)),
        ("account", |l| l.account = "1".into()),
        ("identity", |l| l.identity = "0".into()),
        ("owner", |l| l.owner = "0".into()),
        ("weak owner", |l| l.owner = base58_encode(&[0; 32])),
        ("too many", |l| l.devices = links(&[21, 22, 24, 25, 26])),
        ("unsorted", |l| l.devices.reverse()),
        ("twice", |l| l.devices[1] = l.devices[0].clone()),
        ("own key", |l| {
            l.devices = vec![key(OWNER).public_key().to_base64()]
        }),
        ("no key", |l| l.devices = vec!["A".repeat(42)]),
        // The identity point: 32 bytes no key pair has.
        ("weak key", |l| {
            l.devices = vec![format!("AQ{}", "A".repeat(41))]
        }),
        ("allowed and removed", |l| l.removed[0].key = link(21)),
        ("removed account", |l| {
            l.removed[0].account = Some("2".into())
        }),
        ("the main phone's account", |l| {
            l.removed[0].account = Some(l.account.clone())
        }),
        ("through too high", |l| {
            l.removed[0].through = MAX_NUMBER + 1
        }),
        ("wrote without an account", |l| l.removed[0].account = None),
        ("leaves with devices", |l| l.leaves = true),
    ];
    for (what, edit) in edits {
        let bad = sign(edited(&good, edit));
        assert_eq!(check(&bad), Err("devices_invalid"), "{what}");
    }
    // Allowed and removed ones share the room.
    check(&list(5, &[21, 22], many(MAX_NAMED - 2))).unwrap();
    assert_eq!(
        check(&list(5, &[21, 22], many(MAX_NAMED - 1))),
        Err("devices_invalid")
    );
    // Two removals with one account.
    let twice = list(5, &[], vec![removed(23, '2', 1), removed(24, '2', 1)]);
    assert_eq!(check(&twice), Err("devices_invalid"));
    // A person without other devices, and one who leaves.
    check(&list(5, &[], vec![])).unwrap();
    check(&sign(edited(&list(5, &[], vec![]), |l| l.leaves = true))).unwrap();
}

#[test]
fn lists_are_ordered_by_generation_then_version() {
    let at = |generation, version| {
        sign(edited(&list(version, &[21], vec![]), |l| {
            l.record_generation = generation
        }))
    };
    assert_eq!(at(3, 5).order(&at(3, 4)), Ok(Ordering::Greater));
    assert_eq!(at(3, 5).order(&at(4, 1)), Ok(Ordering::Less));
    assert_eq!(at(3, 5).order(&at(3, 5)), Ok(Ordering::Equal));
    let other = list(5, &[22], vec![]);
    assert_eq!(at(3, 5).order(&other), Err("devices_conflict"));
    assert_eq!(other.follows(&at(3, 5)), Err("devices_conflict"));
    assert_eq!(at(3, 4).follows(&at(3, 5)), Err("devices_stale"));
    assert_eq!(at(3, 5).follows(&at(3, 5)), Err("devices_stale"));
    // New recovery words: the main phone and its versions go on.
    at(4, 6).follows(&at(3, 5)).unwrap();
    for version in [1, 5] {
        assert_eq!(at(4, version).follows(&at(3, 5)), Err("devices_stale"));
    }
}

#[test]
fn a_device_leaves_the_list_only_as_removed_and_never_returns() {
    let first = list(1, &[21, 22], vec![]);
    list(2, &[21, 22, 24], vec![]).follows(&first).unwrap();
    assert_eq!(
        list(2, &[21], vec![]).follows(&first),
        Err("devices_missing")
    );
    let second = list(2, &[21], vec![removed(22, '2', 40)]);
    second.follows(&first).unwrap();
    assert_eq!(
        list(3, &[21, 22], vec![]).follows(&second),
        Err("devices_returned")
    );
    assert_eq!(
        list(3, &[21], vec![]).follows(&second),
        Err("devices_missing")
    );
    for changed in [
        removed(22, '3', 40),
        removed(22, '2', 41),
        removed(22, '2', 39),
    ] {
        assert_eq!(
            list(3, &[21], vec![changed]).follows(&second),
            Err("devices_removal_changed")
        );
    }
    // Found out to be stolen later: none of its messages counts any more.
    let stolen = list(3, &[21], vec![removed(22, '2', 0)]);
    stolen.follows(&second).unwrap();
    assert_eq!(second.follows(&stolen), Err("devices_stale"));
    // The same holds across new recovery words: the main phone stays.
    let renewed = |l| sign(edited(&l, |l| l.record_generation = 4));
    assert_eq!(
        renewed(list(3, &[21, 22], vec![])).follows(&second),
        Err("devices_returned")
    );
    renewed(list(3, &[21], vec![removed(22, '2', 40)]))
        .follows(&second)
        .unwrap();
}

#[test]
fn a_removal_is_never_dropped_moved_or_taken_over() {
    let earlier = list(1, &[21], many(MAX_NAMED - 1));
    check(&earlier).unwrap();
    // The last device of a full list can be removed, and the first removal
    // is still there for a message that waited all that time.
    let mut all = many(MAX_NAMED - 1);
    all[0] = removed(100, '3', 40);
    let earlier_wrote = list(1, &[21], all.clone());
    all.push(removed(21, '2', 9));
    let full = list(2, &[], all.clone());
    check(&full).unwrap();
    full.follows(&earlier_wrote).unwrap();
    assert!(full.removal(&account('3')).unwrap().counts(40));
    // No other key takes over the account of a removal.
    all[MAX_NAMED - 1] = removed(21, '3', 9);
    assert_eq!(check(&list(2, &[], all)), Err("devices_invalid"));

    let three = many(3);
    let then = list(1, &[21], three.clone());
    let gone = removed(21, '2', 9);
    let with = |kept: &[usize], at: usize| {
        let mut now: Vec<Removed> = kept.iter().map(|i| three[*i].clone()).collect();
        now.insert(at, gone.clone());
        list(2, &[], now)
    };
    with(&[0, 1, 2], 3).follows(&then).unwrap();
    for bad in [
        with(&[1, 2], 2),
        with(&[0, 1], 2),
        with(&[0, 2, 1], 3),
        with(&[1, 2, 0], 3),
        with(&[0, 1, 2], 0),
        list(2, &[], three.clone()),
    ] {
        assert_eq!(bad.follows(&then), Err("devices_missing"));
    }
}

#[test]
fn leaving_ends_the_account_and_another_account_starts_anew() {
    let first = list(1, &[21], vec![removed(22, '2', 40)]);
    let left = sign(edited(&list(2, &[], vec![]), |l| l.leaves = true));
    left.follows(&first).unwrap();
    assert_eq!(list(3, &[21], vec![]).follows(&left), Err("devices_left"));
    let again = sign(edited(&left, |l| l.version = 3));
    assert_eq!(again.follows(&left), Err("devices_left"));
    let rejoined = sign(edited(&list(3, &[22], vec![]), |l| {
        l.account = account('5')
    }));
    rejoined.follows(&left).unwrap();
    // Also for whoever missed the list between.
    rejoined.follows(&first).unwrap();
}

#[test]
fn a_removed_devices_messages_count_up_to_its_last_sequence() {
    let l = list(5, &[21], vec![removed(22, '2', 40), removed(23, '3', 0)]);
    assert!(l.allows(&link(21)));
    assert!(!l.allows(&link(22)));
    let r = l.removal(&account('2')).unwrap();
    assert_eq!(r.key, link(22));
    assert!(r.counts(1) && r.counts(40));
    assert!(!r.counts(0) && !r.counts(41));
    // A stolen one: nothing counts.
    assert!(!l.removal(&account('3')).unwrap().counts(1));
    assert_eq!(l.removal(&account('1')), None);
}

fn cases() -> Vec<(&'static str, DeviceList)> {
    vec![
        ("no other device", list(1, &[], vec![])),
        (
            "two devices, one removed, one removed before it enrolled",
            list(
                5,
                &[21, 22],
                vec![
                    removed(23, '2', 40),
                    Removed {
                        key: link(24),
                        account: None,
                        through: 0,
                    },
                ],
            ),
        ),
        (
            "leaves the server",
            sign(edited(&list(6, &[], vec![]), |l| l.leaves = true)),
        ),
    ]
}

#[test]
fn transcript_matches_the_public_vectors() {
    let vectors: serde_json::Value = serde_json::from_str(include_str!(
        "../../../docs/protocol/device-list-v1-vectors.json"
    ))
    .unwrap();
    assert_eq!(vectors["domain"], DOMAIN);
    let stored = vectors["cases"].as_array().unwrap();
    assert_eq!(stored.len(), cases().len());
    for (case, (what, made)) in stored.iter().zip(cases()) {
        let list: DeviceList = serde_json::from_value(case["list"].clone()).unwrap();
        assert_eq!(case["what"], what);
        assert_eq!(list, made);
        check(&list).unwrap();
        let hex: String = list
            .transcript()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(case["transcript_hex"], hex);
        assert_eq!(case["digest"], list.digest());
    }
}

/// Prints the vectors file. Run by hand after a deliberate format change:
/// `cargo test --test devices print_vectors -- --ignored --nocapture`.
#[test]
#[ignore]
fn print_vectors() {
    let cases: Vec<serde_json::Value> = cases()
        .into_iter()
        .map(|(what, list)| {
            let hex: String = list
                .transcript()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect();
            serde_json::json!({"what": what, "list": list, "transcript_hex": hex, "digest": list.digest()})
        })
        .collect();
    let file = serde_json::json!({
        "scope": "Format, transcript and signature only: the nickname's device key is the public test key of seed 07 repeated 32 times and the link keys are those of seeds 21 to 24 (decimal); the record does not exist in any registry",
        "domain": DOMAIN,
        "cases": cases,
    });
    println!("{}", serde_json::to_string_pretty(&file).unwrap());
}
