//! Live check of the registrar and the registry v2 program on Devnet: a
//! nickname is registered through the registrar routes and read back from
//! the chain. Ignored by default: it needs the network, the Devnet registrar
//! key and spends a little of its test SOL.
//!
//! `PARANOID_REGISTRAR_KEYPAIR_FILE=<file> PARANOID_REGISTRY_RPC=<https url>
//! cargo test --test registrar_devnet -- --ignored`
use base64::{engine::general_purpose::STANDARD, Engine};
use paranoid_key_protocol::identity_v3::{base58_decode32, base58_encode};
use paranoid_key_protocol::network::DEVNET;
use paranoid_key_protocol::registry_tx;
use paranoid_key_protocol::registry_v2::{
    master_address, name_address, IndexState, MasterIndex, NameRecord,
};
use paranoid_server::registrar::{router, Limits, ProfileLimits, Registrar, Volatile};
use rand::RngCore;
use ring::signature::{Ed25519KeyPair, KeyPair};
use serde_json::{json, Value};
use std::sync::Arc;
use std::time::Duration;

fn key() -> (Ed25519KeyPair, [u8; 32]) {
    let mut seed = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut seed);
    let pair = Ed25519KeyPair::from_seed_unchecked(&seed).unwrap();
    let public = pair.public_key().as_ref().try_into().unwrap();
    (pair, public)
}

async fn rpc(http: &reqwest::Client, url: &str, method: &str, params: Value) -> Value {
    let reply: Value = http
        .post(url)
        .json(&json!({"jsonrpc":"2.0","id":1,"method":method,"params":params}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(reply.get("error").is_none(), "{method}: {}", reply["error"]);
    reply["result"].clone()
}

async fn account(http: &reqwest::Client, url: &str, address: &[u8; 32]) -> (String, Vec<u8>) {
    let info = rpc(
        http,
        url,
        "getAccountInfo",
        json!([base58_encode(address), {"commitment":"finalized","encoding":"base64"}]),
    )
    .await;
    let value = &info["value"];
    assert!(
        !value.is_null(),
        "account {} not found",
        base58_encode(address)
    );
    (
        value["owner"].as_str().unwrap().to_owned(),
        STANDARD.decode(value["data"][0].as_str().unwrap()).unwrap(),
    )
}

#[tokio::test]
#[ignore = "public Devnet, the Devnet registrar key, spends test SOL"]
async fn a_nickname_registers_through_the_registrar_on_devnet() {
    let v2 = DEVNET.v2.as_ref().unwrap();
    let url = std::env::var("PARANOID_REGISTRY_RPC").unwrap();
    let keypair =
        std::fs::read_to_string(std::env::var("PARANOID_REGISTRAR_KEYPAIR_FILE").unwrap()).unwrap();
    let registrar = Registrar::new(
        &keypair,
        v2.program,
        v2.registrar,
        DEVNET.genesis,
        &url,
        Limits::default(),
        Box::new(Volatile::default()),
    )
    .unwrap()
    .with_profile(
        paranoid_key_protocol::network::profile(&DEVNET).unwrap(),
        v2,
        ProfileLimits::default(),
    )
    .unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let front = format!("http://{}", listener.local_addr().unwrap());
    let app = router(Arc::new(registrar));
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let http = reqwest::Client::new();
    let post = |path: &'static str, body: Value| {
        let (http, front) = (http.clone(), front.clone());
        async move {
            let reply = http
                .post(format!("{front}{path}"))
                .json(&body)
                .send()
                .await
                .unwrap();
            (
                reply.status().as_u16(),
                reply.json::<Value>().await.unwrap(),
            )
        }
    };

    let program = base58_decode32(v2.program).unwrap();
    let registrar_key = base58_decode32(v2.registrar).unwrap();
    let (master_pair, master) = key();
    let (device_pair, device) = key();
    let mut tag = [0u8; 5];
    rand::thread_rng().fill_bytes(&mut tag);
    let name = format!(
        "live_{}",
        tag.iter().map(|b| format!("{b:02x}")).collect::<String>()
    );

    let (status, prepared) =
        post("/v4/registrar/prepare", json!({"genesis": DEVNET.genesis})).await;
    assert_eq!(status, 200, "{prepared}");
    assert_eq!(prepared["program"], v2.program);
    let blockhash = base58_decode32(prepared["blockhash"].as_str().unwrap()).unwrap();

    // A protected name is refused before anything is signed.
    let refused = registry_tx::register(
        &program,
        &registrar_key,
        &master,
        "apple",
        &device,
        &blockhash,
    )
    .unwrap();
    let (status, reply) = post(
        "/v4/registrar/register",
        json!({"master": base58_encode(&master), "name": "apple", "device": base58_encode(&device),
            "blockhash": prepared["blockhash"], "master_signature": STANDARD.encode(master_pair.sign(&refused).as_ref())}),
    )
    .await;
    assert_eq!(
        (status, reply["error"].as_str()),
        (403, Some("name_protected"))
    );

    let message = registry_tx::register(
        &program,
        &registrar_key,
        &master,
        &name,
        &device,
        &blockhash,
    )
    .unwrap();
    let master_signature: [u8; 64] = master_pair.sign(&message).as_ref().try_into().unwrap();
    let (status, reply) = post(
        "/v4/registrar/register",
        json!({"master": base58_encode(&master), "name": name, "device": base58_encode(&device),
            "blockhash": prepared["blockhash"], "master_signature": STANDARD.encode(master_signature)}),
    )
    .await;
    assert_eq!(status, 200, "{reply}");
    let registrar_signature: [u8; 64] = STANDARD
        .decode(reply["registrar_signature"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    assert_eq!(
        registry_tx::signers(&message).unwrap(),
        vec![registrar_key, master]
    );
    let wire =
        registry_tx::transaction(&message, &[registrar_signature, master_signature]).unwrap();

    let signature = rpc(
        &http,
        &url,
        "sendTransaction",
        json!([STANDARD.encode(&wire), {"encoding":"base64","preflightCommitment":"finalized"}]),
    )
    .await;
    println!("registered {name}: transaction {signature}");
    finalized(&http, &url, &signature).await;

    let (record_address, _) = name_address(&program, &name).unwrap();
    let (owner, data) = account(&http, &url, &record_address).await;
    assert_eq!(owner, v2.program);
    let record = NameRecord::parse(&program, &name, &data).unwrap();
    assert_eq!((record.master, record.device), (master, device));
    assert_eq!((record.generation, record.pending), (1, None));
    let (index_address, _) = master_address(&program, &master).unwrap();
    let (owner, data) = account(&http, &url, &index_address).await;
    assert_eq!(owner, v2.program);
    let index = MasterIndex::parse(&program, &master, &data).unwrap();
    assert_eq!(
        (index.state, index.record),
        (IndexState::Active, record_address)
    );

    // ADR-0034: the registrar pays for the nickname's photo, the profile
    // program on Devnet takes it from the device key, and the reader reads
    // it back; then the same for its removal.
    use paranoid_key_protocol::profile_v1::{profile_address, set_profile, Profile};
    let pins = paranoid_key_protocol::network::profile(&DEVNET).unwrap();
    let profile_program = base58_decode32(pins.program).unwrap();
    let (profile_at, _) = profile_address(&profile_program, &record_address).unwrap();
    let digest = [0x5a; 32];
    let hex = |bytes: &[u8; 32]| -> String { bytes.iter().map(|b| format!("{b:02x}")).collect() };
    for (avatar, serial) in [(Some(digest), 1u64), (None, 2)] {
        let (status, prepared) =
            post("/v4/registrar/prepare", json!({"genesis": DEVNET.genesis})).await;
        assert_eq!(status, 200, "{prepared}");
        let blockhash = base58_decode32(prepared["blockhash"].as_str().unwrap()).unwrap();
        let message = set_profile(
            &profile_program,
            &program,
            &registrar_key,
            &device,
            &name,
            avatar.as_ref(),
            serial,
            &blockhash,
        )
        .unwrap();
        let device_signature: [u8; 64] = device_pair.sign(&message).as_ref().try_into().unwrap();
        let body = json!({"name": name, "device": base58_encode(&device),
            "avatar": avatar.as_ref().map(hex), "serial": serial,
            "blockhash": prepared["blockhash"],
            "device_signature": STANDARD.encode(device_signature)});
        // The signature is over this serial and no other.
        let mut wrong = body.clone();
        wrong["serial"] = json!(serial + 1);
        let (status, reply) = post("/v4/registrar/profile", wrong).await;
        assert_eq!(status, 400, "{reply}");
        let (status, reply) = post("/v4/registrar/profile", body).await;
        assert_eq!(status, 200, "{reply}");
        let registrar_signature: [u8; 64] = STANDARD
            .decode(reply["registrar_signature"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        assert_eq!(
            registry_tx::signers(&message).unwrap(),
            vec![registrar_key, device]
        );
        let wire =
            registry_tx::transaction(&message, &[registrar_signature, device_signature]).unwrap();
        let signature = rpc(
            &http,
            &url,
            "sendTransaction",
            json!([STANDARD.encode(&wire), {"encoding":"base64","preflightCommitment":"finalized"}]),
        )
        .await;
        println!("profile of {name} at serial {serial}: transaction {signature}");
        finalized(&http, &url, &signature).await;
        let (owner, data) = account(&http, &url, &profile_at).await;
        assert_eq!(owner, pins.program);
        let stored = Profile::parse(&profile_program, &record_address, &data).unwrap();
        assert_eq!((stored.avatar, stored.serial), (avatar, serial));
    }
    server.abort();
}

/// Waits until the transaction `signature` is finalized without an error.
async fn finalized(http: &reqwest::Client, url: &str, signature: &Value) {
    for _ in 0..90 {
        tokio::time::sleep(Duration::from_secs(2)).await;
        let status = rpc(http, url, "getSignatureStatuses", json!([[signature]])).await;
        let status = &status["value"][0];
        assert!(status["err"].is_null(), "transaction failed: {status}");
        if status["confirmationStatus"] == "finalized" {
            return;
        }
    }
    panic!("not finalized in three minutes");
}

/// Read-only: the real reader accepts the Devnet deployment (cluster, program
/// binary, upgrade authority) and a record registered there, and reports a
/// name nobody registered as invalid.
#[tokio::test]
#[ignore = "public Devnet network access"]
async fn the_reader_accepts_the_devnet_deployment_and_a_real_record() {
    use paranoid_server::identity_v3::{RegistryFailure, SolanaRegistry};
    let url = std::env::var("PARANOID_REGISTRY_RPC").unwrap_or(DEVNET.rpc.into());
    let registry = SolanaRegistry::new(&DEVNET, &url).unwrap();
    // Registered by the test above on 2026-11-30.
    let record = registry.record("live_1579216cb8").await.unwrap();
    assert_eq!(record.generation, 1);
    assert_eq!(record.pending, None);
    assert_eq!(
        registry
            .record("nobody_has_this_name")
            .await
            .map(|r| r.generation),
        Err(RegistryFailure::Invalid)
    );
}

/// Read-only: the history of the Devnet program as the server follows it. The
/// transaction that registered `live_f887cb69b1` is in it, names that record
/// among its accounts, and the record reads back at a slot not older than it.
#[tokio::test]
#[ignore = "public Devnet network access"]
async fn the_feed_reads_the_devnet_programs_history() {
    use paranoid_server::identity_v3::{RegistryFailure, RegistryVerifier, SolanaRegistry};
    let url = std::env::var("PARANOID_REGISTRY_RPC").unwrap_or(DEVNET.rpc.into());
    let registry = SolanaRegistry::new(&DEVNET, &url).unwrap();
    let feed = registry.feed().expect("a followed registry");
    let page = feed.page(None).await.unwrap();
    assert!(page.len() >= 3, "{} transactions", page.len());
    assert!(
        page.windows(2).all(|w| w[0].slot >= w[1].slot),
        "newest first"
    );
    let program = base58_decode32(DEVNET.v2.as_ref().unwrap().program).unwrap();
    let record = base58_encode(&name_address(&program, "live_f887cb69b1").unwrap().0);
    let mut found = None;
    for entry in page.iter().filter(|e| !e.failed) {
        if feed
            .accounts(&entry.signature)
            .await
            .unwrap()
            .contains(&record)
        {
            found = Some(entry.clone());
            break;
        }
    }
    let entry = found.expect("the registration of live_f887cb69b1");
    // With a name nobody has, in one request.
    let names = ["live_f887cb69b1", "nobody_has_this_name"];
    let current = feed.current(&names, Some(entry.slot)).await.unwrap();
    assert_eq!(current[0].as_ref().map(|c| c.generation), Ok(1));
    assert_eq!(current[1], Err(RegistryFailure::Invalid));
    // Paging: what is older than the newest entry does not contain it.
    let older = feed.page(Some(&page[0].signature)).await.unwrap();
    assert!(older.iter().all(|e| e.signature != page[0].signature));
    assert_eq!(older.len(), page.len() - 1);
    assert!(SolanaRegistry::new(&DEVNET, &url)
        .unwrap()
        .unfollowed()
        .feed()
        .is_none());
}

/// Live on Devnet: after a registration, the registrar pays for a request for
/// new words, its cancellation by the words, and a recovery onto a new device;
/// the record read from the chain shows each step.
#[tokio::test]
#[ignore = "public Devnet, the Devnet registrar key, spends test SOL"]
async fn the_registrar_pays_for_the_changes_of_a_nickname_on_devnet() {
    use paranoid_server::identity_v3::SolanaRegistry;
    let v2 = DEVNET.v2.as_ref().unwrap();
    let url = std::env::var("PARANOID_REGISTRY_RPC").unwrap();
    let keypair =
        std::fs::read_to_string(std::env::var("PARANOID_REGISTRAR_KEYPAIR_FILE").unwrap()).unwrap();
    let registrar = Registrar::new(
        &keypair,
        v2.program,
        v2.registrar,
        DEVNET.genesis,
        &url,
        Limits::default(),
        Box::new(Volatile::default()),
    )
    .unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let front = format!("http://{}", listener.local_addr().unwrap());
    let app = router(Arc::new(registrar));
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let http = reqwest::Client::new();
    let program = base58_decode32(v2.program).unwrap();
    let payer = base58_decode32(v2.registrar).unwrap();
    let reader = SolanaRegistry::new(&DEVNET, &url).unwrap();

    // One step: a fresh blockhash, the message, the route, broadcast, finality.
    async fn step(
        http: &reqwest::Client,
        front: &str,
        url: &str,
        path: &str,
        build: impl Fn([u8; 32]) -> (Vec<u8>, Value, Vec<[u8; 64]>),
    ) {
        let reply = http
            .post(format!("{front}/v4/registrar/prepare"))
            .json(&json!({"genesis": DEVNET.genesis}))
            .send()
            .await
            .unwrap();
        let prepared: Value = reply.json().await.unwrap();
        let blockhash = base58_decode32(prepared["blockhash"].as_str().unwrap()).unwrap();
        let (message, mut body, others) = build(blockhash);
        body["blockhash"] = prepared["blockhash"].clone();
        let reply = http
            .post(format!("{front}{path}"))
            .json(&body)
            .send()
            .await
            .unwrap();
        let status = reply.status().as_u16();
        let answer: Value = reply.json().await.unwrap();
        assert_eq!(status, 200, "{path}: {answer}");
        let payer_signature: [u8; 64] = STANDARD
            .decode(answer["registrar_signature"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        // The registrar signs first; the others in the order of the message.
        let mut signatures = vec![payer_signature];
        signatures.extend(others);
        let wire = registry_tx::transaction(&message, &signatures).unwrap();
        let signature = rpc(
            http,
            url,
            "sendTransaction",
            json!([STANDARD.encode(&wire), {"encoding":"base64","preflightCommitment":"finalized"}]),
        )
        .await;
        for _ in 0..60 {
            tokio::time::sleep(Duration::from_secs(2)).await;
            let status = rpc(http, url, "getSignatureStatuses", json!([[signature]])).await;
            let status = &status["value"][0];
            assert!(status["err"].is_null(), "{path} failed on chain: {status}");
            if status["confirmationStatus"] == "finalized" {
                return;
            }
        }
        panic!("{path}: not finalized in two minutes");
    }
    let sign = |key: &Ed25519KeyPair, message: &[u8]| -> [u8; 64] {
        key.sign(message).as_ref().try_into().unwrap()
    };
    // Signatures of the other signers, ordered as the message lists them.
    let ordered = |message: &[u8], signed: Vec<([u8; 32], [u8; 64])>| -> Vec<[u8; 64]> {
        registry_tx::signers(message).unwrap()[1..]
            .iter()
            .map(|signer| signed.iter().find(|(k, _)| k == signer).unwrap().1)
            .collect()
    };

    let (master_pair, master) = key();
    let (device_pair, device) = key();
    let (new_pair, new_master) = key();
    let (_, phone) = key();
    let mut tag = [0u8; 5];
    rand::thread_rng().fill_bytes(&mut tag);
    let name = format!(
        "live_{}",
        tag.iter().map(|b| format!("{b:02x}")).collect::<String>()
    );

    step(&http, &front, &url, "/v4/registrar/register", |hash| {
        let m = registry_tx::register(&program, &payer, &master, &name, &device, &hash).unwrap();
        let s = sign(&master_pair, &m);
        let body = json!({"master": base58_encode(&master), "name": name,
            "device": base58_encode(&device), "master_signature": STANDARD.encode(s)});
        (m, body, vec![s])
    })
    .await;
    assert_eq!(reader.record(&name).await.unwrap().generation, 1);

    step(&http, &front, &url, "/v4/registrar/pay", |hash| {
        let m = registry_tx::request_master(&program, &payer, &device, &new_master, &name, &hash)
            .unwrap();
        let (d, n) = (sign(&device_pair, &m), sign(&new_pair, &m));
        let body = json!({"kind":"request","name":name,"device":base58_encode(&device),
            "new_master":base58_encode(&new_master),
            "device_signature":STANDARD.encode(d),"new_master_signature":STANDARD.encode(n)});
        let others = ordered(&m, vec![(device, d), (new_master, n)]);
        (m, body, others)
    })
    .await;
    let pending = reader.record(&name).await.unwrap().pending.unwrap();
    assert_eq!(pending.master, new_master);

    step(&http, &front, &url, "/v4/registrar/pay", |hash| {
        let m = registry_tx::cancel(&program, &payer, &master, &new_master, &name, &hash).unwrap();
        let s = sign(&master_pair, &m);
        let body = json!({"kind":"cancel","name":name,"master":base58_encode(&master),
            "new_master":base58_encode(&new_master),"master_signature":STANDARD.encode(s)});
        (m, body, vec![s])
    })
    .await;
    assert_eq!(reader.record(&name).await.unwrap().pending, None);

    step(&http, &front, &url, "/v4/registrar/pay", |hash| {
        let m =
            registry_tx::recover(&program, &payer, &master, &name, &phone, None, &hash).unwrap();
        let s = sign(&master_pair, &m);
        let body = json!({"kind":"recover","name":name,"master":base58_encode(&master),
            "device":base58_encode(&phone),"master_signature":STANDARD.encode(s)});
        (m, body, vec![s])
    })
    .await;
    let record = reader.record(&name).await.unwrap();
    assert_eq!((record.device, record.generation), (phone, 2));
    println!("{name}: registered, asked for new words, cancelled, recovered");
    server.abort();
}

/// The profile program on Devnet (ADR-0034) is the deployment the network
/// table pins: its data account, its upgrade authority and its binary, with
/// nothing after it. Needs the network only.
#[tokio::test]
#[ignore = "public Devnet network access"]
async fn the_profile_program_on_devnet_is_the_pinned_deployment() {
    use paranoid_key_protocol::network::{profile, LOADER};
    use sha2::{Digest, Sha256};
    let pins = profile(&DEVNET).unwrap();
    let http = reqwest::Client::new();
    let url = std::env::var("PARANOID_REGISTRY_RPC").unwrap_or(DEVNET.rpc.into());
    let (owner, code) = account(&http, &url, &base58_decode32(pins.program).unwrap()).await;
    assert_eq!(owner, LOADER);
    assert_eq!(code[..4], [2, 0, 0, 0]);
    assert_eq!(code[4..], base58_decode32(pins.programdata).unwrap());
    let (owner, meta) = account(&http, &url, &base58_decode32(pins.programdata).unwrap()).await;
    assert_eq!(owner, LOADER);
    assert_eq!((meta[..4].to_vec(), meta[12]), (vec![3, 0, 0, 0], 1));
    assert_eq!(meta[13..45], base58_decode32(pins.authority).unwrap());
    assert_eq!(meta.len(), 45 + pins.sbf_size, "bytes after the binary");
    let digest: String = Sha256::digest(&meta[45..])
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert_eq!(digest, pins.sbf_sha256);
}
