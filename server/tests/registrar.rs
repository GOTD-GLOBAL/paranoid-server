//! The registrar routes over a ledger in PostgreSQL and a local RPC: what is
//! signed and charged, what a malformed RPC answer does, and that a restart of
//! the service does not hand out a fresh budget.
mod common;
use axum::{extract::State, routing::post, Json, Router};
use base64::{engine::general_purpose::STANDARD, Engine};
use paranoid_key_protocol::identity_v3::{base58_decode32, base58_encode};
use paranoid_key_protocol::registry_tx;
use paranoid_server::registrar::{router, Limits, ProfileLimits, Registrar, Stored};
use ring::signature::{self, Ed25519KeyPair, KeyPair};
use serde_json::{json, Value};
use sqlx::PgPool;
use std::sync::{Arc, Mutex};

const PROGRAM: &str = "C8e5quz3JqepRZ4Mgj4L6PctGfdFpEo52t66WPBpgvas";
/// The profile program of these tests (ADR-0034).
const PROFILE: &str = "7wRtawUrXsCWMkSCXjqSJ6mhV8Jwmui2R2v4pg2CTLqW";

fn pair(seed: u8) -> (Ed25519KeyPair, [u8; 32]) {
    let key = Ed25519KeyPair::from_seed_unchecked(&[seed; 32]).unwrap();
    let public = key.public_key().as_ref().try_into().unwrap();
    (key, public)
}

/// What the local RPC answers.
#[derive(Clone)]
struct Chain {
    genesis: &'static str,
    balance: u64,
    /// The `value` of `getLatestBlockhash`.
    latest: Value,
    /// The `value` of `getAccountInfo`, by address.
    accounts: std::collections::HashMap<String, Value>,
    /// The finalized block height.
    height: u64,
    /// The slot of the finalized bank, and the slot of the bank the node
    /// that serves accounts answers from.
    slot: u64,
    accounts_slot: u64,
    /// The slot `getBalance` and `getAccountInfo` answer from; `getBalance`
    /// names none when `nameless` is set.
    balance_slot: u64,
    record_slot: u64,
    nameless: bool,
    /// Blockhashes the newest bank no longer takes.
    dead: Vec<String>,
    /// What `sendTransaction` was given, base64, and whether the node
    /// refuses to send.
    sent: Vec<String>,
    refuses: bool,
    /// Times `sendTransaction` was called, refused ones too.
    sends: usize,
}

fn honest() -> Chain {
    Chain {
        genesis: "genesis",
        balance: 1_000_000_000,
        latest: json!({"blockhash": base58_encode(&[5u8; 32]), "lastValidBlockHeight": 77}),
        accounts: deployed(PROFILE_BINARY),
        height: 10,
        slot: 500,
        accounts_slot: 500,
        balance_slot: 500,
        record_slot: 500,
        nameless: false,
        dead: Vec::new(),
        sent: Vec::new(),
        refuses: false,
        sends: 0,
    }
}

const LOADER: &str = "BPFLoaderUpgradeab1e11111111111111111111111";
/// What stands for the profile program's binary in these tests.
const PROFILE_BINARY: &[u8] = b"the binary of the profile program in the registrar tests";

/// The pins of the profile program of these tests: its address, a data
/// account and an authority, and the stand-in binary.
fn profile_pins() -> &'static paranoid_key_protocol::network::ProfileProgram {
    use sha2::{Digest, Sha256};
    static PINS: std::sync::OnceLock<paranoid_key_protocol::network::ProfileProgram> =
        std::sync::OnceLock::new();
    PINS.get_or_init(|| paranoid_key_protocol::network::ProfileProgram {
        program: PROFILE,
        programdata: Box::leak(base58_encode(&[0x31; 32]).into_boxed_str()),
        authority: Box::leak(base58_encode(&[0x32; 32]).into_boxed_str()),
        sbf_size: PROFILE_BINARY.len(),
        sbf_sha256: Box::leak(
            Sha256::digest(PROFILE_BINARY)
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>()
                .into_boxed_str(),
        ),
    })
}

/// What stands for the registry program's binary in these tests.
const REGISTRY_BINARY: &[u8] = b"the binary of the registry program in the registrar tests";

fn sha256_hex(bytes: &[u8]) -> &'static str {
    use sha2::{Digest, Sha256};
    Box::leak(
        Sha256::digest(bytes)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
            .into_boxed_str(),
    )
}

/// The pins of the registry program of these tests.
fn registry_pins() -> &'static paranoid_key_protocol::network::RegistryV2 {
    static PINS: std::sync::OnceLock<paranoid_key_protocol::network::RegistryV2> =
        std::sync::OnceLock::new();
    PINS.get_or_init(|| paranoid_key_protocol::network::RegistryV2 {
        program: PROGRAM,
        programdata: Box::leak(base58_encode(&[0x33; 32]).into_boxed_str()),
        authority: Box::leak(base58_encode(&[0x34; 32]).into_boxed_str()),
        registrar: Box::leak(base58_encode(&pair(9).1).into_boxed_str()),
        sbf_size: REGISTRY_BINARY.len(),
        sbf_sha256: sha256_hex(REGISTRY_BINARY),
    })
}

/// The two loader accounts of a program: `data` is the address of its data
/// account, which names `authority` and holds `binary`.
fn loader_accounts(
    program: &str,
    programdata: &str,
    data: [u8; 32],
    authority: [u8; 32],
    binary: &[u8],
) -> Vec<(String, Value)> {
    let mut code = vec![2u8, 0, 0, 0];
    code.extend_from_slice(&data);
    let mut meta = vec![3u8, 0, 0, 0];
    meta.extend_from_slice(&7u64.to_le_bytes());
    meta.push(1);
    meta.extend_from_slice(&authority);
    meta.extend_from_slice(binary);
    [(program, code, true), (programdata, meta, false)]
        .into_iter()
        .map(|(address, data, executable)| {
            (
                address.to_owned(),
                json!({"owner":LOADER,"executable":executable,"lamports":1,
                    "data":[STANDARD.encode(data),"base64"]}),
            )
        })
        .collect()
}

/// The loader accounts of both programs, the profile program holding
/// `binary`.
fn deployed(binary: &[u8]) -> std::collections::HashMap<String, Value> {
    let (profile, registry) = (profile_pins(), registry_pins());
    loader_accounts(
        profile.program,
        profile.programdata,
        [0x31; 32],
        [0x32; 32],
        binary,
    )
    .into_iter()
    .chain(loader_accounts(
        registry.program,
        registry.programdata,
        [0x33; 32],
        [0x34; 32],
        REGISTRY_BINARY,
    ))
    .collect()
}

async fn rpc(State(chain): State<Arc<Mutex<Chain>>>, Json(call): Json<Value>) -> Json<Value> {
    if call["method"] == "sendTransaction" {
        let mut chain = chain.lock().unwrap();
        assert_eq!(call["params"][1]["encoding"], "base64");
        assert_eq!(call["params"][1]["skipPreflight"], false);
        assert_eq!(call["params"][1]["preflightCommitment"], "confirmed");
        chain.sends += 1;
        if chain.refuses {
            return Json(json!({"jsonrpc":"2.0","id":1,"error":{"code":-32002,"message":"no"}}));
        }
        chain
            .sent
            .push(call["params"][0].as_str().unwrap().to_owned());
        return Json(json!({"jsonrpc":"2.0","id":1,"result":"signature"}));
    }
    let chain = chain.lock().unwrap().clone();
    let result = match call["method"].as_str().unwrap() {
        "getGenesisHash" => json!(chain.genesis),
        "getLatestBlockhash" => json!({"value": chain.latest}),
        "getBalance" if chain.nameless => json!({"value": chain.balance}),
        "getBalance" => json!({"context": {"slot": chain.balance_slot}, "value": chain.balance}),
        "getEpochInfo" => {
            // A node that keeps `minContextSlot` refuses to answer from an
            // older bank; this one answers and names its slot.
            json!({"blockHeight": chain.height, "absoluteSlot": chain.slot})
        }
        "isBlockhashValid" => json!({"value": !chain
            .dead
            .contains(&call["params"][0].as_str().unwrap().to_owned())}),
        "getAccountInfo" => json!({"context": {"slot": chain.record_slot}, "value": chain
            .accounts
            .get(call["params"][0].as_str().unwrap())
            .cloned()
            .unwrap_or(Value::Null)}),
        "getMultipleAccounts" => json!({"context": {"slot": chain.accounts_slot},
            "value": call["params"][0]
            .as_array()
            .unwrap()
            .iter()
            .map(|address| chain
                .accounts
                .get(address.as_str().unwrap())
                .cloned()
                .unwrap_or(Value::Null))
            .collect::<Vec<Value>>()}),
        other => panic!("unexpected RPC call {other}"),
    };
    Json(json!({"jsonrpc":"2.0","id":1,"result":result}))
}

struct Service {
    url: String,
    registrar: Arc<Registrar>,
    chain: Arc<Mutex<Chain>>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}
impl Drop for Service {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}

/// The registrar with key seed 9 over the ledger in `db`, as a freshly
/// started process: nothing but the database carries over from an earlier one.
async fn start(db: &PgPool, chain: Chain, limits: Limits) -> Service {
    let chain = Arc::new(Mutex::new(chain));
    let node = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let node_url = format!("http://{}", node.local_addr().unwrap());
    let node_app = Router::new()
        .route("/", post(rpc))
        .with_state(chain.clone());
    let (key, public) = pair(9);
    let mut file = vec![9u8; 32];
    file.extend_from_slice(key.public_key().as_ref());
    let registrar = Registrar::new_loopback_fixture(
        &serde_json::to_string(&file).unwrap(),
        PROGRAM,
        &base58_encode(&public),
        "genesis",
        &node_url,
        limits,
        Box::new(Stored::open(db.clone(), true).await.unwrap()),
    )
    .unwrap()
    // The networks that have the profile program give the registrar this
    // (ADR-0034).
    // A completion is sent at once here, not after the time a phone gets.
    .finishing_after(std::time::Duration::from_millis(20))
    .with_profile(
        profile_pins(),
        registry_pins(),
        // These tests ask more often in a minute than a registrar lets
        // people; the number itself has its own test.
        ProfileLimits {
            reads_per_ten_seconds: 10_000,
            ..Default::default()
        },
    )
    .unwrap();
    let front = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", front.local_addr().unwrap());
    let registrar = Arc::new(registrar);
    let app = router(registrar.clone());
    Service {
        url,
        registrar,
        chain,
        tasks: vec![
            tokio::spawn(async move { axum::serve(node, node_app).await.unwrap() }),
            tokio::spawn(async move { axum::serve(front, app).await.unwrap() }),
        ],
    }
}

/// Waits until the registrar has nothing in progress: no request, and no
/// completion left to send.
async fn settled(s: &Service) {
    for _ in 0..1000 {
        if s.registrar.in_flight() == 0 {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    panic!("the registrar did not settle");
}

async fn call(s: &Service, path: &str, body: Value) -> (u16, Value) {
    let reply = reqwest::Client::new()
        .post(format!("{}{path}", s.url))
        .json(&body)
        .send()
        .await
        .unwrap();
    (reply.status().as_u16(), reply.json().await.unwrap())
}

/// A blockhash from `prepare`; the local RPC is told to hand out `byte`.
async fn prepared(s: &Service, byte: u8) -> [u8; 32] {
    prepared_until(s, byte, 77).await
}

/// `prepared`, with the last block height at which the blockhash is valid.
async fn prepared_until(s: &Service, byte: u8, last_valid: u64) -> [u8; 32] {
    s.chain.lock().unwrap().latest =
        json!({"blockhash": base58_encode(&[byte; 32]), "lastValidBlockHeight": last_valid});
    let (status, v) = call(s, "/v4/registrar/prepare", json!({"genesis":"genesis"})).await;
    assert_eq!(status, 200, "{v}");
    base58_decode32(v["blockhash"].as_str().unwrap()).unwrap()
}

/// The registration of `name` by the phone with master seed `seed`.
fn registration(seed: u8, name: &str, blockhash: [u8; 32]) -> (Value, Vec<u8>) {
    let (key, master) = pair(seed);
    let device = pair(seed.wrapping_add(100)).1;
    let registrar = pair(9).1;
    let program = base58_decode32(PROGRAM).unwrap();
    let message =
        registry_tx::register(&program, &registrar, &master, name, &device, &blockhash).unwrap();
    let body = json!({"master": base58_encode(&master), "name": name,
        "device": base58_encode(&device), "blockhash": base58_encode(&blockhash),
        "master_signature": STANDARD.encode(key.sign(&message).as_ref())});
    (body, message)
}

async fn register(s: &Service, seed: u8, name: &str, blockhash: [u8; 32]) -> (u16, Value) {
    call(
        s,
        "/v4/registrar/register",
        registration(seed, name, blockhash).0,
    )
    .await
}

async fn charged(db: &PgPool) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM registrar_signed")
        .fetch_one(db)
        .await
        .unwrap()
}

async fn database() -> PgPool {
    common::database("registrar", "https://127.0.0.8:38444")
        .await
        .0
}

#[tokio::test]
async fn the_routes_sign_only_for_a_blockhash_from_prepare() {
    let db = database().await;
    let s = start(&db, honest(), Limits::default()).await;
    // A blockhash the registrar did not hand out, e.g. from another cluster.
    let (status, reply) = register(&s, 1, "alice", [6; 32]).await;
    assert_eq!(
        (status, reply["error"].as_str()),
        (400, Some("unknown_blockhash"))
    );
    let (status, reply) = call(&s, "/v4/registrar/prepare", json!({"genesis":"other"})).await;
    assert_eq!(
        (status, reply["error"].as_str()),
        (400, Some("wrong_cluster"))
    );
    let (status, reply) = call(&s, "/v4/registrar/prepare", json!({"genesis":"genesis"})).await;
    assert_eq!(status, 200);
    assert_eq!(reply["registrar"], base58_encode(&pair(9).1));
    assert_eq!(reply["program"], PROGRAM);
    assert_eq!(reply["last_valid_height"], json!(77), "a number");
    let blockhash = base58_decode32(reply["blockhash"].as_str().unwrap()).unwrap();
    let (body, message) = registration(1, "alice", blockhash);
    let (status, reply) = call(&s, "/v4/registrar/register", body).await;
    assert_eq!(status, 200, "{reply}");
    let signature: [u8; 64] = STANDARD
        .decode(reply["registrar_signature"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    signature::UnparsedPublicKey::new(&signature::ED25519, pair(9).1)
        .verify(&message, &signature)
        .unwrap();
    assert_eq!(charged(&db).await, 1);
}

#[tokio::test]
async fn a_blockhash_without_a_numeric_expiry_height_is_not_handed_out() {
    let db = database().await;
    let s = start(&db, honest(), Limits::default()).await;
    for latest in [
        json!({"blockhash": base58_encode(&[5u8; 32])}),
        json!({"blockhash": base58_encode(&[5u8; 32]), "lastValidBlockHeight": "77"}),
        json!({"blockhash": base58_encode(&[5u8; 32]), "lastValidBlockHeight": null}),
        json!({"blockhash": base58_encode(&[5u8; 32]), "lastValidBlockHeight": -1}),
        json!({"blockhash": base58_encode(&[5u8; 32]), "lastValidBlockHeight": 7.5}),
        json!({"blockhash": "not a hash", "lastValidBlockHeight": 77}),
    ] {
        s.chain.lock().unwrap().latest = latest.clone();
        let (status, reply) = call(&s, "/v4/registrar/prepare", json!({"genesis":"genesis"})).await;
        assert_eq!(
            (status, reply["error"].as_str()),
            (503, Some("registrar_unavailable")),
            "{latest}"
        );
        // Nothing was remembered: that blockhash is still unknown.
        let (status, reply) = register(&s, 1, "alice", [5; 32]).await;
        assert_eq!(
            (status, reply["error"].as_str()),
            (400, Some("unknown_blockhash")),
            "{latest}"
        );
    }
    assert_eq!(charged(&db).await, 0);
}

#[tokio::test]
async fn the_routes_refuse_an_rpc_of_another_cluster_and_an_empty_wallet() {
    let db = database().await;
    let mut chain = honest();
    chain.genesis = "another-cluster";
    let s = start(&db, chain, Limits::default()).await;
    let (status, reply) = call(&s, "/v4/registrar/prepare", json!({"genesis":"genesis"})).await;
    assert_eq!(
        (status, reply["error"].as_str()),
        (503, Some("wrong_cluster"))
    );
    let (status, reply) = register(&s, 1, "alice", [5; 32]).await;
    assert_eq!(
        (status, reply["error"].as_str()),
        (503, Some("wrong_cluster"))
    );
    drop(s);

    let mut chain = honest();
    chain.balance = 1;
    let s = start(&db, chain, Limits::default()).await;
    let blockhash = prepared(&s, 5).await;
    let (status, reply) = register(&s, 1, "alice", blockhash).await;
    assert_eq!(
        (status, reply["error"].as_str()),
        (503, Some("registrar_empty"))
    );
    assert_eq!(charged(&db).await, 0);
}

/// A restart of the service, as at every deployment, keeps what was signed:
/// the hourly and daily limits, the allowance of a master key, and the free
/// repeat of an exact request.
#[tokio::test]
async fn a_restart_does_not_hand_out_a_fresh_budget() {
    let db = database().await;
    let limits = Limits {
        per_hour: 2,
        per_day: 3,
        reserve: 0,
    };
    let s = start(&db, honest(), limits).await;
    let hash = prepared(&s, 5).await;
    let (status, first) = register(&s, 1, "alice", hash).await;
    assert_eq!(status, 200, "{first}");
    let (status, _) = register(&s, 2, "bobby", hash).await;
    assert_eq!(status, 200);
    drop(s);

    // The same key and database behind a new process.
    let s = start(&db, honest(), limits).await;
    let hash = prepared(&s, 5).await;
    // The hourly limit of two is used up.
    let (status, reply) = register(&s, 3, "carol", hash).await;
    assert_eq!(
        (status, reply["error"].as_str()),
        (429, Some("registrar_limit"))
    );
    // An exact repeat of a request signed before the restart is free and
    // gets the same signature.
    let (status, again) = register(&s, 1, "alice", hash).await;
    assert_eq!(status, 200, "{again}");
    assert_eq!(again["registrar_signature"], first["registrar_signature"]);
    assert_eq!(charged(&db).await, 2);

    // An hour later one more fits, and then the daily limit of three holds,
    // again across a restart.
    sqlx::query("UPDATE registrar_signed SET at = at - 3601")
        .execute(&db)
        .await
        .unwrap();
    let (status, _) = register(&s, 3, "carol", hash).await;
    assert_eq!(status, 200);
    drop(s);
    let s = start(&db, honest(), limits).await;
    let hash = prepared(&s, 5).await;
    sqlx::query("UPDATE registrar_signed SET at = at - 3601")
        .execute(&db)
        .await
        .unwrap();
    let (status, reply) = register(&s, 4, "david", hash).await;
    assert_eq!(
        (status, reply["error"].as_str()),
        (429, Some("registrar_limit"))
    );
    // A day after the first charges, they no longer count.
    sqlx::query("UPDATE registrar_signed SET at = at - 86400")
        .execute(&db)
        .await
        .unwrap();
    let (status, _) = register(&s, 4, "david", hash).await;
    assert_eq!(status, 200);
    assert_eq!(charged(&db).await, 1, "older charges are forgotten");
}

#[tokio::test]
async fn the_allowance_of_a_master_key_survives_a_restart() {
    let db = database().await;
    let limits = Limits {
        per_hour: 100,
        per_day: 100,
        reserve: 0,
    };
    let s = start(&db, honest(), limits).await;
    let hash = prepared(&s, 5).await;
    for name in ["name_a", "name_b", "name_c", "name_d"] {
        assert_eq!(register(&s, 1, name, hash).await.0, 200);
    }
    drop(s);
    let s = start(&db, honest(), limits).await;
    let hash = prepared(&s, 5).await;
    for name in ["name_e", "name_f"] {
        assert_eq!(register(&s, 1, name, hash).await.0, 200);
    }
    let (status, reply) = register(&s, 1, "name_g", hash).await;
    assert_eq!(
        (status, reply["error"].as_str()),
        (409, Some("registrar_used"))
    );
    // Another master key is not affected, and an earlier request repeats.
    assert_eq!(register(&s, 2, "name_g", hash).await.0, 200);
    assert_eq!(register(&s, 1, "name_a", hash).await.0, 200);
    assert_eq!(charged(&db).await, 7);
}

/// The account of the record of `name`: `master` holds it with `device`, and
/// `pending` is a request for a new master key made at Unix time `since`.
fn record(
    name: &str,
    master: [u8; 32],
    device: [u8; 32],
    pending: Option<([u8; 32], i64)>,
) -> (String, Value) {
    let program = base58_decode32(PROGRAM).unwrap();
    let (address, bump) = paranoid_key_protocol::registry_v2::name_address(&program, name).unwrap();
    let mut data = [0u8; 160];
    data[..8].copy_from_slice(b"PNDNAME2");
    data[8] = 1;
    data[9] = bump;
    data[10] = name.len() as u8;
    data[11..11 + name.len()].copy_from_slice(name.as_bytes());
    data[35..67].copy_from_slice(&master);
    data[67..99].copy_from_slice(&device);
    data[99..107].copy_from_slice(&1u64.to_le_bytes());
    if let Some((new_master, since)) = pending {
        data[107..139].copy_from_slice(&new_master);
        data[139..147].copy_from_slice(&since.to_le_bytes());
    }
    (
        base58_encode(&address),
        json!({"owner":PROGRAM,"executable":false,"lamports":1,
            "data":[STANDARD.encode(data),"base64"]}),
    )
}

fn unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

/// The profile account of `name`: `avatar` is the manifest's digest (`None`
/// after a removal) and `serial` the profile's serial.
fn profile_record(name: &str, avatar: Option<[u8; 32]>, serial: u64) -> (String, Value) {
    let program = base58_decode32(PROGRAM).unwrap();
    let profile = base58_decode32(PROFILE).unwrap();
    let (record, _) = paranoid_key_protocol::registry_v2::name_address(&program, name).unwrap();
    let (address, bump) =
        paranoid_key_protocol::profile_v1::profile_address(&profile, &record).unwrap();
    let mut data = [0u8; 128];
    data[..8].copy_from_slice(b"PNDPROF1");
    data[8] = 1;
    data[9] = bump;
    data[10..42].copy_from_slice(&record);
    data[42..74].copy_from_slice(&avatar.unwrap_or_default());
    data[74..82].copy_from_slice(&serial.to_le_bytes());
    (
        base58_encode(&address),
        json!({"owner":PROFILE,"executable":false,"lamports":1,
            "data":[STANDARD.encode(data),"base64"]}),
    )
}

/// The body of `/v4/registrar/profile` for `name` at `serial`, signed by the
/// device key of seed `seed`.
fn profile_body(
    seed: u8,
    name: &str,
    avatar: Option<[u8; 32]>,
    serial: u64,
    blockhash: [u8; 32],
) -> Value {
    let (key, device) = pair(seed);
    let hex = |bytes: &[u8; 32]| -> String { bytes.iter().map(|b| format!("{b:02x}")).collect() };
    let message = paranoid_key_protocol::profile_v1::set_profile(
        &base58_decode32(PROFILE).unwrap(),
        &base58_decode32(PROGRAM).unwrap(),
        &pair(9).1,
        &device,
        name,
        avatar.as_ref(),
        serial,
        &blockhash,
    )
    .unwrap();
    json!({"name":name,"device":base58_encode(&device),
        "avatar": avatar.as_ref().map(hex),"serial":serial,
        "blockhash":base58_encode(&blockhash),
        "device_signature":STANDARD.encode(key.sign(&message).as_ref())})
}

/// ADR-0034: the registrar pays for a `SetProfile` only when the finalized
/// chain lets the program take it, and charges it to a budget of its own.
#[tokio::test]
async fn the_profile_route_pays_only_for_a_setprofile_the_program_will_take() {
    let db = database().await;
    let s = start(&db, honest(), Limits::default()).await;
    let device = pair(101).1;
    let set = |account: (String, Value)| {
        s.chain
            .lock()
            .unwrap()
            .accounts
            .insert(account.0, account.1);
    };
    let ask = |body: Value| call(&s, "/v4/registrar/profile", body);
    let hash = prepared(&s, 5).await;
    let photo = Some([3u8; 32]);

    // No such nickname, and a nickname whose record names another device.
    for name in ["alice", "bobby"] {
        let (status, v) = ask(profile_body(101, name, photo, 1, hash)).await;
        assert_eq!(
            (status, v["error"].as_str()),
            (409, Some("not_current_device"))
        );
    }
    set(record("alice", pair(1).1, pair(102).1, None));
    let (status, v) = ask(profile_body(101, "alice", photo, 1, hash)).await;
    assert_eq!(
        (status, v["error"].as_str()),
        (409, Some("not_current_device"))
    );

    // The record names this device: without a profile account only serial 1
    // with a photo is paid for.
    set(record("alice", pair(1).1, device, None));
    for (avatar, serial) in [(photo, 2u64), (photo, 7)] {
        let (status, v) = ask(profile_body(101, "alice", avatar, serial, hash)).await;
        assert_eq!(
            (status, v["error"].as_str()),
            (409, Some("serial_mismatch")),
            "{serial}"
        );
    }
    // A removal at serial 1 removes nothing: no such message exists, and
    // the request is refused before the chain is asked.
    let mut removal = profile_body(101, "alice", photo, 1, hash);
    removal["avatar"] = json!(null);
    let (status, v) = ask(removal).await;
    assert_eq!(
        (status, v["error"].as_str()),
        (400, Some("invalid_request"))
    );
    let (status, v) = ask(profile_body(101, "alice", photo, 1, hash)).await;
    assert_eq!(status, 200, "{v}");
    let message = paranoid_key_protocol::profile_v1::set_profile(
        &base58_decode32(PROFILE).unwrap(),
        &base58_decode32(PROGRAM).unwrap(),
        &pair(9).1,
        &device,
        "alice",
        photo.as_ref(),
        1,
        &hash,
    )
    .unwrap();
    assert_eq!(registry_tx::signers(&message).unwrap()[0], pair(9).1);
    signature::UnparsedPublicKey::new(&signature::ED25519, pair(9).1)
        .verify(
            &message,
            &STANDARD
                .decode(v["registrar_signature"].as_str().unwrap())
                .unwrap(),
        )
        .unwrap();

    // With a profile at serial 3 only serial 4 is next; a removal needs a
    // photo to remove.
    set(profile_record("alice", photo, 3));
    for serial in [1u64, 3, 5] {
        let (status, v) = ask(profile_body(101, "alice", photo, serial, hash)).await;
        assert_eq!(
            (status, v["error"].as_str()),
            (409, Some("serial_mismatch")),
            "{serial}"
        );
    }
    let hash = prepared(&s, 6).await;
    assert_eq!(ask(profile_body(101, "alice", None, 4, hash)).await.0, 200);
    set(profile_record("alice", None, 3));
    let (status, v) = ask(profile_body(101, "alice", None, 4, hash)).await;
    assert_eq!(
        (status, v["error"].as_str()),
        (409, Some("nothing_to_remove"))
    );

    // Two signatures were charged, to the profile budget alone.
    let profiles = || async {
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM registrar_profile_signed")
            .fetch_one(&db)
            .await
            .unwrap()
    };
    assert_eq!((profiles().await, charged(&db).await), (2, 0));

    // Lamports somebody sent ahead to a profile address leave an account of
    // the system program without data there: the program takes it for no
    // profile, and so does the registrar.
    set(record("bobby", pair(2).1, device, None));
    let (bobbys, _) = profile_record("bobby", None, 2);
    set((
        bobbys.clone(),
        json!({"owner":base58_encode(&[0u8; 32]),"executable":false,"lamports":5000,
            "data":["","base64"]}),
    ));
    assert_eq!(ask(profile_body(101, "bobby", photo, 1, hash)).await.0, 200);
    let (status, v) = ask(profile_body(101, "bobby", photo, 2, hash)).await;
    assert_eq!(
        (status, v["error"].as_str()),
        (409, Some("serial_mismatch"))
    );

    // Another message for a serial that is already signed waits until the
    // chain has left the first one's blockhash behind (its last valid
    // height is 77), whatever the clock says. A message whose own blockhash
    // the chain has left behind is refused and not charged.
    let other = prepared_until(&s, 7, 200).await;
    let again = || ask(profile_body(101, "bobby", Some([4u8; 32]), 1, other));
    for height in [10, 77] {
        s.chain.lock().unwrap().height = height;
        let (status, v) = again().await;
        assert_eq!(
            (status, v["error"].as_str()),
            (409, Some("registrar_pending")),
            "{height}"
        );
    }
    s.chain.lock().unwrap().height = 78;
    let (status, v) = ask(profile_body(101, "bobby", Some([5u8; 32]), 1, hash)).await;
    assert_eq!(
        (status, v["error"].as_str()),
        (400, Some("blockhash_expired"))
    );
    assert_eq!(profiles().await, 3);
    assert_eq!(again().await.0, 200);
    assert_eq!(profiles().await, 4);
    s.chain.lock().unwrap().height = 10;

    // Accounts from a bank older than the one the height was read from
    // are no answer: the node may not have seen a change that landed. And a
    // blockhash the newest bank no longer takes is refused though the
    // finalized height has not passed it yet. Neither is charged.
    set(record("carol", pair(3).1, device, None));
    s.chain.lock().unwrap().accounts_slot = 499;
    let (status, v) = ask(profile_body(101, "carol", photo, 1, hash)).await;
    assert_eq!(
        (status, v["error"].as_str()),
        (503, Some("registrar_unavailable"))
    );
    s.chain.lock().unwrap().accounts_slot = 500;
    s.chain.lock().unwrap().dead.push(base58_encode(&hash));
    let (status, v) = ask(profile_body(101, "carol", photo, 1, hash)).await;
    assert_eq!(
        (status, v["error"].as_str()),
        (400, Some("blockhash_expired"))
    );
    s.chain.lock().unwrap().dead.clear();
    assert_eq!(profiles().await, 4);

    // An account the RPC calls executable, or encodes otherwise, is no
    // answer to rely on; neither is a record of another program.
    for (field, value) in [("executable", json!(true)), ("executable", json!(null))] {
        let (address, mut account) = record("carol", pair(3).1, device, None);
        account[field] = value;
        set((address, account));
        let (status, v) = ask(profile_body(101, "carol", photo, 1, hash)).await;
        assert_eq!(
            (status, v["error"].as_str()),
            (503, Some("registrar_unavailable")),
            "{field}"
        );
    }
    let (address, mut account) = record("carol", pair(3).1, device, None);
    account["data"][1] = json!("base58");
    set((address, account));
    assert_eq!(ask(profile_body(101, "carol", photo, 1, hash)).await.0, 503);
    assert_eq!(profiles().await, 4);

    // The registrar signs only for the program it knows: after an upgrade
    // of the profile program, with another authority, or with bytes after
    // the binary, it pays for no photo, and still registers nicknames.
    set(record("carol", pair(3).1, device, None));
    let pins = profile_pins();
    let honest_code = deployed(PROFILE_BINARY);
    let mut changed: Vec<(String, Value)> = Vec::new();
    let upgraded = deployed(b"another binary of the same length as the pinned one.....");
    changed.push((
        pins.programdata.to_owned(),
        upgraded[pins.programdata].clone(),
    ));
    let mut tail = PROFILE_BINARY.to_vec();
    tail.push(0);
    changed.push((
        pins.programdata.to_owned(),
        deployed(&tail)[pins.programdata].clone(),
    ));
    let mut not_executable = honest_code[pins.program].clone();
    not_executable["executable"] = json!(false);
    changed.push((pins.program.to_owned(), not_executable));
    let mut foreign = honest_code[pins.programdata].clone();
    foreign["owner"] = json!(PROGRAM);
    changed.push((pins.programdata.to_owned(), foreign));
    for (address, account) in changed {
        set((address.clone(), account));
        let (status, v) = ask(profile_body(101, "carol", photo, 1, hash)).await;
        assert_eq!(
            (status, v["error"].as_str()),
            (503, Some("profile_program_changed")),
            "{address}"
        );
        set((address.clone(), honest_code[&address].clone()));
    }
    // The device key is trusted only from the registry code the registrar
    // knows: after an upgrade of the registry program it pays for no photo.
    let registry = registry_pins();
    let upgraded = loader_accounts(
        registry.program,
        registry.programdata,
        [0x33; 32],
        [0x34; 32],
        b"another binary of the registry program, of the same size",
    );
    set(upgraded[1].clone());
    let (status, v) = ask(profile_body(101, "carol", photo, 1, hash)).await;
    assert_eq!(
        (status, v["error"].as_str()),
        (503, Some("registry_program_changed"))
    );
    set((
        registry.programdata.to_owned(),
        honest_code[registry.programdata].clone(),
    ));
    s.chain.lock().unwrap().accounts.remove(pins.programdata);
    assert_eq!(ask(profile_body(101, "carol", photo, 1, hash)).await.0, 503);
    assert_eq!(profiles().await, 4);
    assert_eq!(register(&s, 50, "dave_1", hash).await.0, 200);
    set((
        pins.programdata.to_owned(),
        honest_code[pins.programdata].clone(),
    ));
    assert_eq!(ask(profile_body(101, "carol", photo, 1, hash)).await.0, 200);

    // A request without the device key's signature costs no RPC call, and
    // the wallet is asked last: with an empty wallet a request the chain
    // would take is told so, one for a nickname that is not there is told
    // that, and a forged one is refused for its signature.
    s.chain.lock().unwrap().balance = 0;
    set(record("erin", pair(5).1, device, None));
    let (status, v) = ask(profile_body(101, "erin", photo, 1, hash)).await;
    assert_eq!(
        (status, v["error"].as_str()),
        (503, Some("registrar_empty"))
    );
    let (status, v) = ask(profile_body(101, "frank", photo, 1, hash)).await;
    assert_eq!(
        (status, v["error"].as_str()),
        (409, Some("not_current_device"))
    );
    let mut forged = profile_body(101, "erin", photo, 1, hash);
    forged["device_signature"] =
        profile_body(102, "erin", photo, 1, hash)["device_signature"].clone();
    let (status, v) = ask(forged).await;
    assert_eq!(
        (status, v["error"].as_str()),
        (400, Some("invalid_signature"))
    );
    s.chain.lock().unwrap().balance = 1_000_000_000;

    // The body is strict, and the registrar refuses a request it did not
    // hand out a blockhash for.
    let mut unknown = profile_body(101, "alice", photo, 4, [9; 32]);
    let (status, v) = ask(unknown.clone()).await;
    assert_eq!(
        (status, v["error"].as_str()),
        (400, Some("unknown_blockhash"))
    );
    unknown["avatar"] = json!("not hex");
    assert_eq!(ask(unknown.clone()).await.0, 400);
    unknown["avatar"] = json!(null);
    unknown["x"] = json!(1);
    // A field the body does not have is refused before the handler, whose
    // answer is not JSON: only the status is read.
    let status = reqwest::Client::new()
        .post(format!("{}/v4/registrar/profile", s.url))
        .json(&unknown)
        .send()
        .await
        .unwrap()
        .status()
        .as_u16();
    assert_eq!(status, 422);
}

/// Nobody signs a completion. The registrar pays for one only when the
/// registry holds exactly that request and its delay has passed, and what it
/// pays is never charged to a master key somebody else named.
#[tokio::test]
async fn a_completion_is_paid_only_for_a_request_that_is_due_and_costs_no_master_key() {
    let db = database().await;
    let s = start(&db, honest(), Limits::default()).await;
    let ((master_key, master), (_, device), (_, new_master)) = (pair(1), pair(101), pair(3));
    const WEEK: i64 = 7 * 24 * 60 * 60;
    let finish = |name: &str, blockhash: [u8; 32], old: [u8; 32], new: [u8; 32]| {
        json!({"kind":"finish","name":name,"blockhash":base58_encode(&blockhash),
            "old_master":base58_encode(&old),"new_master":base58_encode(&new)})
    };
    let set = |account: (String, Value)| {
        s.chain
            .lock()
            .unwrap()
            .accounts
            .insert(account.0, account.1);
    };
    let hash = prepared(&s, 5).await;
    let refused = |answer: (u16, Value)| {
        assert_eq!(answer.0, 409, "{}", answer.1);
        assert_eq!(answer.1["error"], "request_not_due");
    };

    // No such nickname; a nickname without a request; a request that is not
    // due yet; a due request for another key; another present master.
    refused(
        call(
            &s,
            "/v4/registrar/pay",
            finish("alice", hash, master, new_master),
        )
        .await,
    );
    set(record("alice", master, device, None));
    refused(
        call(
            &s,
            "/v4/registrar/pay",
            finish("alice", hash, master, new_master),
        )
        .await,
    );
    set(record(
        "alice",
        master,
        device,
        Some((new_master, unix() - WEEK + 600)),
    ));
    refused(
        call(
            &s,
            "/v4/registrar/pay",
            finish("alice", hash, master, new_master),
        )
        .await,
    );
    set(record(
        "alice",
        master,
        device,
        Some((new_master, unix() - WEEK - 5)),
    ));
    refused(
        call(
            &s,
            "/v4/registrar/pay",
            finish("alice", hash, master, pair(4).1),
        )
        .await,
    );
    refused(
        call(
            &s,
            "/v4/registrar/pay",
            finish("alice", hash, pair(4).1, new_master),
        )
        .await,
    );
    // Nor is a completion paid for a blockhash too near its end for the
    // registrar's own send: the chain is at height 10, and 40 blocks of
    // life are asked for.
    let short = prepared_until(&s, 12, 49).await;
    let (status, v) = call(
        &s,
        "/v4/registrar/pay",
        finish("alice", short, master, new_master),
    )
    .await;
    assert_eq!(
        (status, v["error"].as_str()),
        (400, Some("blockhash_expired"))
    );
    // Nor by a height from a bank older than one this request has read
    // (a node that lags shows the blockhash more life than it has), nor
    // when the node names no slot to hold the height against.
    let good = prepared_until(&s, 13, 200).await;
    for (balance_slot, record_slot, nameless) in
        [(501, 500, false), (500, 501, false), (500, 500, true)]
    {
        {
            let mut chain = s.chain.lock().unwrap();
            chain.balance_slot = balance_slot;
            chain.record_slot = record_slot;
            chain.nameless = nameless;
        }
        let (status, v) = call(
            &s,
            "/v4/registrar/pay",
            finish("alice", good, master, new_master),
        )
        .await;
        assert_eq!(
            (status, v["error"].as_str()),
            (503, Some("registrar_unavailable")),
            "{balance_slot} {record_slot} {nameless}"
        );
    }
    {
        let mut chain = s.chain.lock().unwrap();
        chain.balance_slot = 500;
        chain.record_slot = 500;
        chain.nameless = false;
    }
    // Nothing of that was charged.
    let charged: i64 = sqlx::query_scalar("SELECT count(*) FROM registrar_signed")
        .fetch_one(&db)
        .await
        .unwrap();
    assert_eq!(charged, 0);

    // The request that is due is paid for, also seven times over with new
    // blockhashes up to the record's own allowance of six. Each completion
    // is whole with the registrar's signature, and the registrar sends it
    // itself after a while: whoever asked need not. The asker has the
    // signature also when the node then refuses to send.
    let program = base58_decode32(PROGRAM).unwrap();
    let registrar = pair(9).1;
    assert!(s.chain.lock().unwrap().sent.is_empty());
    for byte in 5..11u8 {
        s.chain.lock().unwrap().refuses = byte == 10;
        let hash = prepared(&s, byte).await;
        let (status, v) = call(
            &s,
            "/v4/registrar/pay",
            finish("alice", hash, master, new_master),
        )
        .await;
        assert_eq!(status, 200, "{v}");
        let message =
            registry_tx::finish_master(&program, &registrar, &master, &new_master, "alice", &hash)
                .unwrap();
        let signed = STANDARD
            .decode(v["registrar_signature"].as_str().unwrap())
            .unwrap();
        signature::UnparsedPublicKey::new(&signature::ED25519, registrar)
            .verify(&message, &signed)
            .unwrap();
        // Sent after the answer, each once; the tenth the node refuses.
        let attempts = usize::from(byte - 4);
        settled(&s).await;
        assert_eq!(s.chain.lock().unwrap().sends, attempts);
        let sent = s.chain.lock().unwrap().sent.clone();
        assert_eq!(sent.len(), attempts.min(5));
        if byte < 10 {
            let whole = registry_tx::transaction(&message, &[signed.try_into().unwrap()]).unwrap();
            assert_eq!(sent.last(), Some(&STANDARD.encode(whole)));
        }
        // The same message asked for again is the same signature, and is
        // not sent a second time.
        if byte == 5 {
            let (status, again) = call(
                &s,
                "/v4/registrar/pay",
                finish("alice", hash, master, new_master),
            )
            .await;
            assert_eq!(status, 200, "{again}");
            assert_eq!(again["registrar_signature"], v["registrar_signature"]);
            settled(&s).await;
            assert_eq!(s.chain.lock().unwrap().sends, 1);
        }
    }
    s.chain.lock().unwrap().refuses = false;
    let hash = prepared(&s, 11).await;
    let (status, v) = call(
        &s,
        "/v4/registrar/pay",
        finish("alice", hash, master, new_master),
    )
    .await;
    assert_eq!((status, v["error"].as_str()), (409, Some("registrar_used")));

    // Those completions named both master keys, and spent the allowance of
    // neither: the present master still cancels, and the words still recover.
    let message =
        registry_tx::cancel(&program, &registrar, &master, &new_master, "alice", &hash).unwrap();
    let (status, v) = call(
        &s,
        "/v4/registrar/pay",
        json!({"kind":"cancel","name":"alice","blockhash":base58_encode(&hash),
            "master":base58_encode(&master),"new_master":base58_encode(&new_master),
            "master_signature":STANDARD.encode(master_key.sign(&message).as_ref())}),
    )
    .await;
    assert_eq!(status, 200, "{v}");
    // A change that somebody else must sign too is the asker's to send.
    settled(&s).await;
    assert_eq!(s.chain.lock().unwrap().sent.len(), 5);
    assert_eq!(s.chain.lock().unwrap().sends, 6);
}
