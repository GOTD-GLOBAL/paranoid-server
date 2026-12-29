//! The real `SolanaRegistry::record` reader against a local RPC that tells
//! the truth or lies in one place at a time. The test network's v2 pins name
//! a synthetic program binary, so the whole path, artifact included, runs.
use axum::{extract::State, routing::post, Json, Router};
use base64::{engine::general_purpose::STANDARD, Engine};
use paranoid_key_protocol::identity_v3::{base58_decode32, base58_encode, program_address};
use paranoid_key_protocol::network::{Network, RegistryV2, DEVNET, LOADER};
use paranoid_key_protocol::registry_v2::name_address;
use paranoid_server::identity_v3::{RegistryFailure, RegistryVerifier, SolanaRegistry};
use paranoid_server::registry_feed::{RegistryFeed, BATCH};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::sync::{Arc, Mutex};

const NAME: &str = "alice";
const ELF: usize = 5000;

fn elf() -> Vec<u8> {
    (0..ELF).map(|i| (i % 251) as u8).collect()
}

fn point(seed: u8) -> [u8; 32] {
    vodozemac::Ed25519SecretKey::from_slice(&[seed; 32])
        .public_key()
        .as_bytes()
        .to_owned()
}

/// A network like Devnet whose v2 deployment is a synthetic binary.
fn network() -> &'static Network {
    let program = point(40);
    let (programdata, _) = program_address(&[&program], &base58_decode32(LOADER).unwrap()).unwrap();
    let leak = |s: String| -> &'static str { Box::leak(s.into_boxed_str()) };
    Box::leak(Box::new(Network {
        name: "test",
        genesis: DEVNET.genesis,
        rpc: DEVNET.rpc,
        v2: Some(RegistryV2 {
            program: leak(base58_encode(&program)),
            programdata: leak(base58_encode(&programdata)),
            authority: leak(base58_encode(&point(41))),
            registrar: leak(base58_encode(&point(42))),
            sbf_size: ELF,
            sbf_sha256: leak(format!("{:x}", Sha256::digest(elf()))),
        }),
    }))
}

fn account(owner: &str, executable: bool, data: &[u8]) -> Value {
    json!({"owner": owner, "executable": executable, "lamports": 1,
        "data": [STANDARD.encode(data), "base64"]})
}

#[derive(Clone)]
struct Chain {
    net: &'static Network,
    log: Arc<Mutex<Vec<&'static str>>>,
    record: Value,
    genesis: String,
    program: Value,
    programdata: Value,
    /// Milliseconds before the genesis is answered.
    genesis_delay: u64,
    /// Milliseconds before the registry service answers (`service_rpc`).
    service_delay: u64,
}

fn record_bytes(net: &Network, generation: u64) -> Vec<u8> {
    let program = base58_decode32(net.v2.as_ref().unwrap().program).unwrap();
    let (_, bump) = name_address(&program, NAME).unwrap();
    let mut d = vec![0u8; 160];
    d[..8].copy_from_slice(b"PNDNAME2");
    d[8] = 1;
    d[9] = bump;
    d[10] = NAME.len() as u8;
    d[11..11 + NAME.len()].copy_from_slice(NAME.as_bytes());
    d[35..67].copy_from_slice(&point(1));
    d[67..99].copy_from_slice(&point(2));
    d[99..107].copy_from_slice(&generation.to_le_bytes());
    d
}

fn honest() -> Chain {
    let net = network();
    let v2 = net.v2.as_ref().unwrap();
    let mut meta = vec![3u8, 0, 0, 0];
    meta.extend_from_slice(&7u64.to_le_bytes());
    meta.push(1);
    meta.extend_from_slice(&base58_decode32(v2.authority).unwrap());
    meta.extend(elf());
    let mut code = vec![2u8, 0, 0, 0];
    code.extend_from_slice(&base58_decode32(v2.programdata).unwrap());
    Chain {
        net,
        log: Arc::new(Mutex::new(Vec::new())),
        record: account(v2.program, false, &record_bytes(net, 3)),
        genesis: net.genesis.into(),
        program: account(LOADER, true, &code),
        programdata: account(LOADER, false, &meta),
        genesis_delay: 0,
        service_delay: 0,
    }
}

async fn rpc(State(chain): State<Chain>, Json(request): Json<Value>) -> String {
    let v2 = chain.net.v2.as_ref().unwrap();
    let result = match request["method"].as_str().unwrap() {
        "getGenesisHash" => {
            tokio::time::sleep(std::time::Duration::from_millis(chain.genesis_delay)).await;
            chain.log.lock().unwrap().push("genesis");
            json!(chain.genesis)
        }
        "getMultipleAccounts" => {
            // One request, one bank: the record, the program and its data.
            let keys = request["params"][0].as_array().unwrap();
            assert_eq!(request["params"][1]["commitment"], "finalized");
            assert_eq!(request["params"][1]["encoding"], "base64");
            // The registry's own deployment, asked for without any name.
            if *keys == [json!(v2.program), json!(v2.programdata)] {
                chain.log.lock().unwrap().push("deployment");
                return json!({"jsonrpc": "2.0", "id": 1, "result": {"context": {"slot": 1},
                    "value": [chain.program, chain.programdata]}})
                .to_string();
            }
            let program = base58_decode32(v2.program).unwrap();
            let (address, _) = name_address(&program, NAME).unwrap();
            assert_eq!(
                *keys,
                [
                    json!(base58_encode(&address)),
                    json!(v2.program),
                    json!(v2.programdata)
                ],
                "the record, the program and its ProgramData together"
            );
            chain.log.lock().unwrap().push("accounts");
            json!({"context": {"slot": 1},
                "value": [chain.record, chain.program, chain.programdata]})
        }
        other => panic!("unexpected RPC {other}"),
    };
    json!({"jsonrpc": "2.0", "id": 1, "result": result}).to_string()
}

async fn read(
    chain: Chain,
) -> (
    Result<(u64, [u8; 32], [u8; 32]), RegistryFailure>,
    Vec<&'static str>,
) {
    let (net, log) = (chain.net, chain.log.clone());
    let router = Router::new().route("/", post(rpc)).with_state(chain);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/", listener.local_addr().unwrap());
    let task = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    let registry = SolanaRegistry::new_loopback_fixture(net, &url).unwrap();
    let result = registry
        .record(NAME)
        .await
        .map(|r| (r.generation, r.master, r.device));
    task.abort();
    let calls = log.lock().unwrap().clone();
    (result, calls)
}

/// The generation of the one record as the feed reads it.
async fn followed(feed: &dyn RegistryFeed) -> Result<u64, RegistryFailure> {
    let mut records = feed.current(&[NAME], None).await?;
    assert_eq!(records.len(), 1);
    records.remove(0).map(|r| r.generation)
}

/// The names of a full batch: `NAME` in the middle of others.
fn batch_names() -> Vec<String> {
    let mut names: Vec<String> = (0..BATCH).map(|i| format!("member{i:03}")).collect();
    names[50] = NAME.into();
    names
}

/// ADR-0078: a full batch is one request for the records, the program and
/// its ProgramData, and one for the genesis. A name without a well-formed
/// record fails alone; a binary that is not the pinned one, another cluster,
/// too old a bank or an answer of another length fails the batch.
#[tokio::test]
async fn a_batch_of_records_is_one_reading() {
    use RegistryFailure::{Invalid, Unavailable};
    async fn read(
        chain: Chain,
        slot: Option<u64>,
        change: impl Fn(&mut Vec<Value>) + Clone + Send + Sync + 'static,
    ) -> (
        Result<Vec<Result<u64, RegistryFailure>>, RegistryFailure>,
        Vec<usize>,
    ) {
        let net = chain.net;
        let program = base58_decode32(net.v2.as_ref().unwrap().program).unwrap();
        let asked = Arc::new(Mutex::new(Vec::new()));
        let seen = asked.clone();
        let answer = move |Json(request): Json<Value>| {
            let (chain, change, seen) = (chain.clone(), change.clone(), seen.clone());
            async move {
                let result = if request["method"] == "getGenesisHash" {
                    seen.lock().unwrap().push(0);
                    json!(chain.genesis)
                } else {
                    let keys = request["params"][0].as_array().unwrap();
                    seen.lock().unwrap().push(keys.len());
                    let v2 = chain.net.v2.as_ref().unwrap();
                    let alice = base58_encode(&name_address(&program, NAME).unwrap().0);
                    let mut value: Vec<Value> = keys
                        .iter()
                        .map(|key| match key.as_str().unwrap() {
                            k if k == v2.program => chain.program.clone(),
                            k if k == v2.programdata => chain.programdata.clone(),
                            k if k == alice => chain.record.clone(),
                            // Another nickname's record: not the one asked for.
                            k if k
                                == base58_encode(
                                    &name_address(&program, "member007").unwrap().0,
                                ) =>
                            {
                                chain.record.clone()
                            }
                            _ => Value::Null,
                        })
                        .collect();
                    change(&mut value);
                    json!({"context": {"slot": 7}, "value": value})
                };
                json!({"jsonrpc": "2.0", "id": 1, "result": result}).to_string()
            }
        };
        let router = Router::new().route("/", post(answer));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        let task = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        let registry = SolanaRegistry::new_loopback_fixture(net, &url)
            .unwrap()
            .feed_pause(std::time::Duration::from_millis(1));
        let names = batch_names();
        let names: Vec<&str> = names.iter().map(String::as_str).collect();
        let feed = registry.feed().expect("a followed registry has a feed");
        let records = feed.current(&names, slot).await.map(|records| {
            records
                .into_iter()
                .map(|record| record.map(|r| r.generation))
                .collect()
        });
        task.abort();
        let asked = asked.lock().unwrap().clone();
        (records, asked)
    }
    let same = |_: &mut Vec<Value>| {};
    let (records, asked) = read(honest(), Some(7), same).await;
    assert_eq!(asked, [100, 0], "two requests for the whole batch");
    for (i, record) in records.unwrap().into_iter().enumerate() {
        let expected = if i == 50 { Ok(3) } else { Err(Invalid) };
        assert_eq!(record, expected, "name {i}");
    }
    assert_eq!(read(honest(), Some(8), same).await.0, Err(Unavailable));
    let short = |value: &mut Vec<Value>| drop(value.remove(0));
    assert_eq!(read(honest(), None, short).await.0, Err(Unavailable));
    let mut other = honest();
    other.genesis = "5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d".into();
    assert_eq!(read(other, None, same).await.0, Err(Unavailable));
    let mut other = honest();
    other.program["executable"] = json!(false);
    assert_eq!(read(other, None, same).await.0, Err(Unavailable));
    // The answer's size grows with the records; all of them present fit.
    let full = |value: &mut Vec<Value>| {
        let record = value[50].clone();
        value[..BATCH].fill(record);
    };
    assert_eq!(read(honest(), None, full).await.0.unwrap()[50], Ok(3));
}

#[tokio::test]
async fn an_honest_chain_gives_the_record() {
    let (result, calls) = read(honest()).await;
    assert_eq!(result, Ok((3, point(1), point(2))));
    assert_eq!(calls, ["accounts", "genesis"]);
    // The login budgets count on this number of requests for a verification.
    assert_eq!(calls.len(), paranoid_server::identity_v3::REGISTRY_REQUESTS);
}

/// The budget of requests is kept where they are sent: what the node saw
/// is what was counted, however the logins arrive.
#[tokio::test]
async fn a_paced_registry_sends_no_more_of_a_method_than_its_burst() {
    let chain = honest();
    let (net, log) = (chain.net, chain.log.clone());
    let router = Router::new().route("/", post(rpc)).with_state(chain);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/", listener.local_addr().unwrap());
    let task = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    let registry = SolanaRegistry::new_loopback_fixture(net, &url)
        .unwrap()
        .paced(3);
    // Five logins at once, then two more after the first have been answered.
    let mut results = Vec::new();
    let (a, b, c, d, e) = tokio::join!(
        registry.record(NAME),
        registry.record(NAME),
        registry.record(NAME),
        registry.record(NAME),
        registry.record(NAME)
    );
    results.extend([a, b, c, d, e]);
    results.push(registry.record(NAME).await);
    results.push(registry.record(NAME).await);
    let proved = results.iter().filter(|r| r.is_ok()).count();
    let busy = results
        .iter()
        .filter(|r| matches!(r, Err(RegistryFailure::Busy)))
        .count();
    assert_eq!((proved, busy), (3, 4));
    // The node saw three requests of each method and none for a refused login.
    let calls = log.lock().unwrap().clone();
    let of = |method: &str| calls.iter().filter(|c| **c == method).count();
    assert_eq!((of("accounts"), of("genesis"), calls.len()), (3, 3, 6));
    // The feed's reader has its own, higher ceiling and is not refused.
    let feed = registry.feed().expect("a followed registry has a feed");
    assert_eq!(followed(feed).await, Ok(3));
    assert_eq!(log.lock().unwrap().len(), 6 + 2);
    task.abort();
}

#[tokio::test]
async fn a_missing_foreign_or_malformed_record_is_invalid() {
    use RegistryFailure::Invalid;
    let net = network();
    let mut c = honest();
    c.record = Value::Null;
    let (result, calls) = read(c).await;
    assert_eq!(
        (result, calls),
        (Err(Invalid), vec!["accounts"]),
        "no record"
    );

    let mut c = honest();
    c.record["owner"] = json!(LOADER);
    assert_eq!(read(c).await.0, Err(Invalid), "owned by another program");

    // An account of the first registry program is not a record either.
    let mut c = honest();
    c.record["owner"] = json!("C8e5quz3JqepRZ4Mgj4L6PctGfdFpEo52t66WPBpgvas");
    assert_eq!(read(c).await.0, Err(Invalid), "owned by the first program");

    let mut c = honest();
    c.record["executable"] = json!(true);
    assert_eq!(read(c).await.0, Err(Invalid), "executable");

    let mut bytes = record_bytes(net, 3);
    bytes[150] = 1;
    let mut c = honest();
    c.record = account(net.v2.as_ref().unwrap().program, false, &bytes);
    assert_eq!(read(c).await.0, Err(Invalid), "padding not zero");

    let mut c = honest();
    c.record = account(
        net.v2.as_ref().unwrap().program,
        false,
        &record_bytes(net, 0),
    );
    assert_eq!(read(c).await.0, Err(Invalid), "generation zero");
}

#[tokio::test]
async fn another_cluster_or_another_program_binary_is_unavailable() {
    use RegistryFailure::Unavailable;
    let mut c = honest();
    c.genesis = "5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d".into();
    let (result, calls) = read(c).await;
    assert_eq!(
        (result, calls),
        (Err(Unavailable), vec!["accounts", "genesis"])
    );

    // The bank that holds the record holds another binary: one byte changed.
    let mut meta = STANDARD
        .decode(honest().programdata["data"][0].as_str().unwrap())
        .unwrap();
    *meta.last_mut().unwrap() ^= 1;
    let mut c = honest();
    c.programdata = account(LOADER, false, &meta);
    let (result, calls) = read(c).await;
    assert_eq!(result, Err(Unavailable), "changed binary");
    assert_eq!(calls, ["accounts", "genesis"]);

    // Zero bytes after the binary, as an upgrade leaves them, are accepted;
    // anything else after the binary, or more padding than allowed, is not.
    let padded = |tail: &[u8]| {
        let mut meta = STANDARD
            .decode(honest().programdata["data"][0].as_str().unwrap())
            .unwrap();
        meta.extend_from_slice(tail);
        let mut c = honest();
        c.programdata = account(LOADER, false, &meta);
        c
    };
    assert_eq!(
        read(padded(&[0u8; 9072])).await.0,
        Ok((3, point(1), point(2))),
        "zero padding"
    );
    assert_eq!(
        read(padded(&[0, 0, 1, 0])).await.0,
        Err(Unavailable),
        "non-zero tail"
    );
    assert_eq!(
        read(padded(&vec![0u8; 65_537])).await.0,
        Err(Unavailable),
        "too much padding"
    );

    // Another upgrade authority.
    let mut meta = STANDARD
        .decode(honest().programdata["data"][0].as_str().unwrap())
        .unwrap();
    meta[13..45].copy_from_slice(&point(77));
    let mut c = honest();
    c.programdata = account(LOADER, false, &meta);
    assert_eq!(read(c).await.0, Err(Unavailable), "another authority");

    // A program account that is not executable or points elsewhere.
    let mut c = honest();
    c.program["executable"] = json!(false);
    assert_eq!(read(c).await.0, Err(Unavailable), "not executable");
    let mut other = vec![2u8, 0, 0, 0];
    other.extend_from_slice(&point(78));
    let mut c = honest();
    c.program = account(LOADER, true, &other);
    assert_eq!(read(c).await.0, Err(Unavailable), "points elsewhere");
}

/// The flags of the program accounts must be stated as booleans: ProgramData
/// explicitly not executable, the program explicitly executable.
#[tokio::test]
async fn an_executable_flag_that_is_missing_or_malformed_proves_nothing() {
    use RegistryFailure::Unavailable;
    assert_eq!(honest().programdata["executable"], json!(false));
    assert_eq!(read(honest()).await.0, Ok((3, point(1), point(2))));
    for flag in [
        None,
        Some(Value::Null),
        Some(json!("false")),
        Some(json!(0)),
        Some(json!(true)),
    ] {
        let mut c = honest();
        match &flag {
            Some(value) => c.programdata["executable"] = value.clone(),
            None => {
                c.programdata.as_object_mut().unwrap().remove("executable");
            }
        }
        assert_eq!(read(c).await.0, Err(Unavailable), "ProgramData {flag:?}");
    }
    for flag in [None, Some(Value::Null), Some(json!("true")), Some(json!(1))] {
        let mut c = honest();
        match &flag {
            Some(value) => c.program["executable"] = value.clone(),
            None => {
                c.program.as_object_mut().unwrap().remove("executable");
            }
        }
        assert_eq!(read(c).await.0, Err(Unavailable), "program {flag:?}");
    }
}

#[tokio::test]
async fn a_network_without_a_v2_deployment_is_unavailable() {
    let plain: &'static Network = Box::leak(Box::new(Network {
        name: "plain",
        genesis: DEVNET.genesis,
        rpc: DEVNET.rpc,
        v2: None,
    }));
    let registry = SolanaRegistry::new_loopback_fixture(plain, "http://127.0.0.1:9/").unwrap();
    assert_eq!(
        registry.record(NAME).await.map(|r| r.generation),
        Err(RegistryFailure::Unavailable)
    );
}

/// A node that refuses its first `refusals` requests (as the public endpoint
/// does to a server's steady requests) and then tells the truth: what a
/// login's read and the feed's read of the record get, and how many
/// requests the node saw.
async fn refused(refusals: usize) -> (Result<u64, RegistryFailure>, Result<u64, RegistryFailure>) {
    use axum::http::StatusCode;
    use axum::response::IntoResponse;
    use std::sync::atomic::{AtomicUsize, Ordering};
    let chain = honest();
    let net = chain.net;
    let left = Arc::new(AtomicUsize::new(0));
    let gate = left.clone();
    let router = Router::new()
        .route(
            "/",
            post(move |state: State<Chain>, body: Json<Value>| {
                let gate = gate.clone();
                async move {
                    let refuse = gate
                        .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
                        .is_ok();
                    match refuse {
                        true => StatusCode::TOO_MANY_REQUESTS.into_response(),
                        false => rpc(state, body).await.into_response(),
                    }
                }
            }),
        )
        .with_state(chain);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/", listener.local_addr().unwrap());
    let task = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    let registry = SolanaRegistry::new_loopback_fixture(net, &url)
        .unwrap()
        .feed_pause(std::time::Duration::from_millis(1));
    left.store(refusals, Ordering::SeqCst);
    let login = registry.record(NAME).await.map(|r| r.generation);
    left.store(refusals, Ordering::SeqCst);
    let feed = followed(registry.feed().expect("a followed registry has a feed")).await;
    task.abort();
    (login, feed)
}

#[tokio::test]
async fn the_feed_asks_again_where_a_login_gives_up() {
    assert_eq!(refused(0).await, (Ok(3), Ok(3)));
    // A login has a person waiting and a budget of its own: one request.
    // The feed asks three times before its pass is lost.
    let unavailable = Err(RegistryFailure::Unavailable);
    assert_eq!(refused(1).await, (unavailable, Ok(3)));
    assert_eq!(refused(2).await, (unavailable, Ok(3)));
    assert_eq!(refused(3).await, (unavailable, unavailable));
}

/// `deployment` over the stand-in RPC of `chain`, and what the node was asked.
async fn deployment(chain: Chain) -> (Result<(), RegistryFailure>, Vec<&'static str>) {
    use paranoid_server::identity_v3::RegistryVerifier;
    let (net, log) = (chain.net, chain.log.clone());
    let router = Router::new().route("/", post(rpc)).with_state(chain);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/", listener.local_addr().unwrap());
    let task = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    let registry = SolanaRegistry::new_loopback_fixture(net, &url).unwrap();
    let result = registry.deployment().await;
    // The verifier's `ready` is the same check.
    assert_eq!(registry.ready().await, result);
    task.abort();
    let calls = log.lock().unwrap().clone();
    (result, calls)
}

/// Whether the registry is the one the reader was made for, without any
/// name: a reader pointed at another cluster must not look ready because a
/// name it asks for happens to be absent there.
#[tokio::test]
async fn the_deployment_is_checked_without_asking_for_a_name() {
    use RegistryFailure::Unavailable;
    let (result, calls) = deployment(honest()).await;
    assert_eq!(result, Ok(()));
    assert_eq!(calls, ["deployment", "genesis", "deployment", "genesis"]);

    // The RPC of another cluster.
    let mut c = honest();
    c.genesis = "5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d".into();
    assert_eq!(deployment(c).await.0, Err(Unavailable), "another cluster");

    // The right cluster without the program, as a cluster where it was never deployed.
    let mut c = honest();
    c.program = Value::Null;
    c.programdata = Value::Null;
    assert_eq!(deployment(c).await.0, Err(Unavailable), "no program");

    // Another binary: one byte changed.
    let mut meta = STANDARD
        .decode(honest().programdata["data"][0].as_str().unwrap())
        .unwrap();
    *meta.last_mut().unwrap() ^= 1;
    let mut c = honest();
    c.programdata = account(LOADER, false, &meta);
    assert_eq!(deployment(c).await.0, Err(Unavailable), "another binary");

    // No record is needed: a registry without the name is still the registry.
    let mut c = honest();
    c.record = Value::Null;
    assert_eq!(deployment(c).await.0, Ok(()));
}

/// What stands for the profile program's binary in these tests.
const PROFILE_ELF: &[u8] = b"the profile program of the registry reading tests";

/// The pins of the profile program of these tests.
fn profile_pins() -> &'static paranoid_key_protocol::network::ProfileProgram {
    let program = point(50);
    let (programdata, _) = program_address(&[&program], &base58_decode32(LOADER).unwrap()).unwrap();
    let leak = |s: String| -> &'static str { Box::leak(s.into_boxed_str()) };
    Box::leak(Box::new(paranoid_key_protocol::network::ProfileProgram {
        program: leak(base58_encode(&program)),
        programdata: leak(base58_encode(&programdata)),
        authority: leak(base58_encode(&point(51))),
        sbf_size: PROFILE_ELF.len(),
        sbf_sha256: leak(format!("{:x}", Sha256::digest(PROFILE_ELF))),
    }))
}

/// The registry's chain with a profile program beside it.
#[derive(Clone)]
struct Profiled {
    chain: Chain,
    pins: &'static paranoid_key_protocol::network::ProfileProgram,
    profile: Value,
    code: Value,
    meta: Value,
}

fn profile_bytes(
    pins: &paranoid_key_protocol::network::ProfileProgram,
    net: &Network,
    avatar: [u8; 32],
    serial: u64,
) -> Vec<u8> {
    let registry = base58_decode32(net.v2.as_ref().unwrap().program).unwrap();
    let (record, _) = name_address(&registry, NAME).unwrap();
    let (_, bump) = paranoid_key_protocol::profile_v1::profile_address(
        &base58_decode32(pins.program).unwrap(),
        &record,
    )
    .unwrap();
    let mut d = vec![0u8; 128];
    d[..8].copy_from_slice(b"PNDPROF1");
    d[8] = 1;
    d[9] = bump;
    d[10..42].copy_from_slice(&record);
    d[42..74].copy_from_slice(&avatar);
    d[74..82].copy_from_slice(&serial.to_le_bytes());
    d
}

fn profiled() -> Profiled {
    let chain = honest();
    let pins = profile_pins();
    let mut meta = vec![3u8, 0, 0, 0];
    meta.extend_from_slice(&7u64.to_le_bytes());
    meta.push(1);
    meta.extend_from_slice(&base58_decode32(pins.authority).unwrap());
    meta.extend_from_slice(PROFILE_ELF);
    let mut code = vec![2u8, 0, 0, 0];
    code.extend_from_slice(&base58_decode32(pins.programdata).unwrap());
    let profile = account(
        pins.program,
        false,
        &profile_bytes(pins, chain.net, [9; 32], 4),
    );
    Profiled {
        chain,
        pins,
        profile,
        code: account(LOADER, true, &code),
        meta: account(LOADER, false, &meta),
    }
}

async fn profile_rpc(State(p): State<Profiled>, Json(request): Json<Value>) -> String {
    let v2 = p.chain.net.v2.as_ref().unwrap();
    let result = match request["method"].as_str().unwrap() {
        "getGenesisHash" => json!(p.chain.genesis),
        "getMultipleAccounts" => {
            let keys = request["params"][0].as_array().unwrap();
            assert_eq!(request["params"][1]["commitment"], "finalized");
            let registry = base58_decode32(v2.program).unwrap();
            let (record, _) = name_address(&registry, NAME).unwrap();
            let (address, _) = paranoid_key_protocol::profile_v1::profile_address(
                &base58_decode32(p.pins.program).unwrap(),
                &record,
            )
            .unwrap();
            assert_eq!(
                *keys,
                [
                    json!(base58_encode(&record)),
                    json!(base58_encode(&address)),
                    json!(p.pins.program),
                    json!(p.pins.programdata),
                    json!(v2.program),
                    json!(v2.programdata)
                ],
                "both records and both programs in one bank"
            );
            json!({"context": {"slot": 1}, "value": [p.chain.record, p.profile, p.code, p.meta,
                p.chain.program, p.chain.programdata]})
        }
        other => panic!("unexpected RPC {other}"),
    };
    json!({"jsonrpc": "2.0", "id": 1, "result": result}).to_string()
}

/// The serial and avatar a reading gives; the record's device key and
/// generation are those of `honest()` whenever it gives any.
async fn read_profile(
    p: Profiled,
    pinned: bool,
) -> Result<(u64, Option<[u8; 32]>), RegistryFailure> {
    let (net, pins) = (p.chain.net, p.pins);
    let router = Router::new().route("/", post(profile_rpc)).with_state(p);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/", listener.local_addr().unwrap());
    let task = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    let mut registry = SolanaRegistry::new_loopback_fixture(net, &url).unwrap();
    if pinned {
        registry = registry.with_profile_pins(pins);
    }
    let result = registry.profile(NAME).await;
    task.abort();
    result.map(|state| {
        assert_eq!(
            (state.device, state.generation),
            (point(2), 3),
            "from the same bank"
        );
        (state.serial, state.avatar)
    })
}

#[tokio::test]
async fn a_profile_is_read_with_both_programs_as_pinned() {
    use RegistryFailure::{Invalid, Unavailable};
    let p = profiled();
    assert_eq!(read_profile(p.clone(), true).await, Ok((4, Some([9; 32]))));
    // A removal, no profile yet, lamports sent ahead to its address.
    let mut c = profiled();
    c.profile = account(
        c.pins.program,
        false,
        &profile_bytes(c.pins, c.chain.net, [0; 32], 5),
    );
    assert_eq!(read_profile(c, true).await, Ok((5, None)));
    let mut c = profiled();
    c.profile = Value::Null;
    assert_eq!(read_profile(c, true).await, Ok((0, None)));
    let mut c = profiled();
    c.profile = account(&base58_encode(&[0; 32]), false, &[]);
    assert_eq!(read_profile(c, true).await, Ok((0, None)));
    // No name: invalid.
    let mut c = profiled();
    c.chain.record = Value::Null;
    assert_eq!(read_profile(c, true).await, Err(Invalid));
    // Everything else that is not as pinned is unavailable, never "no photo".
    assert_eq!(
        read_profile(profiled(), false).await,
        Err(Unavailable),
        "no pins"
    );
    let mut c = profiled();
    c.profile = account(
        LOADER,
        false,
        &profile_bytes(c.pins, c.chain.net, [9; 32], 4),
    );
    assert_eq!(
        read_profile(c, true).await,
        Err(Unavailable),
        "foreign owner"
    );
    let mut c = profiled();
    c.profile = account(c.pins.program, false, &[1; 128]);
    assert_eq!(read_profile(c, true).await, Err(Unavailable), "malformed");
    let mut c = profiled();
    let mut meta = STANDARD
        .decode(c.meta["data"][0].as_str().unwrap())
        .unwrap();
    *meta.last_mut().unwrap() ^= 1;
    c.meta = account(LOADER, false, &meta);
    assert_eq!(
        read_profile(c, true).await,
        Err(Unavailable),
        "profile binary"
    );
    let mut c = profiled();
    let mut meta = STANDARD
        .decode(c.chain.programdata["data"][0].as_str().unwrap())
        .unwrap();
    *meta.last_mut().unwrap() ^= 1;
    c.chain.programdata = account(LOADER, false, &meta);
    assert_eq!(
        read_profile(c, true).await,
        Err(Unavailable),
        "registry binary"
    );
    let mut c = profiled();
    c.chain.genesis = "5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d".into();
    assert_eq!(
        read_profile(c, true).await,
        Err(Unavailable),
        "another cluster"
    );
}

/// Serves `chain` on a loopback port: its URL and the server's task.
async fn serve(chain: Chain) -> (String, tokio::task::JoinHandle<()>) {
    let router = Router::new().route("/", post(rpc)).with_state(chain);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/", listener.local_addr().unwrap());
    let task = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    (url, task)
}

/// ADR-0045: with mirrors, a record is taken only when two endpoints show it
/// alike; one lying or silent endpoint neither decides nor blocks.
#[tokio::test]
async fn mirrors_must_agree_on_the_record() {
    let read = |chains: Vec<Chain>| async move {
        let net = chains[0].net;
        let mut urls = Vec::new();
        let mut tasks = Vec::new();
        for chain in chains {
            let (url, task) = serve(chain).await;
            urls.push(url);
            tasks.push(task);
        }
        // An endpoint nobody listens at.
        urls.push("http://127.0.0.1:9/".into());
        let mirrors: Vec<&str> = urls[1..].iter().map(String::as_str).collect();
        let registry = SolanaRegistry::new_loopback_fixture(net, &urls[0])
            .unwrap()
            .with_mirrors(&mirrors)
            .unwrap();
        let result = registry.record(NAME).await.map(|r| r.generation);
        for task in tasks {
            task.abort();
        }
        result
    };
    let liar = || {
        let mut chain = honest();
        chain.record = account(
            chain.net.v2.as_ref().unwrap().program,
            false,
            &record_bytes(chain.net, 9),
        );
        chain
    };
    // The liar answers first in the list; the two honest endpoints decide.
    assert_eq!(read(vec![liar(), honest(), honest()]).await, Ok(3));
    // One honest endpoint against a liar: no agreement, nothing proved.
    assert_eq!(
        read(vec![liar(), honest()]).await,
        Err(RegistryFailure::Unavailable)
    );
    // Two honest endpoints and one that does not answer.
    assert_eq!(read(vec![honest(), honest()]).await, Ok(3));
    // An endpoint of another cluster answers first; the others still count.
    let mut foreign = honest();
    foreign.genesis = "5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d".into();
    let late = || {
        let mut chain = honest();
        chain.genesis_delay = 300;
        chain
    };
    assert_eq!(read(vec![foreign, late(), late()]).await, Ok(3));
}

#[tokio::test]
async fn mirrors_must_be_https_unless_the_registry_is_a_loopback_fixture() {
    let net = network();
    assert!(SolanaRegistry::new(net, "https://example.org/")
        .unwrap()
        .with_mirrors(&["http://127.0.0.1:9/"])
        .is_err());
    assert!(
        SolanaRegistry::new_loopback_fixture(net, "http://127.0.0.1:9/")
            .unwrap()
            .with_mirrors(&["http://example.org/"])
            .is_err()
    );
    assert!(SolanaRegistry::new(net, "https://example.org/")
        .unwrap()
        .with_mirrors(&["https://example.net/"])
        .is_ok());
}

/// The answer of the project's registry service (ADR-0053) to the reading
/// `chain` answers: no lamports, and the ProgramData as `binary`.
async fn service_rpc(State(chain): State<Chain>, Json(request): Json<Value>) -> String {
    tokio::time::sleep(std::time::Duration::from_millis(chain.service_delay)).await;
    let answer: Value =
        serde_json::from_str(&rpc(State(chain.clone()), Json(request)).await).unwrap();
    let mut result = answer["result"].clone();
    service_form(&chain, &mut result);
    json!({"jsonrpc": "2.0", "id": answer["id"], "result": result}).to_string()
}

/// Puts an endpoint's `result` in the service's form.
fn service_form(chain: &Chain, result: &mut Value) {
    // The genesis is answered as it is.
    if let Some(values) = result.get_mut("value").and_then(Value::as_array_mut) {
        let last = values.len() - 1;
        for (at, value) in values.iter_mut().enumerate() {
            if value.is_null() {
                continue;
            }
            let data = STANDARD.decode(value["data"][0].as_str().unwrap()).unwrap();
            *value = if at == last {
                let v2 = chain.net.v2.as_ref().unwrap();
                let code = &data[45..];
                json!({"owner": value["owner"], "executable": value["executable"],
                "binary": {
                    "sha256": format!("{:x}", Sha256::digest(&code[..ELF.min(code.len())])),
                    "size": ELF.min(code.len()),
                    "padding": code.len() - ELF.min(code.len()),
                    "authority": v2.authority,
                    "deployed": 7,
                }})
            } else {
                json!({"owner": value["owner"], "executable": value["executable"],
                    "data": value["data"]})
            };
        }
    }
}

/// Serves `chain` as the registry service on a loopback port over TLS with
/// a throwaway self-signed key: its instance (URL and pin) and its task.
async fn serve_service(
    chain: Chain,
) -> (
    paranoid_key_protocol::network::RegistryService,
    tokio::task::JoinHandle<()>,
) {
    let router = Router::new()
        .route("/", post(service_rpc))
        .with_state(chain);
    serve_tls(router).await
}

/// Serves `router` on a loopback port over TLS with a throwaway self-signed
/// key: the instance (URL and pin) and its task.
async fn serve_tls(
    router: Router,
) -> (
    paranoid_key_protocol::network::RegistryService,
    tokio::task::JoinHandle<()>,
) {
    use rcgen::{
        CertificateParams, ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose, PublicKeyData,
        SanType,
    };
    let key = KeyPair::generate().unwrap();
    let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
    params.subject_alt_names = vec![SanType::IpAddress(std::net::Ipv4Addr::LOCALHOST.into())];
    params.is_ca = IsCa::ExplicitNoCa;
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let cert = params.self_signed(&key).unwrap();
    let pin: String = Sha256::digest(key.subject_public_key_info())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let mut tls = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![cert.der().clone()],
        rustls::pki_types::PrivateKeyDer::Pkcs8(key.serialize_der().into()),
    )
    .unwrap();
    tls.alpn_protocols = vec![b"http/1.1".to_vec()];
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let url = format!("https://{}", listener.local_addr().unwrap());
    let config = axum_server::tls_rustls::RustlsConfig::from_config(Arc::new(tls));
    let task = tokio::spawn(async move {
        axum_server::from_tcp_rustls(listener, config)
            .unwrap()
            .serve(router.into_make_service())
            .await
            .unwrap()
    });
    let leak = |s: String| -> &'static str { Box::leak(s.into_boxed_str()) };
    (
        paranoid_key_protocol::network::RegistryService {
            url: leak(url),
            pin: leak(pin),
        },
        task,
    )
}

/// ADR-0053, step 6 of #1093: a login takes a record that one public
/// endpoint and the project's registry service show alike, the service
/// alone never, and the service never stands for a second public endpoint
/// that lies.
#[tokio::test]
async fn the_registry_service_is_one_voice_beside_the_endpoints() {
    let read = |publics: Vec<Chain>, services: Vec<Chain>, wrong_pin: bool| async move {
        let net = honest().net;
        let mut urls = Vec::new();
        let mut tasks = Vec::new();
        for chain in publics {
            let (url, task) = serve(chain).await;
            urls.push(url);
            tasks.push(task);
        }
        // A public endpoint nobody listens at: two public endpoints in all
        // where only one answers.
        while urls.len() < 2 {
            urls.push("http://127.0.0.1:9/".into());
        }
        let mut instances = Vec::new();
        // Each instance with a key of its own.
        for chain in services {
            let (mut instance, task) = serve_service(chain).await;
            if wrong_pin {
                instance.pin = "00".repeat(32).leak();
            }
            instances.push(instance);
            tasks.push(task);
        }
        let mirrors: Vec<&str> = urls[1..].iter().map(String::as_str).collect();
        let registry = SolanaRegistry::new_loopback_fixture(net, &urls[0])
            .unwrap()
            .with_mirrors(&mirrors)
            .unwrap()
            .with_service(&instances)
            .unwrap();
        let result = registry.record(NAME).await.map(|r| r.generation);
        let ready = registry.deployment().await;
        for task in tasks {
            task.abort();
        }
        (result, ready)
    };
    let liar = || {
        let mut chain = honest();
        chain.record = account(
            chain.net.v2.as_ref().unwrap().program,
            false,
            &record_bytes(chain.net, 9),
        );
        chain
    };
    use RegistryFailure::Unavailable;
    // One public endpoint and the service agree.
    assert_eq!(
        read(vec![honest()], vec![honest()], false).await,
        (Ok(3), Ok(()))
    );
    // Without the service one public endpoint proves nothing.
    assert_eq!(
        read(vec![honest()], vec![], false).await.0,
        Err(Unavailable)
    );
    // The service alone proves nothing, nor do its two instances together.
    assert_eq!(
        read(vec![], vec![honest()], false).await.0,
        Err(Unavailable)
    );
    assert_eq!(
        read(vec![], vec![honest(), honest()], false).await.0,
        Err(Unavailable)
    );
    // Two instances that agree with each other against a public endpoint
    // are still one voice.
    assert_eq!(
        read(vec![liar()], vec![honest(), honest()], false).await.0,
        Err(Unavailable)
    );
    // Either instance may be the one that agrees.
    assert_eq!(
        read(vec![honest()], vec![liar(), honest()], false).await.0,
        Ok(3)
    );
    // The service answers the genesis as an endpoint does: the first
    // answer that is the pinned one.
    let mut foreign = honest();
    foreign.genesis = "5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d".into();
    assert_eq!(read(vec![foreign], vec![honest()], false).await.0, Ok(3));
    // The service against a lying endpoint, and a lying service against an
    // honest one: no agreement.
    assert_eq!(
        read(vec![liar()], vec![honest()], false).await.0,
        Err(Unavailable)
    );
    assert_eq!(
        read(vec![honest()], vec![liar()], false).await.0,
        Err(Unavailable)
    );
    // A lying service does not stop two honest endpoints.
    assert_eq!(
        read(vec![honest(), honest()], vec![liar()], false).await.0,
        Ok(3)
    );
    // An instance whose key is not the pinned one is not heard.
    assert_eq!(
        read(vec![honest()], vec![honest()], true).await.0,
        Err(Unavailable)
    );
    // A public endpoint whose binary is not the pinned one agrees with the
    // service's summary of the pinned binary in nothing.
    let mut patched = honest();
    let mut meta = STANDARD
        .decode(patched.programdata["data"][0].as_str().unwrap())
        .unwrap();
    *meta.last_mut().unwrap() ^= 1;
    patched.programdata = account(LOADER, false, &meta);
    assert_eq!(
        read(vec![patched], vec![honest()], false).await.0,
        Err(Unavailable)
    );
}

/// ADR-0094: the feed's batch is taken when one public endpoint shows what
/// an instance of the service shows. The endpoint is asked for the whole
/// batch, the instance for parts within its 64 addresses, each with the
/// program and its ProgramData, and it has a voice only when every part
/// agrees. The instance is not told the bank the feed asks for, so that it
/// answers from its copy, and a copy older than that bank has no voice.
#[tokio::test]
async fn the_feed_asks_the_service_for_a_batch_in_parts() {
    use RegistryFailure::{Invalid, Unavailable};
    /// The accounts `chain` holds at `keys`: the record of `NAME`, and of
    /// `also` where it names one, the program and its ProgramData.
    fn held(chain: &Chain, also: Option<&str>, keys: &[Value]) -> Vec<Value> {
        let v2 = chain.net.v2.as_ref().unwrap();
        let program = base58_decode32(v2.program).unwrap();
        let at = |name: &str| base58_encode(&name_address(&program, name).unwrap().0);
        keys.iter()
            .map(|key| match key.as_str().unwrap() {
                k if k == v2.program => chain.program.clone(),
                k if k == v2.programdata => chain.programdata.clone(),
                k if k == at(NAME) || also.is_some_and(|name| k == at(name)) => {
                    chain.record.clone()
                }
                _ => Value::Null,
            })
            .collect()
    }
    type Asked = Arc<Mutex<Vec<usize>>>;
    async fn public(
        State((chain, asked)): State<(Chain, Asked)>,
        Json(request): Json<Value>,
    ) -> String {
        let result = if request["method"] == "getGenesisHash" {
            json!(chain.genesis)
        } else {
            let keys = request["params"][0].as_array().unwrap();
            asked.lock().unwrap().push(keys.len());
            json!({"context": {"slot": 7}, "value": held(&chain, None, keys)})
        };
        json!({"jsonrpc": "2.0", "id": 1, "result": result}).to_string()
    }
    /// The service: no more than its 64 addresses, the program last in
    /// every reading, and a record of its own for `also`.
    async fn service(
        State((chain, asked, also, slot)): State<(Chain, Asked, Option<&'static str>, u64)>,
        Json(request): Json<Value>,
    ) -> axum::response::Response {
        use axum::response::IntoResponse;
        if request["method"] == "getGenesisHash" {
            return json!({"jsonrpc": "2.0", "id": 1, "result": chain.genesis})
                .to_string()
                .into_response();
        }
        let v2 = chain.net.v2.as_ref().unwrap();
        let keys = request["params"][0].as_array().unwrap();
        asked.lock().unwrap().push(keys.len());
        if keys.len() > 64 {
            return axum::http::StatusCode::BAD_REQUEST.into_response();
        }
        assert_eq!(
            request["params"][1],
            json!({"encoding": "base64", "commitment": "finalized"}),
            "no bank is named to the service"
        );
        assert_eq!(
            keys[keys.len() - 2..],
            [json!(v2.program), json!(v2.programdata)]
        );
        let mut result = json!({"context": {"slot": slot, "time": 1},
            "value": held(&chain, also, keys)});
        service_form(&chain, &mut result);
        json!({"jsonrpc": "2.0", "id": 1, "result": result})
            .to_string()
            .into_response()
    }
    // One public endpoint answers, the other is not there.
    let read = |publics: usize, instance: Option<(Option<&'static str>, u64)>| async move {
        let net = honest().net;
        let (seen, parts): (Asked, Asked) = Default::default();
        let mut tasks = Vec::new();
        let mut urls = Vec::new();
        for _ in 0..publics {
            let router = Router::new()
                .route("/", post(public))
                .with_state((honest(), seen.clone()));
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            urls.push(format!("http://{}/", listener.local_addr().unwrap()));
            tasks.push(tokio::spawn(async move {
                axum::serve(listener, router).await.unwrap()
            }));
        }
        while urls.len() < 2 {
            urls.push("http://127.0.0.1:9/".into());
        }
        let mut instances = Vec::new();
        if let Some((also, slot)) = instance {
            let router = Router::new().route("/", post(service)).with_state((
                honest(),
                parts.clone(),
                also,
                slot,
            ));
            let (instance, task) = serve_tls(router).await;
            instances.push(instance);
            tasks.push(task);
        }
        let mirrors: Vec<&str> = urls[1..].iter().map(String::as_str).collect();
        let registry = SolanaRegistry::new_loopback_fixture(net, &urls[0])
            .unwrap()
            .with_mirrors(&mirrors)
            .unwrap()
            .with_service(&instances)
            .unwrap()
            .feed_pause(std::time::Duration::from_millis(1));
        let names = batch_names();
        let names: Vec<&str> = names.iter().map(String::as_str).collect();
        let feed = registry.feed().expect("a followed registry has a feed");
        let records = feed.current(&names, Some(7)).await.map(|records| {
            records
                .into_iter()
                .map(|record| record.map(|r| r.generation))
                .collect::<Vec<_>>()
        });
        for task in tasks {
            task.abort();
        }
        let (seen, parts) = (seen.lock().unwrap().clone(), parts.lock().unwrap().clone());
        (records, seen, parts)
    };
    // One public endpoint and the service, asked in two parts.
    let (records, seen, parts) = read(1, Some((None, 9))).await;
    for (i, record) in records.unwrap().into_iter().enumerate() {
        let expected = if i == 50 { Ok(3) } else { Err(Invalid) };
        assert_eq!(record, expected, "name {i}");
    }
    assert_eq!(seen, [100], "the public endpoint: the whole batch");
    assert_eq!(parts, [64, 38], "the service: 62 and 36 records");
    // One public endpoint alone proves nothing, as before.
    assert_eq!(read(1, None).await.0, Err(Unavailable));
    // An instance that shows another record in either part has no voice.
    assert_eq!(
        read(1, Some((Some("member007"), 9))).await.0,
        Err(Unavailable)
    );
    assert_eq!(
        read(1, Some((Some("member090"), 9))).await.0,
        Err(Unavailable)
    );
    // Nor has one whose copy is of an older bank than the feed asks for.
    assert_eq!(read(1, Some((None, 6))).await.0, Err(Unavailable));
    assert!(read(1, Some((None, 7))).await.0.is_ok());
    // Two public endpoints need no instance, whatever it shows.
    assert!(read(2, Some((Some("member090"), 9))).await.0.is_ok());
}

#[tokio::test]
async fn the_service_is_https_and_added_after_the_mirrors() {
    let net = network();
    let instance = |url: &'static str| paranoid_key_protocol::network::RegistryService {
        url,
        pin: "ab".repeat(32).leak(),
    };
    let reader = || {
        SolanaRegistry::new(net, "https://example.org/")
            .unwrap()
            .with_mirrors(&["https://example.net/"])
            .unwrap()
    };
    assert!(reader()
        .with_service(&[instance("http://127.0.0.1:9")])
        .is_err());
    assert!(reader()
        .with_service(&[paranoid_key_protocol::network::RegistryService {
            url: "https://example.com",
            pin: "AB",
        }])
        .is_err());
    let with_service = reader()
        .with_service(&[instance("https://example.com")])
        .unwrap();
    assert!(with_service
        .with_mirrors(&["https://example.edu/"])
        .is_err());
}
