//! `paranoid-registry`, the registry service of the project's own
//! (ADR-0053): the binary follows the registry through two public endpoints
//! that agree, and answers readings of its accounts over its own TLS from
//! its copy, the program data as the binary's hash and authority.
use axum::{extract::State, routing::post, Json, Router};
use base64::{engine::general_purpose::STANDARD, Engine};
use paranoid_key_protocol::identity_v3::{base58_decode32, base58_encode};
use paranoid_key_protocol::network::{LOADER, TEST, TEST_PROFILE};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

const CLOCK: &str = "SysvarC1ock11111111111111111111111111111111";

struct Chain {
    slot: u64,
    accounts: BTreeMap<String, Value>,
}

fn data(bytes: &[u8]) -> Value {
    json!([STANDARD.encode(bytes), "base64"])
}

fn programs(accounts: &mut BTreeMap<String, Value>, program: &str, programdata: &str, code: &[u8]) {
    let mut account = vec![2, 0, 0, 0];
    account.extend(base58_decode32(programdata).unwrap());
    accounts.insert(
        program.into(),
        json!({"owner":LOADER,"executable":true,"lamports":1,"data":data(&account)}),
    );
    let mut meta = vec![3, 0, 0, 0];
    meta.extend(7u64.to_le_bytes());
    meta.push(1);
    meta.extend([4u8; 32]);
    meta.extend(code);
    meta.extend([0u8; 16]);
    accounts.insert(
        programdata.into(),
        json!({"owner":LOADER,"executable":false,"lamports":1,"data":data(&meta)}),
    );
}

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

/// A stand-in RPC node of the test network.
async fn rpc(State(chain): State<Arc<Chain>>, Json(call): Json<Value>) -> Json<Value> {
    let params = &call["params"];
    let how = &params[1];
    let context = json!({"slot": chain.slot});
    let result = match call["method"].as_str().unwrap() {
        "getGenesisHash" => json!(TEST.genesis),
        "getMultipleAccounts" => {
            let value: Vec<Value> = params[0]
                .as_array()
                .unwrap()
                .iter()
                .map(|a| {
                    if a == CLOCK {
                        let mut clock = vec![0u8; 40];
                        clock[32..].copy_from_slice(&now().to_le_bytes());
                        return json!({"owner":"Sysvar1111111111111111111111111111111111111",
                            "executable":false,"lamports":1,"data":data(&clock)});
                    }
                    let mut value = chain
                        .accounts
                        .get(a.as_str().unwrap())
                        .cloned()
                        .unwrap_or(Value::Null);
                    if let (Some(length), false) =
                        (how["dataSlice"]["length"].as_u64(), value.is_null())
                    {
                        let bytes = STANDARD.decode(value["data"][0].as_str().unwrap()).unwrap();
                        value["data"] = data(&bytes[..bytes.len().min(length as usize)]);
                    }
                    value
                })
                .collect();
            json!({"context": context, "value": value})
        }
        "getProgramAccounts" => {
            let value: Vec<Value> = chain
                .accounts
                .iter()
                .filter(|(_, v)| v["owner"] == params[0])
                .map(|(k, v)| json!({"pubkey": k, "account": v}))
                .collect();
            json!({"context": context, "value": value})
        }
        other => panic!("unexpected RPC call {other}"),
    };
    Json(json!({"jsonrpc":"2.0","id":1,"result":result}))
}

struct Service(Child);
impl Drop for Service {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[tokio::test]
async fn the_registry_binary_answers_from_a_copy_two_public_endpoints_agree_on() {
    let v2 = TEST.v2.as_ref().unwrap();
    let mut accounts = BTreeMap::new();
    programs(
        &mut accounts,
        v2.program,
        v2.programdata,
        b"paranoid test registry v2 binary",
    );
    programs(
        &mut accounts,
        TEST_PROFILE.program,
        TEST_PROFILE.programdata,
        b"paranoid test profile v1 program",
    );
    let record = base58_encode(&[21; 32]);
    accounts.insert(
        record.clone(),
        json!({"owner":v2.program,"executable":false,"lamports":5,"data":data(b"a record")}),
    );
    let chain = Arc::new(Chain {
        slot: 500,
        accounts,
    });
    let mut public = Vec::new();
    for _ in 0..2 {
        let node = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        public.push(format!("http://{}", node.local_addr().unwrap()));
        let app = Router::new()
            .route("/", post(rpc))
            .with_state(chain.clone());
        tokio::spawn(async move { axum::serve(node, app).await.unwrap() });
    }

    let directory =
        std::env::temp_dir().join(format!("paranoid-registry-binary-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir(&directory).unwrap();
    let (certificate, key) = (directory.join("cert.pem"), directory.join("key.pem"));
    assert!(Command::new("openssl")
        .args(["req", "-x509", "-newkey", "ec", "-pkeyopt"])
        .args(["ec_paramgen_curve:prime256v1", "-nodes", "-days", "1"])
        .args(["-subj", "/CN=registry"])
        .args(["-addext", "subjectAltName=IP:127.0.0.1"])
        .args(["-addext", "basicConstraints=critical,CA:FALSE"])
        .arg("-keyout")
        .arg(&key)
        .arg("-out")
        .arg(&certificate)
        .output()
        .unwrap()
        .status
        .success());
    let address = {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap()
    };
    let start = |extra: &[(&str, &str)]| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_paranoid-registry"));
        command
            .env_clear()
            .env("PARANOID_MODE", "registry-local")
            .env("PARANOID_BIND", address.to_string())
            .env("PARANOID_TLS_CERT", &certificate)
            .env("PARANOID_TLS_KEY", &key)
            .env("PARANOID_NETWORK", TEST.name)
            .env("PARANOID_REGISTRY_PUBLIC", public.join(","))
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        for (name, value) in extra {
            command.env(name, value);
        }
        Service(command.spawn().unwrap())
    };

    // A provider that is one of the public endpoints is refused: the copy
    // would rest on one operator.
    let mut refused = start(&[("PARANOID_REGISTRY_PROVIDER", public[0].as_str())]);
    let mut status = None;
    for _ in 0..100 {
        status = refused.0.try_wait().unwrap();
        if status.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(status.is_some_and(|s| !s.success()));

    let _service = start(&[]);
    let client = reqwest::Client::builder()
        .add_root_certificate(
            reqwest::Certificate::from_pem(&std::fs::read(&certificate).unwrap()).unwrap(),
        )
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    let url = format!("https://{address}");
    let mut healthy = false;
    for _ in 0..100 {
        if let Ok(reply) = client.get(format!("{url}/health")).send().await {
            if reply.status() == 200 {
                let body: Value = reply.json().await.unwrap();
                assert_eq!(body["slot"], 500);
                assert_eq!(body["fresh"], true);
                healthy = true;
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(healthy, "the copy was never made");

    let call = |method: &str, params: Value| {
        let client = client.clone();
        let url = url.clone();
        let body = json!({"jsonrpc":"2.0","id":3,"method":method,"params":params});
        async move {
            let reply = client.post(&url).json(&body).send().await.unwrap();
            (
                reply.status().as_u16(),
                reply.json::<Value>().await.unwrap(),
            )
        }
    };
    let (status, genesis) = call("getGenesisHash", json!([])).await;
    assert_eq!((status, &genesis["result"]), (200, &json!(TEST.genesis)));
    let (status, reading) = call(
        "getMultipleAccounts",
        json!([[record, v2.programdata, base58_encode(&[22; 32])],
            {"commitment":"finalized","encoding":"base64","minContextSlot":400}]),
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(reading["id"], 3);
    let result = &reading["result"];
    assert_eq!(result["context"]["slot"], 500);
    assert_eq!(result["value"][0]["data"], data(b"a record"));
    assert_eq!(result["value"][1]["binary"]["sha256"], v2.sbf_sha256);
    assert_eq!(result["value"][1]["binary"]["size"], v2.sbf_size);
    assert_eq!(
        result["value"][1]["binary"]["authority"],
        base58_encode(&[4; 32])
    );
    assert_eq!(result["value"][2], Value::Null);
    // Nothing else is served.
    let (status, _) = call("getLatestBlockhash", json!([])).await;
    assert_eq!(status, 400);
    let (status, _) = call(
        "getMultipleAccounts",
        json!([[record], {"commitment":"processed"}]),
    )
    .await;
    assert_eq!(status, 400);
    let _ = std::fs::remove_dir_all(&directory);
}
