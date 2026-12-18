//! `paranoid-registrar`, the registrar as a program of its own (ADR-0049):
//! the binary serves the registrar routes and nothing else over its own TLS,
//! keeps its ledger in its own database made once by `create-ledger`, lets
//! one process use that ledger, drains on `SIGUSR1`, and loads a renewed
//! certificate on `SIGHUP`.
use axum::{routing::post, Json, Router};
use base64::{engine::general_purpose::STANDARD, Engine};
use paranoid_key_protocol::identity_v3::{base58_decode32, base58_encode};
use paranoid_key_protocol::network::TEST;
use paranoid_key_protocol::registry_tx;
use ring::signature::{self, Ed25519KeyPair, KeyPair};
use serde_json::{json, Value};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

fn pair(seed: u8) -> (Ed25519KeyPair, [u8; 32]) {
    let key = Ed25519KeyPair::from_seed_unchecked(&[seed; 32]).unwrap();
    let public = key.public_key().as_ref().try_into().unwrap();
    (key, public)
}

/// The stand-in chain of the test network: its genesis, one blockhash, a
/// full wallet.
async fn rpc(Json(call): Json<Value>) -> Json<Value> {
    let result = match call["method"].as_str().unwrap() {
        "getGenesisHash" => json!(TEST.genesis),
        "getLatestBlockhash" => json!({"value": {
            "blockhash": base58_encode(&[5u8; 32]), "lastValidBlockHeight": 77}}),
        "getBalance" => json!({"value": 1_000_000_000u64}),
        other => panic!("unexpected RPC call {other}"),
    };
    Json(json!({"jsonrpc":"2.0","id":1,"result":result}))
}

/// A fresh, empty database, and its URL.
async fn database() -> (sqlx::PgPool, String) {
    let base = std::env::var("PARANOID_TEST_DATABASE_URL").unwrap();
    let admin = sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .connect(&base)
        .await
        .unwrap();
    let name = format!("registrar_binary_{}", uuid::Uuid::new_v4().simple());
    sqlx::QueryBuilder::<sqlx::Postgres>::new("CREATE DATABASE ")
        .push(&name)
        .build()
        .execute(&admin)
        .await
        .unwrap();
    admin.close().await;
    let url = base.replace("/postgres?", &format!("/{name}?"));
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(2)
        .connect(&url)
        .await
        .unwrap();
    (pool, url)
}

struct Registrar {
    child: Child,
}
impl Drop for Registrar {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

struct Setup {
    directory: std::path::PathBuf,
    certificate: std::path::PathBuf,
    key: std::path::PathBuf,
    keypair: std::path::PathBuf,
    url: String,
    rpc: String,
}
impl Drop for Setup {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.directory);
    }
}

impl Setup {
    fn start(&self, address: std::net::SocketAddr) -> Registrar {
        self.start_on(address, &self.url)
    }

    fn start_on(&self, address: std::net::SocketAddr, url: &str) -> Registrar {
        let child = Command::new(env!("CARGO_BIN_EXE_paranoid-registrar"))
            .env_clear()
            .env("PARANOID_MODE", "registrar-local")
            .env("PARANOID_BIND", address.to_string())
            .env("PARANOID_DATABASE_URL", url)
            .env("PARANOID_TLS_CERT", &self.certificate)
            .env("PARANOID_TLS_KEY", &self.key)
            .env("PARANOID_NETWORK", TEST.name)
            .env("PARANOID_REGISTRY_RPC", &self.rpc)
            .env("PARANOID_REGISTRAR_KEYPAIR_FILE", &self.keypair)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        Registrar { child }
    }
}

fn free_address() -> std::net::SocketAddr {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap()
}

async fn ask(
    client: &reqwest::Client,
    address: std::net::SocketAddr,
    path: &str,
    body: &Value,
) -> Option<(u16, Value)> {
    let reply = client
        .post(format!("https://{address}{path}"))
        .json(body)
        .send()
        .await
        .ok()?;
    let status = reply.status().as_u16();
    Some((status, reply.json().await.unwrap_or(Value::Null)))
}

#[tokio::test]
async fn the_registrar_binary_signs_from_its_own_ledger_alone_and_drains_on_a_signal() {
    let (db, url) = database().await;
    let directory = std::env::temp_dir().join(format!(
        "paranoid-registrar-binary-{}",
        uuid::Uuid::new_v4()
    ));
    std::fs::create_dir(&directory).unwrap();
    let (certificate, key) = (directory.join("cert.pem"), directory.join("key.pem"));
    assert!(Command::new("openssl")
        .args(["req", "-x509", "-newkey", "ec", "-pkeyopt"])
        .args(["ec_paramgen_curve:prime256v1", "-nodes", "-days", "1"])
        .args(["-subj", "/CN=registrar"])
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
    // The test network's registrar: the public test key of seed 9.
    let (registrar_key, registrar) = pair(9);
    let mut file = vec![9u8; 32];
    file.extend_from_slice(registrar_key.public_key().as_ref());
    let keypair = directory.join("registrar.json");
    std::fs::write(&keypair, serde_json::to_string(&file).unwrap()).unwrap();
    let node = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let rpc_url = format!("http://{}", node.local_addr().unwrap());
    let node_task = tokio::spawn(async move {
        axum::serve(node, Router::new().route("/", post(rpc)))
            .await
            .unwrap()
    });
    let setup = Setup {
        directory,
        certificate: certificate.clone(),
        key,
        keypair,
        url,
        rpc: rpc_url,
    };
    let client = reqwest::Client::builder()
        .add_root_certificate(
            reqwest::Certificate::from_pem(&std::fs::read(&certificate).unwrap()).unwrap(),
        )
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();

    // A registrar does not start on a chat server's database.
    let (chat, chat_url) = database().await;
    sqlx::query("CREATE TABLE id_meta (id INT PRIMARY KEY)")
        .execute(&chat)
        .await
        .unwrap();
    let mut beside = setup.start_on(free_address(), &chat_url);
    let mut stopped = None;
    for _ in 0..100 {
        stopped = beside.child.try_wait().unwrap();
        if stopped.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        stopped.is_some_and(|status| !status.success()),
        "a registrar used a chat server's database"
    );

    // Without its ledger a registrar does not start: the ledger is made
    // once, by `create-ledger`, which leaves a whole one as it is and
    // refuses a part of one.
    let mut bare = setup.start(free_address());
    let mut stopped = None;
    for _ in 0..100 {
        stopped = bare.child.try_wait().unwrap();
        if stopped.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        stopped.is_some_and(|status| !status.success()),
        "a registrar started without its ledger"
    );
    let create = |url: &str| {
        Command::new(env!("CARGO_BIN_EXE_paranoid-registrar"))
            .arg("create-ledger")
            .env_clear()
            .env("PARANOID_DATABASE_URL", url)
            .output()
            .unwrap()
            .status
            .success()
    };
    assert!(create(&setup.url));
    assert!(create(&setup.url));
    assert!(!create(&chat_url));
    let (partial, partial_url) = database().await;
    sqlx::query("CREATE TABLE registrar_signed (id INT PRIMARY KEY)")
        .execute(&partial)
        .await
        .unwrap();
    assert!(!create(&partial_url));

    let address = free_address();
    let mut first = setup.start(address);
    let prepare = json!({"genesis": TEST.genesis});
    let mut prepared = None;
    for _ in 0..100 {
        assert!(
            first.child.try_wait().unwrap().is_none(),
            "the registrar stopped"
        );
        prepared = ask(&client, address, "/v4/registrar/prepare", &prepare).await;
        if prepared.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let (status, prepared) = prepared.expect("the registrar answers over its TLS");
    assert_eq!(status, 200, "{prepared}");
    assert_eq!(prepared["registrar"], base58_encode(&registrar));
    let blockhash = base58_decode32(prepared["blockhash"].as_str().unwrap()).unwrap();

    // Nothing but the registrar's routes answers.
    let other = client
        .get(format!("https://{address}/health"))
        .send()
        .await
        .unwrap();
    assert_eq!(other.status().as_u16(), 404);

    // A second registrar on the same ledger does not start.
    let mut second = setup.start(free_address());
    let mut stopped = None;
    for _ in 0..100 {
        stopped = second.child.try_wait().unwrap();
        if stopped.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        stopped.is_some_and(|status| !status.success()),
        "two registrars signed from one ledger"
    );

    // Drained, it hands out no blockhash.
    assert_eq!(
        unsafe { libc::kill(first.child.id() as i32, libc::SIGUSR1) },
        0
    );
    let mut refused = None;
    for _ in 0..100 {
        let answer = ask(&client, address, "/v4/registrar/prepare", &prepare)
            .await
            .unwrap();
        if answer.0 != 200 {
            refused = Some(answer);
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let (status, refused) = refused.expect("a draining registrar refuses to prepare");
    assert_eq!(
        (status, refused["error"].as_str()),
        (503, Some("registrar_draining"))
    );

    // A registration with the blockhash it handed out before is still
    // signed, and charged in its own database.
    let (master_key, master) = pair(1);
    let device = pair(101).1;
    let program = base58_decode32(TEST.v2.as_ref().unwrap().program).unwrap();
    let message =
        registry_tx::register(&program, &registrar, &master, "alice", &device, &blockhash).unwrap();
    let body = json!({
        "master": base58_encode(&master),
        "name": "alice",
        "device": base58_encode(&device),
        "blockhash": base58_encode(&blockhash),
        "master_signature": STANDARD.encode(master_key.sign(&message)),
    });
    let (status, signed) = ask(&client, address, "/v4/registrar/register", &body)
        .await
        .unwrap();
    assert_eq!(status, 200, "{signed}");
    let signature = STANDARD
        .decode(signed["registrar_signature"].as_str().unwrap())
        .unwrap();
    signature::UnparsedPublicKey::new(&signature::ED25519, registrar)
        .verify(&message, &signature)
        .unwrap();
    let charged: i64 = sqlx::query_scalar("SELECT count(*) FROM registrar_signed")
        .fetch_one(&db)
        .await
        .unwrap();
    assert_eq!(charged, 1);
    // Both ledger tables are in its database.
    let profiles: i64 = sqlx::query_scalar("SELECT count(*) FROM registrar_profile_signed")
        .fetch_one(&db)
        .await
        .unwrap();
    assert_eq!(profiles, 0);
    assert!(
        first.child.try_wait().unwrap().is_none(),
        "a drained registrar stopped by itself"
    );

    // `SIGHUP` loads a renewed certificate over the same key without a
    // restart; a file that does not load leaves the one in use.
    assert!(Command::new("openssl")
        .args(["req", "-x509", "-new", "-days", "2", "-subj", "/CN=renewed"])
        .args(["-addext", "subjectAltName=IP:127.0.0.1"])
        .args(["-addext", "basicConstraints=critical,CA:FALSE"])
        .arg("-key")
        .arg(&setup.key)
        .arg("-out")
        .arg(&certificate)
        .output()
        .unwrap()
        .status
        .success());
    let renewed = std::fs::read(&certificate).unwrap();
    let trusting = |pem: &[u8]| {
        reqwest::Client::builder()
            .add_root_certificate(reqwest::Certificate::from_pem(pem).unwrap())
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap()
    };
    assert_eq!(
        unsafe { libc::kill(first.child.id() as i32, libc::SIGHUP) },
        0
    );
    let mut loaded = None;
    for _ in 0..100 {
        loaded = ask(
            &trusting(&renewed),
            address,
            "/v4/registrar/prepare",
            &prepare,
        )
        .await;
        if loaded.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(
        loaded.map(|answer| answer.0),
        Some(503),
        "renewed certificate served"
    );
    std::fs::write(&certificate, "not a certificate").unwrap();
    assert_eq!(
        unsafe { libc::kill(first.child.id() as i32, libc::SIGHUP) },
        0
    );
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        first.child.try_wait().unwrap().is_none(),
        "a bad file stopped it"
    );
    let kept = ask(
        &trusting(&renewed),
        address,
        "/v4/registrar/prepare",
        &prepare,
    )
    .await;
    assert_eq!(
        kept.map(|answer| answer.0),
        Some(503),
        "the certificate in use is kept"
    );

    // A stop (`SIGTERM`) is graceful: the process ends by itself, with success.
    assert_eq!(
        unsafe { libc::kill(first.child.id() as i32, libc::SIGTERM) },
        0
    );
    let mut ended = None;
    for _ in 0..200 {
        ended = first.child.try_wait().unwrap();
        if ended.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(ended.is_some_and(|status| status.success()), "{ended:?}");
    node_task.abort();
}
