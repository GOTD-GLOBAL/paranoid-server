//! REQ-MSG-002/004, REQ-ID-004/005/008, REQ-SEC-001: actual HTTP/PG boundaries.
//! Test transcripts deliberately do not call the implementation SessionV2 helper.
use paranoid_key_protocol::{digest, transcript, Identity};
use serde_json::{json, Value};
use sqlx::PgPool;
mod common;
use std::{
    process::Command,
    time::{Duration, Instant},
};

const REALM: &str = "https://127.0.0.2:38443";

async fn database() -> PgPool {
    common::database("realtime", REALM).await.0
}

async fn serve(db: &PgPool) -> (String, tokio::task::JoinHandle<()>) {
    common::serve(db, common::app(db, None, None).await).await
}

/// Production behaviour with a shorter session lifetime or request cap, so the
/// expiry and cap tests do not wait five minutes or send 2048 requests.
const SHORT_SESSION: Duration = Duration::from_secs(6);
const SHORT_CAP: usize = 64;
async fn serve_with(
    db: &PgPool,
    session: Duration,
    requests_per_session: usize,
) -> (String, tokio::task::JoinHandle<()>) {
    let timing = paranoid_server::identity_v3::Timing {
        session,
        requests_per_session,
        ..Default::default()
    };
    common::serve(db, common::app_with_timing(db, timing).await).await
}

/// Production behaviour with the given limits, so a test reaches them with a
/// handful of accounts and requests.
async fn serve_limited(
    db: &PgPool,
    timing: paranoid_server::identity_v3::Timing,
) -> (String, tokio::task::JoinHandle<()>) {
    common::serve(db, common::app_with_timing(db, timing).await).await
}

fn identity() -> Identity {
    Identity::create(REALM, &"a".repeat(64), "curve", "prekey").unwrap()
}

fn sign(i: &Identity, domain: &str, value: &Value, names: &[&str], suffix: &[&str]) -> String {
    let values: Vec<String> = names
        .iter()
        .map(|n| {
            value[n]
                .as_str()
                .map(str::to_owned)
                .unwrap_or_else(|| value[n].to_string())
        })
        .collect();
    let mut fields = vec![domain];
    fields.extend(values.iter().map(String::as_str));
    fields.extend_from_slice(suffix);
    vodozemac::Ed25519SecretKey::from_base64(&i.auth_secret)
        .unwrap()
        .sign(&transcript(&fields))
        .to_base64()
}

async fn old_signed(
    http: &reqwest::Client,
    url: &str,
    i: &Identity,
    purpose: &str,
    method: &str,
    path: &str,
    body: &str,
) -> reqwest::Response {
    // Existing proof endpoint is intentionally limited to two per account/sec.
    tokio::time::sleep(Duration::from_millis(550)).await;
    let request = json!({"credential":i.credential.fingerprint(),"account":i.credential.account,
        "device":i.credential.device,"purpose":purpose,"method":method,"path":path,"body":digest(body.as_bytes())});
    let response = http
        .post(format!("{url}/v2/auth/challenge"))
        .json(&request)
        .send()
        .await
        .unwrap();
    assert_eq!(
        response.status(),
        200,
        "exact {purpose} challenge must be supported"
    );
    let ch: Value = response.json().await.unwrap();
    let signature = sign(
        i,
        "paranoid-proof-v2",
        &ch,
        &[
            "id",
            "nonce",
            "epoch",
            "expires",
            "realm",
            "pin",
            "account",
            "device",
            "credential",
            "purpose",
            "method",
            "path",
            "body",
        ],
        &[],
    );
    http.request(method.parse().unwrap(), format!("{url}{path}"))
        .header(
            "Authorization",
            format!("ParanoidV2 {}.{signature}", ch["id"].as_str().unwrap()),
        )
        .body(body.to_owned())
        .send()
        .await
        .unwrap()
}

async fn register(_http: &reqwest::Client, url: &str) -> Identity {
    let i = identity();
    common::seed_at(url, &i).await;
    i
}

async fn session(http: &reqwest::Client, url: &str, i: &Identity) -> Value {
    let r = old_signed(http, url, i, "session", "POST", "/v2/session", "{}").await;
    assert_eq!(r.status(), 200, "signed session creation must exist");
    let s: Value = r.json().await.unwrap();
    assert_eq!(s.as_object().unwrap().len(), 8);
    assert_eq!(s["realm"], i.credential.realm);
    assert_eq!(s["account"], i.credential.account);
    assert_eq!(s["device"], i.credential.device);
    assert_eq!(s["credential"], i.credential.fingerprint());
    assert_eq!(s["pin"], i.credential.pin);
    s
}

fn proof(i: &Identity, s: &Value, nonce: &str, method: &str, path: &str, body: &str) -> String {
    let d = digest(body.as_bytes());
    let signature = sign(
        i,
        "paranoid-session-request-v1",
        s,
        &[
            "id",
            "epoch",
            "expires",
            "realm",
            "pin",
            "account",
            "device",
            "credential",
        ],
        &[nonce, method, path, &d],
    );
    format!(
        "ParanoidSessionV2 {}.{nonce}.{signature}",
        s["id"].as_str().unwrap()
    )
}

async fn operation(
    http: &reqwest::Client,
    url: &str,
    i: &Identity,
    s: &Value,
    method: &str,
    path: &str,
    body: &str,
) -> reqwest::Response {
    http.request(method.parse().unwrap(), format!("{url}{path}"))
        .header(
            "Authorization",
            proof(i, s, &uuid::Uuid::new_v4().to_string(), method, path, body),
        )
        .body(body.to_owned())
        .send()
        .await
        .unwrap()
}

fn message(peer: &Identity) -> String {
    json!({"id":uuid::Uuid::new_v4().to_string(),"recipient":peer.credential.account,"ciphertext":"AQID"}).to_string()
}

async fn seed_registered(db: &PgPool) -> Identity {
    let i = identity();
    common::seed(db, &i).await;
    i
}

#[tokio::test]
async fn realtime_session_auth_binds_every_context_and_nonce_replay_has_one_winner() {
    let db = database().await;
    let (url, task) = serve(&db).await;
    let http = reqwest::Client::new();
    let i = register(&http, &url).await;
    let s = session(&http, &url, &i).await;
    let health: Value = http
        .get(format!("{url}/health"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(health["realtime"], "signed-long-poll-v1");
    let path = "/v2/messages?after=0&limit=20";
    let nonce = uuid::Uuid::new_v4().to_string();
    let good = proof(&i, &s, &nonce, "GET", path, "");
    let bad = proof(&identity(), &s, &nonce, "GET", path, "");
    assert_eq!(
        http.get(format!("{url}{path}"))
            .header("Authorization", bad)
            .send()
            .await
            .unwrap()
            .status(),
        401
    );
    let a = http
        .get(format!("{url}{path}"))
        .header("Authorization", &good)
        .send();
    let b = http
        .get(format!("{url}{path}"))
        .header("Authorization", &good)
        .send();
    let (a, b) = tokio::join!(a, b);
    let mut statuses = [a.unwrap().status().as_u16(), b.unwrap().status().as_u16()];
    statuses.sort();
    assert_eq!(statuses, [200, 401]);
    let nonce = uuid::Uuid::new_v4().to_string();
    let good = proof(&i, &s, &nonce, "GET", path, "");
    assert_eq!(
        http.get(format!("{url}{path}"))
            .header("Authorization", &good)
            .header("Authorization", &good)
            .send()
            .await
            .unwrap()
            .status(),
        401,
        "duplicate authorization is ambiguous"
    );
    assert_eq!(
        http.get(format!("{url}{path}"))
            .header("Authorization", &good)
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    for field in [
        "id",
        "epoch",
        "expires",
        "realm",
        "pin",
        "account",
        "device",
        "credential",
    ] {
        tokio::time::sleep(Duration::from_millis(70)).await;
        let mut changed = s.clone();
        changed[field] = if field == "expires" {
            json!(s[field].as_i64().unwrap() + 1)
        } else {
            json!("changed")
        };
        assert_eq!(
            operation(&http, &url, &i, &changed, "GET", path, "")
                .await
                .status(),
            401,
            "field {field}"
        );
    }
    tokio::time::sleep(Duration::from_secs(1)).await;
    for (method, route, body) in [
        ("POST", path, ""),
        ("GET", "/v2/messages?after=1&limit=20", ""),
        ("GET", path, "{}"),
        ("POST", "/v2/auth/verify", "{}"),
    ] {
        let nonce = uuid::Uuid::new_v4().to_string();
        let h = proof(&i, &s, &nonce, "GET", path, "");
        assert!(!http
            .request(method.parse().unwrap(), format!("{url}{route}"))
            .header("Authorization", &h)
            .body(body)
            .send()
            .await
            .unwrap()
            .status()
            .is_success());
        assert_eq!(
            http.get(format!("{url}{path}"))
                .header("Authorization", h)
                .send()
                .await
                .unwrap()
                .status(),
            200,
            "bad context must not burn valid nonce"
        );
    }
    task.abort();
    db.close().await;
}

#[tokio::test]
async fn realtime_wait_wakes_on_legacy_commit_and_paginates_without_losing_rows() {
    let db = database().await;
    let (url, task) = serve(&db).await;
    let http = reqwest::Client::new();
    let a = register(&http, &url).await;
    let b = register(&http, &url).await;
    let sa = session(&http, &url, &a).await;
    let sb = session(&http, &url, &b).await;
    let path = "/v2/events?after=0&limit=1";
    let waiting = http
        .get(format!("{url}{path}"))
        .header(
            "Authorization",
            proof(&b, &sb, &uuid::Uuid::new_v4().to_string(), "GET", path, ""),
        )
        .send();
    let waiter = tokio::spawn(waiting);
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert!(!waiter.is_finished(), "empty inbox should hold request");
    let body = message(&b);
    let r = old_signed(&http, &url, &a, "message", "POST", "/v2/messages", &body).await;
    assert_eq!(r.status(), 200);
    let accepted: Value = r.json().await.unwrap();
    let page: Value = tokio::time::timeout(Duration::from_millis(900), waiter)
        .await
        .unwrap()
        .unwrap()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(page["messages"][0]["id"], accepted["id"]);
    assert_eq!(page["cursor"], accepted["sequence"]);
    let retry: Value = operation(&http, &url, &a, &sa, "POST", "/v2/messages", &body)
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(
        retry, accepted,
        "fresh proof retry preserves original durable sequence"
    );
    let body2 = message(&b);
    assert_eq!(
        operation(&http, &url, &a, &sa, "POST", "/v2/messages", &body2)
            .await
            .status(),
        200
    );
    let after = format!("/v2/events?after={}&limit=1", page["cursor"]);
    let next: Value = operation(&http, &url, &b, &sb, "GET", &after, "")
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(next["messages"].as_array().unwrap().len(), 1);
    assert!(next["cursor"].as_i64().unwrap() > page["cursor"].as_i64().unwrap());
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM ss_messages")
            .fetch_one(&db)
            .await
            .unwrap(),
        2
    );
    task.abort();
    db.close().await;
}

#[tokio::test]
async fn realtime_wait_rechecks_revocation_without_holding_database_lock() {
    let db = database().await;
    let (url, task) = serve(&db).await;
    let http = reqwest::Client::new();
    let i = register(&http, &url).await;
    let s = session(&http, &url, &i).await;
    let path = "/v2/events?after=0&limit=20";
    let waiter = tokio::spawn(
        http.get(format!("{url}{path}"))
            .header(
                "Authorization",
                proof(&i, &s, &uuid::Uuid::new_v4().to_string(), "GET", path, ""),
            )
            .send(),
    );
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert!(!waiter.is_finished());
    let start = Instant::now();
    let revoke = async {
        let mut tx = db.begin().await.unwrap();
        sqlx::query("SELECT id FROM ss_meta WHERE id=1 FOR UPDATE")
            .execute(&mut *tx)
            .await
            .unwrap();
        sqlx::query("UPDATE ss_accounts SET mode='revoked' WHERE account=$1")
            .bind(&i.credential.account)
            .execute(&mut *tx)
            .await
            .unwrap();
        tx.commit().await.unwrap();
    };
    tokio::time::timeout(Duration::from_millis(700), revoke)
        .await
        .expect("wait cannot hold global DB lock");
    assert_eq!(
        tokio::time::timeout(Duration::from_millis(1500), waiter)
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .status(),
        401
    );
    println!("revocation completion ms={}", start.elapsed().as_millis());
    assert_eq!(
        operation(&http, &url, &i, &s, "GET", "/v2/messages", "")
            .await
            .status(),
        401
    );
    task.abort();
    db.close().await;
}

#[tokio::test]
async fn realtime_a_new_session_ends_only_the_accounts_own_oldest_and_one_wait_per_account() {
    let db = database().await;
    let (url, task) = serve(&db).await;
    let http = reqwest::Client::new();
    let i = register(&http, &url).await;
    let other = seed_registered(&db).await;
    let theirs = session(&http, &url, &other).await;
    // A phone opens a session on every start of its process and cannot close
    // the earlier ones: the fifth ends the first, and nobody else's.
    let oldest = session(&http, &url, &i).await;
    let a = session(&http, &url, &i).await;
    let b = session(&http, &url, &i).await;
    let c = session(&http, &url, &i).await;
    for live in [&oldest, &a, &b, &c] {
        assert_eq!(
            operation(&http, &url, &i, live, "GET", "/v2/messages", "")
                .await
                .status(),
            200
        );
    }
    let newest = session(&http, &url, &i).await;
    assert_eq!(
        operation(&http, &url, &i, &oldest, "GET", "/v2/messages", "")
            .await
            .status(),
        401,
        "the account's oldest session made room"
    );
    for live in [&a, &b, &c, &newest] {
        assert_eq!(
            operation(&http, &url, &i, live, "GET", "/v2/messages", "")
                .await
                .status(),
            200
        );
    }
    assert_eq!(
        operation(&http, &url, &other, &theirs, "GET", "/v2/messages", "")
            .await
            .status(),
        200,
        "another account's session is never ended"
    );
    let path = "/v2/events?after=0&limit=20";
    let waiter = tokio::spawn(
        http.get(format!("{url}{path}"))
            .header(
                "Authorization",
                proof(&i, &a, &uuid::Uuid::new_v4().to_string(), "GET", path, ""),
            )
            .send(),
    );
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert!(!waiter.is_finished());
    assert_eq!(
        operation(&http, &url, &i, &b, "GET", path, "")
            .await
            .status(),
        429,
        "one waiter per account across sessions"
    );
    assert_eq!(
        operation(&http, &url, &i, &b, "GET", "/v2/messages", "")
            .await
            .status(),
        200
    );
    sqlx::query("UPDATE ss_accounts SET mode='revoked' WHERE account=$1")
        .bind(&i.credential.account)
        .execute(&db)
        .await
        .unwrap();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(2), waiter)
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .status(),
        401
    );
    task.abort();
    db.close().await;
}

#[tokio::test]
async fn realtime_changed_binding_and_server_restart_invalidate_existing_sessions() {
    let db = database().await;
    let (url, task) = serve(&db).await;
    let http = reqwest::Client::new();
    let i = register(&http, &url).await;
    let s = session(&http, &url, &i).await;
    sqlx::query("UPDATE ss_devices SET auth=$1 WHERE account=$2")
        .bind(identity().credential.auth)
        .bind(&i.credential.account)
        .execute(&db)
        .await
        .unwrap();
    assert_eq!(
        operation(&http, &url, &i, &s, "GET", "/v2/messages", "")
            .await
            .status(),
        401
    );
    sqlx::query("UPDATE ss_devices SET auth=$1 WHERE account=$2")
        .bind(&i.credential.auth)
        .bind(&i.credential.account)
        .execute(&db)
        .await
        .unwrap();
    assert_eq!(
        operation(&http, &url, &i, &s, "GET", "/v2/messages", "")
            .await
            .status(),
        401,
        "observed invalid binding permanently invalidates that session"
    );
    let s = session(&http, &url, &i).await;
    task.abort();
    let (url, task) = serve(&db).await;
    assert_eq!(
        operation(&http, &url, &i, &s, "GET", "/v2/messages", "")
            .await
            .status(),
        401
    );
    let fresh = session(&http, &url, &i).await;
    assert_ne!(fresh["epoch"], s["epoch"]);
    assert_eq!(
        operation(&http, &url, &i, &fresh, "GET", "/v2/messages", "")
            .await
            .status(),
        200
    );
    task.abort();
    db.close().await;
}

#[tokio::test]
async fn realtime_empty_wait_returns_after_bounded_timeout_without_advancing_cursor() {
    let db = database().await;
    let (url, task) = serve(&db).await;
    let http = reqwest::Client::new();
    let i = register(&http, &url).await;
    let s = session(&http, &url, &i).await;
    let start = Instant::now();
    let response = operation(
        &http,
        &url,
        &i,
        &s,
        "GET",
        "/v2/events?after=0&limit=20",
        "",
    )
    .await;
    assert_eq!(
        response.status(),
        200,
        "long wait must survive the historical 10s middleware timeout"
    );
    let page: Value = response.json().await.unwrap();
    assert_eq!(page, json!({"messages":[],"waited":[],"cursor":0}));
    assert!(start.elapsed() >= Duration::from_secs(19));
    assert!(start.elapsed() < Duration::from_secs(24));
    for path in [
        "/v2/events?after=-1",
        "/v2/events?after=0&limit=101",
        "/v2/events?after=0&after=1",
        "/v2/events?after=0&extra=1",
    ] {
        assert_eq!(
            operation(&http, &url, &i, &s, "GET", path, "")
                .await
                .status(),
            400,
            "strict cursor {path}"
        );
    }
    task.abort();
    db.close().await;
}

#[tokio::test]
async fn realtime_nonce_ledger_is_bounded_without_evicting_replay_history() {
    let db = database().await;
    let (url, task) = serve_with(&db, Duration::from_secs(300), SHORT_CAP).await;
    let http = reqwest::Client::new();
    let i = register(&http, &url).await;
    let s = session(&http, &url, &i).await;
    let first = proof(
        &i,
        &s,
        &uuid::Uuid::new_v4().to_string(),
        "GET",
        "/v2/messages",
        "",
    );
    assert_eq!(
        http.get(format!("{url}/v2/messages"))
            .header("Authorization", &first)
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    for n in 1..SHORT_CAP {
        // Pace security capacity probe beneath retained global20/s; not a latency benchmark.
        tokio::time::sleep(Duration::from_millis(65)).await;
        assert_eq!(
            operation(&http, &url, &i, &s, "GET", "/v2/messages", "")
                .await
                .status(),
            200,
            "operation {n}"
        );
    }
    assert_eq!(
        operation(&http, &url, &i, &s, "GET", "/v2/messages", "")
            .await
            .status(),
        429
    );
    assert_eq!(
        http.get(format!("{url}/v2/messages"))
            .header("Authorization", first)
            .send()
            .await
            .unwrap()
            .status(),
        401,
        "earliest nonce remains consumed"
    );
    let fresh = session(&http, &url, &i).await;
    assert_eq!(
        operation(&http, &url, &i, &fresh, "GET", "/v2/messages", "")
            .await
            .status(),
        200
    );
    task.abort();
    db.close().await;
}

#[tokio::test]
async fn realtime_session_expiry_rejects_old_authority_and_allows_new_session() {
    let db = database().await;
    let (url, task) = serve_with(&db, SHORT_SESSION, 2048).await;
    let http = reqwest::Client::new();
    let i = register(&http, &url).await;
    let s = session(&http, &url, &i).await;
    assert_eq!(
        operation(&http, &url, &i, &s, "GET", "/v2/messages", "")
            .await
            .status(),
        200
    );
    // The real expiry path with a shortened lifetime; no authority bypass.
    tokio::time::sleep(SHORT_SESSION + Duration::from_secs(1)).await;
    assert_eq!(
        operation(&http, &url, &i, &s, "GET", "/v2/messages", "")
            .await
            .status(),
        401
    );
    let fresh = session(&http, &url, &i).await;
    assert_ne!(fresh["id"], s["id"]);
    assert_eq!(
        operation(&http, &url, &i, &fresh, "GET", "/v2/messages", "")
            .await
            .status(),
        200
    );
    task.abort();
    db.close().await;
}

/// A megabyte body is held in memory before its sender is known, so the
/// server takes in only so many at a time, however many sockets it holds.
/// What `stream` answers, read until it holds `expected`, the stream ends
/// or 4 KiB have come: an answer may arrive in several pieces.
async fn answer_until<S: tokio::io::AsyncRead + Unpin>(stream: &mut S, expected: &str) -> String {
    use tokio::io::AsyncReadExt;
    let mut answer = Vec::new();
    let mut piece = [0u8; 512];
    while answer.len() < 4096 && !String::from_utf8_lossy(&answer).contains(expected) {
        match stream.read(&mut piece).await {
            Ok(0) | Err(_) => break,
            Ok(read) => answer.extend_from_slice(&piece[..read]),
        }
    }
    String::from_utf8_lossy(&answer).to_string()
}

/// The headers and the body of an answer may come in separate pieces
/// while the request's own body is still unfinished.
#[tokio::test]
async fn realtime_an_answer_in_pieces_is_read_whole() {
    use tokio::io::AsyncWriteExt;
    let (mut server, mut client) = tokio::io::duplex(64);
    let writer = tokio::spawn(async move {
        server
            .write_all(b"HTTP/1.1 400 Bad Request\r\ncontent-length: 28\r\n\r\n")
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        server
            .write_all(b"{\"error\":\"invalid_envelope\"}")
            .await
            .unwrap();
        // The connection stays open: the request's body never ended.
        tokio::time::sleep(Duration::from_secs(5)).await;
    });
    let answer = tokio::time::timeout(
        Duration::from_secs(2),
        answer_until(&mut client, "invalid_envelope"),
    )
    .await
    .unwrap();
    assert!(answer.starts_with("HTTP/1.1 400"), "{answer}");
    assert!(
        answer.ends_with("{\"error\":\"invalid_envelope\"}"),
        "{answer}"
    );
    writer.abort();
}

#[tokio::test]
async fn realtime_megabyte_bodies_are_taken_in_a_bounded_number_at_a_time() {
    use tokio::io::AsyncWriteExt;
    let db = database().await;
    let (url, task) = serve_limited(
        &db,
        paranoid_server::identity_v3::Timing {
            uploads: 1,
            ..Default::default()
        },
    )
    .await;
    let address = url.trim_start_matches("http://").to_owned();
    let path = format!("/v2/attachments/{}/0", uuid::Uuid::new_v4());
    // A sender nobody knows announces a megabyte and sends half of it.
    let mut stalled = tokio::net::TcpStream::connect(&address).await.unwrap();
    let head = format!(
        "PUT {path} HTTP/1.1\r\nHost: test\r\nContent-Type: application/octet-stream\r\nContent-Length: 1048576\r\n\r\n"
    );
    stalled.write_all(head.as_bytes()).await.unwrap();
    stalled.write_all(&vec![0u8; 524288]).await.unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    let http = reqwest::Client::new();
    let put = || async {
        let response = http
            .put(format!("{url}{path}"))
            .body(vec![0u8; 4096])
            .send()
            .await
            .unwrap();
        (
            response.status().as_u16(),
            response.json::<Value>().await.unwrap()["error"].clone(),
        )
    };
    // The one place is taken: the next body is turned away unread, with
    // the code a phone sends again on.
    assert_eq!(put().await, (429, json!("ingress_limit")));
    // Fetching a chunk carries no body and is not held back.
    assert_eq!(
        http.get(format!("{url}{path}"))
            .send()
            .await
            .unwrap()
            .status(),
        401
    );
    // A fetch that announces a body is turned away unread, also while the
    // place is taken; so is one that streams a body in chunks.
    let mut announced = tokio::net::TcpStream::connect(&address).await.unwrap();
    announced
        .write_all(
            format!("GET {path} HTTP/1.1\r\nHost: test\r\nContent-Length: 1048576\r\n\r\nxx")
                .as_bytes(),
        )
        .await
        .unwrap();
    let mut chunked = tokio::net::TcpStream::connect(&address).await.unwrap();
    chunked
        .write_all(
            format!(
                "GET {path} HTTP/1.1\r\nHost: test\r\nTransfer-Encoding: chunked\r\n\r\n10\r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    for mut stream in [announced, chunked] {
        let answer = tokio::time::timeout(
            Duration::from_secs(5),
            answer_until(&mut stream, "invalid_envelope"),
        )
        .await
        .expect("answered without the body");
        assert!(answer.starts_with("HTTP/1.1 400"), "{answer}");
        assert!(answer.contains("invalid_envelope"), "{answer}");
    }
    // The stalled sender goes: the place is free and the next body reaches
    // the check of its sender.
    drop(stalled);
    let mut answered = (0, Value::Null);
    for _ in 0..50 {
        answered = put().await;
        if answered.0 != 429 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(answered.0, 401, "{answered:?}");
    task.abort();
    db.close().await;
}

#[tokio::test]
async fn realtime_the_host_lets_so_many_people_connect_and_no_more() {
    let db = database().await;
    let (url, task) = serve_limited(
        &db,
        paranoid_server::identity_v3::Timing {
            online: 2,
            ..Default::default()
        },
    )
    .await;
    let http = reqwest::Client::new();
    let first = seed_registered(&db).await;
    let second = seed_registered(&db).await;
    let third = seed_registered(&db).await;
    let a = session(&http, &url, &first).await;
    let b = session(&http, &url, &second).await;
    // Two people are connected: a third is refused, with nothing taken
    // from the two.
    assert_eq!(
        old_signed(&http, &url, &third, "session", "POST", "/v2/session", "{}")
            .await
            .status(),
        429
    );
    // Someone who is connected opens further sessions (the app started
    // again): that is no new person.
    let again = session(&http, &url, &first).await;
    for (who, live) in [(&first, &a), (&first, &again), (&second, &b)] {
        assert_eq!(
            operation(&http, &url, who, live, "GET", "/v2/messages", "")
                .await
                .status(),
            200
        );
    }
    // A person who left makes room.
    sqlx::query("UPDATE ss_accounts SET mode='revoked' WHERE account=$1")
        .bind(&second.credential.account)
        .execute(&db)
        .await
        .unwrap();
    assert_eq!(
        operation(&http, &url, &second, &b, "GET", "/v2/messages", "")
            .await
            .status(),
        401
    );
    session(&http, &url, &third).await;
    task.abort();
    db.close().await;
}

#[tokio::test]
async fn realtime_global_session_and_wait_caps_are_shared_and_release_after_revocation() {
    let db = database().await;
    let (url, task) = serve_limited(
        &db,
        paranoid_server::identity_v3::Timing {
            sessions: 64,
            sessions_per_account: 2,
            waiters: 8,
            ..Default::default()
        },
    )
    .await;
    let http = reqwest::Client::new();
    let mut users = Vec::new();
    let mut sessions = Vec::new();
    for _ in 0..32 {
        let i = seed_registered(&db).await;
        let a = session(&http, &url, &i).await;
        let b = session(&http, &url, &i).await;
        users.push(i);
        sessions.push((a, b));
    }
    let last = seed_registered(&db).await;
    assert_eq!(
        old_signed(&http, &url, &last, "session", "POST", "/v2/session", "{}")
            .await
            .status(),
        429,
        "64 global sessions, no eviction of another account"
    );
    assert_eq!(
        operation(
            &http,
            &url,
            &users[0],
            &sessions[0].0,
            "GET",
            "/v2/messages",
            ""
        )
        .await
        .status(),
        200
    );
    let path = "/v2/events?after=0&limit=20";
    let mut waiters = Vec::new();
    for n in 0..8 {
        waiters.push(tokio::spawn(
            http.get(format!("{url}{path}"))
                .header(
                    "Authorization",
                    proof(
                        &users[n],
                        &sessions[n].0,
                        &uuid::Uuid::new_v4().to_string(),
                        "GET",
                        path,
                        "",
                    ),
                )
                .send(),
        ));
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(waiters.iter().all(|w| !w.is_finished()));
    assert_eq!(
        operation(&http, &url, &users[8], &sessions[8].0, "GET", path, "")
            .await
            .status(),
        429,
        "eight global waits, no permit queue"
    );
    sqlx::query("UPDATE ss_accounts SET mode='revoked'")
        .execute(&db)
        .await
        .unwrap();
    for w in waiters {
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), w)
                .await
                .unwrap()
                .unwrap()
                .unwrap()
                .status(),
            401
        );
    }
    task.abort();
    db.close().await;
}

#[tokio::test]
async fn realtime_actual_tls_pool_nested_deadlines_and_socket_retirement() {
    let db = database().await;
    let name: String = sqlx::query_scalar("SELECT current_database()")
        .fetch_one(&db)
        .await
        .unwrap();
    let database_url = std::env::var("PARANOID_TEST_DATABASE_URL")
        .unwrap()
        .replace("/postgres?", &format!("/{name}?"));
    let dir = std::env::temp_dir().join(format!("paranoid-realtime-tls-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir(&dir).unwrap();
    let cert = dir.join("cert.pem");
    let key = dir.join("key.pem");
    assert!(Command::new("openssl")
        .args([
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-days",
            "1",
            "-subj",
            "/CN=localhost",
            "-addext",
            "subjectAltName=IP:127.0.0.1",
            "-keyout"
        ])
        .arg(&key)
        .arg("-out")
        .arg(&cert)
        .output()
        .unwrap()
        .status
        .success());
    let pin_output=Command::new("python3").args(["-c","import sys,hashlib;from cryptography import x509;from cryptography.hazmat.primitives import serialization;p=x509.load_pem_x509_certificate(open(sys.argv[1],'rb').read()).public_key();print(hashlib.sha256(p.public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)).hexdigest())"])
        .arg(&cert).output().unwrap();
    assert!(pin_output.status.success());
    let pin = String::from_utf8(pin_output.stdout)
        .unwrap()
        .trim()
        .to_owned();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    drop(listener);
    sqlx::query("UPDATE ss_meta SET realm=$1,pin=$2")
        .bind(format!("https://{address}"))
        .bind(&pin)
        .execute(&db)
        .await
        .unwrap();
    let account = Identity::create(&format!("https://{address}"), &pin, "curve", "prekey").unwrap();
    common::seed(&db, &account).await;
    struct Child(std::process::Child);
    impl Drop for Child {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let mut child = Child(
        Command::new(env!("CARGO_BIN_EXE_paranoid-server"))
            .env_clear()
            .env("PARANOID_MODE", "identity-v3-local")
            .env("PARANOID_BIND", address.to_string())
            .env("PARANOID_DATABASE_URL", &database_url)
            .env("PARANOID_TLS_CERT", &cert)
            .env("PARANOID_TLS_KEY", &key)
            .env("PARANOID_LOCAL_SOCKET_SECONDS", "30")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap(),
    );
    let mut ready = false;
    for _ in 0..50 {
        assert!(child.0.try_wait().unwrap().is_none());
        if Command::new("curl")
            .args(["--silent", "--fail", "--max-time", "1", "--cacert"])
            .arg(&cert)
            .arg(format!("https://{address}/health"))
            .output()
            .unwrap()
            .status
            .success()
        {
            ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(ready);
    let output = Command::new("python3")
        .arg(format!(
            "{}/realtime-tls-probe.py",
            env!("CARGO_MANIFEST_DIR")
        ))
        .arg("--port")
        .arg(address.port().to_string())
        .arg("--certificate")
        .arg(&cert)
        .arg("--pin")
        .arg(&pin)
        .arg("--socket-lifetime")
        .arg("30")
        .arg("--credential")
        .arg(serde_json::to_string(&account.credential).unwrap())
        .arg("--auth-secret")
        .arg(&account.auth_secret)
        .output()
        .unwrap();
    print!("{}", String::from_utf8_lossy(&output.stdout));
    assert!(
        output.status.success(),
        "actual TLS probe failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    drop(child);
    db.close().await;
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn realtime_session_open_counts_auth_ingress_while_events_do_not() {
    let db = database().await;
    let serve = |db: &PgPool| {
        let db = db.clone();
        async move {
            serve_limited(
                &db,
                paranoid_server::identity_v3::Timing {
                    requests_per_second: 20,
                    logins_per_second: 8,
                    ..Default::default()
                },
            )
            .await
        }
    };
    let (url, task) = serve(&db).await;
    let http = reqwest::Client::new();
    for _ in 0..8 {
        assert_eq!(
            http.post(format!("{url}/v2/session"))
                .body("{}")
                .send()
                .await
                .unwrap()
                .status(),
            401
        );
    }
    let response = http
        .post(format!("{url}/v2/session"))
        .body("{}")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 429);
    assert_eq!(
        response.json::<Value>().await.unwrap()["error"],
        "ingress_limit"
    );
    task.abort();
    let (url, task) = serve(&db).await;
    for _ in 0..8 {
        assert_eq!(
            http.get(format!("{url}/v2/events?after=0"))
                .send()
                .await
                .unwrap()
                .status(),
            401
        );
    }
    assert_eq!(
        http.post(format!("{url}/v2/session"))
            .body("{}")
            .send()
            .await
            .unwrap()
            .status(),
        401,
        "events cannot consume auth budget"
    );
    task.abort();
    db.close().await;
}

#[tokio::test]
async fn realtime_session_messages_preserve_non_evicting_quotas_and_exact_retries() {
    let db = database().await;
    let (url, task) = serve(&db).await;
    let http = reqwest::Client::new();
    let a = register(&http, &url).await;
    let b = register(&http, &url).await;
    let session = session(&http, &url, &a).await;
    let body = message(&b);
    let accepted = operation(&http, &url, &a, &session, "POST", "/v2/messages", &body).await;
    assert_eq!(accepted.status(), 200);
    let accepted: Value = accepted.json().await.unwrap();
    let (low, high) = if a.credential.account < b.credential.account {
        (&a.credential.account, &b.credential.account)
    } else {
        (&b.credential.account, &a.credential.account)
    };
    sqlx::query("INSERT INTO ss_messages SELECT n,$1,$2,(md5(n::text)::uuid)::text,decode('01','hex'),$3,$4 FROM generate_series(2,10000) n")
        .bind(&a.credential.account).bind(&b.credential.account).bind(low).bind(high).execute(&db).await.unwrap();
    sqlx::query("UPDATE ss_meta SET sequence=10000")
        .execute(&db)
        .await
        .unwrap();
    // Rows written behind the server's back: count them the way a start does.
    sqlx::raw_sql("UPDATE ss_messages SET size=octet_length(ciphertext),digest=sha256(ciphertext) WHERE size IS NULL; DELETE FROM ss_message_totals; INSERT INTO ss_message_totals SELECT sender,count(*) FILTER(WHERE ciphertext IS NOT NULL),coalesce(sum(size) FILTER(WHERE ciphertext IS NOT NULL),0)::bigint,count(*) FROM ss_messages GROUP BY sender; INSERT INTO ss_message_totals SELECT 'server',count(*) FILTER(WHERE ciphertext IS NOT NULL),coalesce(sum(size) FILTER(WHERE ciphertext IS NOT NULL),0)::bigint,count(*) FROM ss_messages")
        .execute(&db)
        .await
        .unwrap();
    assert_eq!(
        operation(
            &http,
            &url,
            &a,
            &session,
            "POST",
            "/v2/messages",
            &message(&b)
        )
        .await
        .status(),
        507
    );
    let retry: Value = operation(&http, &url, &a, &session, "POST", "/v2/messages", &body)
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(retry, accepted);
    let changed = body.replace("AQID", "AQIE");
    assert_eq!(
        operation(&http, &url, &a, &session, "POST", "/v2/messages", &changed)
            .await
            .status(),
        409
    );
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM ss_messages")
            .fetch_one(&db)
            .await
            .unwrap(),
        10000
    );
    task.abort();
    db.close().await;
}

/// With the tick far away, only a wake makes a long poll look at its inbox
/// again, and the server notes what the long polls do (`Timing::looks`): a
/// stored message wakes its recipient and nobody else, and an exact retry
/// of a message that was delivered wakes nobody. Nothing here is inferred
/// from elapsed time: each step waits for the note that says the long poll
/// has read its inbox and waits, and a wake is noted the moment it is
/// given, before the request that gave it is answered.
#[tokio::test]
async fn realtime_a_stored_message_wakes_its_recipient_without_the_tick() {
    static NOTES: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());
    let notes = || NOTES.lock().unwrap().clone();
    let count = |what: &str, who: &Identity| {
        let note = format!("{what} {}", who.credential.account);
        notes().iter().filter(|n| **n == note).count()
    };
    // The wakes given and the looks taken so far.
    let stirred = || -> Vec<String> {
        notes()
            .into_iter()
            .filter(|n| !n.starts_with("wait "))
            .collect()
    };
    // Until the long poll of `who` has started to wait `times` times.
    async fn waiting(count: &dyn Fn(&str, &Identity) -> usize, who: &Identity, times: usize) {
        for _ in 0..500 {
            if count("wait", who) >= times {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("the long poll never started to wait");
    }
    let db = database().await;
    let timing = paranoid_server::identity_v3::Timing {
        tick: Duration::from_secs(30),
        looks: Some(&NOTES),
        ..Default::default()
    };
    let (url, task) = serve_limited(&db, timing).await;
    let http = reqwest::Client::new();
    let alice = register(&http, &url).await;
    let bob = register(&http, &url).await;
    let carol = register(&http, &url).await;
    let sending = session(&http, &url, &alice).await;
    let wait = |who: &Identity, s: &Value, path: &str| {
        tokio::spawn(
            http.get(format!("{url}{path}"))
                .header(
                    "Authorization",
                    proof(who, s, &uuid::Uuid::new_v4().to_string(), "GET", path, ""),
                )
                .send(),
        )
    };
    let path = "/v2/events?after=0&limit=20";
    let bobs_session = session(&http, &url, &bob).await;
    let carols_session = session(&http, &url, &carol).await;
    let bobs = wait(&bob, &bobs_session, path);
    let carols = wait(&carol, &carols_session, path);
    // Both have read their empty inbox and wait; that first read is no look.
    waiting(&count, &bob, 1).await;
    waiting(&count, &carol, 1).await;
    assert!(!bobs.is_finished() && !carols.is_finished());
    assert_eq!(stirred(), Vec::<String>::new());

    // Twice, the second right behind the first: it finds the long poll busy
    // or already answered, and both messages are there for the recipient.
    // That a wake given between a read of the inbox and the wait after it
    // is kept is not shown here but by the waiters' own test
    // (`a_wake_before_the_wait_is_kept_and_several_are_one`).
    let first = message(&bob);
    let mut sequence = Value::Null;
    for body in [first.clone(), message(&bob)] {
        let sent = operation(&http, &url, &alice, &sending, "POST", "/v2/messages", &body).await;
        assert_eq!(sent.status(), 200);
        if body == first {
            sequence = sent.json::<Value>().await.unwrap()["sequence"].clone();
            // The send is answered: its wake has been given, to its
            // recipient and to nobody else.
            assert_eq!(count("wake", &bob), 1, "{:?}", notes());
        }
        assert_eq!(
            count("wake", &carol),
            0,
            "somebody else was woken: {:?}",
            notes()
        );
    }
    let page: Value = tokio::time::timeout(Duration::from_millis(1500), bobs)
        .await
        .expect("the recipient is woken by its message, not by the tick")
        .unwrap()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(!page["messages"].as_array().unwrap().is_empty());
    // The recipient looked, and nobody else: the other long poll was not
    // woken to ask the database about a message that is not for it. Both
    // sends were answered, so whatever they woke has been woken; a long poll
    // that was woken looks before it does anything else.
    assert!(count("look", &bob) >= 1, "{:?}", notes());
    let carols_request = operation(
        &http,
        &url,
        &carol,
        &carols_session,
        "GET",
        "/v2/messages?after=0&limit=20",
        "",
    )
    .await;
    assert_eq!(carols_request.status(), 200);
    assert_eq!(
        count("look", &carol),
        0,
        "somebody else looked: {:?}",
        notes()
    );
    assert_eq!(count("wait", &carol), 1, "{:?}", notes());
    assert!(!carols.is_finished(), "nobody else's long poll ends");

    // The recipient takes everything and says so with its next wait.
    let all: Value = operation(
        &http,
        &url,
        &bob,
        &bobs_session,
        "GET",
        "/v2/messages?after=0&limit=20",
        "",
    )
    .await
    .json()
    .await
    .unwrap();
    assert_eq!(all["messages"].as_array().unwrap().len(), 2);
    let after = format!("/v2/events?after={}&limit=20", all["cursor"]);
    let before_wait = count("wait", &bob);
    let bobs = wait(&bob, &bobs_session, &after);
    // Its second read found nothing, and it waits.
    waiting(&count, &bob, before_wait + 1).await;
    assert!(!bobs.is_finished());
    let before = stirred();
    // The sender lost the answer and sends the first message again: the
    // server answers with what it stored then, and wakes nobody, because
    // there is nothing new to look for.
    let again = operation(
        &http,
        &url,
        &alice,
        &sending,
        "POST",
        "/v2/messages",
        &first,
    )
    .await;
    assert_eq!(again.status(), 200);
    assert_eq!(again.json::<Value>().await.unwrap()["sequence"], sequence);
    // The retry is answered: a wake of it would have been noted by now.
    assert_eq!(stirred(), before, "an exact retry woke a long poll");
    assert!(!bobs.is_finished() && !carols.is_finished());
    // A new message still wakes it.
    let sent = operation(
        &http,
        &url,
        &alice,
        &sending,
        "POST",
        "/v2/messages",
        &message(&bob),
    )
    .await;
    assert_eq!(sent.status(), 200);
    let page: Value = tokio::time::timeout(Duration::from_millis(1500), bobs)
        .await
        .expect("a new message wakes the recipient")
        .unwrap()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(page["messages"].as_array().unwrap().len(), 1);
    assert_eq!(
        count("look", &carol),
        0,
        "somebody else looked: {:?}",
        notes()
    );
    carols.abort();
    task.abort();
    db.close().await;
}

#[tokio::test]
async fn realtime_committed_inbox_without_notify_is_recovered_by_lockless_tick() {
    let db = database().await;
    let (url, task) = serve(&db).await;
    let http = reqwest::Client::new();
    let a = register(&http, &url).await;
    let b = register(&http, &url).await;
    let session = session(&http, &url, &b).await;
    let path = "/v2/events?after=0&limit=20";
    let waiter = tokio::spawn(
        http.get(format!("{url}{path}"))
            .header(
                "Authorization",
                proof(
                    &b,
                    &session,
                    &uuid::Uuid::new_v4().to_string(),
                    "GET",
                    path,
                    "",
                ),
            )
            .send(),
    );
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert!(!waiter.is_finished());
    // Preserve the exact committed-without-process-notification condition that
    // occurs if cancellation wins while awaiting a physically completed COMMIT.
    // This controls durable DB state, not an invented HTTP cancellation timing.
    let id = uuid::Uuid::new_v4().to_string();
    let (low, high) = if a.credential.account < b.credential.account {
        (&a.credential.account, &b.credential.account)
    } else {
        (&b.credential.account, &a.credential.account)
    };
    let mut tx = db.begin().await.unwrap();
    sqlx::query("SELECT id FROM ss_meta WHERE id=1 FOR UPDATE")
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("INSERT INTO ss_conversations VALUES($1,$2)")
        .bind(low)
        .bind(high)
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("UPDATE ss_meta SET sequence=1")
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("INSERT INTO ss_messages VALUES(1,$1,$2,$3,decode('010203','hex'),$4,$5)")
        .bind(&a.credential.account)
        .bind(&b.credential.account)
        .bind(&id)
        .bind(low)
        .bind(high)
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let start = Instant::now();
    let page: Value = tokio::time::timeout(Duration::from_millis(1500), waiter)
        .await
        .unwrap()
        .unwrap()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(page["messages"][0]["id"], id);
    println!(
        "committed-without-notify recovery ms={}",
        start.elapsed().as_millis()
    );
    task.abort();
    db.close().await;
}

#[tokio::test]
async fn realtime_eight_idle_waiters_do_not_starve_continuous_sends() {
    let db = database().await;
    let (url, task) = serve(&db).await;
    // Like the actual TLS binary, which keeps one of its PG connections for
    // the process advisory lock: one of this pool's four is held back.
    let reserved_process_connection = db.acquire().await.unwrap();
    let http = reqwest::Client::new();
    let sender = seed_registered(&db).await;
    let receiver = seed_registered(&db).await;
    let sender_session = session(&http, &url, &sender).await;
    async fn measured_sends(
        http: &reqwest::Client,
        url: &str,
        sender: &Identity,
        session: &Value,
        receiver: &Identity,
    ) -> Vec<f64> {
        let mut timings = Vec::new();
        for _ in 0..30 {
            tokio::time::sleep(Duration::from_millis(65)).await;
            let body = message(receiver);
            let start = Instant::now();
            let response =
                operation(http, url, sender, session, "POST", "/v2/messages", &body).await;
            assert_eq!(
                response.status(),
                200,
                "continuous send cannot acquire-timeout or ingress-starve"
            );
            let value: Value = response.json().await.unwrap();
            assert!(value["sequence"].as_i64().unwrap() > 0);
            timings.push(start.elapsed().as_secs_f64() * 1000.0);
        }
        timings.sort_by(f64::total_cmp);
        timings
    }
    let baseline = measured_sends(&http, &url, &sender, &sender_session, &receiver).await;
    let mut users = Vec::new();
    for _ in 0..8 {
        let user = seed_registered(&db).await;
        let session = session(&http, &url, &user).await;
        users.push((user, session));
    }
    let path = "/v2/events?after=0&limit=20";
    let mut waiters = Vec::new();
    for (user, session) in &users {
        waiters.push(tokio::spawn(
            http.get(format!("{url}{path}"))
                .header(
                    "Authorization",
                    proof(
                        user,
                        session,
                        &uuid::Uuid::new_v4().to_string(),
                        "GET",
                        path,
                        "",
                    ),
                )
                .send(),
        ));
    }
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(waiters.iter().all(|w| !w.is_finished()));
    let loaded = measured_sends(&http, &url, &sender, &sender_session, &receiver).await;
    println!(
        "server HTTP/PG accept timings ms {}",
        json!({"baseline":baseline,"eight_idle_waiters":loaded,"baseline_p95":baseline[28],"eight_waiters_p95":loaded[28]})
    );
    assert!(
        loaded[28] < 1500.0,
        "local server accept P95 bounded under eight idle waits"
    );
    sqlx::query("UPDATE ss_accounts SET mode='revoked' WHERE account<>$1 AND account<>$2")
        .bind(&sender.credential.account)
        .bind(&receiver.credential.account)
        .execute(&db)
        .await
        .unwrap();
    for waiter in waiters {
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), waiter)
                .await
                .unwrap()
                .unwrap()
                .unwrap()
                .status(),
            401
        );
    }
    task.abort();
    drop(reserved_process_connection);
    db.close().await;
}
