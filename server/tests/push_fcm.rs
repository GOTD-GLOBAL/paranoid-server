//! RFC-0020: FCM wake gateway — token registration over the signed session and
//! content-free wakes against a local fake OAuth/FCM endpoint. No Google traffic.
use base64::Engine;
use paranoid_key_protocol::{digest, transcript, Identity};
mod common;
use paranoid_server::self_service::PushConfig;
use serde_json::{json, Value};
use sqlx::PgPool;
use std::{
    process::Command,
    sync::{Arc, Mutex},
    time::Duration,
};

const REALM: &str = "https://127.0.0.2:38443";

async fn database() -> PgPool {
    common::database("push", REALM).await.0
}

/// Fake Google: /token issues a bearer, /send records wakes and answers per token.
#[derive(Default)]
struct Fake {
    token_requests: usize,
    sends: Vec<(String, Value)>,
    assertions: Vec<String>,
}

async fn fake_google(state: Arc<Mutex<Fake>>) -> String {
    use axum::{extract::State, routing::post, Json, Router};
    let router = Router::new()
        .route(
            "/token",
            post(|State(s): State<Arc<Mutex<Fake>>>, body: String| async move {
                let mut f = s.lock().unwrap();
                f.token_requests += 1;
                let assertion = body
                    .split('&')
                    .find_map(|kv| kv.strip_prefix("assertion="))
                    .unwrap()
                    .to_owned();
                f.assertions.push(assertion);
                Json(json!({"access_token":"fake-access","expires_in":3600,"token_type":"Bearer"}))
            }),
        )
        .route(
            "/v1/projects/{project}/messages:send",
            post(
                |State(s): State<Arc<Mutex<Fake>>>,
                 axum::extract::Path(project): axum::extract::Path<String>,
                 headers: axum::http::HeaderMap,
                 Json(body): Json<Value>| async move {
                    assert_eq!(project, "test-project");
                    assert_eq!(headers["authorization"], "Bearer fake-access");
                    let token = body["message"]["token"].as_str().unwrap().to_owned();
                    s.lock().unwrap().sends.push((token.clone(), body));
                    if token == "dead-token" {
                        (
                            axum::http::StatusCode::NOT_FOUND,
                            Json(json!({"error":{"status":"NOT_FOUND","details":[{"errorCode":"UNREGISTERED"}]}})),
                        )
                    } else {
                        (axum::http::StatusCode::OK, Json(json!({"name":"projects/x/messages/1"})))
                    }
                },
            ),
        )
        .with_state(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    url
}

fn credential_file(google: &str) -> tempfile_path::Temp {
    let key = Command::new("openssl")
        .args([
            "genpkey",
            "-algorithm",
            "RSA",
            "-pkeyopt",
            "rsa_keygen_bits:2048",
        ])
        .output()
        .unwrap();
    assert!(key.status.success());
    let pem = String::from_utf8(key.stdout).unwrap();
    let file = tempfile_path::Temp::new("push-credential.json");
    std::fs::write(
        &file.path,
        json!({"type":"service_account","project_id":"test-project","private_key":pem,
            "client_email":"gw@test-project.iam.gserviceaccount.com","token_uri":format!("{google}/token")})
        .to_string(),
    )
    .unwrap();
    file
}

mod tempfile_path {
    pub struct Temp {
        pub path: std::path::PathBuf,
    }
    impl Temp {
        pub fn new(name: &str) -> Self {
            let dir = std::env::temp_dir()
                .join(format!("paranoid-push-{}", uuid::Uuid::new_v4().simple()));
            std::fs::create_dir_all(&dir).unwrap();
            Self {
                path: dir.join(name),
            }
        }
    }
    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(self.path.parent().unwrap());
        }
    }
}

async fn serve(db: &PgPool, push: Option<PushConfig>) -> String {
    common::serve(db, common::app(db, None, push).await).await.0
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

async fn seed(db: &PgPool) -> Identity {
    let i = identity();
    sqlx::query("INSERT INTO ss_accounts VALUES($1,$2,'active')")
        .bind(&i.credential.account)
        .bind(&i.credential.root)
        .execute(db)
        .await
        .unwrap();
    sqlx::query("INSERT INTO ss_devices VALUES($1,$2,$3,$4,$5)")
        .bind(&i.credential.account)
        .bind(&i.credential.device)
        .bind(&i.credential.auth)
        .bind(i.credential.fingerprint())
        .bind(serde_json::to_string(&i.credential).unwrap())
        .execute(db)
        .await
        .unwrap();
    i
}

async fn session(http: &reqwest::Client, url: &str, i: &Identity) -> Value {
    tokio::time::sleep(Duration::from_millis(550)).await;
    let request = json!({"credential":i.credential.fingerprint(),"account":i.credential.account,
        "device":i.credential.device,"purpose":"session","method":"POST","path":"/v2/session","body":digest(b"{}")});
    let ch: Value = http
        .post(format!("{url}/v2/auth/challenge"))
        .json(&request)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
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
    let r = http
        .post(format!("{url}/v2/session"))
        .header(
            "Authorization",
            format!("ParanoidV2 {}.{signature}", ch["id"].as_str().unwrap()),
        )
        .body("{}")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    r.json().await.unwrap()
}

async fn call(
    http: &reqwest::Client,
    url: &str,
    i: &Identity,
    s: &Value,
    method: &str,
    path: &str,
    body: &str,
) -> reqwest::Response {
    let nonce = uuid::Uuid::new_v4().to_string();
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
        &[&nonce, method, path, &digest(body.as_bytes())],
    );
    http.request(method.parse().unwrap(), format!("{url}{path}"))
        .header(
            "Authorization",
            format!(
                "ParanoidSessionV2 {}.{nonce}.{signature}",
                s["id"].as_str().unwrap()
            ),
        )
        .body(body.to_owned())
        .send()
        .await
        .unwrap()
}

async fn sends(fake: &Arc<Mutex<Fake>>, expected: usize) -> Vec<(String, Value)> {
    for _ in 0..50 {
        if fake.lock().unwrap().sends.len() >= expected {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    fake.lock().unwrap().sends.clone()
}

#[tokio::test]
async fn push_register_wake_content_free_rate_limited_and_dead_token_removed() {
    let db = database().await;
    let fake = Arc::new(Mutex::new(Fake::default()));
    let google = fake_google(fake.clone()).await;
    let credential = credential_file(&google);
    let push = PushConfig::from_options(
        Some(&credential.path),
        Some(&format!("{google}/v1/projects/{{project}}/messages:send")),
    )
    .unwrap()
    .unwrap();
    let url = serve(&db, Some(push)).await;
    let http = reqwest::Client::new();
    let (alice, bob) = (seed(&db).await, seed(&db).await);
    let sa = session(&http, &url, &alice).await;
    let sb = session(&http, &url, &bob).await;

    // Registration binds to the authenticated account/device; bad shapes rejected.
    for bad in [
        json!({"platform":"apns","token":"x"}).to_string(),
        json!({"platform":"fcm","token":"bad token"}).to_string(),
        json!({"platform":"fcm","token":"x".repeat(4097)}).to_string(),
        json!({"platform":"fcm","token":"x","extra":1}).to_string(),
        "{".to_owned(),
    ] {
        assert_eq!(
            call(&http, &url, &bob, &sb, "POST", "/v2/push", &bad)
                .await
                .status(),
            400
        );
    }
    assert_eq!(
        call(&http, &url, &bob, &sb, "GET", "/v2/push", "")
            .await
            .status(),
        405,
        "GET is not a push route"
    );
    let ok = call(
        &http,
        &url,
        &bob,
        &sb,
        "POST",
        "/v2/push",
        &json!({"platform":"fcm","token":"bob-token"}).to_string(),
    )
    .await;
    assert_eq!(ok.status(), 200);
    assert_eq!(
        ok.json::<Value>().await.unwrap(),
        json!({"registered":true})
    );
    let row: (String, String, String) =
        sqlx::query_as("SELECT device,platform,token FROM ss_push_tokens WHERE account=$1")
            .bind(&bob.credential.account)
            .fetch_one(&db)
            .await
            .unwrap();
    assert_eq!(
        row,
        (
            bob.credential.device.clone(),
            "fcm".into(),
            "bob-token".into()
        )
    );

    // A message to bob (not long-polling) produces exactly one content-free wake.
    let text = |peer: &Identity| {
        json!({"id":uuid::Uuid::new_v4().to_string(),"recipient":peer.credential.account,"ciphertext":"AQID"}).to_string()
    };
    assert_eq!(
        call(
            &http,
            &url,
            &alice,
            &sa,
            "POST",
            "/v2/messages",
            &text(&bob)
        )
        .await
        .status(),
        200
    );
    let sent = sends(&fake, 1).await;
    assert_eq!(sent.len(), 1);
    let (token, body) = &sent[0];
    assert_eq!(token, "bob-token");
    assert_eq!(body["message"]["data"], json!({"t":"wake"}));
    assert_eq!(body["message"]["android"]["priority"], "high");
    assert!(body["message"].get("notification").is_none());
    let raw = body.to_string();
    for secret in [
        alice.credential.account.as_str(),
        bob.credential.account.as_str(),
        "AQID",
        alice.credential.device.as_str(),
    ] {
        assert!(!raw.contains(secret), "wake must not carry {secret}");
    }
    // OAuth JWT: RS256 assertion, single token request cached afterwards.
    {
        let f = fake.lock().unwrap();
        assert_eq!(f.token_requests, 1);
        let parts: Vec<&str> = f.assertions[0].split('.').collect();
        assert_eq!(parts.len(), 3);
        let claims: Value = serde_json::from_slice(
            &base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(parts[1])
                .unwrap(),
        )
        .unwrap();
        assert_eq!(
            claims["scope"],
            "https://www.googleapis.com/auth/firebase.messaging"
        );
        assert_eq!(claims["iss"], "gw@test-project.iam.gserviceaccount.com");
    }
    // Second message within 10 s: rate-limited, no second wake.
    assert_eq!(
        call(
            &http,
            &url,
            &alice,
            &sa,
            "POST",
            "/v2/messages",
            &text(&bob)
        )
        .await
        .status(),
        200
    );
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert_eq!(fake.lock().unwrap().sends.len(), 1);
    // Message to alice (no token): nothing sent.
    assert_eq!(
        call(
            &http,
            &url,
            &bob,
            &sb,
            "POST",
            "/v2/messages",
            &text(&alice)
        )
        .await
        .status(),
        200
    );
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert_eq!(fake.lock().unwrap().sends.len(), 1);
    assert_eq!(
        fake.lock().unwrap().token_requests,
        1,
        "access token is cached"
    );

    // Dead token: FCM says UNREGISTERED -> row removed.
    let carol = seed(&db).await;
    let sc = session(&http, &url, &carol).await;
    assert_eq!(
        call(
            &http,
            &url,
            &carol,
            &sc,
            "POST",
            "/v2/push",
            &json!({"platform":"fcm","token":"dead-token"}).to_string()
        )
        .await
        .status(),
        200
    );
    assert_eq!(
        call(
            &http,
            &url,
            &alice,
            &sa,
            "POST",
            "/v2/messages",
            &text(&carol)
        )
        .await
        .status(),
        200
    );
    let sent = sends(&fake, 2).await;
    assert_eq!(sent[1].0, "dead-token");
    for _ in 0..50 {
        let n: i64 = sqlx::query_scalar("SELECT count(*) FROM ss_push_tokens WHERE account=$1")
            .bind(&carol.credential.account)
            .fetch_one(&db)
            .await
            .unwrap();
        if n == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM ss_push_tokens WHERE account=$1")
        .bind(&carol.credential.account)
        .fetch_one(&db)
        .await
        .unwrap();
    assert_eq!(n, 0, "unregistered token deleted");

    // Explicit unregister with empty token.
    assert_eq!(
        call(
            &http,
            &url,
            &bob,
            &sb,
            "POST",
            "/v2/push",
            &json!({"platform":"fcm","token":""}).to_string()
        )
        .await
        .status(),
        200
    );
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM ss_push_tokens WHERE account=$1")
        .bind(&bob.credential.account)
        .fetch_one(&db)
        .await
        .unwrap();
    assert_eq!(n, 0);
    // Messages schema untouched: bob's inbox still has both messages.
    let inbox = call(
        &http,
        &url,
        &bob,
        &sb,
        "GET",
        "/v2/messages?after=0&limit=20",
        "",
    )
    .await;
    assert_eq!(inbox.status(), 200);
    assert_eq!(
        inbox.json::<Value>().await.unwrap()["messages"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
}

#[tokio::test]
async fn push_disabled_server_authenticates_then_404_and_never_contacts_anyone() {
    let db = database().await;
    let url = serve(&db, None).await;
    let http = reqwest::Client::new();
    let bob = seed(&db).await;
    let sb = session(&http, &url, &bob).await;
    let unsigned = http
        .post(format!("{url}/v2/push"))
        .body(json!({"platform":"fcm","token":"x"}).to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(unsigned.status(), 401);
    let r = call(
        &http,
        &url,
        &bob,
        &sb,
        "POST",
        "/v2/push",
        &json!({"platform":"fcm","token":"x"}).to_string(),
    )
    .await;
    assert_eq!(r.status(), 404);
    assert_eq!(r.json::<Value>().await.unwrap()["error"], "push_disabled");
    let exists: bool =
        sqlx::query_scalar("SELECT to_regclass('public.ss_push_tokens') IS NOT NULL")
            .fetch_one(&db)
            .await
            .unwrap();
    assert!(
        !exists,
        "base v2 schema is untouched; the token table exists only with a configured gateway"
    );
}

#[test]
fn push_config_rejects_bad_credential_and_endpoint() {
    let dir = tempfile_path::Temp::new("c.json");
    std::fs::write(&dir.path, "{}").unwrap();
    assert!(PushConfig::from_options(Some(&dir.path), None).is_err());
    std::fs::write(&dir.path, json!({"project_id":"p","client_email":"e","token_uri":"http://evil/x","private_key":"nope"}).to_string()).unwrap();
    assert!(PushConfig::from_options(Some(&dir.path), None).is_err());
    assert!(PushConfig::from_options(None, None).unwrap().is_none());
    let key = Command::new("openssl")
        .args([
            "genpkey",
            "-algorithm",
            "RSA",
            "-pkeyopt",
            "rsa_keygen_bits:2048",
        ])
        .output()
        .unwrap();
    std::fs::write(&dir.path, json!({"project_id":"p","client_email":"e","token_uri":"https://oauth2.googleapis.com/token","private_key":String::from_utf8(key.stdout).unwrap()}).to_string()).unwrap();
    assert!(PushConfig::from_options(Some(&dir.path), None)
        .unwrap()
        .is_some());
    assert!(
        PushConfig::from_options(Some(&dir.path), Some("http://10.0.0.1/x")).is_err(),
        "override only loopback or https"
    );
}

/// Fake push relay: records every posted handle; a handle whose bytes end in
/// `gone` is reported gone.
async fn fake_relay(seen: Arc<Mutex<Vec<String>>>) -> String {
    fake_relay_timed(seen, Arc::default()).await
}

/// `fake_relay` that also notes in `times` when each handle arrived.
async fn fake_relay_timed(
    seen: Arc<Mutex<Vec<String>>>,
    times: Arc<Mutex<Vec<std::time::Instant>>>,
) -> String {
    use axum::{extract::State, routing::post, Json, Router};
    let router = Router::new()
        // The relay sees this test server at its realm's address.
        .route(
            "/v1/address",
            axum::routing::get(|| async { Json(json!({"address":"127.0.0.2"})) }),
        )
        .route(
            "/v1/wake",
            post(
                move |State(s): State<Arc<Mutex<Vec<String>>>>, Json(body): Json<Value>| {
                    let times = times.clone();
                    async move {
                        let arrived = std::time::Instant::now();
                        let handles: Vec<String> = body["handles"]
                            .as_array()
                            .unwrap()
                            .iter()
                            .map(|h| h.as_str().unwrap().to_owned())
                            .collect();
                        assert_eq!(body.as_object().unwrap().len(), 1, "only handles");
                        // What Google keeps for a minute only: the first wake of
                        // such a handle.
                        let brief: Vec<bool> = handles
                            .iter()
                            .map(|h| {
                                let raw = base64::engine::general_purpose::URL_SAFE_NO_PAD
                                    .decode(h)
                                    .unwrap();
                                raw.ends_with(b"brief") && !s.lock().unwrap().contains(h)
                            })
                            .collect();
                        let results: Vec<&str> = handles
                            .iter()
                            .map(|h| {
                                let raw = base64::engine::general_purpose::URL_SAFE_NO_PAD
                                    .decode(h)
                                    .unwrap();
                                let earlier =
                                    s.lock().unwrap().iter().filter(|seen| *seen == h).count();
                                if raw.ends_with(b"failing") && earlier == 0 {
                                    "failed"
                                } else if raw.ends_with(b"flaky") && earlier < 2 {
                                    if earlier == 0 {
                                        "limited"
                                    } else {
                                        "failed"
                                    }
                                } else if raw.ends_with(b"limited")
                                    && !s.lock().unwrap().iter().any(|seen| seen == h)
                                {
                                    "limited"
                                } else if raw.ends_with(b"refused") {
                                    "refused"
                                } else if raw.ends_with(b"gone") {
                                    "gone"
                                } else {
                                    "sent"
                                }
                            })
                            .collect();
                        times
                            .lock()
                            .unwrap()
                            .extend(handles.iter().map(|_| arrived));
                        let slow = handles.iter().any(|h| {
                            let raw = base64::engine::general_purpose::URL_SAFE_NO_PAD
                                .decode(h)
                                .unwrap();
                            raw.ends_with(b"slow")
                        });
                        s.lock().unwrap().extend(handles);
                        if slow {
                            tokio::time::sleep(Duration::from_secs(4)).await;
                        }
                        let mut answer = json!({ "results": results });
                        if brief.contains(&true) {
                            answer["brief"] = json!(brief);
                        }
                        Json(answer)
                    }
                },
            ),
        )
        .with_state(seen);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    url
}

/// A handle with a valid header (version 1, key id 1) and a recognisable tail.
fn handle(tail: &str) -> String {
    use paranoid_key_protocol::push_handle::{seal, Environment, Kind, Platform, WakeTarget};
    let sealed = seal(
        1,
        &paranoid_key_protocol::push_handle::public_key(&[5u8; 32]),
        &WakeTarget {
            platform: Platform::Apns,
            environment: Environment::Production,
            kind: Kind::Message,
            token: "abcd".into(),
            server: "127.0.0.1".into(),
            tag: "0011223344556677".into(),
            expires: None,
        },
    )
    .unwrap();
    let mut raw = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(&sealed)
        .unwrap();
    raw.extend_from_slice(tail.as_bytes());
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw)
}

async fn relay_seen(seen: &Arc<Mutex<Vec<String>>>, expected: usize) -> Vec<String> {
    for _ in 0..50 {
        if seen.lock().unwrap().len() >= expected {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    seen.lock().unwrap().clone()
}

#[tokio::test]
async fn relay_handles_wake_by_kind_and_gone_handles_are_removed() {
    use paranoid_server::self_service::RelayConfig;
    let db = database().await;
    let seen = Arc::new(Mutex::new(Vec::new()));
    let relay_url = fake_relay(seen.clone()).await;
    let relay = RelayConfig::from_option(Some(&relay_url), true).unwrap();
    let url = serve(&db, PushConfig::with_relay(None, relay)).await;
    let http = reqwest::Client::new();
    let (alice, bob) = (seed(&db).await, seed(&db).await);
    let sa = session(&http, &url, &alice).await;
    let sb = session(&http, &url, &bob).await;

    // Legacy FCM registration is refused without an FCM credential.
    assert_eq!(
        call(
            &http,
            &url,
            &bob,
            &sb,
            "POST",
            "/v2/push",
            &json!({"platform":"fcm","token":"t"}).to_string()
        )
        .await
        .status(),
        404
    );
    for bad in [
        json!({"relay":{"message":"not a handle","call":""}}).to_string(),
        json!({"relay":{"message":"x".repeat(7000),"call":""}}).to_string(),
        json!({"relay":{}}).to_string(),
        json!({"relay":{"message":"","call":"","extra":""}}).to_string(),
    ] {
        assert_eq!(
            call(&http, &url, &bob, &sb, "POST", "/v2/push", &bad)
                .await
                .status(),
            400,
            "{bad}"
        );
    }
    // Two handles for the longest tokens fit the route's body limit.
    let long = |kind| {
        use paranoid_key_protocol::push_handle::{seal, Environment, Platform, WakeTarget};
        seal(
            1,
            &paranoid_key_protocol::push_handle::public_key(&[5u8; 32]),
            &WakeTarget {
                platform: Platform::Fcm,
                environment: Environment::Production,
                kind,
                token: "a".repeat(4096),
                server: "127.0.0.1".into(),
                tag: "0011223344556677".into(),
                expires: None,
            },
        )
        .unwrap()
    };
    use paranoid_key_protocol::push_handle::Kind;
    let big = json!({"relay":{"message":long(Kind::Message),"call":long(Kind::Call)}}).to_string();
    assert!(big.len() > 8192);
    assert_eq!(
        call(&http, &url, &bob, &sb, "POST", "/v2/push", &big)
            .await
            .status(),
        200
    );
    let (message, call_handle) = (handle("msg"), handle("call"));
    let ok = call(
        &http,
        &url,
        &bob,
        &sb,
        "POST",
        "/v2/push",
        &json!({"relay":{"message":message,"call":call_handle}}).to_string(),
    )
    .await;
    assert_eq!(ok.status(), 200);
    assert_eq!(
        ok.json::<Value>().await.unwrap(),
        json!({"registered":true,"relay":relay_url})
    );

    let submit = |wake: Option<&str>| {
        let mut body = json!({"id":uuid::Uuid::new_v4().to_string(),
            "recipient":bob.credential.account,"ciphertext":"AQID"});
        if let Some(w) = wake {
            body["wake"] = json!(w);
        }
        body.to_string()
    };
    // No wake field: a message wake.
    assert_eq!(
        call(
            &http,
            &url,
            &alice,
            &sa,
            "POST",
            "/v2/messages",
            &submit(None)
        )
        .await
        .status(),
        200
    );
    assert_eq!(relay_seen(&seen, 1).await, vec![message.clone()]);
    // `none` (receipts): no wake. `call`: the call handle, not held back by the
    // per-account message interval.
    assert_eq!(
        call(
            &http,
            &url,
            &alice,
            &sa,
            "POST",
            "/v2/messages",
            &submit(Some("none"))
        )
        .await
        .status(),
        200
    );
    assert_eq!(
        call(
            &http,
            &url,
            &alice,
            &sa,
            "POST",
            "/v2/messages",
            &submit(Some("call"))
        )
        .await
        .status(),
        200
    );
    assert_eq!(
        relay_seen(&seen, 2).await,
        vec![message.clone(), call_handle.clone()]
    );
    // A second message within the interval is held back.
    assert_eq!(
        call(
            &http,
            &url,
            &alice,
            &sa,
            "POST",
            "/v2/messages",
            &submit(Some("message"))
        )
        .await
        .status(),
        200
    );
    assert_eq!(
        call(
            &http,
            &url,
            &alice,
            &sa,
            "POST",
            "/v2/messages",
            &submit(Some("bogus"))
        )
        .await
        .status(),
        400
    );
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(seen.lock().unwrap().len(), 2);
    // ... and gets one trailing wake when the interval ends.
    for _ in 0..120 {
        if seen.lock().unwrap().len() >= 3 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(seen.lock().unwrap().last(), Some(&message));
    assert_eq!(seen.lock().unwrap().len(), 3);

    // A handle the relay reports gone is deleted; an empty handle unregisters.
    let gone = handle("gone");
    assert_eq!(
        call(
            &http,
            &url,
            &bob,
            &sb,
            "POST",
            "/v2/push",
            &json!({"relay":{"message":"","call":gone}}).to_string()
        )
        .await
        .status(),
        200
    );
    let kinds: Vec<String> =
        sqlx::query_scalar("SELECT kind FROM ss_push_handles WHERE account=$1")
            .bind(&bob.credential.account)
            .fetch_all(&db)
            .await
            .unwrap();
    assert_eq!(kinds, vec!["call".to_owned()]);
    // Without a message handle a message wakes nobody; the call handle is
    // only for calls.
    tokio::time::sleep(Duration::from_secs(10)).await;
    assert_eq!(
        call(
            &http,
            &url,
            &alice,
            &sa,
            "POST",
            "/v2/messages",
            &submit(Some("message"))
        )
        .await
        .status(),
        200
    );
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(seen.lock().unwrap().len(), 3);
    assert_eq!(
        call(
            &http,
            &url,
            &alice,
            &sa,
            "POST",
            "/v2/messages",
            &submit(Some("call"))
        )
        .await
        .status(),
        200
    );
    assert_eq!(relay_seen(&seen, 4).await.last(), Some(&gone));
    for _ in 0..50 {
        let left: i64 = sqlx::query_scalar("SELECT count(*) FROM ss_push_handles WHERE account=$1")
            .bind(&bob.credential.account)
            .fetch_one(&db)
            .await
            .unwrap();
        if left == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let left: i64 = sqlx::query_scalar("SELECT count(*) FROM ss_push_handles WHERE account=$1")
        .bind(&bob.credential.account)
        .fetch_one(&db)
        .await
        .unwrap();
    assert_eq!(left, 0, "gone handle was not deleted");

    // A phone with only a message handle gets a message wake for a call.
    let only = handle("only");
    assert_eq!(
        call(
            &http,
            &url,
            &bob,
            &sb,
            "POST",
            "/v2/push",
            &json!({"relay":{"message":only,"call":""}}).to_string()
        )
        .await
        .status(),
        200
    );
    assert_eq!(
        call(
            &http,
            &url,
            &alice,
            &sa,
            "POST",
            "/v2/messages",
            &submit(Some("call"))
        )
        .await
        .status(),
        200
    );
    assert_eq!(relay_seen(&seen, 5).await.last(), Some(&only));

    // A relay that refuses this server's address is no longer named to the
    // phone; a later accepted wake names it again.
    let refused = handle("refused");
    let register = |message: &str| json!({"relay":{"message":message,"call":""}}).to_string();
    let answer: Value = call(
        &http,
        &url,
        &bob,
        &sb,
        "POST",
        "/v2/push",
        &register(&refused),
    )
    .await
    .json()
    .await
    .unwrap();
    assert_eq!(answer["relay"], json!(relay_url));
    tokio::time::sleep(Duration::from_secs(10)).await;
    assert_eq!(
        call(
            &http,
            &url,
            &alice,
            &sa,
            "POST",
            "/v2/messages",
            &submit(None)
        )
        .await
        .status(),
        200
    );
    assert_eq!(relay_seen(&seen, 6).await.last(), Some(&refused));
    tokio::time::sleep(Duration::from_millis(200)).await;
    let answer: Value = call(&http, &url, &bob, &sb, "POST", "/v2/push", &register(&only))
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(answer, json!({"registered": true}));
    tokio::time::sleep(Duration::from_secs(10)).await;
    assert_eq!(
        call(
            &http,
            &url,
            &alice,
            &sa,
            "POST",
            "/v2/messages",
            &submit(None)
        )
        .await
        .status(),
        200
    );
    assert_eq!(relay_seen(&seen, 7).await.last(), Some(&only));
    tokio::time::sleep(Duration::from_millis(200)).await;
    let answer: Value = call(&http, &url, &bob, &sb, "POST", "/v2/push", &register(&only))
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(answer["relay"], json!(relay_url));

    // A message wake the relay holds back is tried once more after the
    // interval.
    let limited = handle("limited");
    assert_eq!(
        call(
            &http,
            &url,
            &bob,
            &sb,
            "POST",
            "/v2/push",
            &register(&limited)
        )
        .await
        .status(),
        200
    );
    tokio::time::sleep(Duration::from_secs(10)).await;
    assert_eq!(
        call(
            &http,
            &url,
            &alice,
            &sa,
            "POST",
            "/v2/messages",
            &submit(None)
        )
        .await
        .status(),
        200
    );
    assert_eq!(relay_seen(&seen, 8).await.last(), Some(&limited));
    for _ in 0..130 {
        if seen.lock().unwrap().len() >= 9 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(seen.lock().unwrap().len(), 9);
    assert_eq!(seen.lock().unwrap().last(), Some(&limited));
}

#[test]
fn relay_option() {
    use paranoid_server::self_service::RelayConfig;
    assert!(RelayConfig::from_option(None, false).unwrap().is_some());
    assert!(RelayConfig::from_option(Some("off"), false)
        .unwrap()
        .is_none());
    assert!(
        RelayConfig::from_option(Some("https://relay.example"), false)
            .unwrap()
            .is_some()
    );
    assert!(RelayConfig::from_option(Some("http://127.0.0.1:9"), false).is_err());
    assert!(RelayConfig::from_option(Some("http://127.0.0.1:9"), true)
        .unwrap()
        .is_some());
    assert!(RelayConfig::from_option(Some("http://10.0.0.1"), true).is_err());
    for bad in [
        "https://user:secret@relay.example",
        "https://relay.example/?token=1",
        "https://relay.example/#x",
        "https://",
        "ftp://relay.example",
        "relay.example",
    ] {
        assert!(RelayConfig::from_option(Some(bad), false).is_err(), "{bad}");
    }
}

/// A relay that sees this server at another address than its realm's is
/// never named to phones (ADR-0023 point 9).
#[tokio::test]
async fn relay_seeing_another_address_is_not_named() {
    use axum::{routing::get, Json, Router};
    use paranoid_server::self_service::RelayConfig;
    let router = Router::new().route(
        "/v1/address",
        get(|| async { Json(json!({"address":"198.51.100.9"})) }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let relay_url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    let db = database().await;
    let relay = RelayConfig::from_option(Some(&relay_url), true).unwrap();
    let url = serve(&db, PushConfig::with_relay(None, relay)).await;
    let http = reqwest::Client::new();
    let bob = seed(&db).await;
    let sb = session(&http, &url, &bob).await;
    let answer: Value = call(
        &http,
        &url,
        &bob,
        &sb,
        "POST",
        "/v2/push",
        &json!({"relay":{"message":handle("m"),"call":""}}).to_string(),
    )
    .await
    .json()
    .await
    .unwrap();
    assert_eq!(answer, json!({"registered": true}));
}

/// One `POST /v2/messages` authenticated by a one-request device proof.
async fn proof_send(http: &reqwest::Client, url: &str, i: &Identity, body: &str) -> u16 {
    tokio::time::sleep(Duration::from_millis(550)).await;
    let request = json!({"credential":i.credential.fingerprint(),"account":i.credential.account,
        "device":i.credential.device,"purpose":"message","method":"POST","path":"/v2/messages",
        "body":digest(body.as_bytes())});
    let ch: Value = http
        .post(format!("{url}/v2/auth/challenge"))
        .json(&request)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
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
    http.post(format!("{url}/v2/messages"))
        .header(
            "Authorization",
            format!("ParanoidV2 {}.{signature}", ch["id"].as_str().unwrap()),
        )
        .body(body.to_owned())
        .send()
        .await
        .unwrap()
        .status()
        .as_u16()
}

/// A stored message wakes once, however it was authenticated; an exact
/// retry wakes nobody again; a pending wake survives a transient failure.
#[tokio::test]
async fn relay_wakes_once_per_stored_message_for_sessions_and_proofs() {
    use paranoid_server::self_service::RelayConfig;
    let db = database().await;
    let seen = Arc::new(Mutex::new(Vec::new()));
    let relay_url = fake_relay(seen.clone()).await;
    let relay = RelayConfig::from_option(Some(&relay_url), true).unwrap();
    let url = serve(&db, PushConfig::with_relay(None, relay)).await;
    let http = reqwest::Client::new();
    let (alice, bob) = (seed(&db).await, seed(&db).await);
    let sa = session(&http, &url, &alice).await;
    let sb = session(&http, &url, &bob).await;
    let (message, call_handle) = (handle("m1"), handle("c1"));
    let register = |m: &str, c: &str| json!({"relay":{"message":m,"call":c}}).to_string();
    assert_eq!(
        call(
            &http,
            &url,
            &bob,
            &sb,
            "POST",
            "/v2/push",
            &register(&message, &call_handle)
        )
        .await
        .status(),
        200
    );

    // The same call knock sent twice (a lost response) rings once.
    let knock = json!({"id":uuid::Uuid::new_v4().to_string(),"recipient":bob.credential.account,
        "ciphertext":"AQID","wake":"call"})
    .to_string();
    for _ in 0..2 {
        let r = call(&http, &url, &alice, &sa, "POST", "/v2/messages", &knock).await;
        assert_eq!(r.status(), 200);
    }
    assert_eq!(relay_seen(&seen, 1).await, vec![call_handle.clone()]);
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(seen.lock().unwrap().len(), 1, "a retried knock rang twice");

    // A message sent with a one-request proof wakes too (after the interval
    // the knock opened, as a trailing wake).
    let text = json!({"id":uuid::Uuid::new_v4().to_string(),"recipient":bob.credential.account,
        "ciphertext":"AQID"})
    .to_string();
    assert_eq!(proof_send(&http, &url, &alice, &text).await, 200);
    assert_eq!(proof_send(&http, &url, &alice, &text).await, 200);
    for _ in 0..150 {
        if seen.lock().unwrap().len() >= 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(
        seen.lock().unwrap().clone(),
        vec![call_handle.clone(), message.clone()]
    );

    // limited, then failed, then sent: the pending wake gets through without
    // another message.
    let flaky = handle("flaky");
    assert_eq!(
        call(
            &http,
            &url,
            &bob,
            &sb,
            "POST",
            "/v2/push",
            &register(&flaky, "")
        )
        .await
        .status(),
        200
    );
    tokio::time::sleep(Duration::from_secs(10)).await;
    let text = json!({"id":uuid::Uuid::new_v4().to_string(),"recipient":bob.credential.account,
        "ciphertext":"AQID"})
    .to_string();
    assert_eq!(
        call(&http, &url, &alice, &sa, "POST", "/v2/messages", &text)
            .await
            .status(),
        200
    );
    for _ in 0..400 {
        if seen.lock().unwrap().iter().filter(|h| **h == flaky).count() >= 3 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(
        seen.lock().unwrap().iter().filter(|h| **h == flaky).count(),
        3
    );
}

/// The sender's connection breaks while its message is being committed: the
/// message is stored, so its recipient is woken. Nothing else would do it: an
/// exact retry stores nothing and wakes nobody.
#[tokio::test]
async fn a_sender_that_goes_away_during_the_commit_still_wakes_the_recipient() {
    use paranoid_server::self_service::RelayConfig;
    let db = database().await;
    let seen = Arc::new(Mutex::new(Vec::new()));
    let relay_url = fake_relay(seen.clone()).await;
    let relay = RelayConfig::from_option(Some(&relay_url), true).unwrap();
    let url = serve(&db, PushConfig::with_relay(None, relay)).await;
    let http = reqwest::Client::new();
    let alice = seed(&db).await;
    let sa = session(&http, &url, &alice).await;
    let mut phones = Vec::new();
    for tail in ["by-session", "by-proof"] {
        let phone = seed(&db).await;
        let s = session(&http, &url, &phone).await;
        let body = json!({"relay":{"message":handle(tail)}}).to_string();
        let r = call(&http, &url, &phone, &s, "POST", "/v2/push", &body).await;
        assert_eq!(r.status(), 200);
        phones.push(phone);
    }
    // A deferred trigger runs inside the commit, which so takes two seconds.
    for statement in [
        "CREATE FUNCTION slow_commit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN PERFORM pg_sleep(2); RETURN NULL; END $$",
        "CREATE CONSTRAINT TRIGGER slow_commit AFTER INSERT ON ss_messages DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION slow_commit()",
    ] {
        sqlx::query(statement).execute(&db).await.unwrap();
    }
    for (n, phone) in phones.iter().enumerate() {
        let text = json!({"id":uuid::Uuid::new_v4().to_string(),
            "recipient":phone.credential.account,"ciphertext":"AQID"})
        .to_string();
        let sending = async {
            if n == 0 {
                call(&http, &url, &alice, &sa, "POST", "/v2/messages", &text).await;
            } else {
                proof_send(&http, &url, &alice, &text).await;
            }
        };
        // The commit is under way when the sender goes.
        let committing = async {
            for _ in 0..100 {
                let sleeping: bool = sqlx::query_scalar(
                    "SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE datname=current_database() AND wait_event='PgSleep')",
                )
                .fetch_one(&db)
                .await
                .unwrap();
                if sleeping {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            panic!("no commit was seen");
        };
        tokio::select! {
            () = sending => panic!("the commit was not slow"),
            () = committing => {}
        }
        let tail = ["by-session", "by-proof"][n];
        let woken = relay_seen(&seen, n + 1).await;
        assert_eq!(woken.len(), n + 1, "nobody was woken {tail}");
        let stored: bool =
            sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM ss_messages WHERE recipient=$1)")
                .bind(&phone.credential.account)
                .fetch_one(&db)
                .await
                .unwrap();
        assert!(stored);
    }
}

/// A long poll that waits is not yet a phone that hears: one that left its
/// network keeps its request open on the server. A phone that fetched the
/// knock says so with the cursor of its next request and is not woken by
/// push; one that does not is woken after `Timing::heard`, so a call still
/// rings.
#[tokio::test]
async fn a_long_poll_nobody_reads_does_not_swallow_the_wake() {
    use paranoid_server::self_service::RelayConfig;
    static NOTES: Mutex<Vec<String>> = Mutex::new(Vec::new());
    let db = database().await;
    let seen = Arc::new(Mutex::new(Vec::new()));
    let times = Arc::new(Mutex::new(Vec::new()));
    let relay_url = fake_relay_timed(seen.clone(), times.clone()).await;
    let relay = RelayConfig::from_option(Some(&relay_url), true).unwrap();
    let timing = paranoid_server::identity_v3::Timing {
        looks: Some(&NOTES),
        ..Default::default()
    };
    let router = paranoid_server::identity_v3::app_with_timing(
        db.clone(),
        None,
        PushConfig::with_relay(None, relay),
        Arc::new(common::NoRegistry),
        timing,
    )
    .await
    .unwrap();
    let url = common::serve(&db, router).await.0;
    let http = reqwest::Client::new();
    let (alice, bob) = (seed(&db).await, Arc::new(seed(&db).await));
    let sa = session(&http, &url, &alice).await;
    let sb = session(&http, &url, &bob).await;
    let (message, call_handle) = (handle("m1"), handle("c1"));
    let register = json!({"relay":{"message":message,"call":call_handle}}).to_string();
    let registered = call(&http, &url, &bob, &sb, "POST", "/v2/push", &register).await;
    assert_eq!(registered.status(), 200);
    let knock = || {
        json!({"id":uuid::Uuid::new_v4().to_string(),"recipient":bob.credential.account,
            "ciphertext":"AQID","wake":"call"})
        .to_string()
    };
    // How often Bob's long polls have read an empty inbox and gone on
    // waiting; one that waits adds to it with every tick.
    let waits = format!("wait {}", bob.credential.account);
    let waited = || {
        NOTES
            .lock()
            .unwrap()
            .iter()
            .filter(|n| **n == waits)
            .count()
    };
    // Bob's request for what came after `after`; the cursor it brings.
    let request = |after: i64| {
        let (http, url, bob, sb) = (http.clone(), url.clone(), bob.clone(), sb.clone());
        tokio::spawn(async move {
            let path = format!("/v2/events?after={after}&limit=20");
            let page: Value = call(&http, &url, &bob, &sb, "GET", &path, "")
                .await
                .json()
                .await
                .unwrap();
            page["cursor"].as_i64().unwrap()
        })
    };
    // A long poll of Bob that is known to wait: no other one is open, so
    // the wait noted after the request began is its own.
    let poll = |after: i64| {
        let before = waited();
        let poll = request(after);
        async move {
            for _ in 0..500 {
                if waited() > before {
                    return poll;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            panic!("the long poll never started to wait");
        }
    };
    let send = || async {
        let sent = call(&http, &url, &alice, &sa, "POST", "/v2/messages", &knock()).await;
        assert_eq!(sent.status(), 200);
    };

    // A phone that is there: it reads the knock and asks for what follows.
    let waiting = poll(0).await;
    send().await;
    let first = waiting.await.unwrap();
    assert!(first > 0, "the long poll did not bring the knock");
    let waiting = poll(first).await;
    // Something else stored meanwhile, which wakes nobody, does not ring
    // the knock the phone already has.
    let quiet = json!({"id":uuid::Uuid::new_v4().to_string(),
        "recipient":bob.credential.account,"ciphertext":"AQID","wake":"none"})
    .to_string();
    let sent = call(&http, &url, &alice, &sa, "POST", "/v2/messages", &quiet).await;
    assert_eq!(sent.status(), 200);
    let second = waiting.await.unwrap();
    assert!(second > first);
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert!(
        seen.lock().unwrap().is_empty(),
        "a phone that has the knock was woken by push"
    );

    // The wake of a knock sent at `sent` is the `count`th the relay got, and
    // it got there when the phone's time to fetch was over, not at once.
    let rang_late = |sent: std::time::Instant, count: usize| {
        let (seen, times, call_handle) = (seen.clone(), times.clone(), call_handle.clone());
        async move {
            assert_eq!(relay_seen(&seen, count).await, vec![call_handle; count]);
            let arrived = times.lock().unwrap()[count - 1];
            assert!(
                arrived.duration_since(sent) >= Duration::from_secs(3),
                "woken before its time"
            );
        }
    };

    // A phone that asks again without having the knock (the answer was
    // lost on its way, the phone asks from where it was): a new request is
    // no proof, and nothing fetched the knock in time.
    let waiting = poll(second).await;
    let sent = std::time::Instant::now();
    send().await;
    let third = waiting.await.unwrap();
    assert!(third > second);
    assert_eq!(request(second).await.unwrap(), third);
    rang_late(sent, 1).await;

    // A phone that is gone: the long poll is answered, and nobody asks again.
    let waiting = poll(third).await;
    let sent = std::time::Instant::now();
    send().await;
    assert!(waiting.await.unwrap() > third);
    rang_late(sent, 2).await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(seen.lock().unwrap().len(), 2, "one knock rang twice");
}

/// A message wake the relay could not send at all is tried again without
/// another message; one that was sent is followed by one reminder, and no
/// more, while the message still waits; a phone that has the message is not
/// reminded, whatever else that wakes nobody waits for it.
#[tokio::test]
async fn a_message_is_not_lost_with_its_wake() {
    use paranoid_server::self_service::RelayConfig;
    let db = database().await;
    let seen = Arc::new(Mutex::new(Vec::new()));
    let relay_url = fake_relay(seen.clone()).await;
    let relay = RelayConfig::from_option(Some(&relay_url), true).unwrap();
    let timing = paranoid_server::identity_v3::Timing {
        remind: Duration::from_secs(25),
        ..Default::default()
    };
    let router = paranoid_server::identity_v3::app_with_timing(
        db.clone(),
        None,
        PushConfig::with_relay(None, relay),
        Arc::new(common::NoRegistry),
        timing,
    )
    .await
    .unwrap();
    let url = common::serve(&db, router).await.0;
    let http = reqwest::Client::new();
    let (alice, bob, carol) = (seed(&db).await, seed(&db).await, seed(&db).await);
    let sa = session(&http, &url, &alice).await;
    let (sb, sc) = (
        session(&http, &url, &bob).await,
        session(&http, &url, &carol).await,
    );
    let dave = seed(&db).await;
    let sd = session(&http, &url, &dave).await;
    let erin = seed(&db).await;
    let se = session(&http, &url, &erin).await;
    let (slow, new) = (handle("slow"), handle("new"));
    // Every first wake fails, but for Erin's.
    let (failing, fetched) = (handle("failing"), handle("fetched-failing"));
    let removed = handle("removed-failing");
    for (who, session, handle) in [
        (&bob, &sb, &failing),
        (&carol, &sc, &fetched),
        (&dave, &sd, &removed),
        (&erin, &se, &slow),
    ] {
        let body = json!({"relay":{"message":handle,"call":""}}).to_string();
        let r = call(&http, &url, who, session, "POST", "/v2/push", &body).await;
        assert_eq!(r.status(), 200);
    }
    let send = |to: &Identity, wake: &str| {
        let body = json!({"id":uuid::Uuid::new_v4().to_string(),
            "recipient":to.credential.account,"ciphertext":"AQID","wake":wake})
        .to_string();
        let (http, url, alice, sa) = (&http, &url, &alice, &sa);
        async move {
            let r = call(http, url, alice, sa, "POST", "/v2/messages", &body).await;
            assert_eq!(r.status(), 200);
        }
    };
    send(&bob, "message").await;
    send(&carol, "message").await;
    send(&dave, "message").await;
    // Carol's phone reads her inbox and says so with its next request; a
    // receipt stored later waits for it.
    let events = |after: i64| {
        let (http, url, carol, sc) = (&http, &url, &carol, &sc);
        async move {
            let path = format!("/v2/messages?after={after}&limit=20");
            let page: Value = call(http, url, carol, sc, "GET", &path, "")
                .await
                .json()
                .await
                .unwrap();
            page["cursor"].as_i64().unwrap()
        }
    };
    let cursor = events(0).await;
    assert!(cursor > 0);
    events(cursor).await;
    send(&carol, "none").await;

    let count = |handle: &String| seen.lock().unwrap().iter().filter(|h| *h == handle).count();
    // Dave is removed before his wake is tried again.
    assert_eq!(relay_seen(&seen, 3).await.len(), 3);
    // Erin's handle is replaced while the relay takes the wake for it.
    send(&erin, "message").await;
    assert_eq!(relay_seen(&seen, 4).await[3], slow);
    let body = json!({"relay":{"message":new,"call":""}}).to_string();
    let r = call(&http, &url, &erin, &se, "POST", "/v2/push", &body).await;
    assert_eq!(r.status(), 200);
    sqlx::query("UPDATE ss_accounts SET mode='revoked' WHERE account=$1")
        .bind(&dave.credential.account)
        .execute(&db)
        .await
        .unwrap();
    // Failed, then tried again after 11 seconds, then the one reminder.
    tokio::time::sleep(Duration::from_secs(15)).await;
    assert_eq!(count(&failing), 2, "a failed wake was given up");
    assert_eq!((count(&slow), count(&new)), (1, 1), "the new handle");
    for _ in 0..200 {
        if count(&failing) >= 3 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(count(&failing), 3, "nobody reminded the phone");
    tokio::time::sleep(Duration::from_secs(20)).await;
    assert_eq!(count(&failing), 3, "reminded more than once");
    assert_eq!(count(&fetched), 1, "a phone that has the message was woken");
    assert_eq!(count(&removed), 1, "a removed member was woken");
}

/// A registry whose first pass does not end until it is told so.
#[derive(Default)]
struct Unread(std::sync::atomic::AtomicBool);
impl paranoid_server::identity_v3::RegistryVerifier for Unread {
    fn verify<'a>(
        &'a self,
        _name: &'a str,
        _device: [u8; 32],
        _generation: u64,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<
                    Output = Result<(), paranoid_server::identity_v3::RegistryFailure>,
                > + Send
                + 'a,
        >,
    > {
        Box::pin(async { Err(paranoid_server::identity_v3::RegistryFailure::Invalid) })
    }
    fn feed(&self) -> Option<&dyn paranoid_server::registry_feed::RegistryFeed> {
        Some(self)
    }
}
impl paranoid_server::registry_feed::RegistryFeed for Unread {
    fn page<'a>(
        &'a self,
        _before: Option<&'a str>,
    ) -> paranoid_server::registry_feed::Reading<'a, Vec<paranoid_server::registry_feed::Entry>>
    {
        Box::pin(async {
            while !self.0.load(std::sync::atomic::Ordering::SeqCst) {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            Ok(vec![paranoid_server::registry_feed::Entry {
                signature: "genesis".into(),
                slot: 1,
                failed: false,
            }])
        })
    }
    fn accounts<'a>(
        &'a self,
        _signature: &'a str,
    ) -> paranoid_server::registry_feed::Reading<'a, Vec<String>> {
        Box::pin(async { Ok(Vec::new()) })
    }
    fn current<'a>(
        &'a self,
        _names: &'a [&'a str],
        _min_slot: Option<u64>,
    ) -> paranoid_server::registry_feed::Reading<
        'a,
        Vec<
            Result<
                paranoid_server::registry_feed::Current,
                paranoid_server::identity_v3::RegistryFailure,
            >,
        >,
    > {
        Box::pin(async { Ok(Vec::new()) })
    }
}

/// The mark on the first message that waits for `who`.
async fn mark(db: &PgPool, who: &Identity) -> Option<String> {
    sqlx::query_scalar("SELECT wake FROM ss_messages WHERE recipient=$1 AND ciphertext IS NOT NULL ORDER BY sequence LIMIT 1")
        .bind(&who.credential.account)
        .fetch_one(db)
        .await
        .unwrap()
}

/// What a server was to wake phones for when it stopped is on the messages
/// (ADR-0102): the next start wakes for a message once, tells a missed call
/// with a message wake where the app knows what to do with it, never rings,
/// and tries again when Google keeps the wake for a minute only.
#[tokio::test]
async fn a_restart_loses_no_wake() {
    use paranoid_server::self_service::RelayConfig;
    let db = database().await;
    let http = reqwest::Client::new();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let relay_url = fake_relay(seen.clone()).await;
    let push = || {
        PushConfig::with_relay(
            None,
            RelayConfig::from_option(Some(&relay_url), true).unwrap(),
        )
    };
    let registry = Arc::new(Unread::default());
    // The phones register, and that server stops.
    let (url, first) = common::serve(&db, common::app(&db, None, push()).await).await;
    let alice = seed(&db).await;
    let call_handle = handle("call");
    let mut phones = Vec::new();
    // Bob's app and Dave's know nothing of missed calls; Frank has no phone
    // that can be woken for a message, Henry one that knows no call wake.
    for (tail, wake, missed) in [
        ("bob", "message", false),
        ("carol", "call", true),
        ("dave", "call", false),
        ("erin-brief", "message", true),
        ("", "message", true),
        ("grace", "none", true),
        ("henry", "call", false),
    ] {
        let phone = seed(&db).await;
        let session = session(&http, &url, &phone).await;
        let message = match tail {
            "" => String::new(),
            tail => handle(tail),
        };
        let mut relay = json!({"message":message,"call":call_handle});
        if tail == "henry" {
            relay["call"] = json!("");
        }
        if missed {
            relay["missed_calls"] = json!(true);
        }
        let body = json!({ "relay": relay }).to_string();
        let r = call(&http, &url, &phone, &session, "POST", "/v2/push", &body).await;
        assert_eq!(r.status(), 200);
        phones.push((phone, message, wake));
    }
    first.abort();
    // The messages come to a server that wakes nobody, and then wait.
    let (url, second) = common::serve(&db, common::app(&db, None, None).await).await;
    let sa = session(&http, &url, &alice).await;
    for (phone, _, wake) in &phones {
        let body = json!({"id":uuid::Uuid::new_v4().to_string(),
            "recipient":phone.credential.account,"ciphertext":"AQID","wake":wake})
        .to_string();
        let r = call(&http, &url, &alice, &sa, "POST", "/v2/messages", &body).await;
        assert_eq!(r.status(), 200);
        let kept = Some(*wake).filter(|wake| *wake != "none");
        assert_eq!(mark(&db, phone).await.as_deref(), kept);
    }
    // Henry's call came a moment ago and still rings.
    sqlx::query(
        "UPDATE ss_messages SET accepted=accepted-CASE recipient WHEN $1 THEN 0 ELSE 120 END",
    )
    .bind(&phones[6].0.credential.account)
    .execute(&db)
    .await
    .unwrap();
    // Bob gets another one, which the wake for the first tells of too.
    let body = json!({"id":uuid::Uuid::new_v4().to_string(),
        "recipient":phones[0].0.credential.account,"ciphertext":"AQID","wake":"message"})
    .to_string();
    let r = call(&http, &url, &alice, &sa, "POST", "/v2/messages", &body).await;
    assert_eq!(r.status(), 200);
    second.abort();
    // A build from before the marks left one on a message that was fetched.
    let gone = seed(&db).await;
    sqlx::query("INSERT INTO ss_messages(sequence,sender,recipient,message_id,first_account,second_account,wake) SELECT 1000,sender,$1,message_id,first_account,second_account,'message' FROM ss_messages LIMIT 1")
        .bind(&gone.credential.account)
        .execute(&db)
        .await
        .unwrap();

    let timing = paranoid_server::identity_v3::Timing {
        remind: Duration::from_secs(40),
        registry_period: Duration::from_millis(200),
        ring: Duration::from_secs(120),
        ..Default::default()
    };
    let router = paranoid_server::identity_v3::app_with_timing(
        db.clone(),
        None,
        push(),
        registry.clone(),
        timing,
    )
    .await
    .unwrap();
    let _server = common::serve(&db, router).await;
    let left: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM ss_messages WHERE wake IS NOT NULL AND ciphertext IS NULL",
    )
    .fetch_one(&db)
    .await
    .unwrap();
    assert_eq!(left, 0, "a fetched message kept its mark");
    let count = |handle: &String| seen.lock().unwrap().iter().filter(|h| *h == handle).count();
    let woken = || -> Vec<usize> { phones.iter().map(|(_, handle, _)| count(handle)).collect() };
    // No phone could sign in and fetch before the registry was read.
    tokio::time::sleep(Duration::from_secs(4)).await;
    assert_eq!(woken(), [0; 7]);
    registry.0.store(true, std::sync::atomic::Ordering::SeqCst);
    relay_seen(&seen, 3).await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(woken(), [1, 1, 0, 1, 0, 0, 0]);
    let mut marks = Vec::new();
    for (phone, ..) in &phones {
        marks.push(mark(&db, phone).await);
    }
    let marks: Vec<Option<&str>> = marks.iter().map(Option::as_deref).collect();
    assert_eq!(
        marks,
        [
            None,
            None,
            Some("call"),
            Some("message"),
            Some("message"),
            None,
            Some("call")
        ]
    );
    // The brief wake is followed by another, which the relay keeps.
    for _ in 0..800 {
        if count(&phones[3].1) >= 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    tokio::time::sleep(Duration::from_secs(2)).await;
    // Bob was reminded of his second message meanwhile. Henry's call was not
    // told again by a server that did not take it.
    assert_eq!(woken(), [2, 1, 0, 2, 0, 0, 0]);
    assert_eq!(mark(&db, &phones[6].0).await.as_deref(), Some("call"));
    assert_eq!(mark(&db, &phones[3].0).await, None);
    assert_eq!(count(&call_handle), 0, "a restart rang");
}

/// A call nobody fetched is followed by a message wake once its ring is over,
/// for an app that tells of missed calls only (ADR-0102 points 6 and 7); a
/// phone that has the call gets nothing more.
#[tokio::test]
async fn a_call_nobody_answered_is_followed_by_a_message_wake() {
    use paranoid_server::self_service::RelayConfig;
    let db = database().await;
    let seen = Arc::new(Mutex::new(Vec::new()));
    let relay_url = fake_relay(seen.clone()).await;
    let relay = RelayConfig::from_option(Some(&relay_url), true).unwrap();
    let timing = paranoid_server::identity_v3::Timing {
        ring: Duration::from_secs(14),
        ..Default::default()
    };
    let router = paranoid_server::identity_v3::app_with_timing(
        db.clone(),
        None,
        PushConfig::with_relay(None, relay),
        Arc::new(common::NoRegistry),
        timing,
    )
    .await
    .unwrap();
    let url = common::serve(&db, router).await.0;
    let http = reqwest::Client::new();
    let health: Value = http
        .get(format!("{url}/health"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(health["missed_calls"], "missed-calls-v1");
    let alice = seed(&db).await;
    let sa = session(&http, &url, &alice).await;
    let mut phones = Vec::new();
    for (name, missed) in [
        ("away", true),
        ("there", true),
        ("older", false),
        ("replaced", true),
    ] {
        let phone = seed(&db).await;
        let session = session(&http, &url, &phone).await;
        let (message, ring) = (handle(name), handle(&format!("{name}-call")));
        // What an app says counts until it registers again.
        for missed in [!missed, missed] {
            let mut relay = json!({"message":message,"call":ring});
            if missed {
                relay["missed_calls"] = json!(true);
            }
            let body = json!({ "relay": relay }).to_string();
            let r = call(&http, &url, &phone, &session, "POST", "/v2/push", &body).await;
            assert_eq!(r.status(), 200);
        }
        phones.push((phone, session, message, ring));
    }
    // A server from before release 62 stored another app's handle here.
    phones[3].2 = handle("other");
    sqlx::query("UPDATE ss_push_handles SET handle=$2 WHERE account=$1 AND kind='message'")
        .bind(&phones[3].0.credential.account)
        .bind(&phones[3].2)
        .execute(&db)
        .await
        .unwrap();
    for (phone, ..) in &phones {
        let body = json!({"id":uuid::Uuid::new_v4().to_string(),
            "recipient":phone.credential.account,"ciphertext":"AQID","wake":"call"})
        .to_string();
        let r = call(&http, &url, &alice, &sa, "POST", "/v2/messages", &body).await;
        assert_eq!(r.status(), 200);
    }
    let (there, session, ..) = &phones[1];
    let mut after = 0;
    for _ in 0..2 {
        let path = format!("/v2/messages?after={after}&limit=20");
        let page: Value = call(&http, &url, there, session, "GET", &path, "")
            .await
            .json()
            .await
            .unwrap();
        after = page["cursor"].as_i64().unwrap();
    }
    assert!(after > 0);
    let woken = || -> Vec<(usize, usize)> {
        let seen = seen.lock().unwrap();
        let count = |handle: &String| seen.iter().filter(|h| *h == handle).count();
        phones
            .iter()
            .map(|(_, _, message, ring)| (count(message), count(ring)))
            .collect()
    };
    relay_seen(&seen, 4).await;
    tokio::time::sleep(Duration::from_secs(8)).await;
    assert_eq!(woken(), [(0, 1); 4], "told while it rang");
    tokio::time::sleep(Duration::from_secs(16)).await;
    assert_eq!(woken(), [(1, 1), (0, 1), (0, 1), (0, 1)]);
}

/// A phone moving from a direct FCM token to relay handles is woken once,
/// through the relay, and turning notifications off stops both paths.
#[tokio::test]
async fn moving_to_the_relay_drops_the_direct_fcm_token() {
    use paranoid_server::self_service::RelayConfig;
    let db = database().await;
    let fake = Arc::new(Mutex::new(Fake::default()));
    let google = fake_google(fake.clone()).await;
    let credential = credential_file(&google);
    let fcm = PushConfig::from_options(
        Some(&credential.path),
        Some(&format!("{google}/v1/projects/{{project}}/messages:send")),
    )
    .unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let relay_url = fake_relay(seen.clone()).await;
    let relay = RelayConfig::from_option(Some(&relay_url), true).unwrap();
    let url = serve(&db, PushConfig::with_relay(fcm, relay)).await;
    let http = reqwest::Client::new();
    let (alice, bob) = (seed(&db).await, seed(&db).await);
    let sa = session(&http, &url, &alice).await;
    let sb = session(&http, &url, &bob).await;
    let push = |body: Value| {
        let (http, url, bob, sb) = (&http, &url, &bob, &sb);
        async move {
            call(http, url, bob, sb, "POST", "/v2/push", &body.to_string())
                .await
                .status()
        }
    };
    assert_eq!(
        push(json!({"platform":"fcm","token":"old-token"})).await,
        200
    );
    let message = handle("m2");
    // Taking one kind off registers nothing in the token's place and is no
    // opt-out: the direct token stays.
    assert_eq!(push(json!({"relay":{"call":""}})).await, 200);
    let kept: i64 = sqlx::query_scalar("SELECT count(*) FROM ss_push_tokens WHERE account=$1")
        .bind(&bob.credential.account)
        .fetch_one(&db)
        .await
        .unwrap();
    assert_eq!(kept, 1, "the direct token stays");
    assert_eq!(
        push(json!({"relay":{"message":message,"call":""}})).await,
        200
    );
    let tokens: i64 = sqlx::query_scalar("SELECT count(*) FROM ss_push_tokens WHERE account=$1")
        .bind(&bob.credential.account)
        .fetch_one(&db)
        .await
        .unwrap();
    assert_eq!(tokens, 0, "the direct token went with the switch");
    let text = || {
        json!({"id":uuid::Uuid::new_v4().to_string(),"recipient":bob.credential.account,
            "ciphertext":"AQID"})
        .to_string()
    };
    assert_eq!(
        call(&http, &url, &alice, &sa, "POST", "/v2/messages", &text())
            .await
            .status(),
        200
    );
    assert_eq!(relay_seen(&seen, 1).await, vec![message.clone()]);
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(fake.lock().unwrap().sends.is_empty(), "woken twice");
    // Notifications off: neither path wakes.
    assert_eq!(push(json!({"relay":{"message":"","call":""}})).await, 200);
    tokio::time::sleep(Duration::from_secs(10)).await;
    assert_eq!(
        call(&http, &url, &alice, &sa, "POST", "/v2/messages", &text())
            .await
            .status(),
        200
    );
    tokio::time::sleep(Duration::from_millis(800)).await;
    assert_eq!(seen.lock().unwrap().len(), 1);
    assert!(fake.lock().unwrap().sends.is_empty());
}

/// One transport per account, across configurations of the same database:
/// a switch or opt-out made while direct FCM is off still holds when it
/// comes back, and a switch back to a direct token drops relay handles.
#[tokio::test]
async fn one_push_transport_per_account_across_restarts() {
    use paranoid_server::self_service::RelayConfig;
    let db = database().await;
    let fake = Arc::new(Mutex::new(Fake::default()));
    let google = fake_google(fake.clone()).await;
    let credential = credential_file(&google);
    let fcm = || {
        PushConfig::from_options(
            Some(&credential.path),
            Some(&format!("{google}/v1/projects/{{project}}/messages:send")),
        )
        .unwrap()
    };
    let seen = Arc::new(Mutex::new(Vec::new()));
    let relay_url = fake_relay(seen.clone()).await;
    let relay = || RelayConfig::from_option(Some(&relay_url), true).unwrap();
    let http = reqwest::Client::new();
    let (alice, bob) = (seed(&db).await, seed(&db).await);
    let count = |table: &'static str| {
        let (db, account) = (db.clone(), bob.credential.account.clone());
        async move {
            let query = match table {
                "tokens" => "SELECT count(*) FROM ss_push_tokens WHERE account=$1",
                _ => "SELECT count(*) FROM ss_push_handles WHERE account=$1",
            };
            sqlx::query_scalar::<_, i64>(query)
                .bind(account)
                .fetch_one(&db)
                .await
                .unwrap()
        }
    };

    // FCM and relay: a direct token.
    let url = serve(&db, PushConfig::with_relay(fcm(), relay())).await;
    let sb = session(&http, &url, &bob).await;
    let r = call(
        &http,
        &url,
        &bob,
        &sb,
        "POST",
        "/v2/push",
        &json!({"platform":"fcm","token":"old-token"}).to_string(),
    )
    .await;
    assert_eq!(r.status(), 200);
    assert_eq!(count("tokens").await, 1);

    // Relay only: the phone opts out through the relay format.
    let url = serve(&db, PushConfig::with_relay(None, relay())).await;
    let sb = session(&http, &url, &bob).await;
    let r = call(
        &http,
        &url,
        &bob,
        &sb,
        "POST",
        "/v2/push",
        &json!({"relay":{"message":"","call":""}}).to_string(),
    )
    .await;
    assert_eq!(r.status(), 200);
    assert_eq!(
        count("tokens").await,
        0,
        "the direct token survived the opt-out"
    );

    // FCM back: nothing wakes the phone.
    let url = serve(&db, PushConfig::with_relay(fcm(), relay())).await;
    let sa = session(&http, &url, &alice).await;
    let sb = session(&http, &url, &bob).await;
    let text = || {
        json!({"id":uuid::Uuid::new_v4().to_string(),"recipient":bob.credential.account,
            "ciphertext":"AQID"})
        .to_string()
    };
    assert_eq!(
        call(&http, &url, &alice, &sa, "POST", "/v2/messages", &text())
            .await
            .status(),
        200
    );
    tokio::time::sleep(Duration::from_millis(800)).await;
    assert!(fake.lock().unwrap().sends.is_empty());
    assert!(seen.lock().unwrap().is_empty());

    // Relay handles, then a rolled-back build registers a direct token and
    // opts out: neither path wakes afterwards.
    let r = call(
        &http,
        &url,
        &bob,
        &sb,
        "POST",
        "/v2/push",
        &json!({"relay":{"message":handle("rb"),"call":""}}).to_string(),
    )
    .await;
    assert_eq!(r.status(), 200);
    let r = call(
        &http,
        &url,
        &bob,
        &sb,
        "POST",
        "/v2/push",
        &json!({"platform":"fcm","token":"back-token"}).to_string(),
    )
    .await;
    assert_eq!(r.status(), 200);
    assert_eq!(
        count("handles").await,
        0,
        "relay handles survived the switch back"
    );
    let r = call(
        &http,
        &url,
        &bob,
        &sb,
        "POST",
        "/v2/push",
        &json!({"platform":"fcm","token":""}).to_string(),
    )
    .await;
    assert_eq!(r.status(), 200);
    tokio::time::sleep(Duration::from_secs(10)).await;
    assert_eq!(
        call(&http, &url, &alice, &sa, "POST", "/v2/messages", &text())
            .await
            .status(),
        200
    );
    tokio::time::sleep(Duration::from_millis(800)).await;
    assert!(fake.lock().unwrap().sends.is_empty());
    assert!(seen.lock().unwrap().is_empty());
}

/// A switch the server cannot take keeps the working registration; an
/// opt-out in either format clears everything, also with its backend off.
#[tokio::test]
async fn refused_switches_keep_and_opt_outs_clear() {
    use paranoid_server::self_service::RelayConfig;
    let db = database().await;
    let fake = Arc::new(Mutex::new(Fake::default()));
    let google = fake_google(fake.clone()).await;
    let credential = credential_file(&google);
    let fcm = || {
        PushConfig::from_options(
            Some(&credential.path),
            Some(&format!("{google}/v1/projects/{{project}}/messages:send")),
        )
        .unwrap()
    };
    let seen = Arc::new(Mutex::new(Vec::new()));
    let relay_url = fake_relay(seen.clone()).await;
    let relay = || RelayConfig::from_option(Some(&relay_url), true).unwrap();
    let http = reqwest::Client::new();
    let (alice, bob) = (seed(&db).await, seed(&db).await);
    let text = || {
        json!({"id":uuid::Uuid::new_v4().to_string(),"recipient":bob.credential.account,
            "ciphertext":"AQID"})
        .to_string()
    };

    // Relay only, with handles: a direct token is refused and the handles
    // keep working.
    let url = serve(&db, PushConfig::with_relay(None, relay())).await;
    let sa = session(&http, &url, &alice).await;
    let sb = session(&http, &url, &bob).await;
    let message = handle("keep");
    let push = |url: &str, sb: &Value, body: Value| {
        let (http, url, bob, sb) = (http.clone(), url.to_owned(), &bob, sb.clone());
        async move {
            call(&http, &url, bob, &sb, "POST", "/v2/push", &body.to_string())
                .await
                .status()
        }
    };
    assert_eq!(
        push(&url, &sb, json!({"relay":{"message":message,"call":""}})).await,
        200
    );
    assert_eq!(
        push(&url, &sb, json!({"platform":"fcm","token":"new-token"})).await,
        404
    );
    assert_eq!(
        call(&http, &url, &alice, &sa, "POST", "/v2/messages", &text())
            .await
            .status(),
        200
    );
    assert_eq!(relay_seen(&seen, 1).await, vec![message.clone()]);

    // FCM only (relay off): a relay-format opt-out is refused but clears.
    let url = serve(&db, fcm()).await;
    let sb = session(&http, &url, &bob).await;
    // One that unregisters one kind and leaves the other is no opt-out:
    // refused, and the handle stays.
    assert_eq!(push(&url, &sb, json!({"relay":{"call":""}})).await, 404);
    let left: i64 = sqlx::query_scalar("SELECT count(*) FROM ss_push_handles WHERE account=$1")
        .bind(&bob.credential.account)
        .fetch_one(&db)
        .await
        .unwrap();
    assert_eq!(left, 1);
    assert_eq!(
        push(&url, &sb, json!({"relay":{"message":"","call":""}})).await,
        404
    );
    let left: i64 = sqlx::query_scalar(
        "SELECT (SELECT count(*) FROM ss_push_handles WHERE account=$1)+(SELECT count(*) FROM ss_push_tokens WHERE account=$1)",
    )
    .bind(&bob.credential.account)
    .fetch_one(&db)
    .await
    .unwrap();
    assert_eq!(left, 0);

    // Both back: nothing wakes the phone.
    let url = serve(&db, PushConfig::with_relay(fcm(), relay())).await;
    let sa = session(&http, &url, &alice).await;
    tokio::time::sleep(Duration::from_secs(10)).await;
    assert_eq!(
        call(&http, &url, &alice, &sa, "POST", "/v2/messages", &text())
            .await
            .status(),
        200
    );
    tokio::time::sleep(Duration::from_millis(800)).await;
    assert_eq!(seen.lock().unwrap().len(), 1);
    assert!(fake.lock().unwrap().sends.is_empty());
}

/// Fake relay that takes call hints (ADR-0056): announces them in its keys,
/// records every wake request whole, and, with `refuse`, answers a request
/// with `hints` as a relay without them does (`422`), after recording it.
async fn hint_relay(seen: Arc<Mutex<Vec<Value>>>, refuse: bool) -> String {
    use axum::{extract::State, http::StatusCode, routing::post, Json, Router};
    use std::sync::atomic::{AtomicBool, Ordering};
    // The server asks the keys and the address at once. The address is
    // answered only after the keys, and some time later, so that a relay the
    // server names to phones is one whose hints it knows (`register_until_named`).
    let keys_answered = Arc::new(AtomicBool::new(false));
    let answered = keys_answered.clone();
    let router = Router::new()
        .route(
            "/v1/address",
            axum::routing::get(move || {
                let keys_answered = keys_answered.clone();
                async move {
                    while !keys_answered.load(Ordering::SeqCst) {
                        tokio::time::sleep(Duration::from_millis(20)).await;
                    }
                    tokio::time::sleep(Duration::from_millis(300)).await;
                    Json(json!({"address":"127.0.0.2"}))
                }
            }),
        )
        .route(
            "/v1/keys",
            axum::routing::get(move || {
                let answered = answered.clone();
                async move {
                    answered.store(true, Ordering::SeqCst);
                    Json(json!({"keys":[],"platforms":["apns"],"call_hint":"call-hint-v1"}))
                }
            }),
        )
        .route(
            "/v1/wake",
            post(
                move |State(s): State<Arc<Mutex<Vec<Value>>>>, Json(body): Json<Value>| async move {
                    let refused = refuse && body.get("hints").is_some();
                    s.lock().unwrap().push(body);
                    if refused {
                        return Err(StatusCode::UNPROCESSABLE_ENTITY);
                    }
                    Ok(Json(json!({"results":["sent"]})))
                },
            ),
        )
        .with_state(seen);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    url
}

/// Waits up to 15 seconds: a message wake after a call wake waits for the
/// end of the account's 10-second interval.
async fn hint_seen(seen: &Arc<Mutex<Vec<Value>>>, expected: usize) -> Vec<Value> {
    for _ in 0..150 {
        if seen.lock().unwrap().len() >= expected {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    seen.lock().unwrap().clone()
}

/// What the phone does with a wake's `h`: takes the layer of its wake key off.
fn unseal(key: &[u8; 32], sealed: &str) -> Vec<u8> {
    use chacha20::cipher::{KeyIvInit, StreamCipher};
    assert_eq!(sealed.len(), 140);
    let raw = base64::engine::general_purpose::STANDARD
        .decode(sealed)
        .unwrap();
    let (nonce, body) = raw.split_at(24);
    let mut body = body.to_vec();
    chacha20::XChaCha20::new(key.into(), nonce.into()).apply_keystream(&mut body);
    body
}

/// Registers the relay handles until the server names its relay: it has
/// then asked the relay's keys too.
async fn register_until_named(
    http: &reqwest::Client,
    url: &str,
    i: &Identity,
    s: &Value,
    body: &str,
) {
    for _ in 0..50 {
        let answer = call(http, url, i, s, "POST", "/v2/push", body).await;
        assert_eq!(answer.status(), 200, "{body}");
        if answer.json::<Value>().await.unwrap().get("relay").is_some() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("the relay was never named");
}

#[tokio::test]
async fn a_call_wake_carries_the_hint_under_the_phones_wake_key() {
    use paranoid_server::self_service::RelayConfig;
    let b64 = base64::engine::general_purpose::STANDARD;
    let db = database().await;
    let seen = Arc::new(Mutex::new(Vec::new()));
    let relay_url = hint_relay(seen.clone(), false).await;
    let relay = RelayConfig::from_option(Some(&relay_url), true).unwrap();
    let url = serve(&db, PushConfig::with_relay(None, relay)).await;
    let http = reqwest::Client::new();
    let health: Value = http
        .get(format!("{url}/health"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(health["call_hint"], "call-hint-v1");
    assert!(health.get("turn_early").is_none(), "no TURN relay here");
    let (alice, bob) = (seed(&db).await, Arc::new(seed(&db).await));
    let sa = session(&http, &url, &alice).await;
    let sb = session(&http, &url, &bob).await;
    let key = [9u8; 32];
    let (message, call_handle) = (handle("msg"), handle("call"));
    for bad in [
        // A wake key with no call handle, or of another length or encoding.
        json!({"relay":{"message":message,"call":"","wake_key":b64.encode(key)}}),
        json!({"relay":{"message":message,"call":call_handle,"wake_key":b64.encode([9u8; 31])}}),
        json!({"relay":{"message":message,"call":call_handle,"wake_key":b64.encode([9u8; 33])}}),
        json!({"relay":{"message":message,"call":call_handle,
            "wake_key":base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(key)}}),
        json!({"relay":{"message":message,"call":call_handle,"wake_key":null}}),
    ] {
        let status = call(&http, &url, &bob, &sb, "POST", "/v2/push", &bad.to_string())
            .await
            .status();
        if bad["relay"]["wake_key"].is_null() {
            // `null` is the field left out.
            assert_eq!(status, 200, "{bad}");
        } else {
            assert_eq!(status, 400, "{bad}");
        }
    }
    let with_key =
        json!({"relay":{"message":message,"call":call_handle,"wake_key":b64.encode(key)}})
            .to_string();
    register_until_named(&http, &url, &bob, &sb, &with_key).await;

    let submit = |wake: &str, hint: Option<String>| {
        let mut body = json!({"id":uuid::Uuid::new_v4().to_string(),
            "recipient":bob.credential.account,"ciphertext":"AQID","wake":wake});
        if let Some(hint) = hint {
            body["hint"] = hint.into();
        }
        body.to_string()
    };
    let hint = [5u8; 80];
    for bad in [
        submit("call", Some(b64.encode([5u8; 79]))),
        submit("call", Some(b64.encode([5u8; 81]))),
        submit(
            "call",
            Some(b64.encode(hint).trim_end_matches('=').to_owned()),
        ),
        submit("message", Some(b64.encode(hint))),
        submit("none", Some(b64.encode(hint))),
        // A present hint is a string, never null.
        json!({"id":uuid::Uuid::new_v4().to_string(),"recipient":bob.credential.account,
            "ciphertext":"AQID","wake":"call","hint":null})
        .to_string(),
    ] {
        let status = call(&http, &url, &alice, &sa, "POST", "/v2/messages", &bad)
            .await
            .status();
        assert_eq!(status, 400, "{bad}");
    }
    assert!(
        seen.lock().unwrap().is_empty(),
        "a refused submission wakes nobody"
    );

    // A call with a hint: the relay gets it under the phone's wake key only.
    let post = |body: String| {
        let (http, url, alice, sa) = (&http, &url, &alice, &sa);
        async move {
            assert_eq!(
                call(http, url, alice, sa, "POST", "/v2/messages", &body)
                    .await
                    .status(),
                200
            );
        }
    };
    post(submit("call", Some(b64.encode(hint)))).await;
    let wakes = hint_seen(&seen, 1).await;
    assert_eq!(wakes.len(), 1);
    assert_eq!(wakes[0]["handles"], json!([call_handle]));
    let sealed = wakes[0]["hints"][0].as_str().unwrap();
    assert!(!sealed.contains(&b64.encode(hint)[..20]));
    assert_eq!(unseal(&key, sealed), hint);

    // A call without a hint gets a filler of the same length, which is not
    // the hint and differs every time.
    post(submit("call", None)).await;
    post(submit("call", None)).await;
    let wakes = hint_seen(&seen, 3).await;
    assert_eq!(wakes.len(), 3);
    let fillers: Vec<Vec<u8>> = wakes[1..]
        .iter()
        .map(|wake| {
            assert_eq!(wake["handles"], json!([call_handle]));
            unseal(&key, wake["hints"][0].as_str().unwrap())
        })
        .collect();
    assert_eq!(fillers[0].len(), 80);
    assert_ne!(fillers[0], hint);
    assert_ne!(fillers[0], fillers[1]);

    // A message wake never has the field.
    post(submit("message", None)).await;
    let wakes = hint_seen(&seen, 4).await;
    assert_eq!(wakes[3], json!({"handles":[message]}));

    // A binary without wake keys (a rollback) replaces the call handle and
    // leaves the column: the key named the old handle and is not used.
    let replaced = handle("call2");
    sqlx::query("INSERT INTO ss_push_handles VALUES($1,'call',(SELECT device FROM ss_push_handles WHERE account=$1 AND kind='call'),$2,1) ON CONFLICT(account,kind) DO UPDATE SET device=EXCLUDED.device,handle=EXCLUDED.handle,updated=EXCLUDED.updated")
        .bind(&bob.credential.account)
        .bind(&replaced)
        .execute(&db)
        .await
        .unwrap();
    assert!(sqlx::query_scalar::<_, Option<Vec<u8>>>(
        "SELECT wake_key FROM ss_push_handles WHERE account=$1 AND kind='call'"
    )
    .bind(&bob.credential.account)
    .fetch_one(&db)
    .await
    .unwrap()
    .is_some());
    post(submit("call", Some(b64.encode(hint)))).await;
    let wakes = hint_seen(&seen, 5).await;
    assert_eq!(wakes[4], json!({"handles":[replaced]}));

    // Registered again without a wake key: the phone takes no hints now.
    let without = json!({"relay":{"message":message,"call":call_handle}}).to_string();
    register_until_named(&http, &url, &bob, &sb, &without).await;
    post(submit("call", Some(b64.encode(hint)))).await;
    let wakes = hint_seen(&seen, 6).await;
    assert_eq!(wakes[5], json!({"handles":[call_handle]}));
    assert!(sqlx::query_scalar::<_, Option<Vec<u8>>>(
        "SELECT wake_key FROM ss_push_handles WHERE account=$1 AND kind='call'"
    )
    .bind(&bob.credential.account)
    .fetch_one(&db)
    .await
    .unwrap()
    .is_none());

    // A phone with no call handle gets a message wake for a call, as it is.
    let only_message = json!({"relay":{"message":message,"call":""}}).to_string();
    register_until_named(&http, &url, &bob, &sb, &only_message).await;
    post(submit("call", Some(b64.encode(hint)))).await;
    let wakes = hint_seen(&seen, 7).await;
    assert_eq!(wakes[6], json!({"handles":[message]}));
}

/// A relay taken back to a version without hints refuses the field: the
/// wake goes again without it, and later ones carry none (ADR-0056 point 3).
/// A registration names the kinds it changes: a handle registers a kind, an
/// empty one unregisters it, and a kind it does not name stays as it is,
/// with its wake key.
#[tokio::test]
async fn a_kind_the_registration_does_not_name_stays_as_it_is() {
    use paranoid_server::self_service::RelayConfig;
    let b64 = base64::engine::general_purpose::STANDARD;
    let db = database().await;
    let seen = Arc::new(Mutex::new(Vec::new()));
    let relay_url = hint_relay(seen.clone(), false).await;
    let relay = RelayConfig::from_option(Some(&relay_url), true).unwrap();
    let url = serve(&db, PushConfig::with_relay(None, relay)).await;
    let http = reqwest::Client::new();
    let health: Value = http
        .get(format!("{url}/health"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(health["push_keep"], "push-keep-v1");
    let bob = seed(&db).await;
    let sb = session(&http, &url, &bob).await;
    let push = |body: Value| {
        let (http, url, bob, sb) = (&http, &url, &bob, &sb);
        async move {
            let answer = call(http, url, bob, sb, "POST", "/v2/push", &body.to_string()).await;
            let status = answer.status().as_u16();
            let registered = answer
                .json::<Value>()
                .await
                .ok()
                .map(|a| a["registered"] == true);
            (status, registered)
        }
    };
    let rows = || {
        let (db, account) = (&db, &bob.credential.account);
        async move {
            sqlx::query_as::<_, (String, String, bool)>(
                "SELECT kind,handle,wake_key IS NOT NULL FROM ss_push_handles WHERE account=$1 ORDER BY kind",
            )
            .bind(account)
            .fetch_all(db)
            .await
            .unwrap()
        }
    };
    let key = b64.encode([9u8; 32]);
    let (message, voip) = (handle("msg"), handle("call"));
    // A registration names a kind; a wake key comes with a call handle.
    for bad in [
        json!({"relay":{}}),
        json!({"relay":{"message":null,"call":null}}),
        json!({"relay":{"message":message,"wake_key":key}}),
        json!({"relay":{"wake_key":key}}),
    ] {
        assert_eq!(push(bad.clone()).await.0, 400, "{bad}");
    }
    assert!(rows().await.is_empty());
    assert_eq!(
        push(json!({"relay":{"message":message,"call":voip,"wake_key":key}})).await,
        (200, Some(true))
    );
    let both = vec![
        ("call".to_owned(), voip.clone(), true),
        ("message".to_owned(), message.clone(), false),
    ];
    assert_eq!(rows().await, both);

    // The message handle alone: the call handle stays, with its wake key.
    let message2 = handle("msg2");
    assert_eq!(
        push(json!({"relay":{"message":message2}})).await,
        (200, Some(true))
    );
    assert_eq!(rows().await[0], both[0]);
    assert_eq!(rows().await[1].1, message2);

    // The call handle alone, without a wake key: the message handle stays.
    let voip2 = handle("call2");
    assert_eq!(
        push(json!({"relay":{"call":voip2,"message":null}})).await,
        (200, Some(true))
    );
    assert_eq!(
        rows().await,
        vec![
            ("call".to_owned(), voip2, false),
            ("message".to_owned(), message2.clone(), false),
        ]
    );

    // One kind unregistered: the other still wakes the phone.
    assert_eq!(push(json!({"relay":{"call":""}})).await, (200, Some(true)));
    assert_eq!(rows().await, vec![("message".to_owned(), message2, false)]);
    assert_eq!(push(json!({"relay":{"call":""}})).await, (200, Some(true)));
    assert_eq!(
        push(json!({"relay":{"message":""}})).await,
        (200, Some(false))
    );
    assert!(rows().await.is_empty());
    // With nothing registered, leaving a kind registers nothing.
    assert_eq!(push(json!({"relay":{"call":""}})).await, (200, Some(false)));
    assert!(seen.lock().unwrap().is_empty());
}

#[tokio::test]
async fn a_relay_that_refuses_hints_still_gets_the_call_wake() {
    use paranoid_server::self_service::RelayConfig;
    let b64 = base64::engine::general_purpose::STANDARD;
    let db = database().await;
    let seen = Arc::new(Mutex::new(Vec::new()));
    let relay_url = hint_relay(seen.clone(), true).await;
    let relay = RelayConfig::from_option(Some(&relay_url), true).unwrap();
    let url = serve(&db, PushConfig::with_relay(None, relay)).await;
    let http = reqwest::Client::new();
    let (alice, bob) = (seed(&db).await, seed(&db).await);
    let sa = session(&http, &url, &alice).await;
    let sb = session(&http, &url, &bob).await;
    let call_handle = handle("call");
    register_until_named(
        &http,
        &url,
        &bob,
        &sb,
        &json!({"relay":{"message":handle("msg"),"call":call_handle,
            "wake_key":b64.encode([1u8; 32])}})
        .to_string(),
    )
    .await;
    for n in 0..2 {
        let body = json!({"id":uuid::Uuid::new_v4().to_string(),
            "recipient":bob.credential.account,"ciphertext":"AQID","wake":"call",
            "hint":b64.encode([2u8; 80])});
        assert_eq!(
            call(
                &http,
                &url,
                &alice,
                &sa,
                "POST",
                "/v2/messages",
                &body.to_string()
            )
            .await
            .status(),
            200
        );
        // The first call: one refused request with the hint, then the same
        // wake without it. The second: without it at once.
        hint_seen(&seen, n + 2).await;
    }
    let wakes = seen.lock().unwrap().clone();
    assert_eq!(wakes.len(), 3, "{wakes:?}");
    assert_eq!(wakes[0]["handles"], json!([call_handle]));
    assert_eq!(wakes[0]["hints"].as_array().unwrap().len(), 1);
    assert_eq!(wakes[1], json!({"handles":[call_handle]}));
    assert_eq!(wakes[2], json!({"handles":[call_handle]}));
}

/// A member removed while its call wake waited for its long poll
/// (`Timing::heard`) gets the wake with a filler, not the caller's hint.
#[tokio::test]
async fn a_member_removed_while_its_wake_waits_gets_no_hint() {
    use paranoid_server::self_service::RelayConfig;
    static NOTES: Mutex<Vec<String>> = Mutex::new(Vec::new());
    let b64 = base64::engine::general_purpose::STANDARD;
    let db = database().await;
    let seen = Arc::new(Mutex::new(Vec::new()));
    let relay_url = hint_relay(seen.clone(), false).await;
    let relay = RelayConfig::from_option(Some(&relay_url), true).unwrap();
    let timing = paranoid_server::identity_v3::Timing {
        looks: Some(&NOTES),
        ..Default::default()
    };
    let router = paranoid_server::identity_v3::app_with_timing(
        db.clone(),
        None,
        PushConfig::with_relay(None, relay),
        Arc::new(common::NoRegistry),
        timing,
    )
    .await
    .unwrap();
    let url = common::serve(&db, router).await.0;
    let http = reqwest::Client::new();
    let (alice, bob) = (seed(&db).await, Arc::new(seed(&db).await));
    let sa = session(&http, &url, &alice).await;
    let sb = session(&http, &url, &bob).await;
    let key = [4u8; 32];
    let call_handle = handle("call");
    register_until_named(
        &http,
        &url,
        &bob,
        &sb,
        &json!({"relay":{"message":handle("msg"),"call":call_handle,
            "wake_key":b64.encode(key)}})
        .to_string(),
    )
    .await;
    // A long poll of Bob that is known to wait.
    let waits = format!("wait {}", bob.credential.account);
    let waited = || {
        NOTES
            .lock()
            .unwrap()
            .iter()
            .filter(|n| **n == waits)
            .count()
    };
    let before = waited();
    let poll = {
        let (http, url, bob, sb) = (http.clone(), url.clone(), bob.clone(), sb.clone());
        tokio::spawn(async move {
            call(
                &http,
                &url,
                &bob,
                &sb,
                "GET",
                "/v2/events?after=0&limit=1",
                "",
            )
            .await;
        })
    };
    for _ in 0..500 {
        if waited() > before {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(waited() > before, "the long poll never started to wait");
    let hint = [6u8; 80];
    let knock = json!({"id":uuid::Uuid::new_v4().to_string(),
        "recipient":bob.credential.account,"ciphertext":"AQID","wake":"call",
        "hint":b64.encode(hint)});
    assert_eq!(
        call(
            &http,
            &url,
            &alice,
            &sa,
            "POST",
            "/v2/messages",
            &knock.to_string()
        )
        .await
        .status(),
        200
    );
    sqlx::query("UPDATE ss_accounts SET mode='revoked' WHERE account=$1")
        .bind(&bob.credential.account)
        .execute(&db)
        .await
        .unwrap();
    let wakes = hint_seen(&seen, 1).await;
    assert_eq!(wakes.len(), 1, "{wakes:?}");
    assert_eq!(wakes[0]["handles"], json!([call_handle]));
    let filler = unseal(&key, wakes[0]["hints"][0].as_str().unwrap());
    assert_eq!(filler.len(), 80);
    assert_ne!(filler, hint);
    poll.abort();
}
