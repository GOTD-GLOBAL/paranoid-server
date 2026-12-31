//! RFC-0027 identity-login-v3 server tests (AUTH-01..05 subset) against real PostgreSQL.
//! Registry RPC is a programmable fake here; live Devnet readback is tested separately.
use paranoid_key_protocol::identity_v3::{
    base58_encode, ChallengeRequestV3, IdentityChallengeV3, ProofRole, Purpose,
};
use paranoid_key_protocol::Identity;
use paranoid_server::identity_v3::{RegistryFailure, RegistryVerifier};
use serde_json::{json, Value};
use sqlx::{postgres::PgPoolOptions, PgPool};
use std::collections::HashMap;
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc, Mutex,
};
use vodozemac::Ed25519SecretKey;

const REALM: &str = "https://127.0.0.3:38444";

#[derive(Default)]
struct FakeRegistry {
    calls: AtomicUsize,
    names: Mutex<HashMap<String, ([u8; 32], u64)>>,
    outage: Mutex<bool>,
    /// Whether the registry has a history the server follows, and that
    /// history: signatures with the accounts they touch, oldest first.
    following: bool,
    history: Mutex<Vec<(String, Vec<String>)>>,
    /// The feed can read neither the history nor the records.
    feed_outage: std::sync::atomic::AtomicBool,
    /// The history cannot be read; the records still can (ADR-0092).
    history_silent: std::sync::atomic::AtomicBool,
    /// Seconds the registry's clock is ahead of the wall clock.
    ahead: std::sync::atomic::AtomicI64,
    /// The oldest slot each proof was asked from.
    asked_from: Mutex<Vec<Option<u64>>>,
    /// The feed applies one more transaction while the next proof is read.
    feed_moves_during_proof: Mutex<Option<sqlx::PgPool>>,
}
impl FakeRegistry {
    /// The record of `u.name` holds `u`'s key at generation 1.
    fn register(&self, u: &User) {
        self.record(u, 1);
    }
    /// The record of `u.name` holds `u`'s key at `generation`.
    fn record(&self, u: &User, generation: u64) {
        self.names.lock().unwrap().insert(
            u.name.clone(),
            (*u.owner.public_key().as_bytes(), generation),
        );
    }
}
impl paranoid_server::registry_feed::RegistryFeed for FakeRegistry {
    fn page<'a>(
        &'a self,
        before: Option<&'a str>,
    ) -> paranoid_server::registry_feed::Reading<'a, Vec<paranoid_server::registry_feed::Entry>>
    {
        Box::pin(async move {
            if self.feed_outage.load(Ordering::SeqCst) || self.history_silent.load(Ordering::SeqCst)
            {
                return Err(RegistryFailure::Unavailable);
            }
            let history = self.history.lock().unwrap();
            let end = match before {
                None => history.len(),
                Some(b) => history.iter().position(|(s, _)| s == b).unwrap_or(0),
            };
            Ok(history[..end]
                .iter()
                .enumerate()
                .rev()
                .map(
                    |(i, (signature, _))| paranoid_server::registry_feed::Entry {
                        signature: signature.clone(),
                        slot: i as u64 + 1,
                        failed: false,
                    },
                )
                .collect())
        })
    }
    fn now(&self) -> i64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64
            + self.ahead.load(Ordering::SeqCst)
    }
    fn accounts<'a>(
        &'a self,
        signature: &'a str,
    ) -> paranoid_server::registry_feed::Reading<'a, Vec<String>> {
        Box::pin(async move {
            self.history
                .lock()
                .unwrap()
                .iter()
                .find(|(s, _)| s == signature)
                .map(|(_, accounts)| accounts.clone())
                .ok_or(RegistryFailure::Unavailable)
        })
    }
    fn current<'a>(
        &'a self,
        names: &'a [&'a str],
        _: Option<u64>,
    ) -> paranoid_server::registry_feed::Reading<
        'a,
        Vec<Result<paranoid_server::registry_feed::Current, RegistryFailure>>,
    > {
        Box::pin(async move {
            if self.feed_outage.load(Ordering::SeqCst) {
                return Err(RegistryFailure::Unavailable);
            }
            let known = self.names.lock().unwrap();
            let current = |name: &&str| {
                let (device, generation) = known.get(*name).ok_or(RegistryFailure::Invalid)?;
                Ok(paranoid_server::registry_feed::Current {
                    device: *device,
                    generation: *generation,
                })
            };
            Ok(names.iter().map(current).collect())
        })
    }
}
impl RegistryVerifier for FakeRegistry {
    fn feed(&self) -> Option<&dyn paranoid_server::registry_feed::RegistryFeed> {
        self.following
            .then_some(self as &dyn paranoid_server::registry_feed::RegistryFeed)
    }
    fn verify_at<'a>(
        &'a self,
        name: &'a str,
        owner: [u8; 32],
        generation: u64,
        min_slot: Option<u64>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), RegistryFailure>> + Send + 'a>>
    {
        Box::pin(async move {
            self.asked_from.lock().unwrap().push(min_slot);
            let moving = self.feed_moves_during_proof.lock().unwrap().take();
            if let Some(db) = moving {
                sqlx::query("UPDATE id_registry_feed SET cursor='later', slot=COALESCE(slot,0)+1")
                    .execute(&db)
                    .await
                    .unwrap();
            }
            self.verify(name, owner, generation).await
        })
    }
    fn verify<'a>(
        &'a self,
        name: &'a str,
        owner: [u8; 32],
        generation: u64,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), RegistryFailure>> + Send + 'a>>
    {
        Box::pin(async move {
            self.calls.fetch_add(1, Ordering::SeqCst);
            if *self.outage.lock().unwrap() {
                return Err(RegistryFailure::Unavailable);
            }
            // The record of a name: its device key and its generation.
            match self.names.lock().unwrap().get(name) {
                Some((device, g)) if *device == owner && *g == generation => Ok(()),
                _ => Err(RegistryFailure::Invalid),
            }
        })
    }
}

struct User {
    owner: Ed25519SecretKey,
    name: String,
}
fn user(name: &str) -> User {
    User {
        owner: Ed25519SecretKey::new(),
        name: name.into(),
    }
}
fn device() -> Identity {
    Identity::create(
        REALM,
        &"a".repeat(64),
        "curve",
        &uuid::Uuid::new_v4().to_string(),
    )
    .unwrap()
}
/// Address of the registry record of `name`.
fn record_of(name: &str) -> String {
    let v2 = paranoid_key_protocol::network::DEVNET.v2.as_ref().unwrap();
    let program = paranoid_key_protocol::identity_v3::base58_decode32(v2.program).unwrap();
    base58_encode(
        &paranoid_key_protocol::registry_v2::name_address(&program, name)
            .unwrap()
            .0,
    )
}
fn request(
    u: &User,
    d: &Identity,
    purpose: Purpose,
    generation: &str,
    op: &str,
) -> ChallengeRequestV3 {
    request_at(u, d, purpose, generation, op, 1)
}
/// `request` for a given generation of the nickname's registry record.
fn request_at(
    u: &User,
    d: &Identity,
    purpose: Purpose,
    generation: &str,
    op: &str,
    record_generation: u64,
) -> ChallengeRequestV3 {
    let owner = u.owner.public_key();
    ChallengeRequestV3 {
        purpose,
        operation: op.into(),
        genesis: paranoid_key_protocol::network::DEVNET.genesis.into(),
        program: paranoid_key_protocol::network::DEVNET
            .v2
            .as_ref()
            .unwrap()
            .program
            .into(),
        identity: record_of(&u.name),
        owner: base58_encode(owner.as_bytes()),
        name: u.name.clone(),
        credential_object: d.credential.clone(),
        expected_generation: generation.into(),
        record_generation: record_generation.to_string(),
    }
}
fn op() -> String {
    uuid::Uuid::new_v4().to_string()
}

struct Server {
    url: String,
    http: reqwest::Client,
    db: PgPool,
    registry: Arc<FakeRegistry>,
    task: tokio::task::JoinHandle<()>,
}
impl Drop for Server {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn database() -> (PgPool, String) {
    let base = std::env::var("PARANOID_TEST_DATABASE_URL").unwrap();
    let admin = PgPoolOptions::new()
        .max_connections(1)
        .connect(&base)
        .await
        .unwrap();
    let name = format!("idv3_{}", uuid::Uuid::new_v4().simple());
    sqlx::QueryBuilder::<sqlx::Postgres>::new("CREATE DATABASE ")
        .push(&name)
        .build()
        .execute(&admin)
        .await
        .unwrap();
    admin.close().await;
    let url = base.replace("/postgres?", &format!("/{name}?"));
    (
        PgPoolOptions::new()
            .max_connections(4)
            .connect(&url)
            .await
            .unwrap(),
        url,
    )
}

async fn server() -> Server {
    let (db, _) = database().await;
    paranoid_server::identity_v3::initialize(
        &db,
        REALM,
        &"a".repeat(64),
        &paranoid_key_protocol::network::DEVNET,
    )
    .await
    .unwrap();
    serve(db).await
}
async fn serve(db: PgPool) -> Server {
    serve_with(db, None).await
}
/// A server that is closed when it has an administrator (ADR-0018).
async fn serve_with(db: PgPool, administrator: Option<String>) -> Server {
    serve_using(db, administrator, Arc::new(FakeRegistry::default())).await
}

/// The same database and registry behind a freshly started server: what the
/// server keeps only in memory, such as its per-minute budgets, starts again.
async fn restarted(s: Server, administrator: Option<String>) -> Server {
    let (db, registry) = (s.db.clone(), s.registry.clone());
    drop(s);
    serve_using(db, administrator, registry).await
}

async fn serve_using(
    db: PgPool,
    administrator: Option<String>,
    registry: Arc<FakeRegistry>,
) -> Server {
    // The registry is followed without the production minute between two
    // passes; nothing else differs.
    let timing = paranoid_server::identity_v3::Timing {
        registry_period: std::time::Duration::from_millis(200),
        // The disk of the machine that runs the tests decides nothing.
        archive_disk: 2.0,
        ..Default::default()
    };
    serve_timed(db, administrator, registry, timing).await
}

/// A server with the limits of `timing`, as a host of another size has them.
async fn serve_timed(
    db: PgPool,
    administrator: Option<String>,
    registry: Arc<FakeRegistry>,
    timing: paranoid_server::identity_v3::Timing,
) -> Server {
    let router = paranoid_server::identity_v3::app_with_admission(
        db.clone(),
        None,
        None,
        registry.clone(),
        timing,
        administrator,
    )
    .await
    .unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let task = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    Server {
        url,
        http: reqwest::Client::new(),
        db,
        registry,
        task,
    }
}

async fn post(s: &Server, path: &str, body: &Value) -> (u16, Value) {
    // Stay under the shared 8 auth-requests/second ingress window.
    tokio::time::sleep(std::time::Duration::from_millis(140)).await;
    let r = s
        .http
        .post(format!("{}{path}", s.url))
        .json(body)
        .send()
        .await
        .unwrap();
    let status = r.status().as_u16();
    (status, r.json().await.unwrap_or(Value::Null))
}

async fn challenge(s: &Server, r: &ChallengeRequestV3) -> (u16, Value) {
    post(
        s,
        "/v3/identity/challenge",
        &serde_json::to_value(r).unwrap(),
    )
    .await
}

fn proofs(u: &User, d: &Identity, ch: &Value) -> Value {
    let c: IdentityChallengeV3 = serde_json::from_value(ch.clone()).unwrap();
    let auth = Ed25519SecretKey::from_base64(&d.auth_secret).unwrap();
    let device_signature = auth
        .sign(&c.transcript(ProofRole::Device).unwrap())
        .to_base64();
    if c.purpose == Purpose::Status {
        json!({"id": c.id, "device_signature": device_signature})
    } else {
        let owner_signature = u
            .owner
            .sign(&c.transcript(ProofRole::Owner).unwrap())
            .to_base64();
        json!({"id": c.id, "owner_signature": owner_signature, "device_signature": device_signature})
    }
}

async fn call(
    s: &Server,
    u: &User,
    d: &Identity,
    purpose: Purpose,
    generation: &str,
    op: &str,
) -> (u16, Value) {
    let (status, ch) = challenge(s, &request(u, d, purpose, generation, op)).await;
    assert_eq!(status, 200, "challenge rejected: {ch}");
    post(s, purpose.path(), &proofs(u, d, &ch)).await
}

/// Existing v2 device proof on /v2/auth/verify with the transport credential.
async fn v2_status(s: &Server, d: &Identity) -> u16 {
    let body = "{}";
    let (status, ch) = post(
        s,
        "/v2/auth/challenge",
        &json!({"account": d.credential.account, "device": d.credential.device,
            "credential": d.credential.fingerprint(), "purpose": "status", "method": "POST",
            "path": "/v2/auth/verify", "body": paranoid_key_protocol::digest(body.as_bytes())}),
    )
    .await;
    if status != 200 {
        return status;
    }
    let c: paranoid_key_protocol::ChallengeV2 = serde_json::from_value(ch).unwrap();
    let sig = Ed25519SecretKey::from_base64(&d.auth_secret)
        .unwrap()
        .sign(&c.bytes())
        .to_base64();
    tokio::time::sleep(std::time::Duration::from_millis(140)).await;
    s.http
        .post(format!("{}/v2/auth/verify", s.url))
        .header("authorization", format!("ParanoidV2 {}.{sig}", c.id))
        .body(body)
        .send()
        .await
        .unwrap()
        .status()
        .as_u16()
}

async fn send_message(s: &Server, from: &Identity, to: &str) -> (u16, Value) {
    let body =
        json!({"id": uuid::Uuid::new_v4().to_string(), "recipient": to, "ciphertext": "AQID"})
            .to_string();
    let (status, ch) = post(
        s,
        "/v2/auth/challenge",
        &json!({"account": from.credential.account, "device": from.credential.device,
            "credential": from.credential.fingerprint(), "purpose": "message", "method": "POST",
            "path": "/v2/messages", "body": paranoid_key_protocol::digest(body.as_bytes())}),
    )
    .await;
    assert_eq!(status, 200, "{ch}");
    let c: paranoid_key_protocol::ChallengeV2 = serde_json::from_value(ch).unwrap();
    let sig = Ed25519SecretKey::from_base64(&from.auth_secret)
        .unwrap()
        .sign(&c.bytes())
        .to_base64();
    tokio::time::sleep(std::time::Duration::from_millis(140)).await;
    let r = s
        .http
        .post(format!("{}/v2/messages", s.url))
        .header("authorization", format!("ParanoidV2 {}.{sig}", c.id))
        .header("content-type", "application/json")
        .body(body)
        .send()
        .await
        .unwrap();
    let status = r.status().as_u16();
    (status, r.json().await.unwrap_or(Value::Null))
}

async fn open_session(s: &Server, d: &Identity) -> paranoid_key_protocol::SessionV2 {
    let (status, ch) = post(
        s,
        "/v2/auth/challenge",
        &json!({"account": d.credential.account, "device": d.credential.device,
            "credential": d.credential.fingerprint(), "purpose": "session", "method": "POST",
            "path": "/v2/session", "body": paranoid_key_protocol::digest(b"{}")}),
    )
    .await;
    assert_eq!(status, 200, "{ch}");
    let c: paranoid_key_protocol::ChallengeV2 = serde_json::from_value(ch).unwrap();
    let sig = Ed25519SecretKey::from_base64(&d.auth_secret)
        .unwrap()
        .sign(&c.bytes())
        .to_base64();
    tokio::time::sleep(std::time::Duration::from_millis(140)).await;
    s.http
        .post(format!("{}/v2/session", s.url))
        .header("authorization", format!("ParanoidV2 {}.{sig}", c.id))
        .body("{}")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap()
}

async fn session_call(
    s: &Server,
    d: &Identity,
    session: &paranoid_key_protocol::SessionV2,
    method: &str,
    path: &str,
    body: &str,
) -> u16 {
    let nonce = uuid::Uuid::new_v4().to_string();
    let bytes = session.bytes(
        &nonce,
        method,
        path,
        &paranoid_key_protocol::digest(body.as_bytes()),
    );
    let sig = Ed25519SecretKey::from_base64(&d.auth_secret)
        .unwrap()
        .sign(&bytes)
        .to_base64();
    tokio::time::sleep(std::time::Duration::from_millis(60)).await;
    let request = if method == "GET" {
        s.http.get(format!("{}{path}", s.url))
    } else {
        s.http
            .post(format!("{}{path}", s.url))
            .body(body.to_owned())
    };
    request
        .header(
            "authorization",
            format!("ParanoidSessionV2 {}.{nonce}.{sig}", session.id),
        )
        .send()
        .await
        .unwrap()
        .status()
        .as_u16()
}

#[tokio::test]
async fn v2_auth_routes_cannot_register_accounts_in_v3_mode() {
    let s = server().await;
    let d = device();
    for (path, body) in [
        (
            "/v2/auth/challenge",
            json!({"credential": d.credential, "purpose": "register",
            "method": "POST", "path": "/v2/registration/commit",
            "body": paranoid_key_protocol::digest(b"{}")}),
        ),
        (
            "/v2/auth/challenge",
            json!({"account": d.credential.account, "device": d.credential.device,
            "credential": d.credential.fingerprint(), "purpose": "register", "method": "POST",
            "path": "/v2/registration/commit", "body": paranoid_key_protocol::digest(b"{}")}),
        ),
        (
            "/v2/auth/challenge",
            json!({"account": d.credential.account, "device": d.credential.device,
            "credential": d.credential.fingerprint(), "purpose": "status", "method": "POST",
            "path": "/v2/auth/verify", "body": paranoid_key_protocol::digest(b"{}")}),
        ),
    ] {
        let (status, _) = post(&s, path, &body).await;
        assert_eq!(status, 401, "{path} {body}");
    }
    for path in ["/v2/auth/verify", "/v2/session"] {
        assert_eq!(post(&s, path, &json!({})).await.0, 401);
    }
    let accounts: i64 = sqlx::query_scalar("SELECT (SELECT count(*) FROM ss_accounts)+(SELECT count(*) FROM ss_devices)+(SELECT count(*) FROM id_memberships)+(SELECT count(*) FROM id_bindings)")
        .fetch_one(&s.db)
        .await
        .unwrap();
    assert_eq!(accounts, 0, "no rows created without a v3 commit");
}

#[tokio::test]
async fn replacement_revokes_every_session_operation_of_the_old_device() {
    let s = server().await;
    let alice = user("alice_sess");
    s.registry.register(&alice);
    let (old, new) = (device(), device());
    call(&s, &alice, &old, Purpose::Enroll, "0", &op()).await;
    let session = open_session(&s, &old).await;
    let push = r#"{"platform":"fcm","token":"t"}"#;
    assert_eq!(
        session_call(
            &s,
            &old,
            &session,
            "GET",
            "/v2/messages?after=0&limit=20",
            ""
        )
        .await,
        200,
        "session works before replacement"
    );
    call(&s, &alice, &new, Purpose::Replace, "1", &op()).await;
    for (method, path, body) in [
        ("GET", "/v2/messages?after=0&limit=20", ""),
        ("GET", "/v2/events?after=0&limit=20", ""),
        ("POST", "/v2/push", push),
        ("GET", "/v2/voice/turn", ""),
        (
            "POST",
            "/v2/messages",
            r#"{"id":"11111111-1111-4111-8111-111111111111","recipient":"00","ciphertext":"AQ=="}"#,
        ),
    ] {
        assert_eq!(
            session_call(&s, &old, &session, method, path, body).await,
            401,
            "{method} {path} after replacement"
        );
    }
    // A proof for a session obtained BEFORE replacement but redeemed after it must fail:
    // the session is inserted only after the binding is rechecked under the lock.
    let body = "{}";
    let (status, ch) = post(
        &s,
        "/v2/auth/challenge",
        &json!({"account": new.credential.account, "device": new.credential.device,
            "credential": new.credential.fingerprint(), "purpose": "session", "method": "POST",
            "path": "/v2/session", "body": paranoid_key_protocol::digest(body.as_bytes())}),
    )
    .await;
    assert_eq!(status, 200);
    let pending: paranoid_key_protocol::ChallengeV2 = serde_json::from_value(ch).unwrap();
    let newer = device();
    let mut tx = s.db.begin().await.unwrap();
    sqlx::query("UPDATE id_memberships SET last_replace=NULL")
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    call(&s, &alice, &newer, Purpose::Replace, "2", &op()).await;
    let sig = Ed25519SecretKey::from_base64(&new.auth_secret)
        .unwrap()
        .sign(&pending.bytes())
        .to_base64();
    let late = s
        .http
        .post(format!("{}/v2/session", s.url))
        .header("authorization", format!("ParanoidV2 {}.{sig}", pending.id))
        .body(body)
        .send()
        .await
        .unwrap();
    // Existing v2 contract: a revoked binding is a 409 conflict. No session is issued.
    assert_eq!(
        late.status().as_u16(),
        409,
        "stale proof redeemed after replacement"
    );
    let late: Value = late.json().await.unwrap();
    assert_eq!(late["error"], "binding_conflict");
    assert!(late.get("id").is_none());
    // The old device cannot open a new session either.
    let (status, _) = post(
        &s,
        "/v2/auth/challenge",
        &json!({"account": old.credential.account, "device": old.credential.device,
            "credential": old.credential.fingerprint(), "purpose": "session", "method": "POST",
            "path": "/v2/session", "body": paranoid_key_protocol::digest(b"{}")}),
    )
    .await;
    assert_eq!(status, 401);
    let fresh = open_session(&s, &newer).await;
    assert_eq!(
        session_call(
            &s,
            &newer,
            &fresh,
            "GET",
            "/v2/messages?after=0&limit=20",
            ""
        )
        .await,
        200
    );
}

#[tokio::test]
async fn ban_trigger_cannot_be_bypassed_by_application_sql() {
    let s = server().await;
    let alice = user("alice_trig");
    s.registry.register(&alice);
    let (d1, d2) = (device(), device());
    call(&s, &alice, &d1, Purpose::Enroll, "0", &op()).await;
    // Pre-create a second active transport account to try swapping in during a ban.
    let spare = device();
    sqlx::query("INSERT INTO ss_accounts VALUES($1,$2,'active')")
        .bind(&spare.credential.account)
        .bind(&spare.credential.root)
        .execute(&s.db)
        .await
        .unwrap();
    sqlx::query("UPDATE id_memberships SET state='banned', account=$1")
        .bind(&spare.credential.account)
        .execute(&s.db)
        .await
        .unwrap();
    let modes: Vec<String> =
        sqlx::query_scalar("SELECT mode FROM ss_accounts WHERE account IN ($1,$2)")
            .bind(&d1.credential.account)
            .bind(&spare.credential.account)
            .fetch_all(&s.db)
            .await
            .unwrap();
    assert_eq!(
        modes,
        ["revoked", "revoked"],
        "both old and new account revoked"
    );
    for sql in [
        "UPDATE id_memberships SET state='active'",
        "UPDATE id_memberships SET account=(SELECT account FROM ss_accounts LIMIT 1)",
    ] {
        assert!(sqlx::query(sql).execute(&s.db).await.is_err(), "{sql}");
    }
    assert!(
        sqlx::query("UPDATE ss_accounts SET mode='active' WHERE account=$1")
            .bind(&d1.credential.account)
            .execute(&s.db)
            .await
            .is_err(),
        "no reactivation of a revoked transport account"
    );
    assert!(
        sqlx::query(
            "INSERT INTO id_memberships(membership,identity,owner,name,state,generation,account,operation,intent,result,last_replace,proof,record_generation) VALUES('m','i','o','n','banned',1,$1,'op','x','{}',NULL,'{}',1)"
        )
        .bind(&d2.credential.account)
        .execute(&s.db)
        .await
        .is_err(),
        "memberships start active"
    );
}

#[tokio::test]
async fn challenge_accepts_bodies_up_to_16_kib() {
    let s = server().await;
    let r = serde_json::to_string(&request(
        &user("pad_user"),
        &device(),
        Purpose::Enroll,
        "0",
        &op(),
    ))
    .unwrap();
    let padded = |size: usize| format!("{r}{}", " ".repeat(size - r.len()));
    for (size, expected) in [(12_000, 200), (16_384, 200), (16_385, 413)] {
        tokio::time::sleep(std::time::Duration::from_millis(140)).await;
        let status = s
            .http
            .post(format!("{}/v3/identity/challenge", s.url))
            .header("content-type", "application/json")
            .body(padded(size))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16();
        assert_eq!(status, expected, "{size} bytes");
    }
}

#[tokio::test]
async fn initialization_ignores_a_hostile_search_path() {
    let (db, url) = database().await;
    sqlx::query("CREATE SCHEMA shadow")
        .execute(&db)
        .await
        .unwrap();
    let name = url
        .split('/')
        .nth(3)
        .unwrap()
        .split('?')
        .next()
        .unwrap()
        .to_owned();
    sqlx::QueryBuilder::<sqlx::Postgres>::new(format!(
        "ALTER DATABASE {name} SET search_path = shadow"
    ))
    .build()
    .execute(&db)
    .await
    .unwrap();
    db.close().await;
    let db = PgPoolOptions::new()
        .max_connections(2)
        .connect(&url)
        .await
        .unwrap();
    paranoid_server::identity_v3::initialize(
        &db,
        REALM,
        &"a".repeat(64),
        &paranoid_key_protocol::network::DEVNET,
    )
    .await
    .unwrap();
    let placed: bool = sqlx::query_scalar("SELECT to_regclass('public.id_meta') IS NOT NULL AND to_regclass('shadow.id_meta') IS NULL")
        .fetch_one(&db)
        .await
        .unwrap();
    assert!(placed, "schema must be created in public");
}

#[tokio::test]
async fn initialization_requires_empty_database_and_refuses_other_schemas() {
    let (db, _) = database().await;
    paranoid_server::identity_v3::initialize(
        &db,
        REALM,
        &"a".repeat(64),
        &paranoid_key_protocol::network::DEVNET,
    )
    .await
    .unwrap();
    assert!(
        paranoid_server::identity_v3::initialize(
            &db,
            REALM,
            &"a".repeat(64),
            &paranoid_key_protocol::network::DEVNET
        )
        .await
        .is_err(),
        "never reinitialize a populated database"
    );
    // A database holding only the transport schema (the former v2 layout).
    let (legacy, _) = database().await;
    sqlx::raw_sql(include_str!("../self-service-schema.sql"))
        .execute(&legacy)
        .await
        .unwrap();
    sqlx::query("INSERT INTO ss_meta(id,version,realm,pin) VALUES(1,2,$1,$2)")
        .bind(REALM)
        .bind("a".repeat(64))
        .execute(&legacy)
        .await
        .unwrap();
    assert!(
        paranoid_server::identity_v3::initialize(
            &legacy,
            REALM,
            &"a".repeat(64),
            &paranoid_key_protocol::network::DEVNET
        )
        .await
        .is_err(),
        "never convert an existing database"
    );
    let registry = Arc::new(FakeRegistry::default());
    assert!(
        paranoid_server::identity_v3::app(legacy.clone(), None, None, registry)
            .await
            .is_err(),
        "the runtime must refuse a database without the identity-v3 schema"
    );
}

#[tokio::test]
async fn legacy_registration_and_unknown_routes_are_absent() {
    let s = server().await;
    for path in [
        "/v2/registration/challenge",
        "/v2/registration/commit",
        "/v1/enrollment/challenge",
        "/v1/auth/challenge",
        "/v0/messages",
        "/v3/identity/lookup",
    ] {
        let (status, _) = post(&s, path, &json!({})).await;
        assert_eq!(status, 404, "{path} must not be routed");
    }
    let health: Value = s
        .http
        .get(format!("{}/health", s.url))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(health["protocol"], "paranoid-identity-v3");
    assert_eq!(health["admission"], "open");
    assert_eq!(health["wake"], "submission-wake-v1");
    assert_eq!(health["push_keep"], "push-keep-v1");
    assert_eq!(health["attachments"], "attachment-v1");
    assert_eq!(health["attachment_facts"], json!(["transient"]));
    assert_eq!(health["groups"], "group-v1");
    // Without a relay there is no forwarder: no group calls.
    assert_eq!(health["group_calls"], "off");
    assert_eq!(health["call_groups"], "off");
    assert_eq!(health["avatars"], "avatar-v1");
    assert_eq!(health["signals"], "signals-v1");
    let mut fields: Vec<&str> = health
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    fields.sort_unstable();
    assert_eq!(
        fields,
        [
            "admission",
            "archive",
            "archive_mode",
            "attachment_facts",
            "attachments",
            "avatars",
            "call_groups",
            "device_messages",
            "devices",
            "group_attachments",
            "group_calls",
            "groups",
            "missed_calls",
            "protocol",
            "push_keep",
            "realtime",
            "repeats",
            "signals",
            "status",
            "stays",
            "wake"
        ]
    );
}

#[tokio::test]
async fn enroll_then_existing_transport_works_without_separate_registration() {
    let s = server().await;
    let (alice, bob) = (user("alice_one"), user("bob_one"));
    s.registry.register(&alice);
    s.registry.register(&bob);
    let (da, db_) = (device(), device());
    assert_eq!(v2_status(&s, &da).await, 401, "no account before login");
    let (status, a) = call(&s, &alice, &da, Purpose::Enroll, "0", &op()).await;
    assert_eq!(status, 200, "{a}");
    assert_eq!(a["mode"], "active");
    assert_eq!(a["generation"], "1");
    assert_eq!(a["account"], da.credential.account);
    assert_eq!(a["credential_fingerprint"], da.credential.fingerprint());
    let keys: Vec<&str> = a.as_object().unwrap().keys().map(String::as_str).collect();
    let mut sorted = keys.clone();
    sorted.sort();
    assert_eq!(
        sorted,
        [
            "account",
            "credential_fingerprint",
            "device",
            "generation",
            "membership",
            "mode",
            "operation"
        ]
    );
    assert_eq!(
        call(&s, &bob, &db_, Purpose::Enroll, "0", &op()).await.0,
        200
    );
    assert_eq!(v2_status(&s, &da).await, 200);
    let (status, sent) = send_message(&s, &da, &db_.credential.account).await;
    assert_eq!(status, 200, "{sent}");
}

#[tokio::test]
async fn challenge_is_membership_independent_and_performs_no_rpc() {
    let s = server().await;
    let alice = user("alice_two");
    s.registry.register(&alice);
    let da = device();
    call(&s, &alice, &da, Purpose::Enroll, "0", &op()).await;
    let calls = s.registry.calls.load(Ordering::SeqCst);
    let stranger = user("stranger_x");
    let shape = |v: &Value| {
        let mut k: Vec<String> = v.as_object().unwrap().keys().cloned().collect();
        k.sort();
        k
    };
    let (s1, known) = challenge(
        &s,
        &request(&alice, &device(), Purpose::Replace, "1", &op()),
    )
    .await;
    let (s2, unknown) = challenge(
        &s,
        &request(&stranger, &device(), Purpose::Replace, "1", &op()),
    )
    .await;
    let (s3, stale) = challenge(
        &s,
        &request(&alice, &device(), Purpose::Replace, "5", &op()),
    )
    .await;
    assert_eq!((s1, s2, s3), (200, 200, 200));
    assert_eq!(shape(&known), shape(&unknown));
    assert_eq!(shape(&known), shape(&stale));
    assert_eq!(known.as_object().unwrap().len(), 18);
    assert_eq!(
        s.registry.calls.load(Ordering::SeqCst),
        calls,
        "no RPC before proof"
    );
    // Invalid syntax and a wrong-server credential are rejected before issuance.
    let mut wrong = request(&stranger, &device(), Purpose::Enroll, "0", &op());
    wrong.credential_object.pin = "b".repeat(64);
    assert_eq!(challenge(&s, &wrong).await.0, 400);
    let mut extra =
        serde_json::to_value(request(&stranger, &device(), Purpose::Enroll, "0", &op())).unwrap();
    extra["surprise"] = json!(1);
    assert_eq!(post(&s, "/v3/identity/challenge", &extra).await.0, 400);
}

#[tokio::test]
async fn proofs_are_route_bound_single_use_and_invalid_proof_does_not_consume() {
    let s = server().await;
    let alice = user("alice_three");
    s.registry.register(&alice);
    let da = device();
    let (_, ch) = challenge(&s, &request(&alice, &da, Purpose::Enroll, "0", &op())).await;
    let good = proofs(&alice, &da, &ch);
    let mut bad = good.clone();
    bad["owner_signature"] = good["device_signature"].clone();
    assert_eq!(post(&s, "/v3/identity/commit", &bad).await.0, 401);
    assert_eq!(
        post(&s, "/v3/identity/inspect", &good).await.0,
        401,
        "route/purpose bound"
    );
    let mut stripped = good.clone();
    stripped.as_object_mut().unwrap().remove("owner_signature");
    assert_eq!(post(&s, "/v3/identity/commit", &stripped).await.0, 401);
    assert_eq!(
        post(&s, "/v3/identity/commit", &good).await.0,
        200,
        "legitimate proof survived"
    );
    assert_eq!(
        post(&s, "/v3/identity/commit", &good).await.0,
        401,
        "replay"
    );
}

#[tokio::test]
async fn inspect_reveals_only_the_proven_identity() {
    let s = server().await;
    let alice = user("alice_four");
    s.registry.register(&alice);
    let (status, v) = call(&s, &alice, &device(), Purpose::Inspect, "0", &op()).await;
    assert_eq!(
        (status, v.clone()),
        (200, json!({"mode": "absent", "generation": "0"}))
    );
    call(&s, &alice, &device(), Purpose::Enroll, "0", &op()).await;
    let (_, v) = call(&s, &alice, &device(), Purpose::Inspect, "0", &op()).await;
    assert_eq!(v, json!({"mode": "active", "generation": "1"}));
    // An attacker controlling their own owner key but claiming alice's NAME learns nothing.
    let mallory = user("alice_four");
    let (status, v) = call(&s, &mallory, &device(), Purpose::Inspect, "0", &op()).await;
    let random = user("nobody_here");
    let (status2, v2) = call(&s, &random, &device(), Purpose::Inspect, "0", &op()).await;
    assert_eq!((status, v), (status2, v2));
}

#[tokio::test]
async fn replacement_retires_old_device_everywhere_and_status_reports_it() {
    let s = server().await;
    let (alice, bob) = (user("alice_five"), user("bob_five"));
    s.registry.register(&alice);
    s.registry.register(&bob);
    let (old, new, peer) = (device(), device(), device());
    let first = op();
    call(&s, &alice, &old, Purpose::Enroll, "0", &first).await;
    call(&s, &bob, &peer, Purpose::Enroll, "0", &op()).await;
    sqlx::query("CREATE TABLE IF NOT EXISTS ss_push_tokens(account TEXT PRIMARY KEY REFERENCES ss_accounts(account),device TEXT NOT NULL REFERENCES ss_devices(device),platform TEXT NOT NULL CHECK(platform='fcm'),token TEXT NOT NULL CHECK(octet_length(token) BETWEEN 1 AND 4096),updated BIGINT NOT NULL CHECK(updated>0))")
        .execute(&s.db).await.unwrap();
    sqlx::query("INSERT INTO ss_push_tokens VALUES($1,$2,'fcm','token',1)")
        .bind(&old.credential.account)
        .bind(&old.credential.device)
        .execute(&s.db)
        .await
        .unwrap();
    let second = op();
    let (status, r) = call(&s, &alice, &new, Purpose::Replace, "1", &second).await;
    assert_eq!(status, 200, "{r}");
    assert_eq!(r["generation"], "2");
    assert_eq!(
        v2_status(&s, &old).await,
        401,
        "old device lost transport access"
    );
    assert_eq!(v2_status(&s, &new).await, 200);
    let tokens: i64 = sqlx::query_scalar("SELECT count(*) FROM ss_push_tokens")
        .fetch_one(&s.db)
        .await
        .unwrap();
    assert_eq!(tokens, 0, "push token of retired device deleted");
    let (_, st) = call(&s, &alice, &old, Purpose::Status, "0", &op()).await;
    assert_eq!(
        st,
        json!({"mode": "revoked", "generation": "1", "operation": first, "renews": true})
    );
    let (_, st) = call(&s, &alice, &new, Purpose::Status, "0", &op()).await;
    assert_eq!(
        st,
        json!({"mode": "active", "generation": "2", "operation": second,
            "record_generation": "1", "leaves": null, "renews": true})
    );
    let (_, st) = call(&s, &alice, &device(), Purpose::Status, "0", &op()).await;
    assert_eq!(
        st,
        json!({"mode": "absent", "generation": "0", "operation": "", "renews": true})
    );
    // Retired recipients are rejected explicitly, not falsely accepted.
    let (status, e) = send_message(&s, &peer, &old.credential.account).await;
    assert_eq!(
        (status, e["error"].as_str()),
        (409, Some("recipient_retired"))
    );
    assert_eq!(
        send_message(&s, &peer, &new.credential.account).await.0,
        200
    );
}

#[tokio::test]
async fn lost_reply_retry_is_exact_and_retired_retry_is_revoked() {
    let s = server().await;
    let alice = user("alice_six");
    s.registry.register(&alice);
    let (d1, d2) = (device(), device());
    let first = op();
    let (_, original) = call(&s, &alice, &d1, Purpose::Enroll, "0", &first).await;
    let calls = s.registry.calls.load(Ordering::SeqCst);
    let (status, again) = call(&s, &alice, &d1, Purpose::Enroll, "0", &first).await;
    assert_eq!((status, &again), (200, &original));
    assert_eq!(
        s.registry.calls.load(Ordering::SeqCst),
        calls,
        "exact retry needs no RPC"
    );
    // Same operation, different intent.
    let (status, e) = call(&s, &alice, &d2, Purpose::Enroll, "0", &first).await;
    assert_eq!(
        (status, e["error"].as_str()),
        (409, Some("operation_conflict"))
    );
    let second = op();
    let (_, replaced) = call(&s, &alice, &d2, Purpose::Replace, "1", &second).await;
    let (status, again) = call(&s, &alice, &d2, Purpose::Replace, "1", &second).await;
    assert_eq!(
        (status, &again),
        (200, &replaced),
        "retry after generation advanced"
    );
    let (status, e) = call(&s, &alice, &d1, Purpose::Enroll, "0", &first).await;
    assert_eq!((status, e["error"].as_str()), (409, Some("device_revoked")));
}

#[tokio::test]
async fn stale_generation_and_duplicate_enrollment_conflict() {
    let s = server().await;
    let alice = user("alice_seven");
    s.registry.register(&alice);
    call(&s, &alice, &device(), Purpose::Enroll, "0", &op()).await;
    let (status, e) = call(&s, &alice, &device(), Purpose::Enroll, "0", &op()).await;
    assert_eq!(
        (status, e["error"].as_str()),
        (409, Some("generation_conflict"))
    );
    let (status, e) = call(&s, &alice, &device(), Purpose::Replace, "2", &op()).await;
    assert_eq!(
        (status, e["error"].as_str()),
        (409, Some("generation_conflict"))
    );
    let ghost = user("ghost_one");
    s.registry.register(&ghost);
    let (status, e) = call(&s, &ghost, &device(), Purpose::Replace, "1", &op()).await;
    assert_eq!(
        (status, e["error"].as_str()),
        (409, Some("generation_conflict"))
    );
}

#[tokio::test]
async fn retired_or_foreign_transport_keys_cannot_be_rebound() {
    let s = server().await;
    let (alice, eve) = (user("alice_eight"), user("eve_eight"));
    s.registry.register(&alice);
    s.registry.register(&eve);
    let (old, new) = (device(), device());
    call(&s, &alice, &old, Purpose::Enroll, "0", &op()).await;
    call(&s, &alice, &new, Purpose::Replace, "1", &op()).await;
    // Retired device credential re-enrolled under a second identity.
    let (status, e) = call(&s, &eve, &old, Purpose::Enroll, "0", &op()).await;
    assert_eq!(
        (status, e["error"].as_str()),
        (403, Some("identity_invalid"))
    );
    // A live foreign binding is equally indistinguishable.
    let (status, e) = call(&s, &eve, &new, Purpose::Enroll, "0", &op()).await;
    assert_eq!(
        (status, e["error"].as_str()),
        (403, Some("identity_invalid"))
    );
    let memberships: i64 = sqlx::query_scalar("SELECT count(*) FROM id_memberships")
        .fetch_one(&s.db)
        .await
        .unwrap();
    assert_eq!(memberships, 1);
    assert_eq!(v2_status(&s, &old).await, 401);
}

#[tokio::test]
async fn registry_failures_fail_closed_and_consume_the_challenge() {
    let s = server().await;
    let alice = user("alice_nine");
    let da = device();
    let (status, e) = call(&s, &alice, &da, Purpose::Enroll, "0", &op()).await;
    assert_eq!(
        (status, e["error"].as_str()),
        (403, Some("identity_invalid")),
        "unregistered"
    );
    s.registry.register(&alice);
    *s.registry.outage.lock().unwrap() = true;
    let o = op();
    let (_, ch) = challenge(&s, &request(&alice, &da, Purpose::Enroll, "0", &o)).await;
    let p = proofs(&alice, &da, &ch);
    let (status, e) = post(&s, "/v3/identity/commit", &p).await;
    assert_eq!(
        (status, e["error"].as_str()),
        (503, Some("registry_unavailable"))
    );
    assert_eq!(post(&s, "/v3/identity/commit", &p).await.0, 401, "consumed");
    *s.registry.outage.lock().unwrap() = false;
    assert_eq!(
        call(&s, &alice, &da, Purpose::Enroll, "0", &o).await.0,
        200,
        "same intent retries"
    );
}

#[tokio::test]
async fn login_and_search_budgets_follow_the_host_and_old_caps_are_lifted() {
    let (db, _) = database().await;
    paranoid_server::identity_v3::initialize(
        &db,
        REALM,
        &"a".repeat(64),
        &paranoid_key_protocol::network::DEVNET,
    )
    .await
    .unwrap();
    // A database created while the limits were constants bound its counters to them.
    sqlx::raw_sql(
        "ALTER TABLE id_meta DROP CONSTRAINT id_meta_starts_check, ADD CONSTRAINT id_meta_starts_check CHECK (starts BETWEEN 0 AND 8); \
         ALTER TABLE id_meta DROP CONSTRAINT id_meta_successes_check, ADD CONSTRAINT id_meta_successes_check CHECK (successes BETWEEN 0 AND 8); \
         ALTER TABLE id_meta DROP CONSTRAINT id_meta_directory_count_check, ADD CONSTRAINT id_meta_directory_count_check CHECK (directory_count BETWEEN 0 AND 600)",
    )
    .execute(&db)
    .await
    .unwrap();
    let timing = paranoid_server::identity_v3::Timing {
        registry_period: std::time::Duration::from_millis(200),
        verifications: 10,
        directory_searches: 3,
        ..Default::default()
    };
    let s = serve_timed(db, None, Arc::new(FakeRegistry::default()), timing).await;
    for column in ["starts", "successes", "directory_count"] {
        let definition: String = sqlx::query_scalar(
            "SELECT pg_get_constraintdef(oid) FROM pg_constraint WHERE conname=$1",
        )
        .bind(format!("id_meta_{column}_check"))
        .fetch_one(&s.db)
        .await
        .unwrap();
        assert_eq!(definition, format!("CHECK (({column} >= 0))"));
    }
    // Searches: the server's hour holds three, whoever asks.
    let alice = member(&s, "alice_host").await;
    let bob = member(&s, "bob_host").await;
    for _ in 0..3 {
        assert_eq!(
            search(&s, &alice.device, &alice.session, "", None).await.0,
            200
        );
    }
    let (status, v) = search(&s, &bob.device, &bob.session, "", None).await;
    assert_eq!((status, v["error"].clone()), (429, json!("directory_rate")));
    // Logins: ten ask the registry in a minute, more than the old cap of eight
    // (the two members above took two of them); the next one is refused.
    for i in 0..8 {
        let u = user(&format!("unreg_host_{i}"));
        let (status, _) = call(&s, &u, &device(), Purpose::Enroll, "0", &op()).await;
        assert_eq!(status, 403, "start {i}");
    }
    let starts: i64 = sqlx::query_scalar("SELECT starts FROM id_meta")
        .fetch_one(&s.db)
        .await
        .unwrap();
    assert_eq!(starts, 10);
    let (status, e) = call(
        &s,
        &user("unreg_host_last"),
        &device(),
        Purpose::Enroll,
        "0",
        &op(),
    )
    .await;
    assert_eq!(
        (status, e["error"].as_str()),
        (429, Some("verification_budget"))
    );
}

#[tokio::test]
async fn pending_identity_challenges_are_bounded_by_the_host() {
    // The smallest host keeps 64 challenges that wait for their commit.
    let s = server().await;
    let asked = |n: usize| {
        let (u, d) = (user(&format!("waits_{n}")), device());
        request(&u, &d, Purpose::Enroll, "0", &op())
    };
    for n in 0..64 {
        assert_eq!(challenge(&s, &asked(n)).await.0, 200, "challenge {n}");
    }
    let (status, e) = challenge(&s, &asked(64)).await;
    assert_eq!(
        (status, e["error"].as_str()),
        (429, Some("challenge_capacity"))
    );
    // A larger host keeps more.
    let (db, _) = database().await;
    paranoid_server::identity_v3::initialize(
        &db,
        REALM,
        &"a".repeat(64),
        &paranoid_key_protocol::network::DEVNET,
    )
    .await
    .unwrap();
    let timing = paranoid_server::identity_v3::Timing {
        identity_challenges: 66,
        ..Default::default()
    };
    let s = serve_timed(db, None, Arc::new(FakeRegistry::default()), timing).await;
    for n in 0..66 {
        assert_eq!(challenge(&s, &asked(n)).await.0, 200, "challenge {n}");
    }
    assert_eq!(challenge(&s, &asked(66)).await.0, 429);
}

#[tokio::test]
async fn verification_start_budget_is_global_and_counts_failures() {
    let s = server().await;
    for i in 0..8 {
        let u = user(&format!("unreg_{i}"));
        let (status, _) = call(&s, &u, &device(), Purpose::Enroll, "0", &op()).await;
        assert_eq!(status, 403);
    }
    let alice = user("alice_ten");
    s.registry.register(&alice);
    let calls = s.registry.calls.load(Ordering::SeqCst);
    let (status, e) = call(&s, &alice, &device(), Purpose::Enroll, "0", &op()).await;
    assert_eq!(
        (status, e["error"].as_str()),
        (429, Some("verification_budget"))
    );
    assert_eq!(
        s.registry.calls.load(Ordering::SeqCst),
        calls,
        "no RPC after budget"
    );
}

#[tokio::test]
async fn replacement_without_cooldown_and_banned_membership() {
    let s = server().await;
    let alice = user("alice_eleven");
    s.registry.register(&alice);
    let (d1, d2, d3) = (device(), device(), device());
    call(&s, &alice, &d1, Purpose::Enroll, "0", &op()).await;
    let (status, r) = call(&s, &alice, &d3, Purpose::Replace, "1", &op()).await;
    assert_eq!(status, 200, "{r}");
    // ADR-0012: no cooldown, a second replacement right away is accepted.
    let (status, r) = call(&s, &alice, &d2, Purpose::Replace, "2", &op()).await;
    assert_eq!(status, 200, "no cooldown: {r}");
    // Fixture-only ban (no operator API): ONLY the membership state changes. The
    // database itself must revoke the current transport account (RFC-0027 review B5).
    let mut tx = s.db.begin().await.unwrap();
    sqlx::query("SELECT id FROM ss_meta WHERE id=1 FOR UPDATE")
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("UPDATE id_memberships SET state='banned'")
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(v2_status(&s, &d2).await, 401);
    let (_, st) = call(&s, &alice, &d2, Purpose::Status, "0", &op()).await;
    assert_eq!(st["mode"], "banned");
    let (_, v) = call(&s, &alice, &device(), Purpose::Inspect, "0", &op()).await;
    assert_eq!(v["mode"], "banned");
    let (status, e) = call(&s, &alice, &device(), Purpose::Replace, "3", &op()).await;
    assert_eq!(
        (status, e["error"].as_str()),
        (403, Some("membership_banned"))
    );
    // A banned member is NOT "retired" (no phone took its place), but as final:
    // senders are refused for good, under a name of its own.
    let bob = user("bob_eleven");
    s.registry.register(&bob);
    let peer = device();
    call(&s, &bob, &peer, Purpose::Enroll, "0", &op()).await;
    let (status, e) = send_message(&s, &peer, &d2.credential.account).await;
    assert_eq!(
        (status, e["error"].as_str()),
        (409, Some("recipient_removed"))
    );
    // The genuinely retired generation-1 device is still reported as retired.
    let (status, e) = send_message(&s, &peer, &d1.credential.account).await;
    assert_eq!(
        (status, e["error"].as_str()),
        (409, Some("recipient_retired"))
    );
}

#[tokio::test]
async fn startup_lifts_old_generation_cap_and_ninth_generation_works() {
    let (db, _) = database().await;
    paranoid_server::identity_v3::initialize(
        &db,
        REALM,
        &"a".repeat(64),
        &paranoid_key_protocol::network::DEVNET,
    )
    .await
    .unwrap();
    // A database created before ADR-0012 capped the generation at 8.
    sqlx::raw_sql(
        "ALTER TABLE id_memberships DROP CONSTRAINT id_memberships_generation_check, ADD CONSTRAINT id_memberships_generation_check CHECK (generation BETWEEN 1 AND 8); \
         ALTER TABLE id_bindings DROP CONSTRAINT id_bindings_generation_check, ADD CONSTRAINT id_bindings_generation_check CHECK (generation BETWEEN 1 AND 8)",
    )
    .execute(&db)
    .await
    .unwrap();
    let s = serve(db).await;
    for table in ["id_memberships", "id_bindings"] {
        let definition: String = sqlx::query_scalar(
            "SELECT pg_get_constraintdef(oid) FROM pg_constraint WHERE conname=$1",
        )
        .bind(format!("{table}_generation_check"))
        .fetch_one(&s.db)
        .await
        .unwrap();
        assert_eq!(definition, "CHECK ((generation >= 1))", "{table}");
    }
    let alice = user("alice_twelve");
    s.registry.register(&alice);
    call(&s, &alice, &device(), Purpose::Enroll, "0", &op()).await;
    // No cap and no cooldown (ADR-0012): nine replacements back to back reach
    // generation 10, past the old cap of 8.
    let mut generation = 1;
    let mut last = None;
    while generation < 10 {
        let d = device();
        let (status, r) = call(
            &s,
            &alice,
            &d,
            Purpose::Replace,
            &generation.to_string(),
            &op(),
        )
        .await;
        assert_eq!(status, 200, "generation {generation}: {r}");
        generation += 1;
        last = Some(d);
        // Stay under the global mutation window (8 per 60 s).
        if generation % 4 == 0 {
            sqlx::query(
                "UPDATE id_meta SET success_window=0, successes=0, start_window=0, starts=0",
            )
            .execute(&s.db)
            .await
            .unwrap();
        }
    }
    let stored: i64 =
        sqlx::query_scalar("SELECT generation FROM id_memberships WHERE name='alice_twelve'")
            .fetch_one(&s.db)
            .await
            .unwrap();
    assert_eq!(stored, 10);
    assert_eq!(
        v2_status(&s, &last.unwrap()).await,
        200,
        "current generation keeps working"
    );
    // A restart on the upgraded database leaves it as it is.
    serve(s.db.clone()).await;
}

// ---------------------------------------------------------------------------------------
// RFC-0028 server member directory.

/// Device whose credential commits to a known (curve, one-time key) pair, so a test can
/// publish a matching contact card. The server checks binding and signature only.
fn card_device() -> (Identity, String) {
    let prekey = uuid::Uuid::new_v4().to_string();
    let d = Identity::create(REALM, &"a".repeat(64), "curve", &prekey).unwrap();
    (d, prekey)
}

fn card(d: &Identity, prekey: &str) -> Value {
    let c = &d.credential;
    let bytes = paranoid_key_protocol::transcript(&[
        "paranoid-contact-v2",
        &c.fingerprint(),
        "unassigned",
        REALM,
        "curve",
        prekey,
        "fallback",
    ]);
    let signature = Ed25519SecretKey::from_base64(&d.auth_secret)
        .unwrap()
        .sign(&bytes)
        .to_base64();
    json!({"type":"paranoid-contact-v2","credential":c,
        "bundle":{"device":"unassigned","realm":REALM,"curve":"curve","one_time_key":prekey},
        "fallback_key":"fallback","signature":signature})
}

/// A signed `PUT` of raw bytes inside the session.
async fn session_put(
    s: &Server,
    d: &Identity,
    session: &paranoid_key_protocol::SessionV2,
    path: &str,
    body: &[u8],
) -> (u16, Value) {
    let nonce = uuid::Uuid::new_v4().to_string();
    let bytes = session.bytes(&nonce, "PUT", path, &paranoid_key_protocol::digest(body));
    let sig = Ed25519SecretKey::from_base64(&d.auth_secret)
        .unwrap()
        .sign(&bytes)
        .to_base64();
    tokio::time::sleep(std::time::Duration::from_millis(60)).await;
    let r = s
        .http
        .put(format!("{}{path}", s.url))
        .header(
            "authorization",
            format!("ParanoidSessionV2 {}.{nonce}.{sig}", session.id),
        )
        .body(body.to_vec())
        .send()
        .await
        .unwrap();
    let status = r.status().as_u16();
    (status, r.json().await.unwrap_or(Value::Null))
}

async fn session_json(
    s: &Server,
    d: &Identity,
    session: &paranoid_key_protocol::SessionV2,
    path: &str,
    body: &Value,
) -> (u16, Value) {
    session_text(s, d, session, path, body.to_string()).await
}

/// `session_json` with the body as it is written: what `json!` cannot say,
/// such as a field named twice.
async fn session_text(
    s: &Server,
    d: &Identity,
    session: &paranoid_key_protocol::SessionV2,
    path: &str,
    body: String,
) -> (u16, Value) {
    let nonce = uuid::Uuid::new_v4().to_string();
    let bytes = session.bytes(
        &nonce,
        "POST",
        path,
        &paranoid_key_protocol::digest(body.as_bytes()),
    );
    let sig = Ed25519SecretKey::from_base64(&d.auth_secret)
        .unwrap()
        .sign(&bytes)
        .to_base64();
    tokio::time::sleep(std::time::Duration::from_millis(60)).await;
    let r = s
        .http
        .post(format!("{}{path}", s.url))
        .header(
            "authorization",
            format!("ParanoidSessionV2 {}.{nonce}.{sig}", session.id),
        )
        .body(body)
        .send()
        .await
        .unwrap();
    let status = r.status().as_u16();
    (status, r.json().await.unwrap_or(Value::Null))
}

async fn search(
    s: &Server,
    d: &Identity,
    session: &paranoid_key_protocol::SessionV2,
    query: &str,
    after: Option<&str>,
) -> (u16, Value) {
    session_json(
        s,
        d,
        session,
        "/v3/directory/search",
        &json!({"query": query, "after": after}),
    )
    .await
}

fn names(v: &Value) -> Vec<String> {
    v["members"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["name"].as_str().unwrap().to_owned())
        .collect()
}

/// A logged-in member with a published card and an open session.
struct Member {
    user: User,
    device: Identity,
    session: paranoid_key_protocol::SessionV2,
}

async fn member(s: &Server, name: &str) -> Member {
    let user = user(name);
    s.registry.register(&user);
    let (device, prekey) = card_device();
    let (status, v) = call(s, &user, &device, Purpose::Enroll, "0", &op()).await;
    assert_eq!(status, 200, "{v}");
    let session = open_session(s, &device).await;
    let (status, v) = session_json(
        s,
        &device,
        &session,
        "/v3/directory/card",
        &card(&device, &prekey),
    )
    .await;
    assert_eq!(status, 200, "{v}");
    Member {
        user,
        device,
        session,
    }
}

/// Synthetic active member rows for paging (no RPC or enrollment budget needed).
async fn synthetic_member(s: &Server, name: &str) {
    let id = uuid::Uuid::new_v4().simple().to_string();
    sqlx::query("INSERT INTO ss_accounts VALUES($1,$2,'active')")
        .bind(&id)
        .bind(format!("root{id}"))
        .execute(&s.db)
        .await
        .unwrap();
    sqlx::query("INSERT INTO id_memberships(membership,identity,owner,name,state,generation,account,operation,intent,result,proof,card,record_generation) VALUES($1,$2,$3,$4,'active',1,$1,$5,'i','{}','{}','{}',1)")
        .bind(&id).bind(format!("id{id}")).bind(format!("ow{id}")).bind(name).bind(format!("op{id}"))
        .execute(&s.db).await.unwrap();
    sqlx::query("INSERT INTO id_bindings VALUES($1,$1,1,$2,$3,$4,$5,$6,$7,false)")
        .bind(&id)
        .bind(format!("op{id}"))
        .bind(format!("root{id}"))
        .bind(format!("dev{id}"))
        .bind(format!("auth{id}"))
        .bind(format!("fp{id}"))
        .bind(format!("olm{id}"))
        .execute(&s.db)
        .await
        .unwrap();
}

#[tokio::test]
async fn directory_refuses_unauthenticated_and_non_member_callers() {
    let s = server().await;
    let alice = member(&s, "alice_dir").await;
    for path in [
        "/v3/directory/search",
        "/v3/directory/visibility",
        "/v3/directory/card",
    ] {
        let (status, _) = post(&s, path, &json!({"query":"","after":null})).await;
        assert_eq!(status, 401, "{path} without a session");
        let r = s
            .http
            .post(format!("{}{path}", s.url))
            .header("authorization", "ParanoidSessionV2 x.y.z")
            .body("{}")
            .send()
            .await
            .unwrap();
        assert_eq!(r.status().as_u16(), 401, "{path} with a forged session");
    }
    // GET and query strings are not part of the signed allowlist.
    assert_eq!(
        session_call(
            &s,
            &alice.device,
            &alice.session,
            "GET",
            "/v3/directory/search",
            ""
        )
        .await,
        405
    );
    // Signature over a different body is refused.
    let (status, _) = search(&s, &alice.device, &alice.session, "", None).await;
    assert_eq!(status, 200);
    let bad = session_call(
        &s,
        &alice.device,
        &alice.session,
        "POST",
        "/v3/directory/search?x=1",
        r#"{"query":"","after":null}"#,
    )
    .await;
    assert_eq!(bad, 401);
    // Malformed requests are rejected strictly.
    for body in [
        json!({"query":"A","after":null}),
        json!({"query":"%","after":null}),
        json!({"query":"","after":"Bad"}),
        json!({"query":"","after":null,"extra":1}),
        json!({"query":"a".repeat(25),"after":null}),
    ] {
        let (status, _) = session_json(
            &s,
            &alice.device,
            &alice.session,
            "/v3/directory/search",
            &body,
        )
        .await;
        assert_eq!(status, 400, "{body}");
    }
}

#[tokio::test]
async fn directory_lists_prefix_pages_and_hides_hidden_retired_and_banned() {
    let s = server().await;
    let alice = member(&s, "alice_list").await;
    let bob = member(&s, "bob_list").await;
    let carol = member(&s, "carol_list").await;
    // A member without a published card is not listed.
    let dan = user("dan_nocard");
    s.registry.register(&dan);
    call(&s, &dan, &device(), Purpose::Enroll, "0", &op()).await;
    let (status, v) = search(&s, &alice.device, &alice.session, "", None).await;
    assert_eq!(status, 200, "{v}");
    assert_eq!(
        names(&v),
        ["bob_list", "carol_list"],
        "caller itself is not listed"
    );
    assert_eq!(v["next"], Value::Null);
    assert_eq!(
        v["me"],
        json!({"name": "alice_list", "visible": true, "card": true})
    );
    let entry = &v["members"][0];
    assert_eq!(
        entry["owner"],
        base58_encode(bob.user.owner.public_key().as_bytes())
    );
    assert_eq!(entry["contact"]["credential"], json!(bob.device.credential));
    let (_, v) = search(&s, &alice.device, &alice.session, "car", None).await;
    assert_eq!(names(&v), ["carol_list"]);
    let (_, v) = search(&s, &alice.device, &alice.session, "zzz", None).await;
    assert_eq!(names(&v), Vec::<String>::new());
    // Hidden: absent for others, still able to search itself.
    let (status, v) = session_json(
        &s,
        &carol.device,
        &carol.session,
        "/v3/directory/visibility",
        &json!({"visible": false}),
    )
    .await;
    assert_eq!(
        (status, v),
        (200, json!({"name": "carol_list", "visible": false}))
    );
    let (_, v) = search(&s, &alice.device, &alice.session, "", None).await;
    assert_eq!(names(&v), ["bob_list"]);
    let (status, v) = search(&s, &carol.device, &carol.session, "", None).await;
    assert_eq!(status, 200);
    assert_eq!(v["me"]["visible"], false);
    // Retired: bob replaces his phone; the old phone is refused, bob is absent until the new
    // phone publishes a card for the new credential.
    sqlx::query("UPDATE id_memberships SET last_replace=NULL")
        .execute(&s.db)
        .await
        .unwrap();
    let (new_bob, prekey) = card_device();
    assert_eq!(
        call(&s, &bob.user, &new_bob, Purpose::Replace, "1", &op())
            .await
            .0,
        200
    );
    assert_eq!(
        search(&s, &bob.device, &bob.session, "", None).await.0,
        401,
        "retired caller"
    );
    let (_, v) = search(&s, &alice.device, &alice.session, "", None).await;
    assert_eq!(
        names(&v),
        Vec::<String>::new(),
        "replacement drops the old card"
    );
    let new_session = open_session(&s, &new_bob).await;
    // The old credential's card cannot be published for the new generation.
    let stale = card(&bob.device, "whatever");
    assert_eq!(
        session_json(&s, &new_bob, &new_session, "/v3/directory/card", &stale)
            .await
            .0,
        409
    );
    assert_eq!(
        session_json(
            &s,
            &new_bob,
            &new_session,
            "/v3/directory/card",
            &card(&new_bob, &prekey)
        )
        .await
        .0,
        200
    );
    let (_, v) = search(&s, &alice.device, &alice.session, "", None).await;
    assert_eq!(names(&v), ["bob_list"]);
    assert_eq!(
        v["members"][0]["contact"]["credential"],
        json!(new_bob.credential)
    );
    // Banned: absent and refused.
    sqlx::query("UPDATE id_memberships SET state='banned' WHERE name='bob_list'")
        .execute(&s.db)
        .await
        .unwrap();
    let (_, v) = search(&s, &alice.device, &alice.session, "", None).await;
    assert_eq!(names(&v), Vec::<String>::new());
    assert_eq!(
        search(&s, &new_bob, &new_session, "", None).await.0,
        401,
        "banned caller"
    );
    // Paging: 55 synthetic visible members -> 50 + 5, ordered by name, `next` cursor.
    for n in 0..55 {
        synthetic_member(&s, &format!("page_{n:02}")).await;
    }
    let (_, first) = search(&s, &alice.device, &alice.session, "page_", None).await;
    let first_names = names(&first);
    assert_eq!(first_names.len(), 50);
    assert_eq!(first_names[0], "page_00");
    assert_eq!(first["next"], "page_49");
    let (_, second) = search(&s, &alice.device, &alice.session, "page_", Some("page_49")).await;
    assert_eq!(
        names(&second),
        ["page_50", "page_51", "page_52", "page_53", "page_54"]
    );
    assert_eq!(second["next"], Value::Null);
}

async fn lookup(s: &Server, m: &Member, account: &str) -> (u16, Value) {
    session_json(
        s,
        &m.device,
        &m.session,
        "/v3/directory/member",
        &json!({ "account": account }),
    )
    .await
}

#[tokio::test]
async fn directory_names_one_account_under_the_search_rules() {
    let s = server().await;
    let alice = member(&s, "alice_one").await;
    let bob = member(&s, "bob_one").await;
    let carol = member(&s, "carol_one").await;
    let (status, v) = lookup(&s, &alice, &bob.device.credential.account).await;
    assert_eq!(status, 200, "{v}");
    assert_eq!(v["member"]["name"], "bob_one");
    assert_eq!(
        v["member"]["owner"],
        base58_encode(bob.user.owner.public_key().as_bytes())
    );
    assert_eq!(
        v["member"]["contact"]["credential"],
        json!(bob.device.credential)
    );
    // The caller itself and an unknown account are not named.
    let (status, v) = lookup(&s, &alice, &alice.device.credential.account).await;
    assert_eq!((status, v), (200, json!({ "member": null })));
    let (status, v) = lookup(&s, &alice, "nobody").await;
    assert_eq!((status, v), (200, json!({ "member": null })));
    // A member hidden from search is not named either.
    session_json(
        &s,
        &carol.device,
        &carol.session,
        "/v3/directory/visibility",
        &json!({"visible": false}),
    )
    .await;
    let (status, v) = lookup(&s, &alice, &carol.device.credential.account).await;
    assert_eq!((status, v), (200, json!({ "member": null })));
    // Strict body.
    for bad in [
        json!({}),
        json!({"account": ""}),
        json!({"account": "a b"}),
        json!({"account": "a", "x": 1}),
    ] {
        let (status, _) = session_json(
            &s,
            &alice.device,
            &alice.session,
            "/v3/directory/member",
            &bad,
        )
        .await;
        assert_eq!(status, 400, "{bad}");
    }
}

#[tokio::test]
async fn directory_rate_limits_member_and_server_windows() {
    let s = server().await;
    let alice = member(&s, "alice_rate").await;
    let bob = member(&s, "bob_rate").await;
    // `member` published one card (1 request). 59 more succeed, the 61st is refused.
    for n in 0..59 {
        let (status, v) = search(&s, &alice.device, &alice.session, "", None).await;
        assert_eq!(status, 200, "request {n}: {v}");
    }
    let (status, v) = search(&s, &alice.device, &alice.session, "", None).await;
    assert_eq!((status, v["error"].clone()), (429, json!("directory_rate")));
    // Other members are unaffected by alice's window.
    assert_eq!(search(&s, &bob.device, &bob.session, "", None).await.0, 200);
    // Server window: exhaust it directly and every member is refused without charge.
    sqlx::query("UPDATE id_meta SET directory_count=600, directory_window=floor(extract(epoch FROM clock_timestamp()))::bigint")
        .execute(&s.db).await.unwrap();
    let before: i64 =
        sqlx::query_scalar("SELECT directory_count FROM id_memberships WHERE name='bob_rate'")
            .fetch_one(&s.db)
            .await
            .unwrap();
    let (status, v) = search(&s, &bob.device, &bob.session, "", None).await;
    assert_eq!((status, v["error"].clone()), (429, json!("directory_rate")));
    let after: i64 =
        sqlx::query_scalar("SELECT directory_count FROM id_memberships WHERE name='bob_rate'")
            .fetch_one(&s.db)
            .await
            .unwrap();
    assert_eq!(before, after, "refused request consumes nothing");
    // Review P2-1: an exhausted server window never blocks hiding or re-publishing a card.
    let (status, v) = session_json(
        &s,
        &bob.device,
        &bob.session,
        "/v3/directory/visibility",
        &json!({"visible": false}),
    )
    .await;
    assert_eq!(
        status, 200,
        "hiding must not depend on the server window: {v}"
    );
    let (status, v) = session_json(
        &s,
        &bob.device,
        &bob.session,
        "/v3/directory/visibility",
        &json!({"visible": true}),
    )
    .await;
    assert_eq!(status, 200, "{v}");
    // Directory requests never use the tight login ingress bucket (8/s): a concurrent burst
    // of 17 signed searches all succeed. 17 is above two login windows (2 x 8), so the burst
    // would be refused even if it straddled a window boundary, and it stays within the
    // global budget (20/s). No wall-clock assertion: a slow runner cannot make it fail.
    // The path rule itself is unit-tested in self_service_http.
    sqlx::query("UPDATE id_meta SET directory_count=0")
        .execute(&s.db)
        .await
        .unwrap();
    let carol = member(&s, "carol_rate").await;
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    let burst = (0..17).map(|_| {
        let body = json!({"query":"","after":null}).to_string();
        let nonce = uuid::Uuid::new_v4().to_string();
        let bytes = carol.session.bytes(
            &nonce,
            "POST",
            "/v3/directory/search",
            &paranoid_key_protocol::digest(body.as_bytes()),
        );
        let sig = Ed25519SecretKey::from_base64(&carol.device.auth_secret)
            .unwrap()
            .sign(&bytes)
            .to_base64();
        s.http
            .post(format!("{}/v3/directory/search", s.url))
            .header(
                "authorization",
                format!("ParanoidSessionV2 {}.{nonce}.{sig}", carol.session.id),
            )
            .body(body)
            .send()
    });
    let statuses: Vec<u16> = futures_join(burst).await;
    assert_eq!(statuses, vec![200; 17]);
}

async fn futures_join<F>(requests: impl Iterator<Item = F>) -> Vec<u16>
where
    F: std::future::Future<Output = reqwest::Result<reqwest::Response>> + Send + 'static,
{
    let tasks: Vec<_> = requests.map(tokio::spawn).collect();
    let mut out = Vec::new();
    for t in tasks {
        out.push(t.await.unwrap().unwrap().status().as_u16());
    }
    out
}

async fn listing(s: &Server, m: &Member, after: Option<&str>) -> (u16, Value) {
    session_json(
        s,
        &m.device,
        &m.session,
        "/v3/directory/listing",
        &json!({ "after": after }),
    )
    .await
}

/// The listed names of a page, and the entry ids it removes.
fn changes(v: &Value) -> (Vec<String>, Vec<String>) {
    let mut names = Vec::new();
    let mut removed = Vec::new();
    for e in v["entries"].as_array().unwrap() {
        if e["removed"] == true {
            removed.push(e["entry"].as_str().unwrap().to_owned());
        } else {
            names.push(e["member"]["name"].as_str().unwrap().to_owned());
        }
    }
    (names, removed)
}

fn entry_of<'a>(v: &'a Value, name: &str) -> &'a Value {
    v["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["member"]["name"] == name)
        .unwrap()
}

#[tokio::test]
async fn directory_listing_carries_device_signatures_changes_and_removals() {
    use paranoid_key_protocol::identity_v3::DirectoryProof;
    let s = server().await;
    let alice = member(&s, "alice_lst").await;
    let bob = member(&s, "bob_lst").await;
    let carol = member(&s, "carol_lst").await;
    let (status, v) = listing(&s, &alice, None).await;
    assert_eq!(status, 200, "{v}");
    assert_eq!(
        changes(&v).0,
        ["bob_lst", "carol_lst"],
        "the caller is not listed"
    );
    assert_eq!(v["next"], Value::Null);
    assert_eq!(v["reset"], false);
    // Both directions of the binding verify.
    let bob_entry = entry_of(&v, "bob_lst");
    let proof: DirectoryProof =
        serde_json::from_value(bob_entry["member"]["proof"].clone()).unwrap();
    proof
        .verify_device(
            &bob.device.credential,
            bob_entry["device_signature"].as_str().unwrap(),
        )
        .unwrap();
    assert!(proof
        .verify_device(
            &carol.device.credential,
            bob_entry["device_signature"].as_str().unwrap()
        )
        .is_err());
    let cursor = v["cursor"].as_str().unwrap().to_owned();
    let carol_entry = entry_of(&v, "carol_lst")["entry"]
        .as_str()
        .unwrap()
        .to_owned();
    // Nothing changed: an empty page with the same cursor.
    let (_, v) = listing(&s, &alice, Some(&cursor)).await;
    assert_eq!(v["entries"], json!([]));
    assert_eq!(v["cursor"], cursor);
    // Carol hides: her entry is removed, naming nothing but its id.
    session_json(
        &s,
        &carol.device,
        &carol.session,
        "/v3/directory/visibility",
        &json!({"visible": false}),
    )
    .await;
    let (_, v) = listing(&s, &alice, Some(&cursor)).await;
    assert_eq!(changes(&v), (vec![], vec![carol_entry.clone()]));
    assert_eq!(v["entries"][0].as_object().unwrap().len(), 3, "{v}");
    let cursor = v["cursor"].as_str().unwrap().to_owned();
    // She shows again under a new id; bob's new card lists him again too.
    session_json(
        &s,
        &carol.device,
        &carol.session,
        "/v3/directory/visibility",
        &json!({"visible": true}),
    )
    .await;
    sqlx::query("UPDATE id_memberships SET card=card||' ' WHERE name='bob_lst'")
        .execute(&s.db)
        .await
        .unwrap();
    let (_, v) = listing(&s, &alice, Some(&cursor)).await;
    assert_eq!(
        changes(&v).0,
        ["carol_lst", "bob_lst"],
        "in the order of the changes"
    );
    assert_ne!(entry_of(&v, "carol_lst")["entry"], carol_entry);
    // A deleted account leaves only the removal of its entry.
    let cursor = v["cursor"].as_str().unwrap().to_owned();
    let bob_entry = entry_of(&v, "bob_lst")["entry"]
        .as_str()
        .unwrap()
        .to_owned();
    sqlx::query("UPDATE id_memberships SET state='banned' WHERE name='bob_lst'")
        .execute(&s.db)
        .await
        .unwrap();
    let (_, v) = listing(&s, &alice, Some(&cursor)).await;
    assert_eq!(changes(&v), (vec![], vec![bob_entry]));
    // A binding the registry retires (the membership row itself does not change):
    // one removal of its entry.
    let dan = member(&s, "dan_lst").await;
    let (_, v) = listing(&s, &alice, Some(&cursor)).await;
    let dan_entry = entry_of(&v, "dan_lst")["entry"]
        .as_str()
        .unwrap()
        .to_owned();
    let cursor = v["cursor"].as_str().unwrap().to_owned();
    sqlx::query("UPDATE id_bindings SET retired=true WHERE account=$1")
        .bind(&dan.device.credential.account)
        .execute(&s.db)
        .await
        .unwrap();
    let (_, v) = listing(&s, &alice, Some(&cursor)).await;
    assert_eq!(changes(&v), (vec![], vec![dan_entry]));
    // A deleted account, through its own route: one removal of its entry, nothing else.
    let cursor = v["cursor"].as_str().unwrap().to_owned();
    let (_, v) = listing(&s, &alice, Some(&cursor)).await;
    assert_eq!(v["entries"], json!([]));
    let carol_now = {
        let (_, all) = listing(&s, &alice, None).await;
        entry_of(&all, "carol_lst")["entry"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    let (status, deleted) = session_json(
        &s,
        &carol.device,
        &carol.session,
        "/v3/account/delete",
        &json!({"name": "carol_lst"}),
    )
    .await;
    assert_eq!((status, deleted), (200, json!({"deleted": true})));
    let (_, v) = listing(&s, &alice, Some(&cursor)).await;
    assert_eq!(changes(&v), (vec![], vec![carol_now]));
    assert_eq!(v["entries"][0].as_object().unwrap().len(), 3, "{v}");
    // A cursor ahead of the newest change (a restored database) starts over.
    let (_, v) = listing(&s, &alice, Some("99999999")).await;
    assert_eq!(v["reset"], true);
    // A cursor older than the kept removals starts over.
    sqlx::query("UPDATE id_meta SET listing_floor=1000000")
        .execute(&s.db)
        .await
        .unwrap();
    let (_, v) = listing(&s, &alice, Some("5")).await;
    assert_eq!(v["reset"], true);
    assert_eq!(
        changes(&v).0,
        Vec::<String>::new(),
        "bob is banned, carol deleted"
    );
    // Strict body.
    for bad in [
        json!({"after": "x"}),
        json!({"after": "-1"}),
        json!({"after": "01"}),
        json!({"after": "f"}),
        json!({"after": "ff1"}),
        json!({"after": "f1"}),
        json!({"after": "f1.x"}),
        json!(["1"]),
        json!([]),
        json!({"after": 5}),
        json!({"x": 1}),
    ] {
        let (status, _) = session_json(
            &s,
            &alice.device,
            &alice.session,
            "/v3/directory/listing",
            &bad,
        )
        .await;
        assert_eq!(status, 400, "{bad}");
    }
}

#[tokio::test]
async fn directory_listing_reads_from_the_start_past_pruned_removals() {
    let s = server().await;
    let alice = member(&s, "alice_far").await;
    for n in 0..55 {
        synthetic_member(&s, &format!("far_{n:02}")).await;
    }
    sqlx::query("UPDATE id_memberships SET device_signature='sig' WHERE name LIKE 'far_%'")
        .execute(&s.db)
        .await
        .unwrap();
    // Old removals go when a new one is written; the oldest cursor served moves past them.
    sqlx::query("INSERT INTO id_listing_removals VALUES(nextval('id_listing_seq'),'old',0)")
        .execute(&s.db)
        .await
        .unwrap();
    sqlx::query("UPDATE id_memberships SET visible=false WHERE name='far_54'")
        .execute(&s.db)
        .await
        .unwrap();
    let (floor, old): (i64, i64) = sqlx::query_as("SELECT (SELECT listing_floor FROM id_meta),(SELECT count(*) FROM id_listing_removals WHERE entry='old')")
        .fetch_one(&s.db)
        .await
        .unwrap();
    assert!(floor > 1);
    assert_eq!(old, 0);
    // A cursor older than that starts over and is continued, not reset again.
    let (_, first) = listing(&s, &alice, Some("1")).await;
    assert_eq!(first["reset"], true);
    assert_eq!(first["entries"].as_array().unwrap().len(), 50);
    let next = first["next"].as_str().unwrap().to_owned();
    assert!(next.starts_with('f'), "{next}");
    let (_, second) = listing(&s, &alice, Some(&next)).await;
    assert_eq!(second["reset"], false);
    assert_eq!(second["next"], Value::Null);
    let mut seen: Vec<String> = changes(&first).0;
    seen.extend(changes(&second).0);
    assert_eq!(seen.len(), 54, "every listed member once");
    // A reading from the start whose removals are gone starts over too.
    let (_, v) = listing(&s, &alice, Some("f1.5")).await;
    assert_eq!(v["reset"], true);
    // One that has read past the oldest kept removal goes on.
    let resumed = format!("f1.{}", floor);
    let (_, v) = listing(&s, &alice, Some(&resumed)).await;
    assert_eq!(v["reset"], false, "{v}");
    // Then only new changes.
    let cursor = second["cursor"].as_str().unwrap().to_owned();
    sqlx::query("UPDATE id_memberships SET visible=false WHERE name='far_00'")
        .execute(&s.db)
        .await
        .unwrap();
    let (_, v) = listing(&s, &alice, Some(&cursor)).await;
    assert_eq!(v["reset"], false);
    assert_eq!(changes(&v).1.len(), 1);
    assert_eq!(changes(&v).0, Vec::<String>::new());
}

#[tokio::test]
async fn directory_attestation_lists_a_binding_made_before_it() {
    let s = server().await;
    let alice = member(&s, "alice_att").await;
    let bob = member(&s, "bob_att").await;
    // A binding from before the device signature was kept.
    sqlx::query("UPDATE id_memberships SET device_signature=NULL WHERE name='bob_att'")
        .execute(&s.db)
        .await
        .unwrap();
    let (_, v) = listing(&s, &alice, None).await;
    assert_eq!(changes(&v).0, Vec::<String>::new());
    let (status, own) = session_json(
        &s,
        &bob.device,
        &bob.session,
        "/v3/directory/own",
        &json!({}),
    )
    .await;
    assert_eq!(status, 200, "{own}");
    assert_eq!(own["name"], "bob_att");
    assert_eq!(own["attested"], false);
    let challenge: IdentityChallengeV3 =
        serde_json::from_value(own["proof"]["challenge"].clone()).unwrap();
    let auth = Ed25519SecretKey::from_base64(&bob.device.auth_secret).unwrap();
    let signature = auth
        .sign(&challenge.transcript(ProofRole::Device).unwrap())
        .to_base64();
    // A signature of another key is refused and changes nothing.
    let other = Ed25519SecretKey::from_base64(&alice.device.auth_secret).unwrap();
    let wrong = other
        .sign(&challenge.transcript(ProofRole::Device).unwrap())
        .to_base64();
    let (status, v) = session_json(
        &s,
        &bob.device,
        &bob.session,
        "/v3/directory/attest",
        &json!({"device_signature": wrong}),
    )
    .await;
    assert_eq!(
        (status, v["error"].clone()),
        (409, json!("attestation_invalid"))
    );
    for _ in 0..2 {
        let (status, v) = session_json(
            &s,
            &bob.device,
            &bob.session,
            "/v3/directory/attest",
            &json!({"device_signature": signature}),
        )
        .await;
        assert_eq!(
            (status, v),
            (200, json!({"name": "bob_att", "attested": true}))
        );
    }
    let (_, own) = session_json(
        &s,
        &bob.device,
        &bob.session,
        "/v3/directory/own",
        &json!({}),
    )
    .await;
    assert_eq!(own["attested"], true);
    let (_, v) = listing(&s, &alice, None).await;
    assert_eq!(changes(&v).0, ["bob_att"]);
    assert_eq!(entry_of(&v, "bob_att")["device_signature"], signature);
    // A proof written without its signature (an earlier build) clears the old one.
    sqlx::query("UPDATE id_memberships SET proof=proof||' ' WHERE name='bob_att'")
        .execute(&s.db)
        .await
        .unwrap();
    let (_, own) = session_json(
        &s,
        &bob.device,
        &bob.session,
        "/v3/directory/own",
        &json!({}),
    )
    .await;
    assert_eq!(own["attested"], false);
    // Requests are objects, never arrays.
    for (path, body) in [
        ("/v3/directory/own", json!([])),
        ("/v3/directory/attest", json!([signature.clone()])),
    ] {
        let (status, _) = session_json(&s, &bob.device, &bob.session, path, &body).await;
        assert_eq!(status, 400, "{path}");
    }
    let (_, v) = session_json(
        &s,
        &bob.device,
        &bob.session,
        "/v3/directory/attest",
        &json!({"device_signature": signature}),
    )
    .await;
    assert_eq!(v["attested"], true);
    // A hidden member still reads and attests its own binding.
    session_json(
        &s,
        &bob.device,
        &bob.session,
        "/v3/directory/visibility",
        &json!({"visible": false}),
    )
    .await;
    let (status, own) = session_json(
        &s,
        &bob.device,
        &bob.session,
        "/v3/directory/own",
        &json!({}),
    )
    .await;
    assert_eq!((status, own["attested"].clone()), (200, json!(true)));
}

#[tokio::test]
async fn directory_member_attested_by_account_or_name() {
    let s = server().await;
    let alice = member(&s, "alice_atm").await;
    let bob = member(&s, "bob_atm").await;
    let ask = |body: Value| {
        let s = &s;
        let alice = &alice;
        async move {
            session_json(
                s,
                &alice.device,
                &alice.session,
                "/v3/directory/member",
                &body,
            )
            .await
        }
    };
    let (status, by_name) = ask(json!({"name": "bob_atm", "attested": true})).await;
    assert_eq!(status, 200, "{by_name}");
    assert_eq!(
        by_name["member"]["contact"]["credential"],
        json!(bob.device.credential)
    );
    assert!(by_name["member"]["device_signature"].is_string());
    let (_, by_account) =
        ask(json!({"account": bob.device.credential.account, "attested": true})).await;
    assert_eq!(by_account, by_name);
    // Today's form is unchanged: no device signature beside the proof.
    let (_, plain) = lookup(&s, &alice, &bob.device.credential.account).await;
    assert!(plain["member"].get("device_signature").is_none());
    // Hidden: not named, by account or by name.
    session_json(
        &s,
        &bob.device,
        &bob.session,
        "/v3/directory/visibility",
        &json!({"visible": false}),
    )
    .await;
    assert_eq!(
        ask(json!({"name": "bob_atm", "attested": true})).await,
        (200, json!({"member": null}))
    );
    assert_eq!(
        ask(json!({"account": bob.device.credential.account, "attested": true})).await,
        (200, json!({"member": null}))
    );
    for bad in [
        json!({"name": "bob_atm"}),
        json!({"name": "Bob", "attested": true}),
        json!({"name": "bob_atm", "account": "a", "attested": true}),
        json!({"attested": true}),
        json!(["bob_atm", true]),
    ] {
        assert_eq!(ask(bad.clone()).await.0, 400, "{bad}");
    }
}

#[tokio::test]
async fn directory_listing_has_its_own_daily_window() {
    let s = server().await;
    let alice = member(&s, "alice_win").await;
    sqlx::query("UPDATE id_memberships SET listing_count=200, listing_window=floor(extract(epoch FROM clock_timestamp()))::bigint WHERE name='alice_win'")
        .execute(&s.db)
        .await
        .unwrap();
    let (status, v) = listing(&s, &alice, None).await;
    assert_eq!((status, v["error"].clone()), (429, json!("directory_rate")));
    // Searches are not spent by the listing.
    assert_eq!(
        search(&s, &alice.device, &alice.session, "", None).await.0,
        200
    );
}

#[tokio::test]
async fn directory_owner_proof_is_stored_on_enroll_and_replace_and_verifies() {
    use paranoid_key_protocol::identity_v3::DirectoryProof;
    let s = server().await;
    let alice = member(&s, "alice_proof").await;
    let viewer = member(&s, "viewer_proof").await;
    let pin = "a".repeat(64);
    let owner = base58_encode(alice.user.owner.public_key().as_bytes());
    let identity = record_of("alice_proof");
    let (_, v) = search(&s, &viewer.device, &viewer.session, "alice", None).await;
    let entry = &v["members"][0];
    let proof: DirectoryProof = serde_json::from_value(entry["proof"].clone()).unwrap();
    assert_eq!(proof.challenge.purpose, Purpose::Enroll);
    assert_eq!(entry["owner"], owner);
    assert_eq!(entry["identity"], identity);
    proof
        .verify(
            &paranoid_key_protocol::network::DEVNET,
            REALM,
            &pin,
            "alice_proof",
            &owner,
            &identity,
            &alice.device.credential,
        )
        .unwrap();
    // Stored JSON equals the served proof.
    let stored: String =
        sqlx::query_scalar("SELECT proof FROM id_memberships WHERE name='alice_proof'")
            .fetch_one(&s.db)
            .await
            .unwrap();
    assert_eq!(
        serde_json::from_str::<Value>(&stored).unwrap(),
        entry["proof"]
    );
    // Replace: the stored proof is replaced in the same commit and binds the new credential.
    sqlx::query("UPDATE id_memberships SET last_replace=NULL")
        .execute(&s.db)
        .await
        .unwrap();
    let (next, prekey) = card_device();
    assert_eq!(
        call(&s, &alice.user, &next, Purpose::Replace, "1", &op())
            .await
            .0,
        200
    );
    let stored: String =
        sqlx::query_scalar("SELECT proof FROM id_memberships WHERE name='alice_proof'")
            .fetch_one(&s.db)
            .await
            .unwrap();
    let replaced: DirectoryProof = serde_json::from_str(&stored).unwrap();
    assert_eq!(replaced.challenge.purpose, Purpose::Replace);
    replaced
        .verify(
            &paranoid_key_protocol::network::DEVNET,
            REALM,
            &pin,
            "alice_proof",
            &owner,
            &identity,
            &next.credential,
        )
        .unwrap();
    assert!(replaced
        .verify(
            &paranoid_key_protocol::network::DEVNET,
            REALM,
            &pin,
            "alice_proof",
            &owner,
            &identity,
            &alice.device.credential
        )
        .is_err());
    let session = open_session(&s, &next).await;
    assert_eq!(
        session_json(
            &s,
            &next,
            &session,
            "/v3/directory/card",
            &card(&next, &prekey)
        )
        .await
        .0,
        200
    );
    let (_, v) = search(&s, &viewer.device, &viewer.session, "alice", None).await;
    assert_eq!(
        v["members"][0]["proof"],
        serde_json::to_value(&replaced).unwrap()
    );
}

#[tokio::test]
async fn directory_card_must_match_the_active_credential() {
    let s = server().await;
    let alice = member(&s, "alice_card").await;
    let (other, other_prekey) = card_device();
    // Somebody else's (validly self-signed) card.
    let (status, v) = session_json(
        &s,
        &alice.device,
        &alice.session,
        "/v3/directory/card",
        &card(&other, &other_prekey),
    )
    .await;
    assert_eq!((status, v["error"].clone()), (409, json!("card_mismatch")));
    // Own credential but a substituted one-time key (Olm digest mismatch).
    let mut swapped = card(&alice.device, "substituted");
    swapped["bundle"]["one_time_key"] = json!("other");
    assert_eq!(
        session_json(
            &s,
            &alice.device,
            &alice.session,
            "/v3/directory/card",
            &swapped
        )
        .await
        .0,
        409
    );
    // Own binding but a forged signature.
    let stored: String =
        sqlx::query_scalar("SELECT card FROM id_memberships WHERE name='alice_card'")
            .fetch_one(&s.db)
            .await
            .unwrap();
    let mut forged: Value = serde_json::from_str(&stored).unwrap();
    forged["fallback_key"] = json!("changed");
    assert_eq!(
        session_json(
            &s,
            &alice.device,
            &alice.session,
            "/v3/directory/card",
            &forged
        )
        .await
        .0,
        400
    );
    let mut extra: Value = serde_json::from_str(&stored).unwrap();
    extra["extra"] = json!(1);
    assert_eq!(
        session_json(
            &s,
            &alice.device,
            &alice.session,
            "/v3/directory/card",
            &extra
        )
        .await
        .0,
        400
    );
    let after: String =
        sqlx::query_scalar("SELECT card FROM id_memberships WHERE name='alice_card'")
            .fetch_one(&s.db)
            .await
            .unwrap();
    assert_eq!(
        after, stored,
        "rejected cards never replace the published one"
    );
}

#[tokio::test]
async fn member_reports_another_member_and_the_operator_bans() {
    let s = server().await;
    let (alice, bob) = (user("alice_rep"), user("bob_rep"));
    s.registry.register(&alice);
    s.registry.register(&bob);
    let (da, db_) = (device(), device());
    assert_eq!(
        call(&s, &alice, &da, Purpose::Enroll, "0", &op()).await.0,
        200
    );
    assert_eq!(
        call(&s, &bob, &db_, Purpose::Enroll, "0", &op()).await.0,
        200
    );
    let session = open_session(&s, &da).await;
    let id = "11111111-1111-4111-8111-111111111111";
    let report = json!({"id": id, "account": db_.credential.account, "reason": "spam",
        "comment": "again", "messages": [{"from": "reported", "phone_time": 1, "text": "buy now"}]})
    .to_string();
    for _ in 0..2 {
        assert_eq!(
            session_call(&s, &da, &session, "POST", "/v2/report", &report).await,
            200,
            "a report and its exact repeat"
        );
    }
    let changed = json!({"id": id, "account": db_.credential.account, "reason": "other"});
    assert_eq!(
        session_call(
            &s,
            &da,
            &session,
            "POST",
            "/v2/report",
            &changed.to_string()
        )
        .await,
        409
    );
    let stranger = json!({"id": uuid::Uuid::new_v4().to_string(),
        "account": device().credential.account, "reason": "spam"});
    assert_eq!(
        session_call(
            &s,
            &da,
            &session,
            "POST",
            "/v2/report",
            &stranger.to_string()
        )
        .await,
        404,
        "only members of this server"
    );
    let reports = paranoid_server::reports::list(&s.db).await.unwrap();
    assert_eq!(reports.len(), 1);
    // The daily quota belongs to the member, not to its current phone.
    for _ in 0..19 {
        sqlx::query("INSERT INTO ss_reports SELECT reporter,$1,reported,created,body FROM ss_reports LIMIT 1")
            .bind(uuid::Uuid::new_v4().to_string())
            .execute(&s.db)
            .await
            .unwrap();
    }
    // The operator's listing reads in pages and hands out each report once, in order.
    let mut seen = Vec::new();
    paranoid_server::reports::each(&s.db, 3, |r| seen.push(r))
        .await
        .unwrap();
    assert_eq!(seen.len(), 20);
    assert_eq!(seen, paranoid_server::reports::list(&s.db).await.unwrap());
    let ids: std::collections::BTreeSet<String> =
        sqlx::query_scalar("SELECT report_id FROM ss_reports")
            .fetch_all(&s.db)
            .await
            .unwrap()
            .into_iter()
            .collect();
    assert_eq!(ids.len(), 20);
    let emitted: std::collections::BTreeSet<String> = seen
        .iter()
        .map(|r| r["id"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(emitted, ids, "every report once");
    let da2 = device();
    assert_eq!(
        call(&s, &alice, &da2, Purpose::Replace, "1", &op()).await.0,
        200
    );
    let session2 = open_session(&s, &da2).await;
    let more = json!({"id": uuid::Uuid::new_v4().to_string(), "account": db_.credential.account, "reason": "spam"});
    assert_eq!(
        session_call(&s, &da2, &session2, "POST", "/v2/report", &more.to_string()).await,
        429,
        "a new phone does not reset the quota"
    );
    sqlx::query("DELETE FROM ss_reports WHERE report_id<>$1")
        .bind(id)
        .execute(&s.db)
        .await
        .unwrap();
    assert_eq!(reports[0]["reporter"], "alice_rep");
    assert_eq!(reports[0]["reported"], "bob_rep");
    assert_eq!(reports[0]["messages"][0]["text"], "buy now");
    assert_eq!(reports[0]["banned"], false);
    assert!(paranoid_server::reports::ban(&s.db, "bob_rep")
        .await
        .unwrap());
    assert!(!paranoid_server::reports::ban(&s.db, "nobody")
        .await
        .unwrap());
    assert_eq!(
        paranoid_server::reports::list(&s.db).await.unwrap()[0]["banned"],
        true
    );
    assert_eq!(v2_status(&s, &db_).await, 401, "a banned member is out");
    // A report past 90 days is deleted when the server starts, with no new report.
    sqlx::query("UPDATE ss_reports SET created=1")
        .execute(&s.db)
        .await
        .unwrap();
    let restarted = serve(s.db.clone()).await;
    let left: i64 = sqlx::query_scalar("SELECT count(*) FROM ss_reports")
        .fetch_one(&restarted.db)
        .await
        .unwrap();
    assert_eq!(left, 0);
}

/// A closed server whose administrator is `admin` (ADR-0018).
async fn closed_server(admin: &User) -> Server {
    let (db, _) = database().await;
    paranoid_server::identity_v3::initialize(
        &db,
        REALM,
        &"a".repeat(64),
        &paranoid_key_protocol::network::DEVNET,
    )
    .await
    .unwrap();
    serve_with(db, Some(record_of(&admin.name))).await
}

/// `enroll` carrying an invitation code.
async fn enroll_invited(s: &Server, u: &User, d: &Identity, code: &str) -> (u16, Value) {
    let (status, ch) = challenge(s, &request(u, d, Purpose::Enroll, "0", &op())).await;
    assert_eq!(status, 200, "challenge rejected: {ch}");
    let mut proof = proofs(u, d, &ch);
    proof["invitation"] = json!(code);
    post(s, Purpose::Enroll.path(), &proof).await
}

async fn invite(s: &Server, admin: &Member) -> (String, String) {
    let (status, v) = session_json(
        s,
        &admin.device,
        &admin.session,
        "/v3/admin/invitation/create",
        &json!({}),
    )
    .await;
    assert_eq!(status, 200, "{v}");
    (
        v["invitation"].as_str().unwrap().to_owned(),
        v["code"].as_str().unwrap().to_owned(),
    )
}

async fn invitations(s: &Server, admin: &Member) -> Vec<Value> {
    let (status, v) = session_json(
        s,
        &admin.device,
        &admin.session,
        "/v3/admin/invitation/list",
        &json!({}),
    )
    .await;
    assert_eq!(status, 200, "{v}");
    v["invitations"].as_array().unwrap().clone()
}

fn listed<'a>(list: &'a [Value], invitation: &str) -> &'a Value {
    list.iter()
        .find(|i| i["invitation"] == invitation)
        .expect("invitation is listed")
}

/// ADR-0030: an invitation that names its people and days.
async fn invite_many(s: &Server, admin: &Member, body: Value) -> (u16, Value) {
    session_json(
        s,
        &admin.device,
        &admin.session,
        "/v3/admin/invitation/create",
        &body,
    )
    .await
}

#[tokio::test]
async fn an_invitation_for_many_admits_as_many_people_as_it_has_places() {
    let admin_user = user("admin_many");
    let (db, url) = database().await;
    paranoid_server::identity_v3::initialize(
        &db,
        REALM,
        &"a".repeat(64),
        &paranoid_key_protocol::network::DEVNET,
    )
    .await
    .unwrap();
    // A database created before invitations had places gets the columns at start,
    // and its check that tied `used` to a membership gives way to the one that
    // knows invitations for many, also in a database that prints every
    // identifier in quotes.
    let name: String = sqlx::query_scalar("SELECT current_database()::text")
        .fetch_one(&db)
        .await
        .unwrap();
    sqlx::QueryBuilder::<sqlx::Postgres>::new("ALTER DATABASE ")
        .push(&name)
        .push(" SET quote_all_identifiers = on")
        .build()
        .execute(&db)
        .await
        .unwrap();
    // The setting holds for connections made from now on: the server gets those.
    db.close().await;
    let db = PgPoolOptions::new()
        .max_connections(8)
        .connect(&url)
        .await
        .unwrap();
    let quoting: String = sqlx::query_scalar("SHOW quote_all_identifiers")
        .fetch_one(&db)
        .await
        .unwrap();
    assert_eq!(quoting, "on");
    sqlx::raw_sql(
        "ALTER TABLE id_invitations DROP COLUMN places, DROP COLUMN taken; \
         ALTER TABLE id_invitations ADD CHECK((state = 'used') = (membership IS NOT NULL))",
    )
    .execute(&db)
    .await
    .unwrap();
    let s = serve_with(db, Some(record_of(&admin_user.name))).await;
    let checks: Vec<String> = sqlx::query_scalar(
        "SELECT conname::text FROM pg_constraint WHERE conrelid='public.id_invitations'::regclass AND contype='c' AND replace(pg_get_constraintdef(oid), '\"', '') LIKE '%membership IS NOT NULL%'",
    )
    .fetch_all(&s.db)
    .await
    .unwrap();
    assert_eq!(checks, ["id_invitations_member"]);
    // Another check that happens to speak of the membership is not this
    // decision's to remove: it is still there after the next start.
    sqlx::raw_sql(
        "ALTER TABLE id_invitations ADD CONSTRAINT id_invitations_other CHECK (membership IS NOT NULL OR state <> 'none')",
    )
    .execute(&s.db)
    .await
    .unwrap();
    let s = restarted(s, Some(record_of(&admin_user.name))).await;
    let mut checks: Vec<String> = sqlx::query_scalar(
        "SELECT conname::text FROM pg_constraint WHERE conrelid='public.id_invitations'::regclass AND contype='c' AND replace(pg_get_constraintdef(oid), '\"', '') LIKE '%membership IS NOT NULL%'",
    )
    .fetch_all(&s.db)
    .await
    .unwrap();
    checks.sort();
    assert_eq!(checks, ["id_invitations_member", "id_invitations_other"]);
    s.registry.register(&admin_user);
    let admin_device = device();
    let (status, v) = call(&s, &admin_user, &admin_device, Purpose::Enroll, "0", &op()).await;
    assert_eq!(status, 200, "{v}");
    let admin = Member {
        session: open_session(&s, &admin_device).await,
        user: admin_user,
        device: admin_device,
    };

    // The places and the days have their bounds; nothing else is a field.
    for bad in [
        json!({"people": 0}),
        json!({"people": 100_001}),
        json!({"people": 2, "days": 0}),
        json!({"people": 2, "days": 366}),
        json!({"people": "2"}),
        json!({"people": 2.5}),
        json!({"people": null}),
        json!({"people": 2, "days": null}),
        json!({"places": 2}),
        json!([2, 30]),
        json!(null),
    ] {
        assert_eq!(invite_many(&s, &admin, bad.clone()).await.0, 400, "{bad}");
    }
    // A field named twice is refused, whichever value comes last.
    for bad in [
        r#"{"people":2,"people":3}"#,
        r#"{"people":2,"days":7,"days":8}"#,
        r#"{"people":2,"people":2}"#,
    ] {
        let (status, v) = session_text(
            &s,
            &admin.device,
            &admin.session,
            "/v3/admin/invitation/create",
            bad.to_owned(),
        )
        .await;
        assert_eq!(
            (status, v["error"].as_str()),
            (400, Some("invalid_envelope")),
            "{bad}"
        );
    }
    let made: i64 = sqlx::query_scalar("SELECT count(*) FROM id_invitations")
        .fetch_one(&s.db)
        .await
        .unwrap();
    assert_eq!(made, 0, "a refused creation made an invitation");
    let (status, made) = invite_many(&s, &admin, json!({"people": 3, "days": 30})).await;
    assert_eq!(status, 200, "{made}");
    assert_eq!(made["people"], 3);
    assert_eq!(
        made["expires"].as_i64().unwrap() - made["created"].as_i64().unwrap(),
        30 * 24 * 3600
    );
    let (invitation, code) = (
        made["invitation"].as_str().unwrap().to_owned(),
        made["code"].as_str().unwrap().to_owned(),
    );
    // What a person holding the link learns says nothing about places.
    let (status, v) = post(&s, "/v3/invitation/inspect", &json!({"code": code})).await;
    assert_eq!(status, 200, "{v}");
    assert_eq!(
        v.as_object().unwrap().keys().collect::<Vec<_>>(),
        ["administrator", "expires", "stay"]
    );

    // Three people join with the same code, one place each.
    let mut joined = Vec::new();
    for n in 0..3 {
        let u = user(&format!("many_{n}"));
        s.registry.register(&u);
        let d = device();
        let (status, v) = enroll_invited(&s, &u, &d, &code).await;
        assert_eq!(status, 200, "{n}: {v}");
        let list = invitations(&s, &admin).await;
        let entry = listed(&list, &invitation);
        assert_eq!(entry["people"], 3);
        assert_eq!(entry["joined"], n + 1);
        assert_eq!(entry["state"], if n < 2 { "open" } else { "used" });
        // An invitation for many names nobody.
        assert_eq!(entry["name"], Value::Null);
        joined.push((u, d));
    }
    // The last place closed the invitation in the database too, so that a
    // build from before places takes it for used; it names nobody.
    let (state, named, taken): (String, bool, i64) = sqlx::query_as(
        "SELECT state, membership IS NOT NULL, taken FROM id_invitations WHERE invitation=$1",
    )
    .bind(&invitation)
    .fetch_one(&s.db)
    .await
    .unwrap();
    assert_eq!((state.as_str(), named, taken), ("used", false, 3));
    let list = invitations(&s, &admin).await;
    assert_eq!(listed(&list, &invitation)["used"], Value::Null);
    // The places are taken: the code admits nobody, says nothing, and cannot be
    // revoked any more. The refusal comes before any registry call.
    let late = user("many_late");
    s.registry.register(&late);
    let rpc = s.registry.calls.load(Ordering::SeqCst);
    let (status, v) = enroll_invited(&s, &late, &device(), &code).await;
    assert_eq!((status, v["error"].as_str()), (403, Some("not_admitted")));
    assert_eq!(s.registry.calls.load(Ordering::SeqCst), rpc);
    assert_eq!(
        post(&s, "/v3/invitation/inspect", &json!({"code": code}))
            .await
            .0,
        403
    );
    let (status, v) = session_json(
        &s,
        &admin.device,
        &admin.session,
        "/v3/admin/invitation/revoke",
        &json!({"invitation": invitation}),
    )
    .await;
    assert_eq!(
        (status, v["error"].as_str()),
        (409, Some("invitation_closed"))
    );
    // A place is taken for good: removing a member gives none back.
    let (status, v) = session_json(
        &s,
        &admin.device,
        &admin.session,
        "/v3/admin/member/remove",
        &json!({"name": "many_0"}),
    )
    .await;
    assert_eq!(status, 200, "{v}");
    let (status, _) = enroll_invited(&s, &late, &device(), &code).await;
    assert_eq!(status, 403);

    // Revoking one with places left keeps the people who joined with it.
    let (_, made) = invite_many(&s, &admin, json!({"people": 5})).await;
    let (second, code) = (
        made["invitation"].as_str().unwrap().to_owned(),
        made["code"].as_str().unwrap().to_owned(),
    );
    // Seven days when no days are named.
    assert_eq!(
        made["expires"].as_i64().unwrap() - made["created"].as_i64().unwrap(),
        7 * 24 * 3600
    );
    let (status, v) = enroll_invited(&s, &late, &device(), &code).await;
    assert_eq!(status, 200, "{v}");
    // A build from before places uses an invitation up by writing its member into
    // it. The table refuses that for an invitation for many, so such a build
    // admits nobody by one and cannot lose count.
    let earlier = sqlx::query(
        "UPDATE id_invitations SET state='used', membership=(SELECT membership FROM id_memberships WHERE name='many_late'), used=1 WHERE invitation=$1 AND state='open'",
    )
    .bind(&second)
    .execute(&s.db)
    .await;
    assert!(earlier.is_err(), "an invitation for many took a membership");
    let (status, v) = session_json(
        &s,
        &admin.device,
        &admin.session,
        "/v3/admin/invitation/revoke",
        &json!({"invitation": second}),
    )
    .await;
    assert_eq!(status, 200, "{v}");
    let list = invitations(&s, &admin).await;
    let entry = listed(&list, &second);
    assert_eq!(
        (&entry["state"], &entry["joined"]),
        (&json!("revoked"), &json!(1))
    );
    let members: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM id_memberships WHERE state='active' AND name IN ('many_1','many_2','many_late')",
    )
    .fetch_one(&s.db)
    .await
    .unwrap();
    assert_eq!(members, 3);
    // An invitation for one person is what it was, and says so in the same words.
    let (single, _) = invite(&s, &admin).await;
    let list = invitations(&s, &admin).await;
    let entry = listed(&list, &single);
    assert_eq!((&entry["people"], &entry["joined"]), (&json!(1), &json!(0)));
    // Long after their time, creating an invitation forgets the one nobody
    // used and keeps the one that admitted somebody, with its count.
    sqlx::query("UPDATE id_invitations SET created=1, expires=2 WHERE invitation=ANY($1)")
        .bind(vec![second.clone(), single.clone()])
        .execute(&s.db)
        .await
        .unwrap();
    invite(&s, &admin).await;
    let kept: Vec<String> =
        sqlx::query_scalar("SELECT invitation FROM id_invitations WHERE invitation=ANY($1)")
            .bind(vec![second.clone(), single])
            .fetch_all(&s.db)
            .await
            .unwrap();
    assert_eq!(kept, std::slice::from_ref(&second));
    let list = invitations(&s, &admin).await;
    assert_eq!(listed(&list, &second)["joined"], 1);
    let _ = joined;
}

#[tokio::test]
async fn closed_server_admits_the_administrator_and_one_person_per_invitation() {
    let admin_user = user("admin_one");
    let s = closed_server(&admin_user).await;
    assert_eq!(
        s.http
            .get(format!("{}/health", s.url))
            .send()
            .await
            .unwrap()
            .json::<Value>()
            .await
            .unwrap()["admission"],
        "closed"
    );
    // The administrator needs no invitation.
    s.registry.register(&admin_user);
    let admin_device = device();
    let (status, v) = call(&s, &admin_user, &admin_device, Purpose::Enroll, "0", &op()).await;
    assert_eq!(status, 200, "{v}");
    let admin = Member {
        session: open_session(&s, &admin_device).await,
        user: admin_user,
        device: admin_device,
    };

    // A stranger is refused. Without a code the server asks the registry once, from
    // its small budget for members who come back on a new device, and refuses all
    // the same; with a made-up code it does not ask at all.
    let stranger = user("stranger_one");
    s.registry.register(&stranger);
    let rpc = s.registry.calls.load(Ordering::SeqCst);
    let (status, v) = call(&s, &stranger, &device(), Purpose::Enroll, "0", &op()).await;
    assert_eq!((status, v["error"].as_str()), (403, Some("not_admitted")));
    assert_eq!(s.registry.calls.load(Ordering::SeqCst), rpc + 1);
    for code in ["0".repeat(32), "not a code".into(), String::new()] {
        let (status, v) = enroll_invited(&s, &stranger, &device(), &code).await;
        assert_eq!((status, v["error"].as_str()), (403, Some("not_admitted")));
    }
    assert_eq!(s.registry.calls.load(Ordering::SeqCst), rpc + 1);

    // An invitation says who invites, admits one person and is then used up.
    let (invitation, code) = invite(&s, &admin).await;
    let (status, v) = post(&s, "/v3/invitation/inspect", &json!({"code": code})).await;
    assert_eq!(status, 200, "{v}");
    assert_eq!(v["administrator"], "admin_one");
    assert!(v["expires"].as_i64().unwrap() > 0);
    let open = invitations(&s, &admin).await;
    assert_eq!(listed(&open, &invitation)["state"], "open");
    assert!(listed(&open, &invitation).get("code").is_none());
    let stored: String = sqlx::query_scalar("SELECT code FROM id_invitations WHERE invitation=$1")
        .bind(&invitation)
        .fetch_one(&s.db)
        .await
        .unwrap();
    assert_ne!(stored, code, "only a digest of the code is stored");

    // An enrollment that fails for another reason leaves the invitation open.
    let unregistered = user("ghost_one");
    let (status, v) = enroll_invited(&s, &unregistered, &device(), &code).await;
    assert_eq!(
        (status, v["error"].as_str()),
        (403, Some("identity_invalid"))
    );

    let bob = user("bob_invited");
    s.registry.register(&bob);
    let bob_device = device();
    let (status, v) = enroll_invited(&s, &bob, &bob_device, &code).await;
    assert_eq!(status, 200, "{v}");
    let used = invitations(&s, &admin).await;
    assert_eq!(listed(&used, &invitation)["state"], "used");
    assert_eq!(listed(&used, &invitation)["name"], "bob_invited");
    let (status, v) = enroll_invited(&s, &stranger, &device(), &code).await;
    assert_eq!((status, v["error"].as_str()), (403, Some("not_admitted")));
    let (status, _) = post(&s, "/v3/invitation/inspect", &json!({"code": code})).await;
    assert_eq!(status, 403);

    // A member who is not the administrator manages nothing.
    let bob_session = open_session(&s, &bob_device).await;
    for (path, body) in [
        ("/v3/admin/invitation/create", json!({})),
        ("/v3/admin/invitation/list", json!({})),
        (
            "/v3/admin/invitation/revoke",
            json!({"invitation": invitation}),
        ),
    ] {
        let (status, v) = session_json(&s, &bob_device, &bob_session, path, &body).await;
        assert_eq!(
            (status, v["error"].as_str()),
            (403, Some("not_administrator")),
            "{path}"
        );
    }
    // A new phone of a member needs no invitation.
    let (status, v) = call(&s, &bob, &device(), Purpose::Replace, "1", &op()).await;
    assert_eq!(status, 200, "{v}");

    // A revoked invitation admits nobody and cannot be revoked twice.
    let (revoked, revoked_code) = invite(&s, &admin).await;
    let revoke = json!({"invitation": revoked});
    let (status, v) = session_json(
        &s,
        &admin.device,
        &admin.session,
        "/v3/admin/invitation/revoke",
        &revoke,
    )
    .await;
    assert_eq!(status, 200, "{v}");
    let (status, v) = enroll_invited(&s, &stranger, &device(), &revoked_code).await;
    assert_eq!((status, v["error"].as_str()), (403, Some("not_admitted")));
    let (status, v) = session_json(
        &s,
        &admin.device,
        &admin.session,
        "/v3/admin/invitation/revoke",
        &revoke,
    )
    .await;
    assert_eq!(
        (status, v["error"].as_str()),
        (409, Some("invitation_closed"))
    );

    // An expired invitation admits nobody.
    let (expired, expired_code) = invite(&s, &admin).await;
    sqlx::query("UPDATE id_invitations SET created=1, expires=2 WHERE invitation=$1")
        .bind(&expired)
        .execute(&s.db)
        .await
        .unwrap();
    let (status, v) = enroll_invited(&s, &stranger, &device(), &expired_code).await;
    assert_eq!((status, v["error"].as_str()), (403, Some("not_admitted")));
    let (status, _) = post(&s, "/v3/invitation/inspect", &json!({"code": expired_code})).await;
    assert_eq!(status, 403);
    // Revoking it is too late: it stays expired.
    let (status, v) = session_json(
        &s,
        &admin.device,
        &admin.session,
        "/v3/admin/invitation/revoke",
        &json!({"invitation": expired}),
    )
    .await;
    assert_eq!(
        (status, v["error"].as_str()),
        (409, Some("invitation_closed"))
    );
    let all = invitations(&s, &admin).await;
    assert_eq!(listed(&all, &revoked)["state"], "revoked");
    assert_eq!(listed(&all, &expired)["state"], "expired");
    let members: i64 = sqlx::query_scalar("SELECT count(*) FROM id_memberships")
        .fetch_one(&s.db)
        .await
        .unwrap();
    assert_eq!(members, 2, "the administrator and the one invited person");
}

#[tokio::test]
async fn open_server_has_no_administrator_and_no_invitations() {
    let s = server().await;
    assert_eq!(
        s.http
            .get(format!("{}/health", s.url))
            .send()
            .await
            .unwrap()
            .json::<Value>()
            .await
            .unwrap()["admission"],
        "open"
    );
    let alice = member(&s, "alice_open").await;
    let (status, v) = session_json(
        &s,
        &alice.device,
        &alice.session,
        "/v3/admin/invitation/create",
        &json!({}),
    )
    .await;
    assert_eq!(
        (status, v["error"].as_str()),
        (403, Some("not_administrator"))
    );
    let (status, v) = post(
        &s,
        "/v3/invitation/inspect",
        &json!({"code": "0".repeat(32)}),
    )
    .await;
    assert_eq!((status, v["error"].as_str()), (403, Some("not_admitted")));
    // An invitation names a closed server. Brought to an open one, it does not turn
    // into an ordinary login there; the ordinary login stays a choice of its own.
    let bob = user("bob_open");
    s.registry.register(&bob);
    let bob_device = device();
    let rpc = s.registry.calls.load(Ordering::SeqCst);
    let (status, v) = enroll_invited(&s, &bob, &bob_device, &"0".repeat(32)).await;
    assert_eq!((status, v["error"].as_str()), (403, Some("not_admitted")));
    assert_eq!(s.registry.calls.load(Ordering::SeqCst), rpc);
    let members: i64 = sqlx::query_scalar("SELECT count(*) FROM id_memberships WHERE name=$1")
        .bind("bob_open")
        .fetch_one(&s.db)
        .await
        .unwrap();
    assert_eq!(members, 0);
    let (status, v) = call(&s, &bob, &bob_device, Purpose::Enroll, "0", &op()).await;
    assert_eq!(status, 200, "{v}");
    // An invitation is accepted only on the enroll commit.
    let (status, ch) = challenge(
        &s,
        &request(&alice.user, &alice.device, Purpose::Inspect, "0", &op()),
    )
    .await;
    assert_eq!(status, 200, "{ch}");
    let mut proof = proofs(&alice.user, &alice.device, &ch);
    proof["invitation"] = json!("0".repeat(32));
    assert_eq!(post(&s, Purpose::Inspect.path(), &proof).await.0, 401);
}

#[tokio::test]
async fn startup_adds_invitations_to_a_database_created_before_them() {
    let (db, _) = database().await;
    paranoid_server::identity_v3::initialize(
        &db,
        REALM,
        &"a".repeat(64),
        &paranoid_key_protocol::network::DEVNET,
    )
    .await
    .unwrap();
    sqlx::query("DROP TABLE id_invitations")
        .execute(&db)
        .await
        .unwrap();
    let admin_user = user("admin_two");
    let s = serve_with(db, Some(record_of(&admin_user.name))).await;
    s.registry.register(&admin_user);
    let admin_device = device();
    let (status, v) = call(&s, &admin_user, &admin_device, Purpose::Enroll, "0", &op()).await;
    assert_eq!(status, 200, "{v}");
    let admin = Member {
        session: open_session(&s, &admin_device).await,
        user: admin_user,
        device: admin_device,
    };
    let (invitation, _) = invite(&s, &admin).await;
    assert_eq!(invitations(&s, &admin).await.len(), 1);
    assert_eq!(
        listed(&invitations(&s, &admin).await, &invitation)["state"],
        "open"
    );
}

/// The administrator `user`, enrolled and with a session, on the closed server `s`.
async fn administrator_of(s: &Server, user: User) -> Member {
    s.registry.register(&user);
    let device = device();
    let (status, v) = call(s, &user, &device, Purpose::Enroll, "0", &op()).await;
    assert_eq!(status, 200, "{v}");
    Member {
        session: open_session(s, &device).await,
        user,
        device,
    }
}

#[tokio::test]
async fn a_new_administrator_does_not_inherit_open_invitations() {
    let (db, _) = database().await;
    paranoid_server::identity_v3::initialize(
        &db,
        REALM,
        &"a".repeat(64),
        &paranoid_key_protocol::network::DEVNET,
    )
    .await
    .unwrap();
    let (first, second) = (user("admin_first"), user("admin_second"));
    let second_address = record_of(&second.name);
    let s = serve_with(db.clone(), Some(record_of(&first.name))).await;
    let first = administrator_of(&s, first).await;
    let (old, old_code) = invite(&s, &first).await;
    // The second administrator-to-be joins as an ordinary invited member.
    let (_, entry_code) = invite(&s, &first).await;
    s.registry.register(&second);
    let second_device = device();
    let (status, v) = enroll_invited(&s, &second, &second_device, &entry_code).await;
    assert_eq!(status, 200, "{v}");
    // One more invitation of the first administrator ran out before the handover.
    let (lapsed, _) = invite(&s, &first).await;
    sqlx::query("UPDATE id_invitations SET created=1, expires=2 WHERE invitation=$1")
        .bind(&lapsed)
        .execute(&s.db)
        .await
        .unwrap();
    drop(s);

    // The server starts again with the second owner as its administrator.
    let s = serve_with(db, Some(second_address)).await;
    let second = Member {
        session: open_session(&s, &second_device).await,
        user: second,
        device: second_device,
    };
    // The former administrator's unused invitation admits nobody and names nobody.
    let (status, _) = post(&s, "/v3/invitation/inspect", &json!({"code": old_code})).await;
    assert_eq!(status, 403);
    let stranger = user("late_guest");
    s.registry.register(&stranger);
    let (status, v) = enroll_invited(&s, &stranger, &device(), &old_code).await;
    assert_eq!((status, v["error"].as_str()), (403, Some("not_admitted")));
    // The list tells why each of the former administrator's links stopped working:
    // the usable one was revoked by the handover, the other had expired before it.
    let inherited = invitations(&s, &second).await;
    assert_eq!(listed(&inherited, &old)["state"], "revoked");
    assert_eq!(listed(&inherited, &lapsed)["state"], "expired");
    // The former administrator is a member like any other now.
    let first_session = open_session(&s, &first.device).await;
    let (status, v) = session_json(
        &s,
        &first.device,
        &first_session,
        "/v3/admin/invitation/create",
        &json!({}),
    )
    .await;
    assert_eq!(
        (status, v["error"].as_str()),
        (403, Some("not_administrator"))
    );
    // The new administrator's invitation names the new administrator and works.
    let (_, code) = invite(&s, &second).await;
    let (status, v) = post(&s, "/v3/invitation/inspect", &json!({"code": code})).await;
    assert_eq!(status, 200, "{v}");
    assert_eq!(v["administrator"], "admin_second");
    let (status, v) = enroll_invited(&s, &stranger, &device(), &code).await;
    assert_eq!(status, 200, "{v}");
}

#[tokio::test]
async fn every_open_invitation_stays_listed_and_revocable() {
    let admin = user("admin_many");
    let s = closed_server(&admin).await;
    let admin = administrator_of(&s, admin).await;
    let (old, _) = invite(&s, &admin).await;
    // More closed invitations than one listing shows, all newer than the open one.
    sqlx::query("INSERT INTO id_invitations(invitation,code,issuer,created,expires,state) SELECT 'closed-'||n, 'digest-'||n, $1, i.created+n, i.expires+n, 'revoked' FROM generate_series(1,150) n, id_invitations i WHERE i.invitation=$2")
        .bind(record_of(&admin.user.name))
        .bind(&old)
        .execute(&s.db)
        .await
        .unwrap();
    let all = invitations(&s, &admin).await;
    assert_eq!(all.len(), 101, "the open one and the newest hundred others");
    assert_eq!(listed(&all, &old)["state"], "open");
    let (status, v) = session_json(
        &s,
        &admin.device,
        &admin.session,
        "/v3/admin/invitation/revoke",
        &json!({"invitation": old}),
    )
    .await;
    assert_eq!(status, 200, "{v}");
}

/// The server binary itself, started the way the service starts it. `environment`
/// is added to a loopback identity-v3 configuration over a fresh database.
struct Started {
    child: std::process::Child,
    address: std::net::SocketAddr,
    certificate: std::path::PathBuf,
    directory: std::path::PathBuf,
}
impl Drop for Started {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.directory);
    }
}
impl Started {
    /// `curl` to the server; the HTTP status and the body.
    fn request(&self, method: &str, path: &str) -> Option<(u16, String)> {
        self.request_at(self.address, method, path)
    }

    /// The same through another address of the server.
    fn request_at(
        &self,
        address: std::net::SocketAddr,
        method: &str,
        path: &str,
    ) -> Option<(u16, String)> {
        let output = std::process::Command::new("curl")
            .args(["--silent", "--max-time", "2", "--cacert"])
            .arg(&self.certificate)
            .args(["-X", method, "-w", "\n%{http_code}"])
            .args(if method == "POST" {
                &["-d", "{}"][..]
            } else {
                &[]
            })
            .arg(format!("https://{address}{path}"))
            .output()
            .unwrap();
        let text = String::from_utf8_lossy(&output.stdout).into_owned();
        let (body, status) = text.rsplit_once('\n')?;
        match status.parse() {
            Ok(0) | Err(_) => None,
            Ok(status) => Some((status, body.to_owned())),
        }
    }
}

/// Held by a test that starts the binary: `start_binary` learns a free port
/// by binding and releasing it, and two tests doing that at once can be
/// given the same one.
static ONE_BINARY_TEST: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

async fn start_binary(environment: &[(&str, &str)]) -> Started {
    start_binary_after(environment, || ()).await
}

/// `start_binary`, with `ready` run once the server's own port is picked and
/// just before the binary starts.
async fn start_binary_after(environment: &[(&str, &str)], ready: impl FnOnce()) -> Started {
    let (db, url) = database().await;
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    drop(listener);
    paranoid_server::identity_v3::initialize(
        &db,
        &format!("https://{address}"),
        &"a".repeat(64),
        &paranoid_key_protocol::network::DEVNET,
    )
    .await
    .unwrap();
    db.close().await;
    let directory = std::env::temp_dir().join(format!("paranoid-startup-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir(&directory).unwrap();
    let (certificate, key) = (directory.join("cert.pem"), directory.join("key.pem"));
    assert!(std::process::Command::new("openssl")
        .args(["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1"])
        .args([
            "-subj",
            "/CN=localhost",
            "-addext",
            "subjectAltName=IP:127.0.0.1"
        ])
        .arg("-keyout")
        .arg(&key)
        .arg("-out")
        .arg(&certificate)
        .output()
        .unwrap()
        .status
        .success());
    ready();
    let child = std::process::Command::new(env!("CARGO_BIN_EXE_paranoid-server"))
        .env_clear()
        .env("PARANOID_MODE", "identity-v3-local")
        .env("PARANOID_BIND", address.to_string())
        .env("PARANOID_DATABASE_URL", &url)
        .env("PARANOID_TLS_CERT", &certificate)
        .env("PARANOID_TLS_KEY", &key)
        .envs(environment.iter().copied())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    Started {
        child,
        address,
        certificate,
        directory,
    }
}

/// A server whose configuration names a second port answers on both with the
/// same certificate (ADR-0048); one that cannot take the named port does not
/// start.
#[tokio::test]
async fn a_named_second_entrance_answers_or_the_server_does_not_start() {
    let _one = ONE_BINARY_TEST.lock().await;
    let held = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let second = held.local_addr().unwrap();
    let port = second.port().to_string();

    let mut refused = start_binary(&[("PARANOID_STANDARD_PORT", port.as_str())]).await;
    let mut stopped = None;
    for _ in 0..100 {
        stopped = refused.child.try_wait().unwrap();
        if stopped.is_some() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    assert!(
        stopped.is_some_and(|status| !status.success()),
        "a server started without the port its configuration names"
    );
    drop(refused);

    // The second port stays held while the first is picked, so the two
    // differ, and is given up only when the binary is about to start.
    let mut server =
        start_binary_after(&[("PARANOID_STANDARD_PORT", port.as_str())], || drop(held)).await;
    let mut first = None;
    for _ in 0..100 {
        assert!(server.child.try_wait().unwrap().is_none());
        first = server.request("GET", "/health");
        if first.is_some() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    let first = first.expect("the server answers on its first entrance");
    // `curl` trusts the server's one certificate only: an answer through the
    // second port is an answer under the same certificate.
    let other = server
        .request_at(second, "GET", "/health")
        .expect("the server answers on its second entrance");
    assert_eq!(first.0, 200);
    assert_eq!(other, first);
}

/// Registrar limits left empty by a configuration template do not keep a
/// server that is no registrar from starting; a registrar with such a limit
/// does not start.
#[tokio::test]
async fn an_unused_registrar_limit_does_not_stop_a_server() {
    let _one = ONE_BINARY_TEST.lock().await;
    let plain = start_binary(&[
        ("PARANOID_REGISTRAR_PER_HOUR", ""),
        ("PARANOID_REGISTRAR_PER_DAY", "many"),
    ])
    .await;
    let mut health = None;
    let mut plain = plain;
    for _ in 0..100 {
        assert!(
            plain.child.try_wait().unwrap().is_none(),
            "the server stopped over a registrar limit it does not use"
        );
        health = plain.request("GET", "/health");
        if health.is_some() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    assert_eq!(health.expect("the server answers").0, 200);

    let mut registrar = start_binary(&[
        (
            "PARANOID_REGISTRAR_KEYPAIR_FILE",
            "/nonexistent/paranoid/registrar.json",
        ),
        ("PARANOID_REGISTRAR_PER_HOUR", ""),
    ])
    .await;
    let mut stopped = None;
    for _ in 0..100 {
        stopped = registrar.child.try_wait().unwrap();
        if stopped.is_some() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    assert!(stopped.is_some_and(|status| !status.success()));
}

/// Without a registrar key a server serves no registrar route. Configured with
/// a key it cannot read it does not start, open or closed: it would otherwise
/// silently register nobody.
#[tokio::test]
async fn a_server_is_a_registrar_only_with_a_key_it_can_read() {
    let _one = ONE_BINARY_TEST.lock().await;
    let plain = start_binary(&[]).await;
    let mut health = None;
    for _ in 0..100 {
        health = plain.request("GET", "/health");
        if health.is_some() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    assert_eq!(health.expect("the server answers").0, 200);
    assert_eq!(
        plain.request("POST", "/v4/registrar/prepare").map(|r| r.0),
        Some(404)
    );

    let admin = record_of("admin_boot");
    let missing = "/nonexistent/paranoid/registrar.json";
    for settings in [
        vec![("PARANOID_REGISTRAR_KEYPAIR_FILE", missing)],
        vec![
            ("PARANOID_ADMIN_OWNER", admin.as_str()),
            ("PARANOID_REGISTRAR_KEYPAIR_FILE", missing),
        ],
    ] {
        let mut server = start_binary(&settings).await;
        let mut stopped = None;
        for _ in 0..100 {
            stopped = server.child.try_wait().unwrap();
            if stopped.is_some() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        assert!(
            stopped.is_some_and(|status| !status.success()),
            "a server with an unreadable registrar key must not start"
        );
    }
}

async fn count(s: &Server, sql: &'static str, accounts: &[&str]) -> i64 {
    let accounts: Vec<String> = accounts.iter().map(|a| a.to_string()).collect();
    sqlx::query_scalar(sql)
        .bind(&accounts)
        .fetch_one(&s.db)
        .await
        .unwrap()
}

#[tokio::test]
async fn account_deletion_erases_every_generation_and_allows_a_fresh_enrollment() {
    let s = server().await;
    let alice = member(&s, "alice_del").await;
    let bob = member(&s, "bob_del").await;
    // A second generation: the first phone becomes a retired binding of the same member.
    let (phone, prekey) = card_device();
    let (status, v) = call(&s, &alice.user, &phone, Purpose::Replace, "1", &op()).await;
    assert_eq!(status, 200, "{v}");
    let session = open_session(&s, &phone).await;
    let (status, v) = session_json(
        &s,
        &phone,
        &session,
        "/v3/directory/card",
        &card(&phone, &prekey),
    )
    .await;
    assert_eq!(status, 200, "{v}");
    assert_eq!(
        send_message(&s, &phone, &bob.device.credential.account)
            .await
            .0,
        200
    );
    assert_eq!(
        send_message(&s, &bob.device, &phone.credential.account)
            .await
            .0,
        200
    );
    sqlx::query("CREATE TABLE IF NOT EXISTS ss_push_tokens(account TEXT PRIMARY KEY REFERENCES ss_accounts(account),device TEXT NOT NULL REFERENCES ss_devices(device),platform TEXT NOT NULL CHECK(platform='fcm'),token TEXT NOT NULL CHECK(octet_length(token) BETWEEN 1 AND 4096),updated BIGINT NOT NULL CHECK(updated>0))")
        .execute(&s.db).await.unwrap();
    sqlx::query("INSERT INTO ss_push_tokens VALUES($1,$2,'fcm','token',1)")
        .bind(&phone.credential.account)
        .bind(&phone.credential.device)
        .execute(&s.db)
        .await
        .unwrap();

    // Only the current device, inside a session, with the exact name.
    let path = "/v3/account/delete";
    assert_eq!(
        session_json(&s, &phone, &session, path, &json!({"name": "bob_del"})).await,
        (409, json!({"error": "name_mismatch"}))
    );
    assert_eq!(
        session_json(
            &s,
            &phone,
            &session,
            path,
            &json!({"name": "alice_del", "x": 1})
        )
        .await
        .0,
        400
    );
    let (status, _) = session_json(
        &s,
        &alice.device,
        &alice.session,
        path,
        &json!({"name": "alice_del"}),
    )
    .await;
    assert_eq!(status, 401, "a retired generation cannot delete the member");
    let (status, v) = session_json(&s, &phone, &session, path, &json!({"name": "alice_del"})).await;
    assert_eq!((status, v), (200, json!({"deleted": true})));

    let mine = [
        alice.device.credential.account.as_str(),
        phone.credential.account.as_str(),
    ];
    for (sql, expected) in [
        ("SELECT count(*) FROM ss_messages WHERE sender=ANY($1) OR recipient=ANY($1)", 0),
        ("SELECT count(*) FROM ss_conversations WHERE first_account=ANY($1) OR second_account=ANY($1)", 0),
        ("SELECT count(*) FROM ss_push_tokens WHERE account=ANY($1)", 0),
        ("SELECT count(*) FROM ss_devices WHERE account=ANY($1)", 0),
        ("SELECT count(*) FROM id_memberships WHERE account=ANY($1)", 0),
        ("SELECT count(*) FROM ss_accounts WHERE account=ANY($1) AND mode<>'revoked'", 0),
        ("SELECT count(*) FROM id_bindings WHERE account=ANY($1) AND retired AND membership IS NULL", 2),
    ] {
        assert_eq!(count(&s, sql, &mine).await, expected, "{sql}");
    }
    let left: i64 =
        sqlx::query_scalar("SELECT count(*) FROM id_memberships WHERE name='alice_del'")
            .fetch_one(&s.db)
            .await
            .unwrap();
    assert_eq!(left, 0, "name, owner, proof and card are gone");

    // The deleted device has no access left; its session is dropped.
    assert_eq!(
        session_call(&s, &phone, &session, "GET", "/v2/messages?after=0", "").await,
        401
    );
    assert_eq!(v2_status(&s, &phone).await, 401);
    let (status, e) = send_message(&s, &bob.device, &phone.credential.account).await;
    assert_eq!(
        (status, e["error"].as_str()),
        (409, Some("recipient_retired"))
    );
    let (_, found) = search(&s, &bob.device, &bob.session, "alice", None).await;
    assert!(names(&found).is_empty(), "{found}");
    // Bob's own data is untouched.
    assert_eq!(v2_status(&s, &bob.device).await, 200);

    // Old keys can never be bound again, but the same owner may start over with a new phone.
    let (status, _) = call(&s, &alice.user, &phone, Purpose::Enroll, "0", &op()).await;
    assert_eq!(status, 403);
    let fresh = device();
    let (status, v) = call(&s, &alice.user, &fresh, Purpose::Enroll, "0", &op()).await;
    assert_eq!(status, 200, "{v}");
    assert_eq!(v["generation"], "1");
    assert_eq!(v2_status(&s, &fresh).await, 200);
}

#[tokio::test]
async fn startup_allows_deleted_bindings_on_an_old_schema() {
    let (db, _) = database().await;
    paranoid_server::identity_v3::initialize(
        &db,
        REALM,
        &"a".repeat(64),
        &paranoid_key_protocol::network::DEVNET,
    )
    .await
    .unwrap();
    sqlx::query("ALTER TABLE id_bindings ALTER COLUMN membership SET NOT NULL")
        .execute(&db)
        .await
        .unwrap();
    let s = serve(db).await;
    let nullable: String = sqlx::query_scalar("SELECT is_nullable FROM information_schema.columns WHERE table_schema='public' AND table_name='id_bindings' AND column_name='membership'")
        .fetch_one(&s.db)
        .await
        .unwrap();
    assert_eq!(nullable, "YES");
    let alice = member(&s, "alice_old").await;
    let (status, v) = session_json(
        &s,
        &alice.device,
        &alice.session,
        "/v3/account/delete",
        &json!({"name": "alice_old"}),
    )
    .await;
    assert_eq!((status, v), (200, json!({"deleted": true})));
}

#[tokio::test]
async fn operator_deletes_an_account_by_nickname_without_the_app() {
    let s = server().await;
    let alice = member(&s, "alice_mail").await;
    let bob = member(&s, "bob_mail").await;
    assert_eq!(
        send_message(&s, &bob.device, &alice.device.credential.account)
            .await
            .0,
        200
    );
    assert!(
        !paranoid_server::account_deletion::delete_by_name(&s.db, "nobody_here")
            .await
            .unwrap()
    );
    assert!(
        paranoid_server::account_deletion::delete_by_name(&s.db, "alice_mail")
            .await
            .unwrap()
    );
    let mine = [alice.device.credential.account.as_str()];
    assert_eq!(
        count(
            &s,
            "SELECT count(*) FROM ss_messages WHERE sender=ANY($1) OR recipient=ANY($1)",
            &mine
        )
        .await,
        0
    );
    assert_eq!(
        count(
            &s,
            "SELECT count(*) FROM id_memberships WHERE account=ANY($1)",
            &mine
        )
        .await,
        0
    );
    // The running server's live session of the deleted phone is refused.
    assert_eq!(
        session_call(
            &s,
            &alice.device,
            &alice.session,
            "GET",
            "/v2/messages?after=0",
            ""
        )
        .await,
        401
    );
    // Bob's own proofs stay under the per-device rate.
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    assert_eq!(v2_status(&s, &bob.device).await, 200);
}

#[tokio::test]
async fn an_invited_member_of_a_closed_server_can_delete_the_account() {
    let admin_user = user("admin_del");
    let s = closed_server(&admin_user).await;
    let admin = administrator_of(&s, admin_user).await;
    let (invitation, code) = invite(&s, &admin).await;
    let guest = user("guest_del");
    s.registry.register(&guest);
    let phone = device();
    let (status, v) = enroll_invited(&s, &guest, &phone, &code).await;
    assert_eq!(status, 200, "{v}");
    let session = open_session(&s, &phone).await;
    let (status, v) = session_json(
        &s,
        &phone,
        &session,
        "/v3/account/delete",
        &json!({"name": "guest_del"}),
    )
    .await;
    assert_eq!((status, v), (200, json!({"deleted": true})));
    let left: i64 = sqlx::query_scalar("SELECT count(*) FROM id_invitations WHERE invitation=$1")
        .bind(&invitation)
        .fetch_one(&s.db)
        .await
        .unwrap();
    assert_eq!(left, 0, "the used invitation goes with the member");
    // Coming back needs a new invitation, like anybody else.
    let (status, _) = call(&s, &guest, &device(), Purpose::Enroll, "0", &op()).await;
    assert_ne!(status, 200);
}

#[tokio::test]
async fn a_deleted_administrator_leaves_no_open_invitation() {
    let admin_user = user("admin_gone");
    let s = closed_server(&admin_user).await;
    let admin = administrator_of(&s, admin_user).await;
    let (invitation, code) = invite(&s, &admin).await;
    let (status, v) = session_json(
        &s,
        &admin.device,
        &admin.session,
        "/v3/account/delete",
        &json!({"name": "admin_gone"}),
    )
    .await;
    assert_eq!((status, v), (200, json!({"deleted": true})));
    let state: String = sqlx::query_scalar("SELECT state FROM id_invitations WHERE invitation=$1")
        .bind(&invitation)
        .fetch_one(&s.db)
        .await
        .unwrap();
    assert_eq!(state, "revoked");
    let guest = user("guest_late");
    s.registry.register(&guest);
    let (status, _) = enroll_invited(&s, &guest, &device(), &code).await;
    assert_ne!(status, 200);
}

#[tokio::test]
async fn deletion_drops_the_reports_a_member_sent_and_keeps_those_about_it() {
    let s = server().await;
    let alice = member(&s, "alice_rdel").await;
    let bob = member(&s, "bob_rdel").await;
    let report = |id: &str, about: &str| {
        json!({"id": id, "account": about, "reason": "spam", "comment": "x",
            "messages": [{"from": "reported", "phone_time": 1, "text": "hi"}]})
        .to_string()
    };
    let sent = report(
        "22222222-2222-4222-8222-222222222222",
        &bob.device.credential.account,
    );
    let about = report(
        "33333333-3333-4333-8333-333333333333",
        &alice.device.credential.account,
    );
    assert_eq!(
        session_call(
            &s,
            &alice.device,
            &alice.session,
            "POST",
            "/v2/report",
            &sent
        )
        .await,
        200
    );
    assert_eq!(
        session_call(&s, &bob.device, &bob.session, "POST", "/v2/report", &about).await,
        200
    );
    let (status, _) = session_json(
        &s,
        &alice.device,
        &alice.session,
        "/v3/account/delete",
        &json!({"name": "alice_rdel"}),
    )
    .await;
    assert_eq!(status, 200);
    let mine = [alice.device.credential.account.as_str()];
    assert_eq!(
        count(
            &s,
            "SELECT count(*) FROM ss_reports WHERE reporter=ANY($1)",
            &mine
        )
        .await,
        0
    );
    assert_eq!(
        count(
            &s,
            "SELECT count(*) FROM ss_reports WHERE reported=ANY($1)",
            &mine
        )
        .await,
        1
    );
    // The operator still sees whom the kept report is about, nobody is
    // banned by it, and the link ends with the report's retention.
    let reported = || async {
        let mut seen = Vec::new();
        paranoid_server::reports::each(&s.db, 100, |r| seen.push(r["reported"].clone()))
            .await
            .unwrap();
        seen
    };
    assert_eq!(reported().await, [json!("alice_rdel")]);
    let again = user("alice_rdel");
    s.registry.register(&again);
    assert_eq!(
        call(&s, &again, &device(), Purpose::Enroll, "0", &op())
            .await
            .0,
        200,
        "a report alone bans nobody"
    );
    // A report filed after the deletion is refused: there is no member
    // left to moderate, and the kept name does not last longer for it.
    let until_before: i64 = sqlx::query_scalar("SELECT until FROM ss_report_subjects")
        .fetch_one(&s.db)
        .await
        .unwrap();
    let late = report(
        "66666666-6666-4666-8666-666666666666",
        &alice.device.credential.account,
    );
    assert_eq!(
        session_call(&s, &bob.device, &bob.session, "POST", "/v2/report", &late).await,
        410
    );
    let until_after: i64 = sqlx::query_scalar("SELECT until FROM ss_report_subjects")
        .fetch_one(&s.db)
        .await
        .unwrap();
    assert_eq!(until_before, until_after);
    // The link ends with the report's retention.
    sqlx::query("UPDATE ss_report_subjects SET until=1")
        .execute(&s.db)
        .await
        .unwrap();
    assert_eq!(
        reported().await,
        [json!(alice.device.credential.account.clone())]
    );
    sqlx::query("UPDATE ss_report_subjects SET until=9999999999")
        .execute(&s.db)
        .await
        .unwrap();
    // When the reporter deletes its own account, its reports and the name
    // kept for them go too.
    let (status, _) = session_json(
        &s,
        &bob.device,
        &bob.session,
        "/v3/account/delete",
        &json!({"name": "bob_rdel"}),
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(
        count(
            &s,
            "SELECT count(*) FROM ss_report_subjects WHERE account=ANY($1)",
            &mine
        )
        .await,
        0
    );
    assert!(reported().await.is_empty());
}

#[tokio::test]
async fn a_kept_name_lasts_as_long_as_the_reports_left_about_it() {
    let s = server().await;
    let subject = member(&s, "sam_rdel").await;
    let older = member(&s, "olga_rdel").await;
    let newer = member(&s, "nina_rdel").await;
    let report = |id: &str| {
        json!({"id": id, "account": subject.device.credential.account, "reason": "spam",
            "comment": "x", "messages": [{"from": "reported", "phone_time": 1, "text": "hi"}]})
        .to_string()
    };
    for (who, id) in [
        (&older, "44444444-4444-4444-8444-444444444444"),
        (&newer, "55555555-5555-4555-8555-555555555555"),
    ] {
        assert_eq!(
            session_call(
                &s,
                &who.device,
                &who.session,
                "POST",
                "/v2/report",
                &report(id)
            )
            .await,
            200
        );
    }
    sqlx::query(
        "UPDATE ss_reports SET created=1000 WHERE report_id='44444444-4444-4444-8444-444444444444'",
    )
    .execute(&s.db)
    .await
    .unwrap();
    for (who, name) in [(&subject, "sam_rdel"), (&newer, "nina_rdel")] {
        let (status, _) = session_json(
            &s,
            &who.device,
            &who.session,
            "/v3/account/delete",
            &json!({"name": name}),
        )
        .await;
        assert_eq!(status, 200);
    }
    let until: i64 = sqlx::query_scalar("SELECT until FROM ss_report_subjects WHERE account=$1")
        .bind(&subject.device.credential.account)
        .fetch_one(&s.db)
        .await
        .unwrap();
    assert_eq!(
        until,
        1000 + 90 * 24 * 3600,
        "only the older report is left"
    );
}

/// ADR-0089: an invitation may name a stay. Its people get an end, which
/// they and the administrator are told; when it comes the account is
/// deleted and no invitation admits the nickname again.
#[tokio::test]
async fn an_invitation_with_a_stay_gives_its_people_an_end() {
    let admin_user = user("admin_stay");
    let s = closed_server(&admin_user).await;
    let health: Value = s
        .http
        .get(format!("{}/health", s.url))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(health["stays"], "stay-v1");
    let admin = administrator_of(&s, admin_user).await;
    for body in [
        json!({"stay": 0}),
        json!({"stay": 366}),
        json!({"stay": null}),
        json!({"stay": "7"}),
        json!({"stay": 1.5}),
    ] {
        let (status, v) = invite_many(&s, &admin, body.clone()).await;
        assert_eq!(
            (status, v["error"].as_str()),
            (400, Some("invalid_envelope")),
            "{body}"
        );
    }
    let before = db_clock(&s).await;
    let (status, v) = invite_many(&s, &admin, json!({"people": 5, "stay": 7})).await;
    assert_eq!((status, v["stay"].as_i64()), (200, Some(7)), "{v}");
    let (staying, stay_code) = (
        v["invitation"].as_str().unwrap().to_owned(),
        v["code"].as_str().unwrap().to_owned(),
    );
    let (plain, plain_code) = invite(&s, &admin).await;
    let (status, v) = post(&s, "/v3/invitation/inspect", &json!({"code": stay_code})).await;
    assert_eq!((status, &v["stay"]), (200, &json!(7)), "{v}");
    let (status, v) = post(&s, "/v3/invitation/inspect", &json!({"code": plain_code})).await;
    assert_eq!((status, &v["stay"]), (200, &Value::Null), "{v}");
    let list = invitations(&s, &admin).await;
    assert_eq!(listed(&list, &staying)["stay"], 7);
    assert_eq!(listed(&list, &plain)["stay"], Value::Null);

    // A build from before stays would admit a member without an end: the
    // table gives it no place of such an invitation.
    let old = sqlx::query("UPDATE id_invitations SET taken=taken+1 WHERE invitation=$1")
        .bind(&staying)
        .execute(&s.db)
        .await;
    assert!(old.is_err(), "a place is taken only with the end written");
    // Nor does one from before places, which writes its member into an
    // invitation for one person.
    let (status, v) = invite_many(&s, &admin, json!({"stay": 7})).await;
    assert_eq!(status, 200, "{v}");
    let older = sqlx::query(
        "UPDATE id_invitations SET state='used', membership=(SELECT membership FROM id_memberships WHERE name='admin_stay'), used=1 WHERE invitation=$1 AND state='open'",
    )
    .bind(v["invitation"].as_str().unwrap())
    .execute(&s.db)
    .await;
    assert!(
        older.is_err_and(|e| e.to_string().contains("stay")),
        "an invitation for one is used only with the end written"
    );

    let (bob, carol) = (user("bob_stay"), user("carol_stay"));
    s.registry.register(&bob);
    s.registry.register(&carol);
    let (bob_device, carol_device) = (device(), device());
    // An app that knows stays names the one the person was shown: another
    // than the invitation's admits nobody and takes no place, the same does.
    let rpc = s.registry.calls.load(Ordering::SeqCst);
    for (code, stay) in [
        (&stay_code, Value::Null),
        (&stay_code, json!(8)),
        (&plain_code, json!(7)),
    ] {
        let (status, v) = enroll_shown(&s, &bob, &bob_device, code, stay).await;
        assert_eq!((status, v["error"].as_str()), (409, Some("stay_differs")));
    }
    for bad in ["", "0", "07", "366", "7d", "seven", "null"] {
        let (status, v) = enroll_shown_header(&s, &bob, &bob_device, &stay_code, &[bad]).await;
        assert_eq!(
            (status, v["error"].as_str()),
            (400, Some("invalid_envelope")),
            "{bad:?}"
        );
    }
    // Said twice, it says nothing certain.
    let (status, v) = enroll_shown_header(&s, &bob, &bob_device, &stay_code, &["7", "none"]).await;
    assert_eq!(
        (status, v["error"].as_str()),
        (400, Some("invalid_envelope"))
    );
    assert_eq!(s.registry.calls.load(Ordering::SeqCst), rpc);
    let (status, v) = enroll_shown(&s, &bob, &bob_device, &stay_code, json!(7)).await;
    assert_eq!(status, 200, "{v}");
    let (status, v) = enroll_invited(&s, &carol, &carol_device, &plain_code).await;
    assert_eq!(status, 200, "{v}");
    let after = db_clock(&s).await;
    let (_, st) = call(&s, &bob, &bob_device, Purpose::Status, "0", &op()).await;
    let leaves = st["leaves"].as_i64().expect("the member is told its end");
    assert!(
        (before + 7 * 86400..=after + 7 * 86400).contains(&leaves),
        "{st}"
    );
    let (_, st) = call(&s, &carol, &carol_device, Purpose::Status, "0", &op()).await;
    assert_eq!(
        (st["mode"].as_str(), st.get("leaves")),
        (Some("active"), Some(&Value::Null)),
        "no end is said expressly"
    );
    let (status, v) = member_list(&s, &admin.device, &admin.session).await;
    assert_eq!(status, 200, "{v}");
    let ends: Vec<(&str, Option<i64>)> = v["members"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| (m["name"].as_str().unwrap(), m["leaves"].as_i64()))
        .collect();
    assert_eq!(
        ends,
        [
            ("admin_stay", None),
            ("bob_stay", Some(leaves)),
            ("carol_stay", None)
        ]
    );

    // A new phone keeps the end.
    let bob_new = device();
    let (status, v) = call(&s, &bob, &bob_new, Purpose::Replace, "1", &op()).await;
    assert_eq!(status, 200, "{v}");
    let (_, st) = call(&s, &bob, &bob_new, Purpose::Status, "0", &op()).await;
    assert_eq!(st["leaves"].as_i64(), Some(leaves), "{st}");

    // Before the end nobody goes.
    let ended = paranoid_server::end_stays(&s.db).await.unwrap();
    assert!(ended.is_empty());
    assert_eq!(v2_status(&s, &bob_new).await, 200);
    // A member with an end made the administrator loses it for good.
    paranoid_server::start_administrator(&s.db, &record_of("bob_stay"))
        .await
        .unwrap();
    let (_, st) = call(&s, &bob, &bob_new, Purpose::Status, "0", &op()).await;
    assert_eq!(st.get("leaves"), Some(&Value::Null), "{st}");
    sqlx::query("UPDATE id_memberships SET leaves=$1 WHERE name='bob_stay'")
        .bind(leaves)
        .execute(&s.db)
        .await
        .unwrap();
    // (That start also revoked the invitations of the one who is the
    // administrator here.)
    sqlx::query("UPDATE id_invitations SET state='open' WHERE state='revoked'")
        .execute(&s.db)
        .await
        .unwrap();

    // The end has come: the account is deleted, as by the member, and the
    // others stay.
    sqlx::query("UPDATE id_memberships SET leaves=$1 WHERE name='bob_stay'")
        .bind(before - 1)
        .execute(&s.db)
        .await
        .unwrap();
    let ended = paranoid_server::end_stays(&s.db).await.unwrap();
    assert!(ended.contains(&bob_new.credential.account), "{ended:?}");
    assert!(ended.contains(&bob_device.credential.account), "{ended:?}");
    let (_, st) = call(&s, &bob, &bob_new, Purpose::Status, "0", &op()).await;
    assert_eq!(st["mode"], "absent", "{st}");
    assert_ne!(v2_status(&s, &bob_new).await, 200);
    assert_eq!(v2_status(&s, &carol_device).await, 200);
    let left: i64 = sqlx::query_scalar("SELECT count(*) FROM id_memberships WHERE name='bob_stay'")
        .fetch_one(&s.db)
        .await
        .unwrap();
    assert_eq!(left, 0);
    // No invitation admits the nickname again, this one or a new one;
    // the registry is not asked.
    let (status, v) = invite_many(&s, &admin, json!({"stay": 30})).await;
    assert_eq!(status, 200, "{v}");
    let other_code = v["code"].as_str().unwrap().to_owned();
    let rpc = s.registry.calls.load(Ordering::SeqCst);
    for code in [&stay_code, &other_code] {
        let (status, v) = enroll_invited(&s, &bob, &device(), code).await;
        assert_eq!((status, v["error"].as_str()), (403, Some("not_admitted")));
    }
    assert_eq!(s.registry.calls.load(Ordering::SeqCst), rpc);
    let taken: i64 = sqlx::query_scalar("SELECT taken FROM id_invitations WHERE invitation=$1")
        .bind(&staying)
        .fetch_one(&s.db)
        .await
        .unwrap();
    assert_eq!(taken, 1, "a refused enrollment takes no place");

    // Deleting the account starts no new stay either.
    let dave = user("dave_stay");
    s.registry.register(&dave);
    let dave_device = device();
    // An app from before stays says nothing and is admitted, with the end.
    let (status, v) = enroll_invited(&s, &dave, &dave_device, &stay_code).await;
    assert_eq!(status, 200, "{v}");
    let session = open_session(&s, &dave_device).await;
    let (status, v) = session_json(
        &s,
        &dave_device,
        &session,
        "/v3/account/delete",
        &json!({"name": "dave_stay"}),
    )
    .await;
    assert_eq!((status, v), (200, json!({"deleted": true})));
    let (status, v) = enroll_invited(&s, &dave, &device(), &stay_code).await;
    assert_eq!((status, v["error"].as_str()), (403, Some("not_admitted")));
    // Nor does the operator's deletion, of a member the administrator
    // removed before the end.
    let erin = user("erin_stay");
    s.registry.register(&erin);
    let (status, v) = enroll_shown(&s, &erin, &device(), &stay_code, json!(7)).await;
    assert_eq!(status, 200, "{v}");
    let (status, v) = member_remove(&s, &admin, "erin_stay").await;
    assert_eq!(status, 200, "{v}");
    sqlx::query("UPDATE id_memberships SET leaves=$1 WHERE name='erin_stay'")
        .bind(before - 1)
        .execute(&s.db)
        .await
        .unwrap();
    let ended = paranoid_server::end_stays(&s.db).await.unwrap();
    assert!(ended.is_empty(), "a removed member stays removed");
    let (status, v) = enroll_invited(&s, &erin, &device(), &stay_code).await;
    assert_eq!(
        (status, v["error"].as_str()),
        (403, Some("membership_banned"))
    );
    assert!(
        paranoid_server::account_deletion::delete_by_name(&s.db, "erin_stay")
            .await
            .unwrap()
    );
    let (status, v) = enroll_invited(&s, &erin, &device(), &stay_code).await;
    assert_eq!((status, v["error"].as_str()), (403, Some("not_admitted")));
    // A member without an end who deletes the account is remembered by
    // nothing.
    let session = open_session(&s, &carol_device).await;
    let (status, _) = session_json(
        &s,
        &carol_device,
        &session,
        "/v3/account/delete",
        &json!({"name": "carol_stay"}),
    )
    .await;
    assert_eq!(status, 200);
    let spent: Vec<String> =
        sqlx::query_scalar("SELECT identity FROM id_stays_spent ORDER BY identity")
            .fetch_all(&s.db)
            .await
            .unwrap();
    let mut expected = vec![
        record_of("bob_stay"),
        record_of("dave_stay"),
        record_of("erin_stay"),
    ];
    expected.sort();
    assert_eq!(spent, expected);
    // Nor does an invitation without a stay admit such a nickname.
    let (personal, personal_code) = invite(&s, &admin).await;
    let (status, v) = enroll_invited(&s, &bob, &device(), &personal_code).await;
    assert_eq!((status, v["error"].as_str()), (403, Some("not_admitted")));
    assert_eq!(
        listed(&invitations(&s, &admin).await, &personal)["state"],
        "open"
    );
    // The table itself takes no membership for such an address, whatever
    // build of the server writes it.
    let refused = sqlx::query("INSERT INTO id_memberships(membership,identity) VALUES('m',$1)")
        .bind(record_of("bob_stay"))
        .execute(&s.db)
        .await
        .unwrap_err();
    assert!(refused.to_string().contains("stay"), "{refused}");
}

/// ADR-0089: an invited enrollment of an app that says what the person was
/// shown: the days of the stay, or null for none.
async fn enroll_shown(s: &Server, u: &User, d: &Identity, code: &str, stay: Value) -> (u16, Value) {
    let shown = stay
        .as_i64()
        .map_or("none".to_owned(), |days| days.to_string());
    enroll_shown_header(s, u, d, code, &[&shown]).await
}

async fn enroll_shown_header(
    s: &Server,
    u: &User,
    d: &Identity,
    code: &str,
    shown: &[&str],
) -> (u16, Value) {
    let (status, ch) = challenge(s, &request(u, d, Purpose::Enroll, "0", &op())).await;
    assert_eq!(status, 200, "challenge rejected: {ch}");
    let mut proof = proofs(u, d, &ch);
    proof["invitation"] = json!(code);
    // Stay under the shared 8 auth-requests/second ingress window.
    tokio::time::sleep(std::time::Duration::from_millis(140)).await;
    let mut asked = s.http.post(format!("{}{}", s.url, Purpose::Enroll.path()));
    for shown in shown {
        asked = asked.header("Paranoid-Shown-Stay", *shown);
    }
    let response = asked.json(&proof).send().await.unwrap();
    let status = response.status().as_u16();
    (status, response.json().await.unwrap_or(Value::Null))
}

/// The database's clock, in seconds.
async fn db_clock(s: &Server) -> i64 {
    sqlx::query_scalar("SELECT floor(extract(epoch FROM clock_timestamp()))::bigint")
        .fetch_one(&s.db)
        .await
        .unwrap()
}

async fn member_list(
    s: &Server,
    device: &Identity,
    session: &paranoid_key_protocol::SessionV2,
) -> (u16, Value) {
    member_page(s, device, session, None).await
}

async fn member_page(
    s: &Server,
    device: &Identity,
    session: &paranoid_key_protocol::SessionV2,
    after: Option<&str>,
) -> (u16, Value) {
    session_json(
        s,
        device,
        session,
        "/v3/admin/member/list",
        &json!({"after": after}),
    )
    .await
}

async fn member_remove(s: &Server, admin: &Member, name: &str) -> (u16, Value) {
    session_json(
        s,
        &admin.device,
        &admin.session,
        "/v3/admin/member/remove",
        &json!({"name": name}),
    )
    .await
}

#[tokio::test]
async fn the_administrator_removes_a_member_for_good() {
    let admin = user("admin_rm");
    let s = closed_server(&admin).await;
    let admin = administrator_of(&s, admin).await;
    let (invitation, code) = invite(&s, &admin).await;
    let bob = user("bob_rm");
    s.registry.register(&bob);
    let bob_device = device();
    let (status, v) = enroll_invited(&s, &bob, &bob_device, &code).await;
    assert_eq!(status, 200, "{v}");
    let bob_session = open_session(&s, &bob_device).await;
    let members = |v: &Value| -> Vec<(String, bool)> {
        v["members"]
            .as_array()
            .unwrap()
            .iter()
            .map(|m| {
                (
                    m["name"].as_str().unwrap().to_owned(),
                    m["administrator"].as_bool().unwrap(),
                )
            })
            .collect()
    };
    let (status, v) = member_list(&s, &admin.device, &admin.session).await;
    assert_eq!(status, 200, "{v}");
    assert_eq!(
        members(&v),
        [("admin_rm".to_owned(), true), ("bob_rm".to_owned(), false)]
    );
    // A member who is not the administrator sees no list and removes nobody.
    let (status, v) = member_list(&s, &bob_device, &bob_session).await;
    assert_eq!(
        (status, v["error"].as_str()),
        (403, Some("not_administrator"))
    );
    let (status, v) = session_json(
        &s,
        &bob_device,
        &bob_session,
        "/v3/admin/member/remove",
        &json!({"name": "admin_rm"}),
    )
    .await;
    assert_eq!(
        (status, v["error"].as_str()),
        (403, Some("not_administrator"))
    );
    // The administrator is not removable, and a stranger's name is nobody.
    let (status, v) = member_remove(&s, &admin, "admin_rm").await;
    assert_eq!(
        (status, v["error"].as_str()),
        (409, Some("member_is_administrator"))
    );
    let (status, v) = member_remove(&s, &admin, "nobody_rm").await;
    assert_eq!((status, v["error"].as_str()), (404, Some("member_unknown")));

    // Removing Bob cuts his phone off at once, and what waited for it goes.
    let bob_account = &bob_device.credential.account;
    let (status, v) = send_message(&s, &admin.device, bob_account).await;
    assert_eq!(status, 200, "{v}");
    assert_eq!(waiting_for(&s, bob_account).await.len(), 1);
    let (status, v) = member_remove(&s, &admin, "bob_rm").await;
    assert_eq!(status, 200, "{v}");
    assert_eq!(waiting_for(&s, bob_account).await, []);
    assert_eq!(v, json!({"name":"bob_rm","state":"removed"}));
    let (status, _) = search(&s, &bob_device, &bob_session, "", None).await;
    assert_eq!(status, 401, "the removed member's session is gone");
    assert_eq!(v2_status(&s, &bob_device).await, 401);
    let (status, v) = member_list(&s, &admin.device, &admin.session).await;
    assert_eq!(status, 200, "{v}");
    assert_eq!(members(&v), [("admin_rm".to_owned(), true)]);
    let (status, v) = member_remove(&s, &admin, "bob_rm").await;
    assert_eq!((status, v["error"].as_str()), (404, Some("member_unknown")));
    // The invitation's history still says who used it.
    assert_eq!(
        listed(&invitations(&s, &admin).await, &invitation)["name"],
        "bob_rm"
    );

    // Nothing can be delivered to the removed member any more, and a sender is told
    // so for good (a refusal as final as for a replaced phone), not asked to repeat:
    // an envelope for Bob must not hold up what the sender has for others.
    let (status, v) = send_message(&s, &admin.device, &bob_device.credential.account).await;
    assert_eq!(
        (status, v["error"].as_str()),
        (409, Some("recipient_removed"))
    );
    let dave = user("dave_rm");
    s.registry.register(&dave);
    let dave_device = device();
    let (_, dave_code) = invite(&s, &admin).await;
    let (status, v) = enroll_invited(&s, &dave, &dave_device, &dave_code).await;
    assert_eq!(status, 200, "{v}");
    let (status, v) = send_message(&s, &admin.device, &dave_device.credential.account).await;
    assert_eq!(status, 200, "{v}");

    // For good: neither his phone, nor a new phone, nor a new invitation brings
    // that nickname back.
    let (status, v) = call(&s, &bob, &bob_device, Purpose::Status, "0", &op()).await;
    assert_eq!((status, v["mode"].as_str()), (200, Some("banned")));
    let (_, again) = invite(&s, &admin).await;
    let (status, v) = enroll_invited(&s, &bob, &device(), &again).await;
    assert_eq!(
        (status, v["error"].as_str()),
        (403, Some("membership_banned"))
    );
    let (status, v) = call(&s, &bob, &device(), Purpose::Replace, "1", &op()).await;
    assert_eq!(
        (status, v["error"].as_str()),
        (403, Some("membership_banned"))
    );
    // The refused attempt did not use the new invitation up.
    let carol = user("carol_rm");
    s.registry.register(&carol);
    let (status, v) = enroll_invited(&s, &carol, &device(), &again).await;
    assert_eq!(status, 200, "{v}");
}

/// A server has no member cap: the list comes a page at a time, and the last of
/// more than a thousand members can be found and removed without touching the rest.
#[tokio::test]
async fn every_member_of_a_large_server_can_be_found_and_removed() {
    let admin = user("admin_big");
    let s = closed_server(&admin).await;
    let admin = administrator_of(&s, admin).await;
    for n in 0..1000 {
        synthetic_member(&s, &format!("member_{n:04}")).await;
    }
    let active = "SELECT count(*) FROM id_memberships WHERE state='active'";
    let before: i64 = sqlx::query_scalar(active).fetch_one(&s.db).await.unwrap();
    assert_eq!(before, 1001);

    let (mut seen, mut after, mut pages) = (Vec::new(), None::<String>, 0);
    loop {
        let (status, v) = member_page(&s, &admin.device, &admin.session, after.as_deref()).await;
        assert_eq!(status, 200, "{v}");
        let page = v["members"].as_array().unwrap();
        assert!(!page.is_empty() && page.len() <= 100, "{}", page.len());
        seen.extend(page.iter().map(|m| m["name"].as_str().unwrap().to_owned()));
        pages += 1;
        match v["next"].as_str() {
            Some(next) => after = Some(next.to_owned()),
            None => break,
        }
    }
    assert_eq!((seen.len(), pages), (1001, 11));
    let mut sorted = seen.clone();
    sorted.sort();
    sorted.dedup();
    assert_eq!(sorted, seen, "each member once, by nickname");
    // The last nickname of the last page.
    assert_eq!(seen.last().map(String::as_str), Some("member_0999"));
    let (status, v) = member_remove(&s, &admin, "member_0999").await;
    assert_eq!(status, 200, "{v}");
    let left: i64 = sqlx::query_scalar(active).fetch_one(&s.db).await.unwrap();
    assert_eq!(left, 1000);
    let removed: String =
        sqlx::query_scalar("SELECT name FROM id_memberships WHERE state='banned'")
            .fetch_one(&s.db)
            .await
            .unwrap();
    assert_eq!(removed, "member_0999");
    // A malformed cursor is refused.
    let (status, _) = member_page(&s, &admin.device, &admin.session, Some("Not A Name")).await;
    assert_eq!(status, 400);
}

#[tokio::test]
async fn deletion_removes_only_the_members_relay_push_handles() {
    let s = server().await;
    let alice = member(&s, "alice_push").await;
    let bob = member(&s, "bob_push").await;
    sqlx::query("CREATE TABLE IF NOT EXISTS ss_push_handles(account TEXT NOT NULL REFERENCES ss_accounts(account),kind TEXT NOT NULL CHECK(kind IN ('message','call')),device TEXT NOT NULL REFERENCES ss_devices(device),handle TEXT NOT NULL CHECK(octet_length(handle) BETWEEN 1 AND 6000),updated BIGINT NOT NULL CHECK(updated>0),PRIMARY KEY(account,kind))")
        .execute(&s.db)
        .await
        .unwrap();
    for (who, kind) in [(&alice, "message"), (&alice, "call"), (&bob, "message")] {
        sqlx::query("INSERT INTO ss_push_handles VALUES($1,$2,$3,'h',1)")
            .bind(&who.device.credential.account)
            .bind(kind)
            .bind(&who.device.credential.device)
            .execute(&s.db)
            .await
            .unwrap();
    }
    let (status, v) = session_json(
        &s,
        &alice.device,
        &alice.session,
        "/v3/account/delete",
        &json!({"name": "alice_push"}),
    )
    .await;
    assert_eq!((status, v), (200, json!({"deleted": true})));
    let left = |account: String| {
        let db = s.db.clone();
        async move {
            sqlx::query_scalar::<_, i64>("SELECT count(*) FROM ss_push_handles WHERE account=$1")
                .bind(account)
                .fetch_one(&db)
                .await
                .unwrap()
        }
    };
    assert_eq!(left(alice.device.credential.account.clone()).await, 0);
    assert_eq!(left(bob.device.credential.account.clone()).await, 1);
    // The operator's deletion goes through the same erase.
    assert!(
        paranoid_server::account_deletion::delete_by_name(&s.db, "bob_push")
            .await
            .unwrap()
    );
    assert_eq!(left(bob.device.credential.account.clone()).await, 0);
}

#[tokio::test]
async fn the_administrator_sees_the_host_and_nobody_else_does() {
    let admin = user("admin_host");
    let s = closed_server(&admin).await;
    let admin = administrator_of(&s, admin).await;
    let (_, code) = invite(&s, &admin).await;
    let (_, _open) = invite(&s, &admin).await;
    let bob = user("bob_host");
    s.registry.register(&bob);
    let bob_device = device();
    let (status, v) = enroll_invited(&s, &bob, &bob_device, &code).await;
    assert_eq!(status, 200, "{v}");

    let (status, v) = session_json(
        &s,
        &admin.device,
        &admin.session,
        "/v3/admin/server/status",
        &json!({}),
    )
    .await;
    assert_eq!(status, 200, "{v}");
    assert_eq!(v["release"], paranoid_server::RELEASE);
    // Totals of people only, never one member's activity.
    assert_eq!(
        (&v["members"], &v["invitations"], &v["reports"]),
        (&json!(2), &json!(1), &json!(0))
    );
    // People connected now (the administrator at least) and how many the
    // server lets connect; this server was not started with a measured host.
    let (online, limit) = (
        v["online"].as_u64().unwrap(),
        v["online_limit"].as_u64().unwrap(),
    );
    assert!((1..=2).contains(&online) && limit >= online, "{v}");
    assert!(v["capacity"].is_null(), "{v}");
    // The host this test runs on.
    assert!(v["cores"].as_u64().unwrap() >= 1, "{v}");
    let (total, available) = (
        v["memory"]["total"].as_u64().unwrap(),
        v["memory"]["available"].as_u64().unwrap(),
    );
    assert!(total > 0 && available <= total, "{v}");
    let (total, free) = (
        v["disk"]["total"].as_u64().unwrap(),
        v["disk"]["free"].as_u64().unwrap(),
    );
    assert!(total > 0 && free <= total, "{v}");
    assert!(v["disk"]["data"].as_u64().unwrap() > 0, "{v}");
    assert!((0.0..=1.0).contains(&v["cpu"].as_f64().unwrap()), "{v}");
    let now = v["now"].as_i64().unwrap();
    assert!(v["started"].as_i64().unwrap() <= now && v["boot"].as_i64().unwrap() <= now);
    assert!(v["system"].is_string() && v["restart_required"].is_boolean());
    // This server has neither a voice relay nor a push relay.
    assert_eq!((&v["calls"], &v["wake"]), (&json!("off"), &json!("off")));
    for key in ["in", "out"] {
        assert!(v["network"][key].as_f64().unwrap() >= 0.0, "{v}");
    }

    // Charts come from the stored samples: five-minute steps for a day,
    // hours for a week.
    let at = now - now % 3600 - 3600;
    for (offset, cpu, rx) in [(0i64, 0.2f32, 100i64), (300, 0.4, 300)] {
        sqlx::query(
            "INSERT INTO id_status_samples(at,cpu,memory,disk,rx,tx) VALUES($1,$2,0.5,0.25,$3,$3)",
        )
        .bind(at + offset)
        .bind(cpu)
        .bind(rx)
        .execute(&s.db)
        .await
        .unwrap();
    }
    sqlx::query(
        "INSERT INTO id_status_samples(at,cpu,memory,disk,rx,tx) VALUES($1,0.9,0.9,0.9,7,7)",
    )
    .bind(now - 8 * 24 * 3600)
    .execute(&s.db)
    .await
    .unwrap();
    let history = |range: &'static str| {
        let (s, admin) = (&s, &admin);
        async move {
            session_json(
                s,
                &admin.device,
                &admin.session,
                "/v3/admin/server/history",
                &json!({"range": range}),
            )
            .await
        }
    };
    let (status, day) = history("day").await;
    assert_eq!(status, 200, "{day}");
    assert_eq!(day["step"], 300);
    let points = day["points"].as_array().unwrap();
    assert_eq!(points.len(), 2, "{day}");
    assert_eq!((&points[0][0], &points[0][4]), (&json!(at), &json!(100)));
    let (status, week) = history("week").await;
    assert_eq!(status, 200, "{week}");
    assert_eq!(week["step"], 3600);
    let points = week["points"].as_array().unwrap();
    assert_eq!(points.len(), 1, "one hour holds both samples: {week}");
    assert_eq!((&points[0][0], &points[0][4]), (&json!(at), &json!(400)));
    assert!(
        (points[0][1].as_f64().unwrap() - 0.3).abs() < 1e-6,
        "{week}"
    );
    let (status, v) = history("year").await;
    assert_eq!(
        (status, v["error"].as_str()),
        (400, Some("invalid_envelope"))
    );
    // The day's traffic in the status is the sum of the day's samples.
    let (_, v) = session_json(
        &s,
        &admin.device,
        &admin.session,
        "/v3/admin/server/status",
        &json!({}),
    )
    .await;
    assert_eq!(v["network"]["day"]["received"], 400, "{v}");

    // «30 days» is the last 30 days to the sample, whatever the date is: a
    // sample just inside the window counts, one just outside does not, and a
    // sample without a disk or memory reading stays without one.
    for (at, rx) in [
        (now - 30 * 24 * 3600 + 120, 5000i64),
        (now - 30 * 24 * 3600 - 120, 70000),
    ] {
        sqlx::query(
            "INSERT INTO id_status_samples(at,cpu,memory,disk,rx,tx) VALUES($1,0.1,NULL,NULL,$2,0)",
        )
        .bind(at)
        .bind(rx)
        .execute(&s.db)
        .await
        .unwrap();
    }
    let (_, v) = session_json(
        &s,
        &admin.device,
        &admin.session,
        "/v3/admin/server/status",
        &json!({}),
    )
    .await;
    // 400 of the day, 7 of eight days ago, 5000 just inside the window.
    assert_eq!(v["network"]["month"]["received"], 5407, "{v}");
    sqlx::query(
        "INSERT INTO id_status_samples(at,cpu,memory,disk,rx,tx) VALUES($1,0.5,NULL,NULL,1,1)",
    )
    .bind(now - 30)
    .execute(&s.db)
    .await
    .unwrap();
    let (_, day) = history("day").await;
    let last = day["points"].as_array().unwrap().last().unwrap().clone();
    assert_eq!((&last[2], &last[3]), (&Value::Null, &Value::Null), "{day}");

    // A member who is not the administrator learns nothing about the host.
    let bob_session = open_session(&s, &bob_device).await;
    for (path, body) in [
        ("/v3/admin/server/status", json!({})),
        ("/v3/admin/server/history", json!({"range": "day"})),
    ] {
        let (status, v) = session_json(&s, &bob_device, &bob_session, path, &body).await;
        assert_eq!(
            (status, v["error"].as_str()),
            (403, Some("not_administrator")),
            "{path}"
        );
    }
}

#[tokio::test]
async fn an_open_server_has_no_host_view() {
    let s = server().await;
    let alice = user("alice_host");
    s.registry.register(&alice);
    let d = device();
    let (status, v) = call(&s, &alice, &d, Purpose::Enroll, "0", &op()).await;
    assert_eq!(status, 200, "{v}");
    let session = open_session(&s, &d).await;
    let (status, v) = session_json(&s, &d, &session, "/v3/admin/server/status", &json!({})).await;
    assert_eq!(
        (status, v["error"].as_str()),
        (403, Some("not_administrator"))
    );
}

/// The same nickname on another device: a new key, as the words leave it in the
/// registry record after a recovery.
fn recovered(u: &User) -> User {
    User {
        owner: Ed25519SecretKey::new(),
        name: u.name.clone(),
    }
}

/// `call` for a given generation of the nickname's registry record.
async fn call_at(
    s: &Server,
    u: &User,
    d: &Identity,
    purpose: Purpose,
    generation: &str,
    record_generation: u64,
) -> (u16, Value) {
    let r = request_at(u, d, purpose, generation, &op(), record_generation);
    let (status, ch) = challenge(s, &r).await;
    assert_eq!(status, 200, "challenge rejected: {ch}");
    post(s, purpose.path(), &proofs(u, d, &ch)).await
}

/// ADR-0027: after the words moved the nickname to a new device key, that device
/// takes the membership over. It cannot see the membership before the registry has
/// proved its key, so it enrolls; the old device is revoked.
#[tokio::test]
async fn a_recovered_nickname_takes_its_membership_over_on_a_new_device() {
    let s = server().await;
    let alice = user("alice_moves");
    s.registry.register(&alice);
    let old = device();
    let (status, v) = call(&s, &alice, &old, Purpose::Enroll, "0", &op()).await;
    assert_eq!(status, 200, "{v}");
    assert_eq!(v2_status(&s, &old).await, 200);

    // The words name a new device key: generation 2 of the record.
    let moved = recovered(&alice);
    s.registry.record(&moved, 2);
    // To the new key the membership does not exist yet.
    let (status, v) = call_at(&s, &moved, &device(), Purpose::Inspect, "0", 2).await;
    assert_eq!(
        (status, v),
        (200, json!({"mode":"absent","generation":"0"}))
    );
    // The old key, which the registry no longer names, proves nothing any more.
    let (status, v) = call(&s, &alice, &device(), Purpose::Replace, "1", &op()).await;
    assert_eq!(
        (status, v["error"].as_str()),
        (403, Some("identity_invalid"))
    );
    assert_eq!(v2_status(&s, &old).await, 200, "nothing changed so far");

    let new = device();
    let (status, v) = call_at(&s, &moved, &new, Purpose::Enroll, "0", 2).await;
    assert_eq!(status, 200, "{v}");
    assert_eq!(v["generation"], "2");
    assert_eq!(v2_status(&s, &new).await, 200);
    assert_ne!(v2_status(&s, &old).await, 200, "the old device is out");
    let bound: (String, i64) = sqlx::query_as(
        "SELECT owner,record_generation FROM id_memberships WHERE name='alice_moves'",
    )
    .fetch_one(&s.db)
    .await
    .unwrap();
    assert_eq!(
        bound,
        (base58_encode(moved.owner.public_key().as_bytes()), 2)
    );
    // The new key now sees its membership and replaces its own phone as before.
    let (_, v) = call_at(&s, &moved, &device(), Purpose::Inspect, "0", 2).await;
    assert_eq!(v, json!({"mode":"active","generation":"2"}));
    let (status, v) = call_at(&s, &moved, &device(), Purpose::Replace, "2", 2).await;
    assert_eq!(status, 200, "{v}");
    assert_eq!(v["generation"], "3");
}

/// The feed saw the record move on and revoked the device. A login of that
/// device whose registry proof is still of the earlier generation, read from
/// a node that lags behind, does not bring it back; the device the registry
/// names now gets in.
#[tokio::test]
async fn a_proof_older_than_what_the_feed_saw_does_not_revive_a_revoked_device() {
    let s = server().await;
    let alice = user("alice_floor");
    s.registry.register(&alice);
    let (status, v) = call_at(&s, &alice, &device(), Purpose::Enroll, "0", 1).await;
    assert_eq!(status, 200, "{v}");
    // What the feed does when it finds generation 2 with another device.
    sqlx::query("UPDATE id_memberships SET record_floor=2 WHERE name='alice_floor'")
        .execute(&s.db)
        .await
        .unwrap();
    // The fake registry still proves generation 1 for the old key.
    for purpose in [Purpose::Replace, Purpose::Enroll] {
        let generation = if purpose == Purpose::Replace {
            "1"
        } else {
            "0"
        };
        let (status, v) = call_at(&s, &alice, &device(), purpose, generation, 1).await;
        assert_eq!(
            (status, v["error"].as_str()),
            (409, Some("record_superseded")),
            "{purpose:?}"
        );
    }
    let moved = recovered(&alice);
    s.registry.record(&moved, 2);
    let (status, v) = call_at(&s, &moved, &device(), Purpose::Enroll, "0", 2).await;
    assert_eq!(status, 200, "{v}");
    assert_eq!(v["generation"], "2");
}

/// A key the registry proves for a generation that is not newer than the bound one
/// is a device the words have already replaced.
#[tokio::test]
async fn an_older_record_generation_does_not_take_a_membership_back() {
    let s = server().await;
    let alice = user("alice_stays");
    s.registry.record(&alice, 5);
    let (status, v) = call_at(&s, &alice, &device(), Purpose::Enroll, "0", 5).await;
    assert_eq!(status, 200, "{v}");
    // A fake registry may be made to prove anything; the server still refuses to
    // move a membership to a key of an equal or older generation.
    let other = recovered(&alice);
    for generation in [5, 4] {
        s.registry.record(&other, generation);
        let (status, v) = call_at(&s, &other, &device(), Purpose::Enroll, "0", generation).await;
        assert_eq!(
            (status, v["error"].as_str()),
            (409, Some("record_superseded"))
        );
    }
    // And a proof for a generation the registry does not show is no proof.
    let (status, v) = call_at(&s, &other, &device(), Purpose::Enroll, "0", 9).await;
    assert_eq!(
        (status, v["error"].as_str()),
        (403, Some("identity_invalid"))
    );
    let bound: i64 =
        sqlx::query_scalar("SELECT record_generation FROM id_memberships WHERE name='alice_stays'")
            .fetch_one(&s.db)
            .await
            .unwrap();
    assert_eq!(bound, 5);
}

/// A membership is shown only to the key it is bound to: with any other key, a
/// member's nickname and a nickname nobody has here answer the same on every route.
#[tokio::test]
async fn a_strangers_key_cannot_tell_a_members_nickname_from_any_other() {
    let s = server().await;
    let alice = user("alice_here");
    s.registry.register(&alice);
    call(&s, &alice, &device(), Purpose::Enroll, "0", &op()).await;
    let claims_member = recovered(&alice);
    let claims_nobody = user("nobody_here");
    for purpose in [Purpose::Inspect, Purpose::Enroll, Purpose::Replace] {
        let generation = if purpose == Purpose::Replace {
            "1"
        } else {
            "0"
        };
        let a = call(&s, &claims_member, &device(), purpose, generation, &op()).await;
        let b = call(&s, &claims_nobody, &device(), purpose, generation, &op()).await;
        assert_eq!(a, b, "{purpose:?}");
    }
}

/// ADR-0018 with ADR-0027: a member of a closed server comes back with the words on
/// a new device without a new invitation, and a stranger who names a member's
/// nickname learns nothing from how the server refuses.
#[tokio::test]
async fn a_member_returns_to_a_closed_server_on_a_new_device_without_an_invitation() {
    let admin_user = user("admin_gate");
    let s = closed_server(&admin_user).await;
    let admin = administrator_of(&s, admin_user).await;
    let (_, code) = invite(&s, &admin).await;
    let bob = user("bob_returns");
    s.registry.register(&bob);
    let old = device();
    let (status, v) = enroll_invited(&s, &bob, &old, &code).await;
    assert_eq!(status, 200, "{v}");

    // A stranger with a key of their own, naming bob's nickname or nobody's.
    let a = call(&s, &recovered(&bob), &device(), Purpose::Enroll, "0", &op()).await;
    assert_eq!((a.0, a.1["error"].as_str()), (403, Some("not_admitted")));
    let b = call(
        &s,
        &user("nobody_gate"),
        &device(),
        Purpose::Enroll,
        "0",
        &op(),
    )
    .await;
    assert_eq!(a, b);
    // The budget for such requests is two a minute.
    let c = call(
        &s,
        &user("third_gate"),
        &device(),
        Purpose::Enroll,
        "0",
        &op(),
    )
    .await;
    assert_eq!(
        (c.0, c.1["error"].as_str()),
        (429, Some("verification_budget"))
    );
    assert_eq!(v2_status(&s, &old).await, 200);

    // Bob himself, once the budget is there again, with the key the words put
    // into the record.
    let gate = Some(record_of("admin_gate"));
    let s = restarted(s, gate.clone()).await;
    let moved = recovered(&bob);
    s.registry.record(&moved, 2);
    let new = device();
    let (status, v) = call_at(&s, &moved, &new, Purpose::Enroll, "0", 2).await;
    assert_eq!(status, 200, "{v}");
    assert_eq!(v["generation"], "2");
    assert_ne!(v2_status(&s, &old).await, 200);
    // The administrator returns the same way and is still the administrator.
    let s = restarted(s, gate).await;
    let admin_moved = recovered(&admin.user);
    s.registry.record(&admin_moved, 2);
    let admin_new = device();
    let (status, v) = call_at(&s, &admin_moved, &admin_new, Purpose::Enroll, "0", 2).await;
    assert_eq!(status, 200, "{v}");
    let admin = Member {
        session: open_session(&s, &admin_new).await,
        user: admin_moved,
        device: admin_new,
    };
    invite(&s, &admin).await;
}

/// The server on the database of `s` started again with `until` as the
/// operator's trial setting (#439), which only a database without a word on
/// the trial takes.
async fn trial(s: Server, administrator: &str, until: Option<i64>) -> Server {
    let (db, registry) = (s.db.clone(), s.registry.clone());
    drop(s);
    let router = paranoid_server::identity_v3::app_with_trial(
        db.clone(),
        None,
        None,
        registry.clone(),
        paranoid_server::identity_v3::Timing::default(),
        Some(record_of(administrator)),
        None,
        None,
        until,
    )
    .await
    .unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let task = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    Server {
        url,
        http: reqwest::Client::new(),
        db,
        registry,
        task,
    }
}

/// #439: a trial server says until when it admits new members; after that
/// it admits nobody new, also with an invitation, while its members keep
/// working and one who comes back on a new device is let in.
#[tokio::test]
async fn a_trial_server_admits_nobody_new_after_its_end() {
    let admin_user = user("admin_trial");
    let s = closed_server(&admin_user).await;
    let health = |s: &Server| {
        let request = s.http.get(format!("{}/health", s.url));
        async move { request.send().await.unwrap().json::<Value>().await.unwrap() }
    };
    assert!(
        health(&s).await.get("trial").is_none(),
        "an ordinary server is no trial"
    );
    let now = || {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64
    };
    let until = now() + 3600;
    let s = trial(s, "admin_trial", Some(until)).await;
    assert_eq!(health(&s).await["trial"], json!({"until": until}));
    // The database keeps it; a new value from the operator replaces it.
    let s = trial(s, "admin_trial", None).await;
    assert_eq!(health(&s).await["trial"], json!({"until": until}));
    let s = trial(s, "admin_trial", Some(until + 99)).await;
    assert_eq!(health(&s).await["trial"], json!({"until": until + 99}));
    let s = trial(s, "admin_trial", Some(until)).await;
    assert_eq!(health(&s).await["trial"], json!({"until": until}));
    let admin = administrator_of(&s, admin_user).await;
    let (_, code) = invite(&s, &admin).await;
    let (late, late_code) = invite(&s, &admin).await;
    // A link can be used until the trial's end when that comes first.
    let (status, v) = post(&s, "/v3/invitation/inspect", &json!({"code": late_code})).await;
    assert_eq!((status, v["expires"].as_i64()), (200, Some(until)), "{v}");
    let bob = user("bob_trial");
    s.registry.register(&bob);
    let bob_device = device();
    let (status, v) = enroll_invited(&s, &bob, &bob_device, &code).await;
    assert_eq!(status, 200, "{v}");

    // The end has come: the link admits nobody new, with the refusal after
    // which an app offers a member to come back, and the enrollment itself is
    // refused after the registry was asked once.
    let ended = now() - 1;
    sqlx::query("UPDATE id_trial SET until=$1")
        .bind(ended)
        .execute(&s.db)
        .await
        .unwrap();
    let s = trial(s, "admin_trial", None).await;
    assert_eq!(health(&s).await["trial"], json!({"until": ended}));
    let (status, v) = post(&s, "/v3/invitation/inspect", &json!({"code": late_code})).await;
    assert_eq!((status, v["error"].as_str()), (403, Some("not_admitted")));
    let carol = user("carol_trial");
    s.registry.register(&carol);
    let rpc = s.registry.calls.load(Ordering::SeqCst);
    // With the link: refused before the registry is asked.
    let (status, v) = enroll_invited(&s, &carol, &device(), &late_code).await;
    assert_eq!((status, v["error"].as_str()), (403, Some("not_admitted")));
    assert_eq!(s.registry.calls.load(Ordering::SeqCst), rpc);
    // Without it: one registry call, which could have found a member.
    let (status, v) = call(&s, &carol, &device(), Purpose::Enroll, "0", &op()).await;
    assert_eq!((status, v["error"].as_str()), (403, Some("not_admitted")));
    assert_eq!(s.registry.calls.load(Ordering::SeqCst), rpc + 1);
    let still: String = sqlx::query_scalar("SELECT state FROM id_invitations WHERE invitation=$1")
        .bind(&late)
        .fetch_one(&s.db)
        .await
        .unwrap();
    assert_eq!(still, "open", "a refused enrollment takes no place");

    // The members keep working; bob comes back on a new device.
    assert_eq!(v2_status(&s, &bob_device).await, 200);
    let admin = Member {
        session: open_session(&s, &admin.device).await,
        ..admin
    };
    // The administrator invites nobody any more and sees the links end with
    // the trial: they cannot be revoked, as they admit nobody.
    let before: i64 = sqlx::query_scalar("SELECT count(*) FROM id_invitations")
        .fetch_one(&s.db)
        .await
        .unwrap();
    let (status, v) = session_json(
        &s,
        &admin.device,
        &admin.session,
        "/v3/admin/invitation/create",
        &json!({"people": 50, "days": 30}),
    )
    .await;
    assert_eq!((status, v["error"].as_str()), (403, Some("trial_over")));
    let after: i64 = sqlx::query_scalar("SELECT count(*) FROM id_invitations")
        .fetch_one(&s.db)
        .await
        .unwrap();
    assert_eq!(after, before, "a refused invitation is not stored");
    let listed_late = invitations(&s, &admin).await;
    assert_eq!(listed(&listed_late, &late)["state"], "expired");
    // Made a moment before the end that was set later: ends a second after it was made.
    assert!(listed(&listed_late, &late)["expires"].as_i64().unwrap() <= now());
    let (status, v) = session_json(
        &s,
        &admin.device,
        &admin.session,
        "/v3/admin/invitation/revoke",
        &json!({"invitation": late}),
    )
    .await;
    assert_eq!(
        (status, v["error"].as_str()),
        (409, Some("invitation_closed"))
    );
    let moved = recovered(&bob);
    s.registry.record(&moved, 2);
    let (status, v) = call_at(&s, &moved, &device(), Purpose::Enroll, "0", 2).await;
    assert_eq!(status, 200, "{v}");
}

/// #439: the administrator sets, moves and ends the trial from the app; it is
/// in force at once, and nobody else may change it.
#[tokio::test]
async fn the_administrator_sets_moves_and_ends_the_trial() {
    let admin_user = user("admin_sets");
    let s = closed_server(&admin_user).await;
    let admin = administrator_of(&s, admin_user).await;
    let (_, code) = invite(&s, &admin).await;
    let bob = user("bob_sets");
    s.registry.register(&bob);
    let bob_device = device();
    assert_eq!(enroll_invited(&s, &bob, &bob_device, &code).await.0, 200);
    let bob_session = open_session(&s, &bob_device).await;
    let health = || {
        let request = s.http.get(format!("{}/health", s.url));
        async move {
            let response = request.send().await.unwrap();
            assert_eq!(response.status(), 200);
            response.json::<Value>().await.unwrap()
        }
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;

    // A member who is not the administrator changes nothing.
    let (status, v) = session_json(
        &s,
        &bob_device,
        &bob_session,
        "/v3/admin/trial",
        &json!({"until": now + 600}),
    )
    .await;
    assert_eq!(
        (status, v["error"].as_str()),
        (403, Some("not_administrator"))
    );
    // An end in the past, a missing field, another field: refused.
    for body in [
        json!({"until": now - 5}),
        json!({}),
        json!({"until": now + 600, "x": 1}),
        json!({"until": "soon"}),
    ] {
        assert_eq!(
            session_json(&s, &admin.device, &admin.session, "/v3/admin/trial", &body)
                .await
                .0,
            400,
            "{body}"
        );
    }
    assert!(health().await.get("trial").is_none());

    let (open_link, _) = invite(&s, &admin).await;
    // Set: in force at once; open links end with it.
    let (status, v) = session_json(
        &s,
        &admin.device,
        &admin.session,
        "/v3/admin/trial",
        &json!({"until": now + 600}),
    )
    .await;
    assert_eq!((status, v), (200, json!({"until": now + 600})));
    assert_eq!(health().await["trial"], json!({"until": now + 600}));
    let (status, v) = session_json(
        &s,
        &admin.device,
        &admin.session,
        "/v3/admin/invitation/create",
        &json!({"people": 20, "days": 30}),
    )
    .await;
    assert_eq!(
        (status, v["expires"].as_i64()),
        (200, Some(now + 600)),
        "{v}"
    );
    assert_eq!(
        listed(&invitations(&s, &admin).await, &open_link)["expires"],
        now + 600,
        "an open link is shortened at once"
    );
    // Moved later: new links follow, the server keeps it after a restart,
    // and a link shortened before is not lengthened.
    assert_eq!(
        session_json(
            &s,
            &admin.device,
            &admin.session,
            "/v3/admin/trial",
            &json!({"until": now + 7200})
        )
        .await
        .0,
        200
    );
    let s = restarted(s, Some(record_of("admin_sets"))).await;
    let response = s
        .http
        .get(format!("{}/health", s.url))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    let after: Value = response.json().await.unwrap();
    assert_eq!(after["trial"], json!({"until": now + 7200}));
    let admin = Member {
        session: open_session(&s, &admin.device).await,
        ..admin
    };
    assert_eq!(
        listed(&invitations(&s, &admin).await, &open_link)["expires"],
        now + 600
    );
    // Ended: an ordinary server again, also after a restart without the
    // setting; a new value from the operator makes it a trial again.
    let (status, v) = session_json(
        &s,
        &admin.device,
        &admin.session,
        "/v3/admin/trial",
        &json!({"until": null}),
    )
    .await;
    assert_eq!((status, v), (200, json!({"until": null})));
    let s = restarted(s, Some(record_of("admin_sets"))).await;
    let response = s
        .http
        .get(format!("{}/health", s.url))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    let after: Value = response.json().await.unwrap();
    assert!(after.get("trial").is_none(), "{after}");
    let s = trial_restart(s, "admin_sets", now + 99).await;
    let response = s
        .http
        .get(format!("{}/health", s.url))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    let after: Value = response.json().await.unwrap();
    assert_eq!(after["trial"], json!({"until": now + 99}));
    // The administrator's word stands through a restart with the same
    // setting; the operator's `off` (0) ends the trial.
    let admin = Member {
        session: open_session(&s, &admin.device).await,
        ..admin
    };
    let (status, _) = session_json(
        &s,
        &admin.device,
        &admin.session,
        "/v3/admin/trial",
        &json!({"until": now + 5000}),
    )
    .await;
    assert_eq!(status, 200);
    let s = trial_restart(s, "admin_sets", now + 99).await;
    let response = s
        .http
        .get(format!("{}/health", s.url))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    let after: Value = response.json().await.unwrap();
    assert_eq!(after["trial"], json!({"until": now + 5000}));
    let s = trial_restart(s, "admin_sets", 0).await;
    let response = s
        .http
        .get(format!("{}/health", s.url))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    let after: Value = response.json().await.unwrap();
    assert!(after.get("trial").is_none(), "{after}");
}

async fn trial_restart(s: Server, administrator: &str, until: i64) -> Server {
    trial(s, administrator, Some(until)).await
}

/// A server whose registry has a history it follows.
async fn following_server(outage: bool) -> Server {
    let (db, _) = database().await;
    paranoid_server::identity_v3::initialize(
        &db,
        REALM,
        &"a".repeat(64),
        &paranoid_key_protocol::network::DEVNET,
    )
    .await
    .unwrap();
    let registry = Arc::new(FakeRegistry {
        following: true,
        feed_outage: std::sync::atomic::AtomicBool::new(outage),
        ..FakeRegistry::default()
    });
    serve_using(db, None, registry).await
}

async fn session_challenge(s: &Server, d: &Identity) -> (u16, Value) {
    post(
        s,
        "/v2/auth/challenge",
        &json!({"account": d.credential.account, "device": d.credential.device,
            "credential": d.credential.fingerprint(), "purpose": "session", "method": "POST",
            "path": "/v2/session", "body": paranoid_key_protocol::digest(b"{}")}),
    )
    .await
}

/// A login is proved from a state of the registry that holds everything the
/// feed has applied, and counts only if the feed applied nothing more while
/// the registry was asked: otherwise a change of the record could lie between
/// the proof and the cursor, where no pass would ever look again.
#[tokio::test]
async fn a_login_is_proved_no_older_than_what_the_feed_has_applied() {
    let s = following_server(false).await;
    let alice = user("alice_mark");
    s.registry.register(&alice);
    sqlx::query("UPDATE id_registry_feed SET cursor='applied', slot=77")
        .execute(&s.db)
        .await
        .unwrap();
    // The feed moves on while the registry is asked: no binding is written.
    *s.registry.feed_moves_during_proof.lock().unwrap() = Some(s.db.clone());
    let d = device();
    let operation = op();
    let (status, v) = call(&s, &alice, &d, Purpose::Enroll, "0", &operation).await;
    assert_eq!(
        (status, v["error"].as_str()),
        (503, Some("registry_unavailable"))
    );
    let members: i64 = sqlx::query_scalar("SELECT count(*) FROM id_memberships")
        .fetch_one(&s.db)
        .await
        .unwrap();
    assert_eq!(members, 0);
    // Asked again, the proof is read from the newer state and counts.
    let (status, v) = call(&s, &alice, &d, Purpose::Enroll, "0", &operation).await;
    assert_eq!(status, 200, "{v}");
    assert_eq!(*s.registry.asked_from.lock().unwrap(), [Some(77), Some(78)]);
    // Every binding is numbered, for the feed to notice it.
    let numbered: i64 = sqlx::query_scalar("SELECT bound_seq FROM id_memberships")
        .fetch_one(&s.db)
        .await
        .unwrap();
    assert!(numbered > 0);

    // A registry that is not followed has no position to hold a login to.
    let plain = server().await;
    plain.registry.register(&alice);
    let (status, v) = call(&plain, &alice, &device(), Purpose::Enroll, "0", &op()).await;
    assert_eq!(status, 200, "{v}");
    assert_eq!(*plain.registry.asked_from.lock().unwrap(), [None]);
}

/// ADR-0027: a server that follows the registry opens sessions only while the
/// registry's changes are known to be applied.
#[tokio::test]
async fn no_session_opens_while_the_registry_cannot_be_followed() {
    let s = following_server(true).await;
    let alice = user("alice_stale");
    s.registry.register(&alice);
    let d = device();
    // Login itself does not depend on the feed; it has its own registry proof.
    let (status, v) = call(&s, &alice, &d, Purpose::Enroll, "0", &op()).await;
    assert_eq!(status, 200, "{v}");
    // No pass has read a member since the server started: one that found
    // none to read is long over on the registry's clock.
    s.registry.ahead.fetch_add(121, Ordering::SeqCst);
    let (status, v) = session_challenge(&s, &d).await;
    assert_eq!(
        (status, v["error"].as_str()),
        (503, Some("registry_unavailable"))
    );
    // Other proofs of the device are not sessions and still work.
    assert_eq!(v2_status(&s, &d).await, 200);
}

#[tokio::test]
async fn sessions_open_once_a_pass_over_the_registry_is_complete() {
    let s = following_server(false).await;
    let alice = user("alice_fresh");
    s.registry.register(&alice);
    let d = device();
    let (status, v) = call(&s, &alice, &d, Purpose::Enroll, "0", &op()).await;
    assert_eq!(status, 200, "{v}");
    // The first pass runs when the server starts.
    let mut opened = 0;
    for _ in 0..40 {
        opened = session_challenge(&s, &d).await.0;
        if opened == 200 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    assert_eq!(opened, 200);
}

/// ADR-0092: the endpoint that serves the history is silent about it, and the
/// records can still be read. The passes read every member and count, so
/// sessions go on opening after the last look at the history has grown old.
#[tokio::test]
async fn sessions_open_while_only_the_history_is_silent() {
    let s = following_server(false).await;
    let alice = user("alice_silent");
    s.registry.register(&alice);
    let d = device();
    let (status, v) = call(&s, &alice, &d, Purpose::Enroll, "0", &op()).await;
    assert_eq!(status, 200, "{v}");
    let opens = || async {
        for _ in 0..40 {
            if session_challenge(&s, &d).await.0 == 200 {
                return true;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        false
    };
    assert!(opens().await);
    s.registry.history_silent.store(true, Ordering::SeqCst);
    // A pass that was under way may still complete.
    tokio::time::sleep(std::time::Duration::from_millis(600)).await;
    s.registry.ahead.fetch_add(121, Ordering::SeqCst);
    assert!(opens().await, "a pass without the history counts");
}

/// One request authorized by a challenge: the challenge first, then, after
/// `between`, the request itself. Returns both answers.
async fn challenged<F: std::future::Future<Output = ()>>(
    s: &Server,
    d: &Identity,
    purpose: &str,
    method: &str,
    path: &str,
    body: &str,
    between: F,
) -> ((u16, Value), Option<(u16, Value)>) {
    let asked = post(
        s,
        "/v2/auth/challenge",
        &json!({"account": d.credential.account, "device": d.credential.device,
            "credential": d.credential.fingerprint(), "purpose": purpose, "method": method,
            "path": path, "body": paranoid_key_protocol::digest(body.as_bytes())}),
    )
    .await;
    if asked.0 != 200 {
        return (asked, None);
    }
    let c: paranoid_key_protocol::ChallengeV2 = serde_json::from_value(asked.1.clone()).unwrap();
    let sig = Ed25519SecretKey::from_base64(&d.auth_secret)
        .unwrap()
        .sign(&c.bytes())
        .to_base64();
    between.await;
    tokio::time::sleep(std::time::Duration::from_millis(140)).await;
    let request = match method {
        "GET" => s.http.get(format!("{}{path}", s.url)),
        _ => s
            .http
            .post(format!("{}{path}", s.url))
            .header("content-type", "application/json")
            .body(body.to_owned()),
    };
    let r = request
        .header("authorization", format!("ParanoidV2 {}.{sig}", c.id))
        .send()
        .await
        .unwrap();
    let status = r.status().as_u16();
    (asked, Some((status, r.json().await.unwrap_or(Value::Null))))
}

/// ADR-0027: what a device may do outside of a session, and a session itself,
/// are authorized only while the registry is followed. The decision is made
/// when the request is authorized: a challenge given while the registry was
/// followed is no pass once it is not.
#[tokio::test]
async fn nothing_is_authorized_once_the_registry_is_no_longer_followed() {
    let s = following_server(false).await;
    let (alice, bob) = (user("alice_cut"), user("bob_cut"));
    s.registry.register(&alice);
    s.registry.register(&bob);
    let (da, db_) = (device(), device());
    for (u, d) in [(&alice, &da), (&bob, &db_)] {
        let (status, v) = call(&s, u, d, Purpose::Enroll, "0", &op()).await;
        assert_eq!(status, 200, "{v}");
    }
    let letter = || {
        json!({"id": uuid::Uuid::new_v4().to_string(), "recipient": db_.credential.account,
            "ciphertext": "AQID"})
        .to_string()
    };
    let read = "/v2/messages?after=0&limit=20";
    let unavailable = |answer: &(u16, Value)| {
        assert_eq!(
            (answer.0, answer.1["error"].as_str()),
            (503, Some("registry_unavailable")),
            "{answer:?}"
        );
    };
    // The first pass runs when the server starts. The pauses keep the test
    // under the server's limit of authorizations per second.
    let pause = || tokio::time::sleep(std::time::Duration::from_millis(1100));
    for _ in 0..20 {
        if session_challenge(&s, &da).await.0 == 200 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    }
    pause().await;
    // While the registry is followed everything works.
    let now = async {};
    let sent = challenged(&s, &da, "message", "POST", "/v2/messages", &letter(), now).await;
    assert_eq!(sent.1.as_ref().map(|a| a.0), Some(200), "{sent:?}");
    let got = challenged(&s, &db_, "message", "GET", read, "", async {}).await;
    assert_eq!(got.1.as_ref().map(|a| a.0), Some(200), "{got:?}");

    // Neither the history nor the records can be read any longer, and the
    // last complete pass grows old: two minutes and a second on the registry's clock. Challenges were
    // given just before.
    let cut = || async {
        s.registry.feed_outage.store(true, Ordering::SeqCst);
        // A pass that was under way may still complete.
        tokio::time::sleep(std::time::Duration::from_millis(600)).await;
        s.registry.ahead.fetch_add(121, Ordering::SeqCst);
    };
    pause().await;
    let late = challenged(&s, &da, "message", "POST", "/v2/messages", &letter(), cut()).await;
    assert_eq!(late.0 .0, 200);
    unavailable(late.1.as_ref().unwrap());
    // From here on the registry stays unfollowed; challenges given earlier
    // are prepared by going back in time for a moment.
    let mut held = Vec::new();
    for (d, purpose, method, path, body) in [
        (&db_, "message", "GET", read, String::new()),
        (&da, "session", "POST", "/v2/session", "{}".to_owned()),
    ] {
        s.registry.ahead.fetch_sub(121, Ordering::SeqCst);
        let answer = challenged(&s, d, purpose, method, path, &body, async {
            s.registry.ahead.fetch_add(121, Ordering::SeqCst);
        })
        .await;
        assert_eq!(answer.0 .0, 200, "{purpose} {method}");
        unavailable(answer.1.as_ref().unwrap());
        held.push(answer);
    }
    pause().await;
    // New challenges are refused at once, for messages and for a session.
    unavailable(
        &challenged(
            &s,
            &da,
            "message",
            "POST",
            "/v2/messages",
            &letter(),
            async {},
        )
        .await
        .0,
    );
    unavailable(
        &challenged(&s, &db_, "message", "GET", read, "", async {})
            .await
            .0,
    );
    unavailable(&session_challenge(&s, &da).await);
    // The message that was refused was not stored.
    let stored: i64 = sqlx::query_scalar("SELECT count(*) FROM ss_messages")
        .fetch_one(&s.db)
        .await
        .unwrap();
    assert_eq!(stored, 1);
    // The proof that the device is still the server's is always answered.
    assert_eq!(v2_status(&s, &da).await, 200);

    // The history can be read again: after the next complete pass everything
    // resumes.
    s.registry.feed_outage.store(false, Ordering::SeqCst);
    pause().await;
    let mut resumed = 0;
    for _ in 0..20 {
        resumed = session_challenge(&s, &da).await.0;
        if resumed == 200 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    }
    assert_eq!(resumed, 200);
    pause().await;
    let sent = challenged(
        &s,
        &da,
        "message",
        "POST",
        "/v2/messages",
        &letter(),
        async {},
    )
    .await;
    assert_eq!(sent.1.as_ref().map(|a| a.0), Some(200), "{sent:?}");
    let got = challenged(&s, &db_, "message", "GET", read, "", async {}).await;
    assert_eq!(got.1.as_ref().map(|a| a.0), Some(200), "{got:?}");
    open_session(&s, &da).await;
}

/// The session a device opened before the words replaced it stops working as
/// soon as the pass over the registry has seen the change, before any new
/// device has logged in.
#[tokio::test]
async fn an_open_session_of_a_replaced_device_ends_with_the_pass_that_sees_the_change() {
    let s = server().await;
    let alice = member(&s, "alice_live").await;
    let (status, _) = search(&s, &alice.device, &alice.session, "", None).await;
    assert_eq!(status, 200);
    paranoid_server::registry_feed::pass(&s.db, &*history_of(&s))
        .await
        .unwrap();
    // The words name another device; the transaction touches alice's record.
    let moved = recovered(&alice.user);
    s.registry.record(&moved, 2);
    s.registry
        .history
        .lock()
        .unwrap()
        .push(("recover-1".into(), vec![record_of("alice_live")]));
    let done = paranoid_server::registry_feed::pass(&s.db, &*history_of(&s))
        .await
        .unwrap();
    assert_eq!(done.revoked, vec![alice.device.credential.account.clone()]);
    let (status, _) = search(&s, &alice.device, &alice.session, "", None).await;
    assert_eq!(status, 401, "the open session is refused");
    assert_ne!(v2_status(&s, &alice.device).await, 200);
    assert_ne!(session_challenge(&s, &alice.device).await.0, 200);
    // The new device then takes the membership over as usual.
    let (status, v) = call_at(&s, &moved, &device(), Purpose::Enroll, "0", 2).await;
    assert_eq!(status, 200, "{v}");
    assert_eq!(v["generation"], "2");
}

/// The history of the test registry, whether or not the server follows it.
fn history_of(s: &Server) -> Arc<FakeRegistry> {
    s.registry.clone()
}

/// A closed server whose host has the root helper of ADR-0028 behind `socket`.
async fn serve_with_helper(admin: &User, key: String, socket: std::path::PathBuf) -> Server {
    let (db, _) = database().await;
    paranoid_server::identity_v3::initialize(
        &db,
        REALM,
        &"a".repeat(64),
        &paranoid_key_protocol::network::DEVNET,
    )
    .await
    .unwrap();
    let registry = Arc::new(FakeRegistry::default());
    let state = socket.parent().unwrap().join("state");
    let router = paranoid_server::identity_v3::app_with_helper(
        db.clone(),
        None,
        None,
        registry.clone(),
        paranoid_server::identity_v3::Timing::default(),
        Some(record_of(&admin.name)),
        Some(paranoid_server::helper::Helper::new(key, socket, state)),
    )
    .await
    .unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let task = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    Server {
        url,
        http: reqwest::Client::new(),
        db,
        registry,
        task,
    }
}

#[tokio::test]
async fn the_administrator_commands_the_host_through_its_helper() {
    use paranoid_key_protocol::admin_command::AdminKey;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let now = || {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64
    };
    let dir = std::env::temp_dir().join(format!("paranoid-helper-it-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(dir.join("state")).unwrap();
    let socket = dir.join("socket");
    let key = AdminKey::derive(&[3u8; 16]).unwrap();
    // The helper's side of the socket: it checks every request itself, as the
    // unit on a host does, and here writes down what it accepted.
    let accepted = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let listener = tokio::net::UnixListener::bind(&socket).unwrap();
    let (helper_key, helper_state, seen) = (key.public(), dir.join("state"), accepted.clone());
    let helper = tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = String::new();
            stream.read_to_string(&mut request).await.unwrap();
            let config = paranoid_server::helper::Config {
                key: helper_key.clone(),
                realm: REALM.into(),
                state: helper_state.clone(),
                tools: None,
                root: "/".into(),
                install_state: "/nonexistent".into(),
                volatile: "/nonexistent".into(),
                bin: "/nonexistent".into(),
            };
            let result = paranoid_server::helper::accept_held(&request, &config, now())
                .map(|(command, _held)| command);
            if let Ok(command) = &result {
                seen.lock().unwrap().push(command.command.clone());
            }
            stream
                .write_all(format!("{}\n", paranoid_server::helper::answer(&result)).as_bytes())
                .await
                .unwrap();
        }
    });

    let admin_user = user("admin_cmd");
    let s = serve_with_helper(&admin_user, key.public(), socket).await;
    let admin = administrator_of(&s, admin_user).await;
    let send = |command: paranoid_key_protocol::admin_command::Command| {
        let (s, admin) = (&s, &admin);
        async move {
            session_json(
                s,
                &admin.device,
                &admin.session,
                "/v3/admin/server/command",
                &serde_json::to_value(&command).unwrap(),
            )
            .await
        }
    };
    let (_, v) = session_json(
        &s,
        &admin.device,
        &admin.session,
        "/v3/admin/server/status",
        &json!({}),
    )
    .await;
    assert_eq!(
        (&v["helper"], &v["action"]),
        (&json!(true), &Value::Null),
        "{v}"
    );

    let nonce = "1".repeat(32);
    let restart = key.sign(REALM, "restart", now(), &nonce).unwrap();
    let (status, v) = send(restart.clone()).await;
    assert_eq!((status, &v["state"]), (200, &json!("accepted")), "{v}");
    assert_eq!(*accepted.lock().unwrap(), ["restart"]);
    // The same command again is a replay: the helper says so, nothing runs.
    let (status, v) = send(restart).await;
    assert_eq!(
        (status, v["error"].as_str()),
        (409, Some("command_replayed"))
    );
    // A command signed by another key, or for another server, stops at the server.
    let other = AdminKey::derive(&[4u8; 16]).unwrap();
    for forged in [
        other.sign(REALM, "reboot", now(), &"2".repeat(32)).unwrap(),
        key.sign(
            "https://203.0.113.9:38444",
            "reboot",
            now(),
            &"3".repeat(32),
        )
        .unwrap(),
        key.sign(REALM, "reboot", now() - 3600, &"4".repeat(32))
            .unwrap(),
    ] {
        let (status, v) = send(forged).await;
        assert_eq!(status, 403, "{v}");
    }
    let (status, _) = session_json(
        &s,
        &admin.device,
        &admin.session,
        "/v3/admin/server/command",
        &json!({"command":"restart","issued":now(),"nonce":"5".repeat(32),"signature":"x","extra":1}),
    )
    .await;
    assert_eq!(status, 400);
    assert_eq!(*accepted.lock().unwrap(), ["restart"]);

    // The helper's last result reaches the administrator with the status.
    std::fs::write(
        dir.join("state").join("last.json"),
        json!({"command":"cleanup","at":now(),"state":"done","freed":4096}).to_string(),
    )
    .unwrap();
    let (_, v) = session_json(
        &s,
        &admin.device,
        &admin.session,
        "/v3/admin/server/status",
        &json!({}),
    )
    .await;
    assert_eq!(
        (
            &v["action"]["command"],
            &v["action"]["state"],
            &v["action"]["freed"]
        ),
        (&json!("cleanup"), &json!("done"), &json!(4096)),
        "{v}"
    );

    // A member who is not the administrator commands nothing, with a valid
    // signature or without.
    let (_, code) = invite(&s, &admin).await;
    let bob = user("bob_cmd");
    s.registry.register(&bob);
    let bob_device = device();
    let (status, v) = enroll_invited(&s, &bob, &bob_device, &code).await;
    assert_eq!(status, 200, "{v}");
    let bob_session = open_session(&s, &bob_device).await;
    let (status, v) = session_json(
        &s,
        &bob_device,
        &bob_session,
        "/v3/admin/server/command",
        &serde_json::to_value(key.sign(REALM, "reboot", now(), &"6".repeat(32)).unwrap()).unwrap(),
    )
    .await;
    assert_eq!(
        (status, v["error"].as_str()),
        (403, Some("not_administrator"))
    );
    assert_eq!(*accepted.lock().unwrap(), ["restart"]);
    helper.abort();
    std::fs::remove_dir_all(dir).unwrap();
}

/// ADR-0028: the report for support the helper left is the administrator's
/// to read, and nobody else's.
#[tokio::test]
async fn the_administrator_reads_the_report_the_helper_left() {
    use paranoid_key_protocol::admin_command::AdminKey;
    let dir = std::env::temp_dir().join(format!("paranoid-support-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(dir.join("state")).unwrap();
    let key = AdminKey::derive(&[5u8; 16]).unwrap();
    let admin_user = user("admin_support");
    let s = serve_with_helper(&admin_user, key.public(), dir.join("socket")).await;
    let admin = administrator_of(&s, admin_user).await;
    let ask = |body: Value| {
        let (s, admin) = (&s, &admin);
        async move { admin_ask(s, admin, "/v3/admin/server/support", body).await }
    };
    // Nothing was asked for yet.
    let (status, v) = ask(json!({})).await;
    assert_eq!((status, v["error"].as_str()), (404, Some("report_missing")));
    let report = json!({"command":"report","for":"b".repeat(32),"at":7,"release":15,
        "log":{"server":["one line"],"helper":[],"update":[]}});
    std::fs::write(dir.join("state/report.json"), report.to_string()).unwrap();
    let (status, v) = ask(json!({})).await;
    assert_eq!((status, &v["report"]), (200, &report), "{v}");
    // The request carries nothing.
    assert_eq!(ask(json!({"path": "/etc/shadow"})).await.0, 400);
    // A member is not the administrator.
    let (_, code) = invite(&s, &admin).await;
    let member = user("bob_support");
    s.registry.register(&member);
    let phone = device();
    assert_eq!(enroll_invited(&s, &member, &phone, &code).await.0, 200);
    let bob_session = open_session(&s, &phone).await;
    let (status, v) = session_json(
        &s,
        &phone,
        &bob_session,
        "/v3/admin/server/support",
        &json!({}),
    )
    .await;
    assert_eq!(
        (status, v["error"].as_str()),
        (403, Some("not_administrator"))
    );
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn a_host_without_the_helper_says_so() {
    use paranoid_key_protocol::admin_command::AdminKey;
    let admin_user = user("admin_nohelper");
    let s = closed_server(&admin_user).await;
    let admin = administrator_of(&s, admin_user).await;
    let (_, v) = session_json(
        &s,
        &admin.device,
        &admin.session,
        "/v3/admin/server/status",
        &json!({}),
    )
    .await;
    assert_eq!(
        (&v["helper"], &v["action"]),
        (&json!(false), &Value::Null),
        "{v}"
    );
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let command = AdminKey::derive(&[3u8; 16])
        .unwrap()
        .sign(REALM, "restart", now, &"7".repeat(32))
        .unwrap();
    let (status, v) = session_json(
        &s,
        &admin.device,
        &admin.session,
        "/v3/admin/server/command",
        &serde_json::to_value(&command).unwrap(),
    )
    .await;
    assert_eq!((status, v["error"].as_str()), (409, Some("helper_missing")));
}

#[tokio::test]
async fn a_helper_whose_socket_is_gone_is_a_missing_helper() {
    use paranoid_key_protocol::admin_command::AdminKey;
    let dir = std::env::temp_dir().join(format!("paranoid-helper-gone-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let key = AdminKey::derive(&[5u8; 16]).unwrap();
    let admin_user = user("admin_gone");
    // The configuration still names the socket; its unit was stopped or removed.
    let s = serve_with_helper(&admin_user, key.public(), dir.join("socket")).await;
    let admin = administrator_of(&s, admin_user).await;
    let (_, v) = session_json(
        &s,
        &admin.device,
        &admin.session,
        "/v3/admin/server/status",
        &json!({}),
    )
    .await;
    assert_eq!(v["helper"], false, "{v}");
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let command = key.sign(REALM, "restart", now, &"8".repeat(32)).unwrap();
    let (status, v) = session_json(
        &s,
        &admin.device,
        &admin.session,
        "/v3/admin/server/command",
        &serde_json::to_value(&command).unwrap(),
    )
    .await;
    assert_eq!(
        (status, v["error"].as_str()),
        (409, Some("helper_missing")),
        "{v}"
    );
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn the_administrator_updates_the_server_through_its_helper() {
    use paranoid_key_protocol::admin_command::{AdminKey, Update};
    use paranoid_server::helper;
    use sha2::{Digest, Sha256};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let now = || {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64
    };
    let dir = std::env::temp_dir().join(format!("paranoid-update-it-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(dir.join("state")).unwrap();
    let socket = dir.join("socket");
    let key = AdminKey::derive(&[6u8; 16]).unwrap();
    // The helper's side of the socket: the order's line, then the payload,
    // each checked by the helper's own code; here it writes down what it took.
    struct End;
    impl helper::RequestSource for End {
        fn read(&mut self, _: std::time::Duration, _: &mut [u8]) -> std::io::Result<usize> {
            Ok(0)
        }
    }
    let received = Arc::new(std::sync::Mutex::new(Vec::<(u32, Vec<u8>)>::new()));
    let listener = tokio::net::UnixListener::bind(&socket).unwrap();
    let (helper_key, helper_state, seen) = (key.public(), dir.join("state"), received.clone());
    let helper_task = tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            stream.read_to_end(&mut request).await.unwrap();
            let config = helper::Config {
                key: helper_key.clone(),
                realm: REALM.into(),
                state: helper_state.clone(),
                tools: None,
                root: "/".into(),
                install_state: "/nonexistent".into(),
                volatile: "/nonexistent".into(),
                bin: "/nonexistent".into(),
            };
            let end = request.iter().position(|byte| *byte == b'\n').unwrap();
            let line = String::from_utf8(request[..end].to_vec()).unwrap();
            let result = helper::accept_update(&line, &config, now()).and_then(|update| {
                let path = helper::receive_payload(
                    &mut End,
                    request[end + 1..].to_vec(),
                    &update,
                    &config,
                    &|| std::time::Duration::ZERO,
                    helper::PAYLOAD_TIME,
                )?;
                seen.lock()
                    .unwrap()
                    .push((update.release, std::fs::read(path).unwrap()));
                Ok(update)
            });
            stream
                .write_all(format!("{}\n", helper::answer(&result)).as_bytes())
                .await
                .unwrap();
        }
    });

    let admin_user = user("admin_upd");
    let s = serve_with_helper(&admin_user, key.public(), socket).await;
    let admin = administrator_of(&s, admin_user).await;
    // A payload of three pieces, the last one short.
    let payload: Vec<u8> = (0..2_600_000u32).map(|n| (n % 253) as u8).collect();
    let digest: String = Sha256::digest(&payload)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let piece = |digest: &str, index: usize, bytes: &[u8]| {
        let (s, admin) = (&s, &admin);
        let path = format!("/v3/admin/server/update/{digest}/{index}");
        let bytes = bytes.to_vec();
        async move { session_put(s, &admin.device, &admin.session, &path, &bytes).await }
    };
    let order = |update: Update| {
        let (s, admin) = (&s, &admin);
        async move {
            session_json(
                s,
                &admin.device,
                &admin.session,
                "/v3/admin/server/update",
                &serde_json::to_value(&update).unwrap(),
            )
            .await
        }
    };
    let sign = |key: &AdminKey, release: u32, nonce: char| {
        key.sign_update(
            REALM,
            release,
            &digest,
            payload.len() as u64,
            now(),
            &nonce.to_string().repeat(32),
        )
        .unwrap()
    };
    let release = paranoid_server::RELEASE;
    let upload = || async {
        let mut staged = 0;
        for (index, bytes) in payload.chunks(1 << 20).enumerate() {
            let (status, v) = piece(&digest, index, bytes).await;
            assert_eq!(status, 200, "{v}");
            staged = v["staged"].as_u64().unwrap();
        }
        staged
    };

    // An order without its payload, or with a part of it, installs nothing.
    let (status, v) = order(sign(&key, release, '1')).await;
    assert_eq!(
        (status, v["error"].as_str()),
        (409, Some("payload_invalid"))
    );
    let (status, _) = piece(&digest, 0, &payload[..1 << 20]).await;
    assert_eq!(status, 200);
    let (status, v) = order(sign(&key, release, '2')).await;
    assert_eq!(
        (status, v["error"].as_str()),
        (409, Some("payload_invalid"))
    );

    // The whole payload and its order: the helper receives exactly those bytes.
    assert_eq!(upload().await, payload.len() as u64);
    let (status, v) = order(sign(&key, release + 1, '3')).await;
    assert_eq!(
        (status, &v["state"], &v["release"]),
        (200, &json!("accepted"), &json!(release + 1)),
        "{v}"
    );
    assert_eq!(*received.lock().unwrap(), [(release + 1, payload.clone())]);
    // The payload was handed over once: the same order again finds none.
    let (status, v) = order(sign(&key, release + 1, '3')).await;
    assert_eq!(
        (status, v["error"].as_str()),
        (409, Some("payload_invalid"))
    );

    // An order of another key stops at the server and leaves the upload.
    upload().await;
    let other = AdminKey::derive(&[7u8; 16]).unwrap();
    let (status, v) = order(sign(&other, release + 1, '4')).await;
    assert_eq!(status, 403, "{v}");
    // An older build is refused by the helper.
    if release > 1 {
        let (status, v) = order(sign(&key, release - 1, '5')).await;
        assert_eq!((status, v["error"].as_str()), (409, Some("update_older")));
    }
    assert_eq!(received.lock().unwrap().len(), 1);

    // What is no piece is refused: no such route, or nothing in it.
    let (status, _) = piece("short", 0, b"x").await;
    assert_eq!(status, 401);
    let (status, v) = piece(&digest, 0, b"").await;
    assert_eq!(
        (status, v["error"].as_str()),
        (409, Some("payload_invalid"))
    );

    // The helper's record of an update reaches the administrator with the status.
    std::fs::write(
        dir.join("state").join("last.json"),
        json!({"command":"update","at":now(),"state":"done","freed":null,"release":release + 1})
            .to_string(),
    )
    .unwrap();
    let (_, v) = session_json(
        &s,
        &admin.device,
        &admin.session,
        "/v3/admin/server/status",
        &json!({}),
    )
    .await;
    assert_eq!(
        (&v["action"], &v["update"]["release"], &v["update"]["state"]),
        (&Value::Null, &json!(release + 1), &json!("done")),
        "{v}"
    );

    // A member who is not the administrator uploads and orders nothing.
    let (_, code) = invite(&s, &admin).await;
    let bob = user("bob_upd");
    s.registry.register(&bob);
    let bob_device = device();
    let (status, v) = enroll_invited(&s, &bob, &bob_device, &code).await;
    assert_eq!(status, 200, "{v}");
    let bob_session = open_session(&s, &bob_device).await;
    let answers = [
        session_put(
            &s,
            &bob_device,
            &bob_session,
            &format!("/v3/admin/server/update/{digest}/0"),
            b"x",
        )
        .await,
        session_json(
            &s,
            &bob_device,
            &bob_session,
            "/v3/admin/server/update",
            &serde_json::to_value(sign(&key, release + 1, '6')).unwrap(),
        )
        .await,
    ];
    for (status, v) in answers {
        assert_eq!(
            (status, v["error"].as_str()),
            (403, Some("not_administrator")),
            "{v}"
        );
    }
    assert_eq!(received.lock().unwrap().len(), 1);
    helper_task.abort();
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn a_host_without_the_helper_takes_no_update() {
    use paranoid_key_protocol::admin_command::AdminKey;
    let admin_user = user("admin_noupd");
    let s = closed_server(&admin_user).await;
    let admin = administrator_of(&s, admin_user).await;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let update = AdminKey::derive(&[3u8; 16])
        .unwrap()
        .sign_update(REALM, 9, &"ab".repeat(32), 1, now, &"7".repeat(32))
        .unwrap();
    let answers = [
        session_put(
            &s,
            &admin.device,
            &admin.session,
            &format!("/v3/admin/server/update/{}/0", "ab".repeat(32)),
            b"x",
        )
        .await,
        session_json(
            &s,
            &admin.device,
            &admin.session,
            "/v3/admin/server/update",
            &serde_json::to_value(&update).unwrap(),
        )
        .await,
    ];
    for (status, v) in answers {
        assert_eq!(
            (status, v["error"].as_str()),
            (409, Some("helper_missing")),
            "{v}"
        );
    }
}

// ---------------------------------------------------------------------------
// Group chats (ADR-0029)
// ---------------------------------------------------------------------------
use paranoid_key_protocol::group_v1::{
    frame_bytes, Change, GroupState, History, Member as GroupMember, Op,
};

fn identity_of(m: &Member) -> String {
    record_of(&m.user.name)
}

fn group_state(members: &[&Member], admin: &Member, history: History) -> GroupState {
    let mut members: Vec<GroupMember> = members
        .iter()
        .map(|m| GroupMember {
            identity: identity_of(m),
            realm: REALM.into(),
        })
        .collect();
    members.sort();
    GroupState {
        members,
        admin: identity_of(admin),
        history,
        call: false,
    }
}

fn group_create(admin: &Member, state: GroupState) -> Change {
    Change::sign(
        Op::Create,
        "",
        "",
        &"5".repeat(64),
        state,
        &identity_of(admin),
        &admin.device.auth_secret,
        Some(json!({})),
    )
    .unwrap()
}

fn group_next(prev: &Change, op: Op, state: GroupState, by: &Member) -> Change {
    Change::sign(
        op,
        &prev.group_id().unwrap(),
        &prev.hash().unwrap(),
        "",
        state,
        &identity_of(by),
        &by.device.auth_secret,
        op.is_authority().then(|| json!({})),
    )
    .unwrap()
}

async fn groups(s: &Server, m: &Member, body: Value) -> (u16, Value) {
    session_json(s, &m.device, &m.session, "/v2/groups", &body).await
}

/// A group frame as the server reads it; the Megolm message is opaque to it.
fn group_frame(
    group: &str,
    head: &str,
    roster: &str,
    by: &Member,
    text: &[u8],
) -> (String, String) {
    let id = uuid::Uuid::new_v4().to_string();
    let ciphertext = group_frame_as(&id, group, head, roster, by, text);
    (id, ciphertext)
}

/// The frame of the message `id`.
fn group_frame_as(
    id: &str,
    group: &str,
    head: &str,
    roster: &str,
    by: &Member,
    text: &[u8],
) -> String {
    use base64::{engine::general_purpose::STANDARD, Engine};
    let sender = identity_of(by);
    let signature = Ed25519SecretKey::from_base64(&by.device.auth_secret)
        .unwrap()
        .sign(&frame_bytes(
            group, head, roster, &sender, id, "session", text,
        ))
        .to_base64();
    let mut bytes = vec![3];
    bytes.extend(
        json!({"type":"paranoid-group-message-v1","group":group,"head":head,"roster":roster,"sender":sender,
            "id":id,"session":"session","ciphertext":STANDARD.encode(text),"signature":signature})
        .to_string()
        .into_bytes(),
    );
    STANDARD.encode(bytes)
}

/// The roster the server reports to `m` now.
async fn roster_now(s: &Server, m: &Member, group: &str) -> String {
    let (status, v) = groups(s, m, json!({"op":"list"})).await;
    assert_eq!(status, 200, "{v}");
    v["groups"]
        .as_array()
        .unwrap()
        .iter()
        .find(|g| g["group"] == json!(group))
        // Not a member: any roster will do, the group answers `unknown`.
        .map_or_else(
            || "0".repeat(64),
            |g| g["roster"].as_str().unwrap().to_owned(),
        )
}

/// A frame encrypted for `roster`, uploaded for the first time.
async fn group_send_for(
    s: &Server,
    group: &str,
    head: &str,
    roster: &str,
    by: &Member,
    text: &[u8],
) -> (u16, Value) {
    let (id, ciphertext) = group_frame(group, head, roster, by, text);
    groups(
        s,
        by,
        json!({"op":"send","group":group,"id":id,"ciphertext":ciphertext}),
    )
    .await
}

/// A frame encrypted for the roster of this moment.
async fn group_send(s: &Server, group: &str, head: &str, by: &Member, text: &[u8]) -> (u16, Value) {
    let roster = roster_now(s, by, group).await;
    group_send_for(s, group, head, &roster, by, text).await
}

/// The inbox page after `after`, read inside the session.
async fn inbox(s: &Server, m: &Member, after: i64) -> Value {
    let path = format!("/v2/messages?after={after}");
    let nonce = uuid::Uuid::new_v4().to_string();
    let bytes = m
        .session
        .bytes(&nonce, "GET", &path, &paranoid_key_protocol::digest(b""));
    let sig = Ed25519SecretKey::from_base64(&m.device.auth_secret)
        .unwrap()
        .sign(&bytes)
        .to_base64();
    tokio::time::sleep(std::time::Duration::from_millis(60)).await;
    let r = s
        .http
        .get(format!("{}{path}", s.url))
        .header(
            "authorization",
            format!("ParanoidSessionV2 {}.{nonce}.{sig}", m.session.id),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 200);
    r.json().await.unwrap()
}

async fn capable(s: &Server, members: &[&Member]) {
    for m in members {
        let (status, v) = groups(s, m, json!({"op":"capable"})).await;
        assert_eq!((status, &v["capable"]), (200, &json!(true)), "{v}");
    }
}

#[tokio::test]
async fn a_group_orders_its_changes_and_fans_a_message_out_once() {
    let s = server().await;
    let anna = member(&s, "anna_group").await;
    let boris = member(&s, "boris_group").await;
    let carl = member(&s, "carl_group").await;
    let create = group_create(&anna, group_state(&[&anna, &boris], &anna, History::Shown));
    let id = create.hash().unwrap();
    // Nobody is made a member before their app says it takes groups.
    capable(&s, &[&anna]).await;
    let (status, v) = groups(&s, &anna, json!({"op":"create","change":create})).await;
    assert_eq!(
        (status, v["error"].as_str()),
        (409, Some("member_unsupported"))
    );
    capable(&s, &[&boris, &carl]).await;
    // Only the signer's own phone creates the group.
    let (status, v) = groups(&s, &boris, json!({"op":"create","change":create})).await;
    assert_eq!(
        (status, v["error"].as_str()),
        (409, Some("group_change_refused"))
    );
    for _ in 0..2 {
        let (status, v) = groups(&s, &anna, json!({"op":"create","change":create})).await;
        assert_eq!(
            (status, &v),
            (200, &json!({"group": id, "head": id})),
            "{v}"
        );
    }
    // Only the exact signed retry by its signer is acknowledged: not the
    // same change under another signature, and not from another caller.
    let mut resigned = create.clone();
    resigned.signature =
        group_create(&anna, group_state(&[&anna], &anna, History::Shown)).signature;
    let (status, v) = groups(&s, &anna, json!({"op":"create","change":resigned})).await;
    assert_eq!(
        (status, v["error"].as_str()),
        (409, Some("group_change_refused"))
    );
    let (status, v) = groups(&s, &boris, json!({"op":"create","change":create})).await;
    assert_eq!(
        (status, v["error"].as_str()),
        (409, Some("group_change_refused"))
    );
    // A member reads the chain and its co-members; a stranger learns nothing.
    let (status, v) = groups(&s, &boris, json!({"op":"get","group":id})).await;
    assert_eq!(status, 200, "{v}");
    assert_eq!(v["drops_unfetched"], json!(true));
    assert_eq!(v["changes"].as_array().unwrap().len(), 1);
    assert_eq!(v["changes"][0], serde_json::to_value(&create).unwrap());
    let members = v["members"].as_array().unwrap();
    assert_eq!(members.len(), 2);
    for m in members {
        assert_eq!(m["entry"]["identity"], m["identity"]);
        let own = m["identity"] == json!(identity_of(&anna));
        assert_eq!(
            m["welcomed"],
            json!(own),
            "only the creator needs no welcome"
        );
    }
    let (status, v) = groups(&s, &carl, json!({"op":"get","group":id})).await;
    assert_eq!((status, v["error"].as_str()), (404, Some("group_unknown")));
    let (_, v) = groups(&s, &boris, json!({"op":"list"})).await;
    assert_eq!(v["groups"][0]["group"], json!(id));
    assert_eq!(v["groups"][0]["head"], json!(id));
    // The list carries the caller's own directory entry, the very one its
    // co-members are given: who its phone is in a group.
    let (_, as_member) = groups(&s, &anna, json!({"op":"get","group":id})).await;
    let listed = as_member["members"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["identity"] == json!(identity_of(&boris)))
        .unwrap();
    assert!(listed["entry"].is_object());
    assert_eq!(v["me"], listed["entry"]);

    // A phone sends nothing before it accepted its welcome.
    let two = roster_now(&s, &boris, &id).await;
    let (first_id, first) = group_frame(&id, &id, &two, &boris, b"hello");
    let send = json!({"op":"send","group":id,"id":first_id,"ciphertext":first});
    let (status, v) = groups(&s, &boris, send.clone()).await;
    assert_eq!(
        (status, v["error"].as_str()),
        (409, Some("group_unwelcomed"))
    );
    let (status, _) = groups(&s, &boris, json!({"op":"ack","group":id})).await;
    assert_eq!(status, 200);
    let (status, v) = groups(&s, &boris, send.clone()).await;
    assert_eq!(status, 200, "{v}");
    let sequence = v["sequence"].as_i64().unwrap();
    // A group message never rings like a call.
    let (ring_id, ring) = group_frame(&id, &id, &two, &boris, b"ring");
    let (status, _) = groups(
        &s,
        &boris,
        json!({"op":"send","group":id,"id":ring_id,"ciphertext":ring,"wake":"call"}),
    )
    .await;
    assert_eq!(status, 400);
    // An exact retry gets the same acceptance; other bytes under the ID do not.
    let (status, v) = groups(&s, &boris, send).await;
    assert_eq!((status, v["sequence"].as_i64()), (200, Some(sequence)));
    let (_, other) = group_frame(&id, &id, &two, &boris, b"other");
    let (status, v) = groups(
        &s,
        &boris,
        json!({"op":"send","group":id,"id":first_id,"ciphertext":other}),
    )
    .await;
    assert_eq!(
        (status, v["error"].as_str()),
        (409, Some("idempotency_conflict"))
    );
    // Stored once, referenced from the other member's inbox only.
    let page = inbox(&s, &anna, 0).await;
    assert_eq!(page["messages"].as_array().unwrap().len(), 1, "{page}");
    assert_eq!(page["messages"][0]["group"], json!(id));
    assert_eq!(page["messages"][0]["ciphertext"], json!(first));
    assert_eq!(
        page["messages"][0]["sender"],
        json!(boris.device.credential.account)
    );
    assert_eq!(page["cursor"].as_i64(), Some(sequence));
    assert!(inbox(&s, &boris, 0).await["messages"]
        .as_array()
        .unwrap()
        .is_empty());

    // Only the administrator adds; a change must follow the latest one.
    let with_carl = group_state(&[&anna, &boris, &carl], &anna, History::Shown);
    let by_member = group_next(&create, Op::Add, with_carl.clone(), &boris);
    let (status, v) = groups(&s, &boris, json!({"op":"change","change":by_member})).await;
    assert_eq!(
        (status, v["error"].as_str()),
        (409, Some("group_change_refused"))
    );
    let add = group_next(&create, Op::Add, with_carl.clone(), &anna);
    let head = add.hash().unwrap();
    for _ in 0..2 {
        let (status, v) = groups(&s, &anna, json!({"op":"change","change":add})).await;
        assert_eq!((status, &v["head"]), (200, &json!(head)), "{v}");
    }
    // A late exact retry of the creation still gets the creation's answer,
    // while the group itself reports the newer head.
    let (status, v) = groups(&s, &anna, json!({"op":"create","change":create})).await;
    assert_eq!(
        (status, &v),
        (200, &json!({"group": id, "head": id})),
        "{v}"
    );
    let (_, v) = groups(&s, &anna, json!({"op":"get","group":id})).await;
    assert_eq!(v["head"], json!(head));
    // The accepted change under another signature, or from another member,
    // is no retry.
    let mut resigned = add.clone();
    resigned.signature = create.signature.clone();
    for (caller, change) in [(&anna, &resigned), (&boris, &add)] {
        let (status, v) = groups(&s, caller, json!({"op":"change","change":change})).await;
        assert_eq!(
            (status, v["error"].as_str()),
            (409, Some("group_change_refused")),
            "{v}"
        );
    }
    let stale = group_next(
        &create,
        Op::History,
        group_state(&[&anna, &boris], &anna, History::Hidden),
        &anna,
    );
    let (status, v) = groups(&s, &anna, json!({"op":"change","change":stale})).await;
    assert_eq!((status, v["error"].as_str()), (409, Some("group_stale")));

    // A message naming the old head is stale and not stored; after the phone
    // fetched the chain it goes to both other members.
    let (status, v) = group_send(&s, &id, &id, &boris, b"old head").await;
    assert_eq!((status, v["error"].as_str()), (409, Some("group_stale")));
    let (status, v) = group_send_for(&s, &id, &head, &two, &boris, b"new head, old roster").await;
    assert_eq!((status, v["error"].as_str()), (409, Some("group_stale")));
    let (_, v) = groups(&s, &boris, json!({"op":"get","group":id,"from":1})).await;
    assert_eq!(v["changes"].as_array().unwrap().len(), 1);
    assert_eq!(v["head"], json!(head));
    let (status, v) = group_send(&s, &id, &head, &boris, b"to three").await;
    assert_eq!(status, 200, "{v}");
    let stored: i64 = sqlx::query_scalar("SELECT count(*) FROM gr_messages")
        .fetch_one(&s.db)
        .await
        .unwrap();
    assert_eq!(stored, 2, "refused uploads are not stored");
    // carl's phone has not acknowledged its welcome: the message is held
    // for it on the server and is not in its inbox yet.
    assert!(inbox(&s, &carl, 0).await["messages"]
        .as_array()
        .unwrap()
        .is_empty());
    assert_eq!(
        inbox(&s, &anna, sequence).await["messages"]
            .as_array()
            .unwrap()
            .len(),
        1
    );

    // A removed member gets nothing more, also what it had not fetched yet.
    let remove = group_next(
        &add,
        Op::Remove,
        group_state(&[&anna, &boris], &anna, History::Shown),
        &anna,
    );
    let (status, v) = groups(&s, &anna, json!({"op":"change","change":remove})).await;
    assert_eq!(status, 200, "{v}");
    assert!(inbox(&s, &carl, 0).await["messages"]
        .as_array()
        .unwrap()
        .is_empty());
    let (status, _) = groups(&s, &carl, json!({"op":"get","group":id})).await;
    assert_eq!(status, 404);
    let (status, v) = group_send(&s, &id, &remove.hash().unwrap(), &carl, b"still here").await;
    assert_eq!((status, v["error"].as_str()), (404, Some("group_unknown")));

    // A member leaves; the lost answer is recovered by the exact retry,
    // although the caller is no member any more. Nobody else learns of it.
    let after_removal = roster_now(&s, &boris, &id).await;
    let (last_id, last) = group_frame(
        &id,
        &remove.hash().unwrap(),
        &after_removal,
        &boris,
        b"goodbye",
    );
    let goodbye = json!({"op":"send","group":id,"id":last_id,"ciphertext":last});
    let (status, v) = groups(&s, &boris, goodbye.clone()).await;
    assert_eq!(status, 200, "{v}");
    let accepted = v["sequence"].as_i64();
    let leave = group_next(
        &remove,
        Op::Leave,
        group_state(&[&anna], &anna, History::Shown),
        &boris,
    );
    for _ in 0..2 {
        let (status, v) = groups(&s, &boris, json!({"op":"change","change":leave})).await;
        assert_eq!(
            (status, &v["head"]),
            (200, &json!(leave.hash().unwrap())),
            "{v}"
        );
    }
    let (status, v) = groups(&s, &carl, json!({"op":"change","change":leave})).await;
    assert_eq!((status, v["error"].as_str()), (404, Some("group_unknown")));
    // So is the acceptance of what he sent before leaving.
    let (status, v) = groups(&s, &boris, goodbye).await;
    assert_eq!((status, v["sequence"].as_i64()), (200, accepted), "{v}");

    // A phone reads a long chain in bounded pages: from the start, in
    // order, without gaps, the last page partial and carrying the members.
    let hide = group_next(
        &leave,
        Op::History,
        group_state(&[&anna], &anna, History::Hidden),
        &anna,
    );
    let (status, v) = groups(&s, &anna, json!({"op":"change","change":hide})).await;
    assert_eq!(status, 200, "{v}");
    let chain: Vec<Value> = [&create, &add, &remove, &leave, &hide]
        .iter()
        .map(|c| serde_json::to_value(c).unwrap())
        .collect();
    let (mut read, mut from, mut pages) = (Vec::new(), json!(0), Vec::new());
    while !from.is_null() {
        let (status, v) = groups(
            &s,
            &anna,
            json!({"op":"get","group":id,"from":from,"limit":2}),
        )
        .await;
        assert_eq!(status, 200, "{v}");
        assert_eq!(v["head"], json!(hide.hash().unwrap()));
        assert_eq!(v["count"], json!(5));
        let page = v["changes"].as_array().unwrap().clone();
        pages.push(page.len());
        assert_eq!(v["members"].is_null(), !v["next"].is_null(), "{v}");
        read.extend(page);
        from = v["next"].clone();
    }
    assert_eq!(pages, [2, 2, 1]);
    assert_eq!(read, chain);
    let (status, _) = groups(&s, &anna, json!({"op":"get","group":id,"limit":33})).await;
    assert_eq!(status, 400);
}

#[tokio::test]
async fn a_group_keeps_its_history_only_while_it_shows_it() {
    let s = server().await;
    let anna = member(&s, "anna_history").await;
    let boris = member(&s, "boris_history").await;
    capable(&s, &[&anna, &boris]).await;
    let create = group_create(&anna, group_state(&[&anna, &boris], &anna, History::Shown));
    let id = create.hash().unwrap();
    let (status, v) = groups(&s, &anna, json!({"op":"create","change":create})).await;
    assert_eq!(status, 200, "{v}");
    groups(&s, &boris, json!({"op":"ack","group":id})).await;
    let roster = roster_now(&s, &anna, &id).await;
    let (first_id, first) = group_frame(&id, &id, &roster, &anna, b"kept");
    let send = json!({"op":"send","group":id,"id":first_id,"ciphertext":first});
    let (status, v) = groups(&s, &anna, send.clone()).await;
    assert_eq!(status, 200, "{v}");
    let sequence = v["sequence"].as_i64().unwrap();
    // Fetched and confirmed by the next cursor: a shown history stays.
    assert_eq!(
        inbox(&s, &boris, 0).await["messages"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert!(inbox(&s, &boris, sequence).await["messages"]
        .as_array()
        .unwrap()
        .is_empty());
    let (status, v) = groups(&s, &boris, json!({"op":"history","group":id})).await;
    assert_eq!(status, 200, "{v}");
    assert_eq!(v["messages"][0]["ciphertext"], json!(first));
    assert_eq!(v["cursor"].as_i64(), Some(sequence));

    // Hidden applies to everything stored: what everyone fetched goes.
    let hide = group_next(
        &create,
        Op::History,
        group_state(&[&anna, &boris], &anna, History::Hidden),
        &anna,
    );
    let (status, v) = groups(&s, &anna, json!({"op":"change","change":hide})).await;
    assert_eq!(status, 200, "{v}");
    let kept: i64 =
        sqlx::query_scalar("SELECT count(*) FROM gr_messages WHERE ciphertext IS NOT NULL")
            .fetch_one(&s.db)
            .await
            .unwrap();
    assert_eq!(kept, 0);
    let (_, v) = groups(&s, &boris, json!({"op":"history","group":id})).await;
    assert!(v["messages"].as_array().unwrap().is_empty());
    // The acceptance outlives the content: a late exact retry is no second
    // delivery, although the head has moved on.
    let (status, v) = groups(&s, &anna, send).await;
    assert_eq!(
        (status, v["sequence"].as_i64()),
        (200, Some(sequence)),
        "{v}"
    );
    assert!(inbox(&s, &boris, sequence).await["messages"]
        .as_array()
        .unwrap()
        .is_empty());

    // A new message waits for the member who has not fetched it, then goes.
    let head = hide.hash().unwrap();
    let (status, v) = group_send(&s, &id, &head, &anna, b"once").await;
    assert_eq!(status, 200, "{v}");
    let second = v["sequence"].as_i64().unwrap();
    assert_eq!(
        inbox(&s, &boris, sequence).await["messages"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert!(inbox(&s, &boris, second).await["messages"]
        .as_array()
        .unwrap()
        .is_empty());
    let kept: i64 =
        sqlx::query_scalar("SELECT count(*) FROM gr_messages WHERE ciphertext IS NOT NULL")
            .fetch_one(&s.db)
            .await
            .unwrap();
    assert_eq!(kept, 0);
    let records: i64 = sqlx::query_scalar("SELECT count(*) FROM gr_messages")
        .fetch_one(&s.db)
        .await
        .unwrap();
    assert_eq!(records, 2);
    // A delivered message of a hidden history frees its place: the storage
    // quota counts kept ciphertext, not the acceptance records.
    sqlx::query("INSERT INTO gr_messages SELECT 1000000+n,$1,$2,$3,'m'||n,'d',1,NULL FROM generate_series(1,10000) n")
        .bind(&id)
        .bind(identity_of(&anna))
        .bind(&anna.device.credential.account)
        .execute(&s.db)
        .await
        .unwrap();
    let (status, v) = group_send(&s, &id, &head, &anna, b"still room").await;
    assert_eq!(status, 200, "{v}");
    sqlx::query("UPDATE gr_messages SET ciphertext='x' WHERE sequence>1000000")
        .execute(&s.db)
        .await
        .unwrap();
    let (status, v) = group_send(&s, &id, &head, &anna, b"full").await;
    assert_eq!((status, v["error"].as_str()), (507, Some("quota_exceeded")));
}

/// Issue #1256: a server at the bound of records whose messages were all
/// delivered takes messages again.
#[tokio::test]
async fn the_record_of_a_group_message_goes_30_days_after_its_ciphertext() {
    let s = server().await;
    let anna = member(&s, "anna_records").await;
    let boris = member(&s, "boris_records").await;
    capable(&s, &[&anna, &boris]).await;
    let create = group_create(&anna, group_state(&[&anna, &boris], &anna, History::Hidden));
    let id = create.hash().unwrap();
    let (status, v) = groups(&s, &anna, json!({"op":"create","change":create})).await;
    assert_eq!(status, 200, "{v}");
    groups(&s, &boris, json!({"op":"ack","group":id})).await;
    let roster = roster_now(&s, &anna, &id).await;
    let (message, ciphertext) = group_frame(&id, &id, &roster, &anna, b"delivered");
    let send = json!({"op":"send","group":id,"id":message,"ciphertext":ciphertext});
    let (status, v) = groups(&s, &anna, send.clone()).await;
    assert_eq!(status, 200, "{v}");
    let delivered = v["sequence"].as_i64().unwrap();
    inbox(&s, &boris, delivered).await;
    let (status, v) = group_send(&s, &id, &id, &anna, b"waits").await;
    assert_eq!(status, 200, "{v}");
    let waiting = v["sequence"].as_i64().unwrap();
    // The sweep must not depend on statistics: without them its lookups once
    // took minutes.
    sqlx::query("ALTER TABLE gr_messages SET (autovacuum_enabled=off)")
        .execute(&s.db)
        .await
        .unwrap();
    // More delivered messages than one portion of the sweep, and the server
    // at its bound.
    sqlx::query("INSERT INTO gr_messages SELECT 1000000+n,$1,$2,$3,'m'||n,'d',1,NULL FROM generate_series(1,10001) n")
        .bind(&id)
        .bind(identity_of(&anna))
        .bind(&anna.device.credential.account)
        .execute(&s.db)
        .await
        .unwrap();
    let given = |sequence: i64| {
        sqlx::query("UPDATE ss_meta SET sequence=$1")
            .bind(sequence)
            .execute(&s.db)
    };
    given(1_010_001).await.unwrap();
    sqlx::query("UPDATE gr_meta SET records=5000000")
        .execute(&s.db)
        .await
        .unwrap();
    let sweep = || paranoid_server::sweep_group_records(&s.db);

    // The 30 days start now: nothing goes yet, a retry gets its acceptance.
    assert_eq!(sweep().await.unwrap(), 0);
    let (status, v) = groups(&s, &anna, send.clone()).await;
    assert_eq!((status, v["sequence"].as_i64()), (200, Some(delivered)));
    let (status, v) = group_send(&s, &id, &id, &anna, b"full").await;
    assert_eq!((status, v["error"].as_str()), (507, Some("quota_exceeded")));
    let age = |seconds: i64| {
        sqlx::query("UPDATE gr_messages SET freed=extract(epoch FROM now())::bigint-$1 WHERE freed IS NOT NULL")
            .bind(seconds)
            .execute(&s.db)
    };
    // What was accepted before the sweep last looked is long ago now.
    let settle = || sqlx::query("UPDATE gr_meta SET marked=marked-3600").execute(&s.db);
    let records = || sqlx::query_scalar::<_, i64>("SELECT records FROM gr_meta").fetch_one(&s.db);
    age(30 * 86400 - 600).await.unwrap();
    settle().await.unwrap();
    assert_eq!(sweep().await.unwrap(), 0);
    assert_eq!(records().await.unwrap(), 5_000_000);

    // Past them they still stay while a request sent before the phone's next
    // messages may be on its way.
    age(30 * 86400 + 60).await.unwrap();
    assert_eq!(sweep().await.unwrap(), 0);
    let (status, v) = groups(&s, &anna, send.clone()).await;
    assert_eq!((status, v["sequence"].as_i64()), (200, Some(delivered)));

    // Then all go but the phone's newest sixteen and what waits, and the
    // server takes messages again.
    settle().await.unwrap();
    assert_eq!(sweep().await.unwrap(), 10_002 - 16);
    let left: Vec<i64> = sqlx::query_scalar("SELECT sequence FROM gr_messages ORDER BY sequence")
        .fetch_all(&s.db)
        .await
        .unwrap();
    let newest: Vec<i64> = std::iter::once(waiting)
        .chain(1_009_986..=1_010_001)
        .collect();
    assert_eq!(left, newest);
    assert_eq!(records().await.unwrap(), 5_000_000 - 9_986);
    let (status, v) = group_send(&s, &id, &id, &anna, b"room again").await;
    assert_eq!(status, 200, "{v}");

    // Boris wrote once and lost the answer: his record stays however old it
    // is, also when the group has changed since.
    let roster = roster_now(&s, &boris, &id).await;
    let (message, ciphertext) = group_frame(&id, &id, &roster, &boris, b"answer lost");
    let lost = json!({"op":"send","group":id,"id":message,"ciphertext":ciphertext});
    let (status, v) = groups(&s, &boris, lost.clone()).await;
    assert_eq!(status, 200, "{v}");
    let latest = v["sequence"].as_i64().unwrap();
    inbox(&s, &anna, latest).await;
    let show = group_next(
        &create,
        Op::History,
        group_state(&[&anna, &boris], &anna, History::Shown),
        &anna,
    );
    let (status, v) = groups(&s, &anna, json!({"op":"change","change":show})).await;
    assert_eq!(status, 200, "{v}");
    // The time was noted with the ciphertext, not by a later sweep.
    age(300 * 86400).await.unwrap();
    settle().await.unwrap();
    sweep().await.unwrap();
    let (status, v) = groups(&s, &boris, lost.clone()).await;
    assert_eq!((status, v["sequence"].as_i64()), (200, Some(latest)), "{v}");

    // A sender at the bound, whose latest message keeps its content.
    let head = show.hash().unwrap();
    sqlx::query("INSERT INTO gr_messages(sequence,group_id,sender,account,message_id,digest,size,freed) SELECT 2000000+n,$1,$2,$3,'b'||n,'d',1,1 FROM generate_series(1,199998) n")
        .bind(&id)
        .bind(identity_of(&boris))
        .bind(&boris.device.credential.account)
        .execute(&s.db)
        .await
        .unwrap();
    given(2_199_998).await.unwrap();
    let (status, v) = group_send(&s, &id, &head, &boris, b"shown").await;
    assert_eq!(status, 200, "{v}");
    let (status, v) = group_send(&s, &id, &head, &boris, b"over").await;
    assert_eq!((status, v["error"].as_str()), (507, Some("quota_exceeded")));
    // The first look sets the mark, the next one takes what is past it.
    settle().await.unwrap();
    sweep().await.unwrap();
    settle().await.unwrap();
    assert_eq!(sweep().await.unwrap(), 200_000 - 16);
    let (status, v) = group_send(&s, &id, &head, &boris, b"goes on").await;
    assert_eq!(status, 200, "{v}");

    // An index whose build was broken off is built anew.
    sqlx::query("DROP INDEX gr_messages_freed")
        .execute(&s.db)
        .await
        .unwrap();
    // All rows have one group, so this build fails and leaves its index.
    sqlx::query("CREATE UNIQUE INDEX CONCURRENTLY gr_messages_freed ON gr_messages(group_id)")
        .execute(&s.db)
        .await
        .unwrap_err();
    let valid: bool = sqlx::query_scalar(
        "SELECT indisvalid FROM pg_index WHERE indexrelid=to_regclass('public.gr_messages_freed')",
    )
    .fetch_one(&s.db)
    .await
    .unwrap();
    assert!(!valid);
    // A phone that serves no more repeats nothing: its last records go.
    sqlx::query("UPDATE ss_accounts SET mode='revoked' WHERE account=$1")
        .bind(&boris.device.credential.account)
        .execute(&s.db)
        .await
        .unwrap();
    assert_eq!(sweep().await.unwrap(), 15);
    let indexes: i64 = sqlx::query_scalar("SELECT count(*) FROM pg_index WHERE indisvalid AND indexrelid IN(to_regclass('public.gr_messages_freed'),to_regclass('public.gr_messages_account'))")
        .fetch_one(&s.db)
        .await
        .unwrap();
    assert_eq!(indexes, 2);
}

/// Issue #1256: a server at the bound of 1:1 records goes on once those of
/// messages delivered 30 days ago may go (ADR-0077, points 1, 3 and 4).
#[tokio::test]
async fn the_record_of_a_1_1_message_goes_30_days_after_its_delivery() {
    let s = server().await;
    let anna = member(&s, "anna_sends").await;
    // Boris' app passes a repeat over, Clara's says nothing of it, Dan's
    // phone will serve no more.
    let boris = member(&s, "boris_passes").await;
    let clara = member(&s, "clara_older").await;
    let dan = member(&s, "dan_leaves").await;
    let account = |m: &Member| m.device.credential.account.clone();
    let send = |to: &Member, id: String| {
        let body = json!({"id": id, "recipient": account(to), "ciphertext": "AQID"});
        let (s, anna) = (&s, &anna);
        async move { session_json(s, &anna.device, &anna.session, "/v2/messages", &body).await }
    };
    let mut sent = Vec::new();
    for to in [&boris, &clara, &dan] {
        let id = op();
        let (status, v) = send(to, id.clone()).await;
        assert_eq!(status, 200, "{v}");
        sent.push((id, v["sequence"].as_i64().unwrap()));
    }
    let last = sent[2].1;
    for (m, says) in [(&boris, "&repeats=1"), (&clara, ""), (&dan, "")] {
        let path = format!("/v2/messages?after={last}{says}");
        assert_eq!(session_read(&s, &m.device, &m.session, &path).await.0, 200);
    }
    let (status, v) = send(&boris, op()).await;
    assert_eq!(status, 200, "{v}");
    let waiting = v["sequence"].as_i64().unwrap();
    // The sweep must not depend on statistics.
    sqlx::query("ALTER TABLE ss_messages SET (autovacuum_enabled=off)")
        .execute(&s.db)
        .await
        .unwrap();
    // More delivered messages than one portion of the sweep, the record of a
    // submission for several devices, and a sender and a server at the bound.
    let more = "INSERT INTO ss_messages(sequence,sender,recipient,message_id,first_account,second_account,digest,size,delivered,request) SELECT $4+n,$1,$2,gen_random_uuid()::text,least($1,$2),greatest($1,$2),'x',1,1,$5 FROM generate_series(1,$3) n";
    for (rows, from, request) in [
        (10_001i64, 1_000_000i64, None),
        (1, 2_000_000, Some("several")),
    ] {
        sqlx::query(more)
            .bind(account(&anna))
            .bind(account(&boris))
            .bind(rows)
            .bind(from)
            .bind(request.map(str::as_bytes))
            .execute(&s.db)
            .await
            .unwrap();
    }
    sqlx::query("UPDATE ss_meta SET sequence=3000000")
        .execute(&s.db)
        .await
        .unwrap();
    sqlx::query("UPDATE ss_message_totals SET records=CASE sender WHEN 'server' THEN 5000000 ELSE 200000 END")
        .execute(&s.db)
        .await
        .unwrap();
    let (status, v) = send(&boris, op()).await;
    assert_eq!((status, v["error"].as_str()), (507, Some("quota_exceeded")));

    let sweep = || paranoid_server::sweep_message_records(&s.db);
    let age = |seconds: i64| {
        sqlx::query("UPDATE ss_messages SET delivered=extract(epoch FROM now())::bigint-$1 WHERE delivered IS NOT NULL")
            .bind(seconds)
            .execute(&s.db)
    };
    let records = || async {
        sqlx::query_as::<_, (i64, i64, i64)>("SELECT (SELECT records FROM ss_message_totals WHERE sender='server'),(SELECT records FROM ss_message_totals WHERE sender=$1),(SELECT rows FROM ss_message_totals WHERE sender=$1)")
            .bind(account(&anna))
            .fetch_one(&s.db)
            .await
            .unwrap()
    };
    age(30 * 86400 - 600).await.unwrap();
    assert_eq!(sweep().await.unwrap(), 0);
    assert_eq!(records().await, (5_000_000, 200_000, 1));

    // Past them only the records of Boris' plain messages go, and the
    // counts with them; what waits for him stays. What his app said also
    // counts while his account is set aside.
    let mode = |of: String, mode: &'static str| {
        sqlx::query("UPDATE ss_accounts SET mode=$2 WHERE account=$1")
            .bind(of)
            .bind(mode)
            .execute(&s.db)
    };
    age(30 * 86400 + 60).await.unwrap();
    mode(account(&boris), "pending").await.unwrap();
    assert_eq!(sweep().await.unwrap(), 10_002);
    mode(account(&boris), "active").await.unwrap();
    assert_eq!(records().await, (5_000_000 - 10_002, 200_000 - 10_002, 1));
    let left: Vec<i64> = sqlx::query_scalar("SELECT sequence FROM ss_messages ORDER BY sequence")
        .fetch_all(&s.db)
        .await
        .unwrap();
    assert_eq!(left, [sent[1].1, sent[2].1, waiting, 2_000_001]);
    // A repeat is stored once more where the record went, and gets its first
    // sequence where it stayed.
    let (status, v) = send(&boris, sent[0].0.clone()).await;
    assert_eq!(
        (status, v["sequence"].as_i64()),
        (200, Some(3_000_001)),
        "{v}"
    );
    let (status, v) = send(&clara, sent[1].0.clone()).await;
    assert_eq!(
        (status, v["sequence"].as_i64()),
        (200, Some(sent[1].1)),
        "{v}"
    );

    // An account that is set aside may serve again, with the same app: its
    // records stay. Nobody reads for a revoked one: they go too.
    for (to, gone) in [("pending", 0), ("active", 0), ("revoked", 1)] {
        mode(account(&dan), to).await.unwrap();
        assert_eq!(sweep().await.unwrap(), gone, "{to}");
    }
    assert_eq!(sweep().await.unwrap(), 0);
}

#[tokio::test]
async fn a_group_follows_a_members_new_phone_and_a_deleted_account() {
    let s = server().await;
    let anna = member(&s, "anna_moves").await;
    let boris = member(&s, "boris_moves").await;
    capable(&s, &[&anna, &boris]).await;
    // A member hidden from search is still found by the people in its group.
    let (status, _) = session_json(
        &s,
        &boris.device,
        &boris.session,
        "/v3/directory/visibility",
        &json!({"visible": false}),
    )
    .await;
    assert_eq!(status, 200);
    let create = group_create(&anna, group_state(&[&anna, &boris], &anna, History::Shown));
    let id = create.hash().unwrap();
    let (status, v) = groups(&s, &anna, json!({"op":"create","change":create})).await;
    assert_eq!(status, 200, "{v}");
    let (_, v) = groups(&s, &anna, json!({"op":"get","group":id})).await;
    let of_boris = |v: &Value| {
        v["members"]
            .as_array()
            .unwrap_or_else(|| panic!("{v}"))
            .iter()
            .find(|m| m["identity"] == json!(identity_of(&boris)))
            .unwrap()
            .clone()
    };
    assert_eq!(of_boris(&v)["entry"]["name"], json!("boris_moves"));
    assert_eq!(
        of_boris(&v)["account"],
        json!(boris.device.credential.account)
    );

    // What was accepted for the old phone keeps its acceptance.
    let before_move = roster_now(&s, &anna, &id).await;
    let (early_id, early) = group_frame(&id, &id, &before_move, &anna, b"before the move");
    let early = json!({"op":"send","group":id,"id":early_id,"ciphertext":early});
    let (status, v) = groups(&s, &anna, early.clone()).await;
    assert_eq!(status, 200, "{v}");
    let early_sequence = v["sequence"].as_i64();

    // boris moves to a new phone: the nickname stays a member, the phone is
    // new to the group.
    let (device, prekey) = card_device();
    let (status, v) = call(&s, &boris.user, &device, Purpose::Replace, "1", &op()).await;
    assert_eq!(status, 200, "{v}");
    let session = open_session(&s, &device).await;
    let moved = Member {
        user: User {
            owner: Ed25519SecretKey::from_base64(&boris.user.owner.to_base64()).unwrap(),
            name: boris.user.name.clone(),
        },
        device,
        session,
    };
    session_json(
        &s,
        &moved.device,
        &moved.session,
        "/v3/directory/card",
        &card(&moved.device, &prekey),
    )
    .await;
    // A frame encrypted for the old phone is stale, also when the sender's
    // phone reads the group again before it uploads the queued frame for
    // the first time: the frame names the roster it was encrypted for.
    let (queued_id, queued) = group_frame(&id, &id, &before_move, &anna, b"to the old phone");
    let queued = json!({"op":"send","group":id,"id":queued_id,"ciphertext":queued});
    let (status, v) = groups(&s, &anna, queued.clone()).await;
    assert_eq!((status, v["error"].as_str()), (409, Some("group_stale")));
    let (_, v) = groups(&s, &anna, json!({"op":"get","group":id})).await;
    assert_ne!(v["roster"], json!(before_move));
    capable(&s, &[&moved]).await;
    let (status, refused) = groups(&s, &anna, queued).await;
    assert_eq!(
        (status, refused["error"].as_str()),
        (409, Some("group_stale"))
    );
    assert!(inbox(&s, &moved, 0).await["messages"]
        .as_array()
        .unwrap()
        .is_empty());
    sqlx::query("DELETE FROM gr_clients WHERE account=$1")
        .bind(&moved.device.credential.account)
        .execute(&s.db)
        .await
        .unwrap();
    assert_eq!(
        of_boris(&v)["account"],
        json!(moved.device.credential.account)
    );
    assert_eq!(of_boris(&v)["welcomed"], json!(false));
    // A phone whose app has not said that it takes groups gets no entry
    // with the field an older app cannot read.
    let (status, v) = group_send(&s, &id, &id, &anna, b"to an app without groups").await;
    assert_eq!(status, 200, "{v}");
    assert!(inbox(&s, &moved, 0).await["messages"]
        .as_array()
        .unwrap()
        .is_empty());
    capable(&s, &[&moved]).await;
    let (status, v) = group_send(&s, &id, &id, &anna, b"to the new phone").await;
    assert_eq!(status, 200, "{v}");
    // An exact retry of what was accepted before the move keeps its
    // sequence and reaches nobody again.
    let (status, v) = groups(&s, &anna, early).await;
    assert_eq!(
        (status, v["sequence"].as_i64()),
        (200, early_sequence),
        "{v}"
    );
    // Held for the new phone until it acknowledges its welcome.
    assert!(inbox(&s, &moved, 0).await["messages"]
        .as_array()
        .unwrap()
        .is_empty());
    // The new phone sends nothing before its welcome.
    let (status, v) = group_send(&s, &id, &id, &moved, b"too early").await;
    assert_eq!(
        (status, v["error"].as_str()),
        (409, Some("group_unwelcomed"))
    );
    groups(&s, &moved, json!({"op":"ack","group":id})).await;
    // What was held for it is its to ask for, and stays out of its inbox.
    assert!(inbox(&s, &moved, 0).await["messages"]
        .as_array()
        .unwrap()
        .is_empty());
    let (status, v) = groups(&s, &moved, json!({"op":"held","group":id})).await;
    assert_eq!(status, 200, "{v}");
    assert_eq!(v["messages"].as_array().unwrap().len(), 1);
    let (status, v) = group_send(&s, &id, &id, &moved, b"from the new phone").await;
    assert_eq!(status, 200, "{v}");

    // boris deletes the account: what he sent loses its content, nothing
    // waits for him, and senders learn that his phone is gone.
    let with_new_phone = roster_now(&s, &anna, &id).await;
    let (status, v) = session_json(
        &s,
        &moved.device,
        &moved.session,
        "/v3/account/delete",
        &json!({"name": "boris_moves"}),
    )
    .await;
    assert_eq!((status, v), (200, json!({"deleted": true})));
    let (kept, waiting): (i64, i64) = sqlx::query_as("SELECT (SELECT count(*) FROM gr_messages WHERE sender=$1 AND ciphertext IS NOT NULL),(SELECT count(*) FROM gr_inbox WHERE account=$2)")
        .bind(identity_of(&boris))
        .bind(&moved.device.credential.account)
        .fetch_one(&s.db)
        .await
        .unwrap();
    assert_eq!((kept, waiting), (0, 0));
    let (status, v) = group_send_for(&s, &id, &id, &with_new_phone, &anna, b"to nobody yet").await;
    assert_eq!((status, v["error"].as_str()), (409, Some("group_stale")));
    let (_, v) = groups(&s, &anna, json!({"op":"get","group":id})).await;
    assert_eq!(of_boris(&v)["account"], Value::Null);
    assert_eq!(of_boris(&v)["entry"], Value::Null);
    let (status, v) = group_send(&s, &id, &id, &anna, b"alone").await;
    assert_eq!(status, 200, "{v}");
}

#[tokio::test]
async fn a_deleted_account_releases_what_waited_only_for_it() {
    let s = server().await;
    let anna = member(&s, "anna_alone").await;
    let boris = member(&s, "boris_alone").await;
    capable(&s, &[&anna, &boris]).await;
    let create = group_create(&anna, group_state(&[&anna, &boris], &anna, History::Hidden));
    let id = create.hash().unwrap();
    let (status, v) = groups(&s, &anna, json!({"op":"create","change":create})).await;
    assert_eq!(status, 200, "{v}");
    // A hidden-history message waits only for boris, who never fetches it.
    let (status, v) = group_send(&s, &id, &id, &anna, b"only for boris").await;
    assert_eq!(status, 200, "{v}");
    let kept = || async {
        sqlx::query_as::<_, (i64, i64)>(
            "SELECT count(*) FILTER(WHERE ciphertext IS NOT NULL),count(*) FROM gr_messages",
        )
        .fetch_one(&s.db)
        .await
        .unwrap()
    };
    assert_eq!(kept().await, (1, 1));
    // A deletion may run on the tables of an older build.
    sqlx::query("ALTER TABLE gr_messages DROP COLUMN freed")
        .execute(&s.db)
        .await
        .unwrap();
    let (status, _) = session_json(
        &s,
        &boris.device,
        &boris.session,
        "/v3/account/delete",
        &json!({"name": "boris_alone"}),
    )
    .await;
    assert_eq!(status, 200);
    // Gone in the deletion itself; the acceptance record stays.
    assert_eq!(kept().await, (0, 1));
    let noted: bool = sqlx::query_scalar("SELECT freed IS NOT NULL FROM gr_messages")
        .fetch_one(&s.db)
        .await
        .unwrap();
    assert!(noted);
    // Showing the history afterwards cannot bring it back.
    let show = group_next(
        &create,
        Op::History,
        group_state(&[&anna, &boris], &anna, History::Shown),
        &anna,
    );
    let (status, v) = groups(&s, &anna, json!({"op":"change","change":show})).await;
    assert_eq!(status, 200, "{v}");
    let (status, v) = groups(&s, &anna, json!({"op":"history","group":id})).await;
    assert_eq!(status, 200, "{v}");
    assert!(v["messages"].as_array().unwrap().is_empty(), "{v}");
}

#[tokio::test]
async fn a_group_holds_messages_for_a_phone_until_it_acknowledges_its_welcome() {
    let s = server().await;
    let anna = member(&s, "anna_holds").await;
    let boris = member(&s, "boris_holds").await;
    let carl = member(&s, "carl_holds").await;
    capable(&s, &[&anna, &boris, &carl]).await;
    let create = group_create(&anna, group_state(&[&anna, &boris], &anna, History::Hidden));
    let id = create.hash().unwrap();
    let (status, v) = groups(&s, &anna, json!({"op":"create","change":create})).await;
    assert_eq!(status, 200, "{v}");
    groups(&s, &boris, json!({"op":"ack","group":id})).await;
    let add = group_next(
        &create,
        Op::Add,
        group_state(&[&anna, &boris, &carl], &anna, History::Hidden),
        &anna,
    );
    let head = add.hash().unwrap();
    let (status, v) = groups(&s, &anna, json!({"op":"change","change":add})).await;
    assert_eq!(status, 200, "{v}");
    // A direct message reaches carl first, so that his inbox cursor is
    // ahead of nothing that is held for him.
    let (status, v) = send_message(&s, &anna.device, &carl.device.credential.account).await;
    assert_eq!(status, 200, "{v}");
    let direct = v["sequence"].as_i64().unwrap();
    // boris, no administrator, writes many texts before carl's phone has
    // acknowledged its welcome: far more than a phone would keep unopened.
    let mut sent = Vec::new();
    for n in 0..40u8 {
        let (frame_id, ciphertext) = group_frame(
            &id,
            &head,
            &roster_now(&s, &boris, &id).await,
            &boris,
            &[n; 600],
        );
        let (status, v) = groups(
            &s,
            &boris,
            json!({"op":"send","group":id,"id":frame_id,"ciphertext":ciphertext}),
        )
        .await;
        assert_eq!(status, 200, "{v}");
        sent.push((frame_id, ciphertext, v["sequence"].as_i64().unwrap()));
    }
    // anna, who acknowledged long ago, has them; carl's inbox holds only
    // the direct message, and reading past it loses nothing.
    assert_eq!(
        inbox(&s, &anna, 0).await["messages"]
            .as_array()
            .unwrap()
            .len(),
        40
    );
    let page = inbox(&s, &carl, 0).await;
    assert_eq!(page["messages"].as_array().unwrap().len(), 1);
    assert_eq!(page["cursor"].as_i64(), Some(direct));
    assert!(inbox(&s, &carl, direct).await["messages"]
        .as_array()
        .unwrap()
        .is_empty());
    let kept: i64 =
        sqlx::query_scalar("SELECT count(*) FROM gr_messages WHERE ciphertext IS NOT NULL")
            .fetch_one(&s.db)
            .await
            .unwrap();
    assert_eq!(kept, 40, "a hidden history keeps what is held for a member");
    // Only what is in an inbox is still to wake its phone (ADR-0102).
    let marks: Vec<(String, Option<String>, i64)> =
        sqlx::query_as("SELECT account,wake,count(*) FROM gr_inbox GROUP BY account,wake")
            .fetch_all(&s.db)
            .await
            .unwrap();
    let mark = |member: &Member| {
        let account = &member.device.credential.account;
        let mut of = marks.iter().filter(|(a, ..)| a == account);
        let found = of.next().map(|(_, wake, n)| (wake.as_deref(), *n));
        assert!(of.next().is_none());
        found
    };
    assert_eq!(mark(&anna), Some((Some("message"), 40)));
    assert_eq!(mark(&carl), Some((None, 40)));
    // Before the acknowledgement there is nothing to ask for.
    let (status, v) = groups(&s, &carl, json!({"op":"held","group":id})).await;
    assert_eq!(
        (status, v["error"].as_str()),
        (409, Some("group_unwelcomed"))
    );
    // He acknowledges. Nothing enters his inbox: the group reports how
    // much is held, and he asks for it page by page, in the order and
    // under the sequences the messages were sent with.
    let (status, _) = groups(&s, &carl, json!({"op":"ack","group":id})).await;
    assert_eq!(status, 200);
    assert!(inbox(&s, &carl, direct).await["messages"]
        .as_array()
        .unwrap()
        .is_empty());
    let (_, v) = groups(&s, &carl, json!({"op":"list"})).await;
    assert_eq!(v["groups"][0]["held"].as_i64(), Some(40));
    waited(&s, 3600).await;
    assert!(all_waited(&inbox(&s, &anna, 0).await, 40, 3600));
    let (mut after, mut read) = (0, Vec::new());
    loop {
        let (status, page) = groups(
            &s,
            &carl,
            json!({"op":"held","group":id,"after":after,"limit":15}),
        )
        .await;
        assert_eq!(status, 200, "{page}");
        // A page asked for again, its answer lost, comes again the same.
        let (_, again) = groups(
            &s,
            &carl,
            json!({"op":"held","group":id,"after":after,"limit":15}),
        )
        .await;
        assert_eq!(
            (&again["messages"], &again["cursor"]),
            (&page["messages"], &page["cursor"])
        );
        let messages = page["messages"].as_array().unwrap().clone();
        assert!(all_waited(&page, messages.len(), 3600), "{page}");
        if messages.is_empty() {
            assert_eq!(page["cursor"].as_i64(), Some(after));
            break;
        }
        for m in &messages {
            assert_eq!(m["sequence"].as_i64(), Some(sent[read.len()].2));
            assert_eq!(m["group"], json!(id));
            assert_eq!(m["sender"], json!(boris.device.credential.account));
            read.push((m["id"].clone(), m["ciphertext"].clone()));
        }
        after = page["cursor"].as_i64().unwrap();
    }
    let expected: Vec<(Value, Value)> = sent
        .iter()
        .map(|(id, ciphertext, _)| (json!(id), json!(ciphertext)))
        .collect();
    assert_eq!(read, expected);
    // Everything he said he has is gone from what is held; what comes now
    // comes through the inbox, and what everybody has fetched goes from a
    // hidden history.
    let (_, v) = groups(&s, &carl, json!({"op":"list"})).await;
    assert_eq!(v["groups"][0]["held"].as_i64(), Some(0));
    let (_, v) = groups(&s, &carl, json!({"op":"held","group":id})).await;
    assert!(v["messages"].as_array().unwrap().is_empty());
    let last = sent.last().unwrap().2;
    while !inbox(&s, &anna, 0).await["messages"]
        .as_array()
        .unwrap()
        .is_empty()
    {
        let page = inbox(&s, &anna, 0).await;
        let to = page["cursor"].as_i64().unwrap();
        inbox(&s, &anna, to).await;
        if to >= last {
            break;
        }
    }
    let kept: i64 =
        sqlx::query_scalar("SELECT count(*) FROM gr_messages WHERE ciphertext IS NOT NULL")
            .fetch_one(&s.db)
            .await
            .unwrap();
    assert_eq!(kept, 0);
}

#[tokio::test]
async fn an_updated_server_holds_what_the_earlier_build_left_for_unwelcomed_phones() {
    let s = server().await;
    let anna = member(&s, "anna_upgrade").await;
    let boris = member(&s, "boris_upgrade").await;
    let carl = member(&s, "carl_upgrade").await;
    capable(&s, &[&anna, &boris, &carl]).await;
    let create = group_create(
        &anna,
        group_state(&[&anna, &boris, &carl], &anna, History::Hidden),
    );
    let id = create.hash().unwrap();
    let (status, v) = groups(&s, &anna, json!({"op":"create","change":create})).await;
    assert_eq!(status, 200, "{v}");
    // boris acknowledged; carl has not.
    groups(&s, &boris, json!({"op":"ack","group":id})).await;
    let mut sent = Vec::new();
    for text in [b"one", b"two", b"3!!"] {
        let (status, v) = group_send(&s, &id, &id, &anna, text).await;
        assert_eq!(status, 200, "{v}");
        sent.push(v["id"].clone());
    }
    let (status, v) = send_message(&s, &anna.device, &carl.device.credential.account).await;
    assert_eq!(status, 200, "{v}");
    let direct = v["sequence"].as_i64().unwrap();
    // The database as the build before holding left it: every reference in
    // the inbox, no column to say otherwise.
    sqlx::raw_sql("ALTER TABLE gr_inbox DROP COLUMN held")
        .execute(&s.db)
        .await
        .unwrap();
    // The update, and a second start that must change nothing.
    let (boris_d, carl_d, anna_d) = (boris.device, carl.device, anna.device);
    let s = restarted(s, None).await;
    let first = sqlx::query_as::<_, (String, bool)>(
        "SELECT account,held FROM gr_inbox ORDER BY account,sequence",
    )
    .fetch_all(&s.db)
    .await
    .unwrap();
    assert_eq!(first.len(), 6);
    for (account, held) in &first {
        assert_eq!(*held, *account == carl_d.credential.account, "{account}");
    }
    let s = restarted(s, None).await;
    let again = sqlx::query_as::<_, (String, bool)>(
        "SELECT account,held FROM gr_inbox ORDER BY account,sequence",
    )
    .fetch_all(&s.db)
    .await
    .unwrap();
    assert_eq!(again, first);
    let reopen = |device: Identity| async {
        let session = open_session(&s, &device).await;
        Member {
            user: user("unused"),
            device,
            session,
        }
    };
    let (boris, carl, _anna) = (
        reopen(boris_d).await,
        reopen(carl_d).await,
        reopen(anna_d).await,
    );
    // The acknowledged phone reads its three; the other sees only the
    // direct message and loses nothing by reading past it.
    assert_eq!(
        inbox(&s, &boris, 0).await["messages"]
            .as_array()
            .unwrap()
            .len(),
        3
    );
    let page = inbox(&s, &carl, 0).await;
    assert_eq!(page["messages"].as_array().unwrap().len(), 1);
    assert_eq!(page["cursor"].as_i64(), Some(direct));
    assert!(inbox(&s, &carl, direct).await["messages"]
        .as_array()
        .unwrap()
        .is_empty());
    // After the acknowledgement they are his to ask for, all three, in order.
    let (status, _) = groups(&s, &carl, json!({"op":"ack","group":id})).await;
    assert_eq!(status, 200);
    let (status, page) = groups(&s, &carl, json!({"op":"held","group":id})).await;
    assert_eq!(status, 200, "{page}");
    let ids: Vec<Value> = page["messages"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["id"].clone())
        .collect();
    assert_eq!(ids, sent);
}

#[tokio::test]
async fn a_large_backlog_is_read_in_pages_and_only_once() {
    let s = server().await;
    let anna = member(&s, "anna_backlog").await;
    let boris = member(&s, "boris_backlog").await;
    capable(&s, &[&anna, &boris]).await;
    let create = group_create(&anna, group_state(&[&anna, &boris], &anna, History::Hidden));
    let id = create.hash().unwrap();
    let (status, v) = groups(&s, &anna, json!({"op":"create","change":create})).await;
    assert_eq!(status, 200, "{v}");
    // 10000 messages held for boris, as a sender within its quota leaves them.
    sqlx::query("INSERT INTO gr_messages SELECT 1000+n,$1,$2,$3,'m'||n,'d',1,'x' FROM generate_series(1,10000) n")
        .bind(&id)
        .bind(identity_of(&anna))
        .bind(&anna.device.credential.account)
        .execute(&s.db)
        .await
        .unwrap();
    sqlx::query("INSERT INTO gr_inbox(account,sequence,held) SELECT $1,1000+n,true FROM generate_series(1,10000) n")
        .bind(&boris.device.credential.account)
        .execute(&s.db)
        .await
        .unwrap();
    // The acknowledgement moves nothing: no sequence is spent and the
    // inbox stays as it was.
    let counter: i64 = sqlx::query_scalar("SELECT sequence FROM ss_meta WHERE id=1")
        .fetch_one(&s.db)
        .await
        .unwrap();
    let (status, _) = groups(&s, &boris, json!({"op":"ack","group":id})).await;
    assert_eq!(status, 200);
    let after_ack: i64 = sqlx::query_scalar("SELECT sequence FROM ss_meta WHERE id=1")
        .fetch_one(&s.db)
        .await
        .unwrap();
    assert_eq!(after_ack, counter);
    assert!(inbox(&s, &boris, 0).await["messages"]
        .as_array()
        .unwrap()
        .is_empty());
    // Read a hundred at a time: every message once, in order.
    let (mut after, mut expected) = (0, 1001);
    loop {
        let (status, page) = groups(
            &s,
            &boris,
            json!({"op":"held","group":id,"after":after,"limit":100}),
        )
        .await;
        assert_eq!(status, 200, "{page}");
        let messages = page["messages"].as_array().unwrap();
        if messages.is_empty() {
            break;
        }
        assert_eq!(messages.len(), 100);
        for m in messages {
            assert_eq!(m["sequence"].as_i64(), Some(expected));
            assert_eq!(m["id"], json!(format!("m{}", expected - 1000)));
            expected += 1;
        }
        after = page["cursor"].as_i64().unwrap();
    }
    assert_eq!(expected, 11001);
    let (left, kept): (i64, i64) = sqlx::query_as("SELECT (SELECT count(*) FROM gr_inbox WHERE account=$1),(SELECT count(*) FROM gr_messages WHERE ciphertext IS NOT NULL)")
        .bind(&boris.device.credential.account)
        .fetch_one(&s.db)
        .await
        .unwrap();
    assert_eq!((left, kept), (0, 0));
}

// Group calls (ADR-0038)
// ---------------------------------------------------------------------------

/// The relay of this server, at the address of `REALM`: the forwarder listens on its address
/// and takes only what comes from it.
const RELAY: std::net::Ipv4Addr = std::net::Ipv4Addr::new(127, 0, 0, 3);

/// A server that holds group calls, with the waiting times of `forwarder`,
/// that looks every `sweep` for what ends a call unasked.
async fn calling_server(
    forwarder: paranoid_server::call_media::Timing,
    sweep: std::time::Duration,
) -> Server {
    let usual = paranoid_server::identity_v3::Timing::default();
    calling_server_with(forwarder, sweep, (usual.session, usual.call_session)).await
}

/// `calling_server` whose sessions last `session`, and where a phone stays
/// in a call for `without` after its last session ended.
async fn calling_server_with(
    forwarder: paranoid_server::call_media::Timing,
    sweep: std::time::Duration,
    (session, without): (std::time::Duration, std::time::Duration),
) -> Server {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let (db, _) = database().await;
    paranoid_server::identity_v3::initialize(
        &db,
        REALM,
        &"a".repeat(64),
        &paranoid_key_protocol::network::DEVNET,
    )
    .await
    .unwrap();
    let directory =
        std::env::temp_dir().join(format!("paranoid-call-secret-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir(&directory).unwrap();
    std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
    let path = directory.join("secret");
    let mut file = std::fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&path)
        .unwrap();
    let secret = format!(
        "{}{}",
        uuid::Uuid::new_v4().simple(),
        uuid::Uuid::new_v4().simple()
    );
    std::io::Write::write_all(&mut file, secret.as_bytes()).unwrap();
    drop(file);
    let turn = paranoid_server::self_service::TurnConfig::load(&path, RELAY, true).unwrap();
    std::fs::remove_dir_all(&directory).unwrap();
    let timing = paranoid_server::identity_v3::Timing {
        registry_period: std::time::Duration::from_millis(200),
        // Any free port: the tests run side by side.
        forwarder_port: 0,
        forwarder,
        call_sweep: sweep,
        session,
        call_session: without,
        ..Default::default()
    };
    let registry = Arc::new(FakeRegistry::default());
    let router = paranoid_server::identity_v3::app_with_admission(
        db.clone(),
        Some(turn),
        None,
        registry.clone(),
        timing,
        None,
    )
    .await
    .unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let task = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    Server {
        url,
        http: reqwest::Client::new(),
        db,
        registry,
        task,
    }
}

const HOUR: std::time::Duration = std::time::Duration::from_secs(3600);

fn unix_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64
}

/// The upload of a message that starts call `call`, ringing for a ring's
/// time from now.
async fn call_start(s: &Server, group: &str, head: &str, by: &Member, call: &str) -> Value {
    let roster = roster_now(s, by, group).await;
    let (id, ciphertext) = group_frame(group, head, &roster, by, b"call");
    json!({"op":"send","group":group,"id":id,"ciphertext":ciphertext,"wake":"call",
        "call":{"id":call,"ring_end_ms":unix_ms() + 45_000}})
}

/// The media side of a phone in a group call: a WebRTC peer behind the
/// relay's address that keeps its connection alive until it is dropped.
struct CallPhone {
    connected: Arc<std::sync::atomic::AtomicBool>,
    connection: u64,
    task: tokio::task::JoinHandle<()>,
}
impl Drop for CallPhone {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl CallPhone {
    /// Join `call` with a real offer and run the connection.
    async fn join(s: &Server, m: &Member, group: &str, call: &str) -> Result<Self, (u16, Value)> {
        use str0m::media::{Direction, MediaKind};
        let socket = std::net::UdpSocket::bind((RELAY, 0)).unwrap();
        socket.set_nonblocking(true).unwrap();
        let own = socket.local_addr().unwrap();
        let mut rtc = str0m::Rtc::builder()
            .set_crypto_provider(Arc::new(str0m::crypto::from_feature_flags()))
            .clear_codecs()
            .enable_opus(true, false)
            .build(std::time::Instant::now());
        rtc.add_local_candidate(str0m::Candidate::host(own, "udp").unwrap());
        let mut change = rtc.sdp_api();
        change.add_media(MediaKind::Audio, Direction::SendOnly, None, None, None);
        for _ in 0..paranoid_server::call_media::RECEIVE_LINES {
            change.add_media(MediaKind::Audio, Direction::RecvOnly, None, None, None);
        }
        let (offer, pending) = change.apply().unwrap();
        let (status, v) = groups(
            s,
            m,
            json!({"op":"call_join","group":group,"call":call,"offer":offer.to_sdp_string()}),
        )
        .await;
        if status != 200 {
            return Err((status, v));
        }
        assert_eq!(v["call"], json!(call));
        assert_eq!(
            v["lines"].as_array().unwrap().len(),
            paranoid_server::call_media::RECEIVE_LINES
        );
        let answer =
            str0m::change::SdpAnswer::from_sdp_string(v["answer"].as_str().unwrap()).unwrap();
        rtc.sdp_api().accept_answer(pending, answer).unwrap();
        let connected = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let seen = connected.clone();
        let task = tokio::spawn(async move {
            let mut buffer = [0u8; 65_535];
            loop {
                loop {
                    match rtc.poll_output().unwrap() {
                        str0m::Output::Transmit(packet) => {
                            let _ = socket.send_to(&packet.contents, packet.destination);
                        }
                        str0m::Output::Event(str0m::Event::Connected) => {
                            seen.store(true, std::sync::atomic::Ordering::SeqCst);
                        }
                        str0m::Output::Event(_) => {}
                        str0m::Output::Timeout(_) => break,
                    }
                }
                while let Ok((length, source)) = socket.recv_from(&mut buffer) {
                    let Ok(contents) = buffer[..length].try_into() else {
                        continue;
                    };
                    let receive = str0m::net::Receive {
                        proto: str0m::net::Protocol::Udp,
                        source,
                        destination: own,
                        contents,
                    };
                    let input = str0m::Input::Receive(std::time::Instant::now(), receive);
                    if rtc.accepts(&input) {
                        rtc.handle_input(input).unwrap();
                    }
                }
                rtc.handle_input(str0m::Input::Timeout(std::time::Instant::now()))
                    .unwrap();
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        });
        Ok(Self {
            connected,
            connection: v["connection"].as_u64().unwrap(),
            task,
        })
    }
}

/// The open call of `group` as the server shows it to `m`; null without one.
async fn call_view(s: &Server, m: &Member, group: &str) -> Value {
    let (status, v) = groups(s, m, json!({"op":"call_view","group":group})).await;
    assert_eq!(status, 200, "{v}");
    assert_eq!(v["group"], json!(group));
    v["call"].clone()
}

/// The accounts the server shows in the call of `group`, and whether each
/// is connected, in the order of the accounts given.
async fn in_call(s: &Server, asks: &Member, group: &str, of: &[&Member]) -> Vec<Option<bool>> {
    let call = call_view(s, asks, group).await;
    let none = Vec::new();
    let shown = call["participants"].as_array().unwrap_or(&none);
    of.iter()
        .map(|m| {
            shown
                .iter()
                .find(|p| p["account"] == json!(m.device.credential.account))
                .map(|p| p["connected"].as_bool().unwrap())
        })
        .collect()
}

/// Ask until the call of `group` shows `of` as `expected`, or fail after
/// ten seconds.
async fn until_in_call(
    s: &Server,
    asks: &Member,
    group: &str,
    of: &[&Member],
    expected: &[Option<bool>],
) {
    let end = std::time::Instant::now() + std::time::Duration::from_secs(10);
    loop {
        let shown = in_call(s, asks, group, of).await;
        if shown == expected {
            return;
        }
        assert!(
            std::time::Instant::now() < end,
            "the call shows {shown:?}, not {expected:?}"
        );
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
}

/// A group of `members` created by the first of them, all of whose apps
/// take groups and group calls and have acknowledged their welcome.
async fn calling_group(s: &Server, members: &[&Member]) -> Change {
    capable(s, members).await;
    let create = group_create(members[0], group_state(members, members[0], History::Shown));
    let id = create.hash().unwrap();
    let (status, v) = groups(s, members[0], json!({"op":"create","change":create})).await;
    assert_eq!(status, 200, "{v}");
    for m in members {
        let (status, v) = groups(s, m, json!({"op":"call_capable"})).await;
        assert_eq!((status, &v["call_capable"]), (200, &json!(true)), "{v}");
        let (status, _) = groups(s, m, json!({"op":"ack","group":id})).await;
        assert_eq!(status, 200);
    }
    create
}

#[tokio::test(flavor = "multi_thread")]
async fn a_group_call_opens_with_its_message_and_is_over_when_nobody_is_in_it() {
    let s = calling_server(Default::default(), HOUR).await;
    let health: Value = s
        .http
        .get(format!("{}/health", s.url))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(health["group_calls"], "group-call-v1");
    let anna = member(&s, "anna_calls").await;
    let boris = member(&s, "boris_calls").await;
    let carl = member(&s, "carl_calls").await;
    let dana = member(&s, "dana_calls").await;
    let create = calling_group(&s, &[&anna, &boris, &carl]).await;
    let id = create.hash().unwrap();
    // carl's app takes groups and no group calls.
    sqlx::query("DELETE FROM gr_call_clients WHERE account=$1")
        .bind(&carl.device.credential.account)
        .execute(&s.db)
        .await
        .unwrap();
    assert_eq!(call_view(&s, &boris, &id).await, Value::Null);
    let (status, v) = groups(&s, &dana, json!({"op":"call_view","group":id})).await;
    assert_eq!((status, v["error"].as_str()), (404, Some("group_unknown")));

    // What starts a call says so whole: the wake of a call and the call.
    let call = uuid::Uuid::new_v4().to_string();
    let start = call_start(&s, &id, &id, &anna, &call).await;
    for (field, value) in [
        ("wake", json!("message")),
        ("call", json!({"id":"1","ring_end_ms":unix_ms() + 45_000})),
        ("call", json!({"id":call})),
    ] {
        let mut other = start.clone();
        other[field] = value;
        let (status, v) = groups(&s, &anna, other).await;
        assert_eq!(status, 400, "{field}: {v}");
    }
    // A ring that has ended, or ends later than a ring lasts, starts nothing.
    for ring_end in [unix_ms() - 6_000, unix_ms() + 51_000] {
        let mut other = call_start(&s, &id, &id, &anna, &call).await;
        other["call"]["ring_end_ms"] = json!(ring_end);
        let (status, v) = groups(&s, &anna, other).await;
        assert_eq!((status, v["error"].as_str()), (409, Some("call_expired")));
    }
    assert_eq!(call_view(&s, &boris, &id).await, Value::Null);
    let (status, v) = groups(&s, &anna, start.clone()).await;
    assert_eq!(status, 200, "{v}");
    let sequence = v["sequence"].as_i64().unwrap();
    let shown = call_view(&s, &boris, &id).await;
    assert_eq!(shown["id"], json!(call));
    assert_eq!(shown["starter"], json!(identity_of(&anna)));
    assert_eq!(shown["ring_end_ms"], start["call"]["ring_end_ms"]);
    assert_eq!(shown["participants"], json!([]));
    assert_eq!(
        (&shown["connection"], &shown["lines"]),
        (&json!(null), &json!(null))
    );
    // The message went to the phone that takes group calls and to no other.
    let got = |page: Value| page["messages"].as_array().unwrap().len();
    assert_eq!(got(inbox(&s, &boris, 0).await), 1);
    assert_eq!(got(inbox(&s, &carl, 0).await), 0);
    let first_page = inbox(&s, &boris, 0).await;
    // Nor does the group's history hand it to a phone that cannot read it.
    for (m, shown) in [(&boris, 1), (&carl, 0)] {
        let (status, v) = groups(&s, m, json!({"op":"history","group":id})).await;
        assert_eq!(status, 200, "{v}");
        assert_eq!(got(v), shown);
    }
    assert_eq!(
        first_page["messages"][0]["sequence"].as_i64(),
        Some(sequence)
    );
    // An exact retry is the first acceptance; a group has one call at a time.
    let (status, v) = groups(&s, &anna, start.clone()).await;
    assert_eq!((status, v["sequence"].as_i64()), (200, Some(sequence)));
    // The same message saying something else of its call is no retry.
    let mut plain = start.clone();
    plain.as_object_mut().unwrap().remove("call");
    plain["wake"] = json!("message");
    let mut renamed = start.clone();
    renamed["call"]["id"] = json!(uuid::Uuid::new_v4().to_string());
    let mut longer = start.clone();
    longer["call"]["ring_end_ms"] = json!(start["call"]["ring_end_ms"].as_i64().unwrap() + 1);
    for other in [plain, renamed, longer] {
        let (status, v) = groups(&s, &anna, other).await;
        assert_eq!(
            (status, v["error"].as_str()),
            (409, Some("idempotency_conflict")),
            "{v}"
        );
    }
    // Nor does a message that was accepted as an ordinary one start a
    // call when it is sent again.
    let roster = roster_now(&s, &anna, &id).await;
    let (text_id, text) = group_frame(&id, &id, &roster, &anna, b"text");
    let ordinary = json!({"op":"send","group":id,"id":text_id,"ciphertext":text});
    let (status, v) = groups(&s, &anna, ordinary.clone()).await;
    assert_eq!(status, 200, "{v}");
    let mut calling = ordinary.clone();
    calling["wake"] = json!("call");
    calling["call"] =
        json!({"id":uuid::Uuid::new_v4().to_string(),"ring_end_ms":unix_ms() + 45_000});
    let (status, v) = groups(&s, &anna, calling).await;
    assert_eq!(
        (status, v["error"].as_str()),
        (409, Some("idempotency_conflict"))
    );
    let (status, _) = groups(&s, &anna, ordinary).await;
    assert_eq!(status, 200);
    let second = uuid::Uuid::new_v4().to_string();
    let other = call_start(&s, &id, &id, &boris, &second).await;
    let (status, v) = groups(&s, &boris, other).await;
    assert_eq!((status, v["error"].as_str()), (409, Some("call_open")));
    let calls: i64 = sqlx::query_scalar("SELECT count(*) FROM gr_calls")
        .fetch_one(&s.db)
        .await
        .unwrap();
    assert_eq!(calls, 1);

    // Only a member whose phone knows the group joins, and only this call.
    let refused = |joined: Result<CallPhone, (u16, Value)>| {
        let (status, v) = joined.err().unwrap();
        (status, v["error"].as_str().unwrap().to_owned())
    };
    assert_eq!(
        refused(CallPhone::join(&s, &dana, &id, &call).await),
        (404, "group_unknown".to_owned())
    );
    assert_eq!(
        refused(CallPhone::join(&s, &boris, &id, &second).await),
        (404, "call_unknown".to_owned())
    );
    let (status, v) = groups(
        &s,
        &boris,
        json!({"op":"call_join","group":id,"call":call,"offer":"v=0"}),
    )
    .await;
    assert_eq!(status, 400, "{v}");
    let anna_phone = CallPhone::join(&s, &anna, &id, &call).await.unwrap();
    let boris_phone = CallPhone::join(&s, &boris, &id, &call).await.unwrap();
    until_in_call(
        &s,
        &carl,
        &id,
        &[&anna, &boris, &carl],
        &[Some(true), Some(true), None],
    )
    .await;
    assert!(anna_phone
        .connected
        .load(std::sync::atomic::Ordering::SeqCst));
    // A phone in the call is told its lines and whose sound each carries.
    let shown = call_view(&s, &boris, &id).await;
    assert_eq!(shown["connection"], json!(boris_phone.connection));
    let lines = shown["lines"].as_array().unwrap();
    assert_eq!(lines.len(), paranoid_server::call_media::RECEIVE_LINES);
    let carried: Vec<&Value> = lines.iter().filter(|l| !l["account"].is_null()).collect();
    assert_eq!(carried.len(), 1);
    assert_eq!(carried[0]["account"], json!(anna.device.credential.account));
    // Nobody ends a call that somebody is connected to, and only its
    // starter ends it at all.
    let end = json!({"op":"call_end","group":id,"call":call});
    let (status, v) = groups(&s, &anna, end.clone()).await;
    assert_eq!((status, v["error"].as_str()), (409, Some("call_active")));
    let (status, v) = groups(&s, &boris, end.clone()).await;
    assert_eq!((status, v["error"].as_str()), (409, Some("call_refused")));

    // A leave names its connection and closes no other.
    let leave =
        |connection: u64| json!({"op":"call_leave","group":id,"call":call,"connection":connection});
    let (status, v) = groups(&s, &boris, leave(anna_phone.connection)).await;
    assert_eq!(status, 200, "{v}");
    assert_eq!(
        in_call(&s, &carl, &id, &[&anna, &boris]).await,
        [Some(true), Some(true)]
    );
    let (status, v) = groups(&s, &boris, leave(boris_phone.connection)).await;
    assert_eq!((status, &v["left"]), (200, &json!(true)), "{v}");
    assert_eq!(
        in_call(&s, &carl, &id, &[&anna, &boris]).await,
        [Some(true), None]
    );
    // The call is over with its last participant, and stays over.
    let (status, _) = groups(&s, &anna, leave(anna_phone.connection)).await;
    assert_eq!(status, 200);
    assert_eq!(call_view(&s, &carl, &id).await, Value::Null);
    assert_eq!(
        refused(CallPhone::join(&s, &boris, &id, &call).await),
        (409, "call_ended".to_owned())
    );
    let (status, v) = groups(&s, &anna, end).await;
    assert_eq!((status, &v["ended"]), (200, &json!(true)), "{v}");
    let (status, v) = groups(&s, &anna, start).await;
    assert_eq!((status, v["sequence"].as_i64()), (200, Some(sequence)));
    assert_eq!(call_view(&s, &carl, &id).await, Value::Null);
    // The group can hold its next call, under another ID.
    let reused = call_start(&s, &id, &id, &boris, &call).await;
    let (status, v) = groups(&s, &boris, reused).await;
    assert_eq!(
        (status, v["error"].as_str()),
        (409, Some("idempotency_conflict"))
    );
    let next = call_start(&s, &id, &id, &boris, &second).await;
    let (status, v) = groups(&s, &boris, next).await;
    assert_eq!(status, 200, "{v}");
    assert_eq!(call_view(&s, &carl, &id).await["id"], json!(second));

    // A call with somebody in it has no time limit.
    let again = CallPhone::join(&s, &anna, &id, &second).await.unwrap();
    until_in_call(&s, &carl, &id, &[&anna], &[Some(true)]).await;
    sqlx::query("UPDATE gr_calls SET opened=opened-12*3600*1000-1 WHERE call_id=$1")
        .bind(&second)
        .execute(&s.db)
        .await
        .unwrap();
    assert_eq!(call_view(&s, &carl, &id).await["id"], json!(second));
    // Over when its last participant leaves, its row kept from then.
    let leave_second =
        json!({"op":"call_leave","group":id,"call":second,"connection":again.connection});
    let (status, v) = groups(&s, &anna, leave_second).await;
    assert_eq!(status, 200, "{v}");
    assert_eq!(call_view(&s, &carl, &id).await, Value::Null);
    let (opened, ended): (i64, i64) =
        sqlx::query_as("SELECT opened,ended FROM gr_calls WHERE call_id=$1")
            .bind(&second)
            .fetch_one(&s.db)
            .await
            .unwrap();
    assert!(ended > opened + 12 * 3600 * 1000, "{opened} {ended}");

    // The ID of a call stays the call's when the server no longer keeps
    // its row: the message that started it names it.
    let gone = sqlx::query("DELETE FROM gr_calls WHERE call_id=$1")
        .bind(&second)
        .execute(&s.db)
        .await
        .unwrap();
    assert_eq!(gone.rows_affected(), 1);
    let (status, v) = groups(&s, &anna, call_start(&s, &id, &id, &anna, &second).await).await;
    assert_eq!(
        (status, v["error"].as_str()),
        (409, Some("idempotency_conflict"))
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_group_call_nobody_is_in_ends_with_its_ring_or_by_its_starter() {
    // A phone that joins and never connects is dropped after half a second.
    let short = paranoid_server::call_media::Timing {
        connect: std::time::Duration::from_millis(500),
        ..Default::default()
    };
    let s = calling_server(short, HOUR).await;
    let anna = member(&s, "anna_rings").await;
    let boris = member(&s, "boris_rings").await;
    let create = calling_group(&s, &[&anna, &boris]).await;
    let id = create.hash().unwrap();
    let stored = || async {
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM gr_messages")
            .fetch_one(&s.db)
            .await
            .unwrap()
    };

    // Nobody joined before the ring ended, by the server's clock and the
    // tolerance of a call.
    let first = uuid::Uuid::new_v4().to_string();
    let (status, v) = groups(&s, &anna, call_start(&s, &id, &id, &anna, &first).await).await;
    assert_eq!(status, 200, "{v}");
    sqlx::query("UPDATE gr_calls SET ring_end=$1 WHERE call_id=$2")
        .bind(unix_ms() - 4_000)
        .bind(&first)
        .execute(&s.db)
        .await
        .unwrap();
    assert_eq!(call_view(&s, &boris, &id).await["id"], json!(first));
    sqlx::query("UPDATE gr_calls SET ring_end=$1 WHERE call_id=$2")
        .bind(unix_ms() - 5_001)
        .bind(&first)
        .execute(&s.db)
        .await
        .unwrap();
    assert_eq!(call_view(&s, &boris, &id).await, Value::Null);

    // The starter ends a call nobody is connected to; nobody else does.
    let second = uuid::Uuid::new_v4().to_string();
    let (status, v) = groups(&s, &anna, call_start(&s, &id, &id, &anna, &second).await).await;
    assert_eq!(status, 200, "{v}");
    let end = json!({"op":"call_end","group":id,"call":second});
    let (status, v) = groups(&s, &boris, end.clone()).await;
    assert_eq!((status, v["error"].as_str()), (409, Some("call_refused")));
    assert_eq!(call_view(&s, &boris, &id).await["id"], json!(second));
    let (status, v) = groups(&s, &anna, end).await;
    assert_eq!((status, &v["ended"]), (200, &json!(true)), "{v}");
    assert_eq!(call_view(&s, &boris, &id).await, Value::Null);

    // A cancel that comes before the start: the start is refused and
    // nothing of it is stored.
    let third = uuid::Uuid::new_v4().to_string();
    let before = stored().await;
    let (status, v) = groups(&s, &anna, json!({"op":"call_end","group":id,"call":third})).await;
    assert_eq!((status, &v["ended"]), (200, &json!(true)), "{v}");
    let (status, v) = groups(&s, &anna, call_start(&s, &id, &id, &anna, &third).await).await;
    assert_eq!((status, v["error"].as_str()), (409, Some("call_cancelled")));
    assert_eq!(stored().await, before);
    assert_eq!(call_view(&s, &boris, &id).await, Value::Null);

    // A phone that joins and never connects does not make the call one
    // that somebody was connected to: the forwarder gives the phone up,
    // and the call rings on and takes the next phone.
    let fourth = uuid::Uuid::new_v4().to_string();
    let (status, v) = groups(&s, &anna, call_start(&s, &id, &id, &anna, &fourth).await).await;
    assert_eq!(status, 200, "{v}");
    let offer = || {
        use str0m::media::{Direction, MediaKind};
        let mut rtc = str0m::Rtc::builder()
            .set_crypto_provider(Arc::new(str0m::crypto::from_feature_flags()))
            .clear_codecs()
            .enable_opus(true, false)
            .build(std::time::Instant::now());
        let mut change = rtc.sdp_api();
        change.add_media(MediaKind::Audio, Direction::SendOnly, None, None, None);
        for _ in 0..paranoid_server::call_media::RECEIVE_LINES {
            change.add_media(MediaKind::Audio, Direction::RecvOnly, None, None, None);
        }
        change.apply().unwrap().0.to_sdp_string()
    };
    let join = json!({"op":"call_join","group":id,"call":fourth,"offer":offer()});
    let (status, v) = groups(&s, &anna, join.clone()).await;
    assert_eq!(status, 200, "{v}");
    let wait = std::time::Instant::now();
    while in_call(&s, &boris, &id, &[&anna]).await != [None] {
        assert!(wait.elapsed() < std::time::Duration::from_secs(10));
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert_eq!(call_view(&s, &boris, &id).await["id"], json!(fourth));
    // With the ring's end such a call is over, also while a phone is
    // still on its way into it.
    let (status, v) = groups(&s, &anna, join.clone()).await;
    assert_eq!(status, 200, "{v}");
    assert_eq!(in_call(&s, &boris, &id, &[&anna]).await, [Some(false)]);
    sqlx::query("UPDATE gr_calls SET ring_end=$1 WHERE call_id=$2")
        .bind(unix_ms() - 5_001)
        .bind(&fourth)
        .execute(&s.db)
        .await
        .unwrap();
    assert_eq!(call_view(&s, &boris, &id).await, Value::Null);
    let (status, v) = groups(&s, &anna, join).await;
    assert_eq!((status, v["error"].as_str()), (409, Some("call_ended")));

    // What counts is when the first phone connected: in time, the call
    // goes on long after its ring and the tolerance. (The forwarder ends
    // a call whose first phone connects later: its own tests show it.)
    let fifth = uuid::Uuid::new_v4().to_string();
    let (status, v) = groups(&s, &boris, call_start(&s, &id, &id, &boris, &fifth).await).await;
    assert_eq!(status, 200, "{v}");
    let phone = CallPhone::join(&s, &boris, &id, &fifth).await.unwrap();
    until_in_call(&s, &anna, &id, &[&boris], &[Some(true)]).await;
    sqlx::query("UPDATE gr_calls SET ring_end=$1 WHERE call_id=$2")
        .bind(unix_ms() - 600_000)
        .bind(&fifth)
        .execute(&s.db)
        .await
        .unwrap();
    assert_eq!(call_view(&s, &anna, &id).await["id"], json!(fifth));
    let leave = json!({"op":"call_leave","group":id,"call":fifth,"connection":phone.connection});
    assert_eq!(groups(&s, &boris, leave).await.0, 200);
    assert_eq!(call_view(&s, &anna, &id).await, Value::Null);

    // A member starts only so many calls in an hour, cancelled ones
    // counted.
    let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM gr_calls WHERE starter=$1")
        .bind(identity_of(&anna))
        .fetch_one(&s.db)
        .await
        .unwrap();
    assert_eq!(rows, 4);
    for _ in rows..20 {
        let call = uuid::Uuid::new_v4().to_string();
        let (status, v) = groups(&s, &anna, call_start(&s, &id, &id, &anna, &call).await).await;
        assert_eq!(status, 200, "{v}");
        let (status, _) = groups(&s, &anna, json!({"op":"call_end","group":id,"call":call})).await;
        assert_eq!(status, 200);
    }
    let call = uuid::Uuid::new_v4().to_string();
    let before = stored().await;
    let (status, v) = groups(&s, &anna, call_start(&s, &id, &id, &anna, &call).await).await;
    assert_eq!((status, v["error"].as_str()), (429, Some("call_rate")));
    let (status, v) = groups(&s, &anna, json!({"op":"call_end","group":id,"call":call})).await;
    assert_eq!((status, v["error"].as_str()), (429, Some("call_rate")));
    assert_eq!(stored().await, before);
    // The limit is the member's, not the group's.
    let (status, v) = groups(&s, &boris, call_start(&s, &id, &id, &boris, &call).await).await;
    assert_eq!(status, 200, "{v}");
    // A leave that ends the call says so before it is answered: nothing
    // waits for the next look, also not a restart.
    let phone = CallPhone::join(&s, &boris, &id, &call).await.unwrap();
    until_in_call(&s, &anna, &id, &[&boris], &[Some(true)]).await;
    let leave = json!({"op":"call_leave","group":id,"call":call,"connection":phone.connection});
    let (status, v) = groups(&s, &boris, leave).await;
    assert_eq!(status, 200, "{v}");
    let state: String = sqlx::query_scalar("SELECT state FROM gr_calls WHERE call_id=$1")
        .bind(&call)
        .fetch_one(&s.db)
        .await
        .unwrap();
    assert_eq!(state, "ended");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_removed_member_is_out_of_the_call_when_the_request_was_given_up() {
    // Nothing here waits for the server's next look at its calls.
    let s = calling_server(Default::default(), HOUR).await;
    let anna = member(&s, "anna_gives_up").await;
    let boris = member(&s, "boris_gives_up").await;
    let carl = member(&s, "carl_gives_up").await;
    let all = [&anna, &boris, &carl];
    let create = calling_group(&s, &all).await;
    let id = create.hash().unwrap();
    let call = uuid::Uuid::new_v4().to_string();
    let (status, v) = groups(&s, &anna, call_start(&s, &id, &id, &anna, &call).await).await;
    assert_eq!(status, 200, "{v}");
    let mut phones = Vec::new();
    for m in all {
        phones.push(CallPhone::join(&s, m, &id, &call).await.unwrap());
    }
    until_in_call(&s, &anna, &id, &all, &[Some(true); 3]).await;

    // The commit of a removal waits for a lock this test holds.
    sqlx::raw_sql(
        "CREATE FUNCTION test_hold() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN PERFORM pg_advisory_xact_lock(756); RETURN NULL; END $$; \
         CREATE CONSTRAINT TRIGGER test_hold AFTER DELETE ON gr_members DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION test_hold()",
    )
    .execute(&s.db)
    .await
    .unwrap();
    let mut holder = s.db.acquire().await.unwrap();
    sqlx::query("SELECT pg_advisory_lock(756)")
        .execute(&mut *holder)
        .await
        .unwrap();
    let remove = group_next(
        &create,
        Op::Remove,
        group_state(&[&anna, &boris], &anna, History::Shown),
        &anna,
    );
    // The server gives the request up while its commit waits.
    let (status, v) = groups(&s, &anna, json!({"op":"change","change":remove})).await;
    assert_eq!(
        (status, v["error"].as_str()),
        (408, Some("request_timeout"))
    );
    let waits: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM pg_locks WHERE locktype='advisory' AND NOT granted",
    )
    .fetch_one(&s.db)
    .await
    .unwrap();
    assert_eq!(waits, 1, "the commit was not what waited");
    sqlx::query("SELECT pg_advisory_unlock(756)")
        .execute(&mut *holder)
        .await
        .unwrap();
    // The change is stored, and the member is out of the call with it:
    // no retry and no periodic look does that.
    until_in_call(&s, &anna, &id, &all, &[Some(true), Some(true), None]).await;
    let members: i64 = sqlx::query_scalar("SELECT count(*) FROM gr_members WHERE group_id=$1")
        .bind(&id)
        .fetch_one(&s.db)
        .await
        .unwrap();
    assert_eq!(members, 2);
    drop(phones);
}

/// A call group (ADR-0046) of `members` that the first of them creates.
fn call_group_create(members: &[&Member]) -> Change {
    let state = GroupState {
        call: true,
        ..group_state(members, members[0], History::Hidden)
    };
    Change::sign(
        Op::Create,
        "",
        "",
        &format!(
            "{}{}",
            uuid::Uuid::new_v4().simple(),
            uuid::Uuid::new_v4().simple()
        ),
        state,
        &identity_of(members[0]),
        &members[0].device.auth_secret,
        Some(json!({})),
    )
    .unwrap()
}

/// Every app of `members` takes groups, group calls and call groups.
async fn call_group_capable(s: &Server, members: &[&Member]) {
    capable(s, members).await;
    for m in members {
        let (status, v) = groups(s, m, json!({"op":"call_capable"})).await;
        assert_eq!(status, 200, "{v}");
        let (status, v) = groups(s, m, json!({"op":"call_group_capable"})).await;
        assert_eq!(
            (status, &v["call_group_capable"]),
            (200, &json!(true)),
            "{v}"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_call_group_holds_one_call_and_goes_with_it() {
    let s = calling_server(Default::default(), HOUR).await;
    let health: Value = s
        .http
        .get(format!("{}/health", s.url))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(health["call_groups"], "call-group-v1");
    let anna = member(&s, "anna_callgroup").await;
    let boris = member(&s, "boris_callgroup").await;
    let carl = member(&s, "carl_callgroup").await;
    let dana = member(&s, "dana_callgroup").await;
    let all = [&anna, &boris, &carl];
    // Nobody is made a member of a call group before their app says it
    // takes call groups.
    capable(&s, &all).await;
    for m in all {
        let (status, _) = groups(&s, m, json!({"op":"call_capable"})).await;
        assert_eq!(status, 200);
    }
    let create = call_group_create(&all);
    let id = create.hash().unwrap();
    let (status, v) = groups(&s, &anna, json!({"op":"create","change":create})).await;
    assert_eq!(
        (status, v["error"].as_str()),
        (409, Some("member_unsupported"))
    );
    call_group_capable(&s, &all).await;
    // A state that is not a call group's is no change at all.
    let mut shown = serde_json::to_value(&create).unwrap();
    shown["state"]["history"] = json!("shown");
    let (status, v) = groups(&s, &anna, json!({"op":"create","change":shown})).await;
    assert_eq!(status, 400, "{v}");
    let (status, v) = groups(&s, &anna, json!({"op":"create","change":create})).await;
    assert_eq!((status, &v["group"]), (200, &json!(id)), "{v}");
    for m in [&boris, &carl] {
        let (status, _) = groups(&s, m, json!({"op":"ack","group":id})).await;
        assert_eq!(status, 200);
    }

    // It takes nothing but the message that starts its call, and no change
    // but adding, removing and leaving.
    let (status, v) = group_send(&s, &id, &id, &anna, b"text").await;
    assert_eq!(
        (status, v["error"].as_str()),
        (409, Some("call_group_refused"))
    );
    let hand = group_next(
        &create,
        Op::HandOver,
        GroupState {
            call: true,
            ..group_state(&all, &boris, History::Hidden)
        },
        &anna,
    );
    let (status, v) = groups(&s, &anna, json!({"op":"change","change":hand})).await;
    assert_eq!(
        (status, v["error"].as_str()),
        (409, Some("group_change_refused"))
    );
    // Only its administrator cancels a call that has not started.
    let early = json!({"op":"call_end","group":id,"call":uuid::Uuid::new_v4().to_string()});
    let (status, v) = groups(&s, &boris, early).await;
    assert_eq!((status, v["error"].as_str()), (409, Some("call_refused")));
    // Only its administrator, whose creation counted as the start, starts
    // its call.
    let call = uuid::Uuid::new_v4().to_string();
    let (status, v) = groups(&s, &boris, call_start(&s, &id, &id, &boris, &call).await).await;
    assert_eq!(
        (status, v["error"].as_str()),
        (409, Some("call_group_refused"))
    );
    let (status, v) = groups(&s, &anna, call_start(&s, &id, &id, &anna, &call).await).await;
    assert_eq!(status, 200, "{v}");
    let records: i64 = sqlx::query_scalar("SELECT records FROM gr_meta WHERE id=1")
        .fetch_one(&s.db)
        .await
        .unwrap();
    call_group_capable(&s, &[&dana]).await;
    let add = group_next(
        &create,
        Op::Add,
        GroupState {
            call: true,
            ..group_state(&[&anna, &boris, &carl, &dana], &anna, History::Hidden)
        },
        &anna,
    );
    // Nobody is added while the administrator is not in the call.
    let (status, v) = groups(&s, &anna, json!({"op":"change","change":add})).await;
    assert_eq!(
        (status, v["error"].as_str()),
        (409, Some("group_change_refused"))
    );
    let anna_phone = CallPhone::join(&s, &anna, &id, &call).await.unwrap();
    let boris_phone = CallPhone::join(&s, &boris, &id, &call).await.unwrap();
    until_in_call(&s, &carl, &id, &[&anna, &boris], &[Some(true), Some(true)]).await;
    // dana is added while anna is in it; the call group still takes no
    // second call.
    let (status, v) = groups(&s, &anna, json!({"op":"change","change":add})).await;
    assert_eq!(status, 200, "{v}");
    let head = add.hash().unwrap();
    let second = call_start(&s, &id, &head, &anna, &uuid::Uuid::new_v4().to_string()).await;
    let (status, v) = groups(&s, &anna, second).await;
    assert_eq!(
        (status, v["error"].as_str()),
        (409, Some("call_group_refused"))
    );
    // Nor is another call cancelled in it.
    let other = json!({"op":"call_end","group":id,"call":uuid::Uuid::new_v4().to_string()});
    let (status, v) = groups(&s, &anna, other).await;
    assert_eq!((status, v["error"].as_str()), (409, Some("call_refused")));
    // A phone whose app does not take call groups is not told of one.
    let listed = |v: &Value| v["groups"].as_array().unwrap().len();
    let (status, v) = groups(&s, &carl, json!({"op":"list"})).await;
    assert_eq!((status, listed(&v)), (200, 1), "{v}");
    sqlx::query("DELETE FROM gr_call_group_clients WHERE account=$1")
        .bind(&carl.device.credential.account)
        .execute(&s.db)
        .await
        .unwrap();
    let (status, v) = groups(&s, &carl, json!({"op":"list"})).await;
    assert_eq!((status, listed(&v)), (200, 0), "{v}");
    call_group_capable(&s, &[&carl]).await;

    // When its call is over, the group is gone with everything it held.
    for (m, phone) in [(&anna, &anna_phone), (&boris, &boris_phone)] {
        let leave = json!({"op":"call_leave","group":id,"call":call,"connection":phone.connection});
        let (status, v) = groups(&s, m, leave).await;
        assert_eq!(status, 200, "{v}");
    }
    let (status, v) = groups(&s, &carl, json!({"op":"get","group":id})).await;
    assert_eq!((status, v["error"].as_str()), (404, Some("group_unknown")));
    let (status, v) = groups(&s, &carl, json!({"op":"list"})).await;
    assert_eq!((status, &v["groups"]), (200, &json!([])), "{v}");
    let left: i64 = sqlx::query_scalar(
        "SELECT (SELECT count(*) FROM gr_changes WHERE group_id=$1)+(SELECT count(*) FROM gr_members WHERE group_id=$1)+(SELECT count(*) FROM gr_welcomed WHERE group_id=$1)+(SELECT count(*) FROM gr_messages WHERE group_id=$1)+(SELECT count(*) FROM gr_calls WHERE group_id=$1)",
    )
    .bind(&id)
    .fetch_one(&s.db)
    .await
    .unwrap();
    assert_eq!(left, 0);
    let after: i64 = sqlx::query_scalar("SELECT records FROM gr_meta WHERE id=1")
        .fetch_one(&s.db)
        .await
        .unwrap();
    assert_eq!(after, records - 1);

    // One in which no call opened goes two minutes after it was created.
    let waiting = call_group_create(&[&anna, &boris]);
    let waiting_id = waiting.hash().unwrap();
    let (status, v) = groups(&s, &anna, json!({"op":"create","change":waiting})).await;
    assert_eq!(status, 200, "{v}");
    assert_eq!(call_view(&s, &boris, &waiting_id).await, Value::Null);
    sqlx::query("UPDATE gr_groups SET created=created-121 WHERE id=$1")
        .bind(&waiting_id)
        .execute(&s.db)
        .await
        .unwrap();
    let late = call_start(
        &s,
        &waiting_id,
        &waiting_id,
        &anna,
        &uuid::Uuid::new_v4().to_string(),
    )
    .await;
    let (status, v) = groups(&s, &anna, late).await;
    assert_eq!(
        (status, v["error"].as_str()),
        (404, Some("group_unknown")),
        "{v}"
    );
    let (status, v) = groups(&s, &boris, json!({"op":"call_view","group":waiting_id})).await;
    assert_eq!((status, v["error"].as_str()), (404, Some("group_unknown")));
    let (status, v) = groups(&s, &boris, json!({"op":"list"})).await;
    assert_eq!((status, &v["groups"]), (200, &json!([])), "{v}");
    // Neither is made again by a late retry of its creation.
    for (change, group) in [(&create, &id), (&waiting, &waiting_id)] {
        let (status, v) = groups(&s, &anna, json!({"op":"create","change":change})).await;
        assert_eq!((status, v["error"].as_str()), (404, Some("group_unknown")));
        let (status, _) = groups(&s, &anna, json!({"op":"get","group":group})).await;
        assert_eq!(status, 404);
    }

    // An account is in at most four call groups at once, and they do not
    // count toward its other groups.
    for _ in 0..4 {
        let (status, v) = groups(
            &s,
            &anna,
            json!({"op":"create","change":call_group_create(&[&anna, &boris])}),
        )
        .await;
        assert_eq!(status, 200, "{v}");
    }
    let (status, v) = groups(
        &s,
        &anna,
        json!({"op":"create","change":call_group_create(&[&anna, &carl])}),
    )
    .await;
    assert_eq!((status, v["error"].as_str()), (409, Some("group_limit")));
    let (status, v) = groups(
        &s,
        &carl,
        json!({"op":"create","change":call_group_create(&[&carl, &boris])}),
    )
    .await;
    assert_eq!((status, v["error"].as_str()), (409, Some("group_limit")));
    let plain = group_create(&anna, group_state(&[&anna, &boris], &anna, History::Hidden));
    let (status, v) = groups(&s, &anna, json!({"op":"create","change":plain})).await;
    assert_eq!(status, 200, "{v}");
    // Creating one counts as starting a group call.
    for _ in 0..20 {
        sqlx::query("INSERT INTO gr_call_group_starts VALUES($1,$2,$3)")
            .bind(uuid::Uuid::new_v4().to_string())
            .bind(identity_of(&dana))
            .bind(unix_ms())
            .execute(&s.db)
            .await
            .unwrap();
    }
    let (status, v) = groups(
        &s,
        &dana,
        json!({"op":"create","change":call_group_create(&[&dana, &carl])}),
    )
    .await;
    assert_eq!((status, v["error"].as_str()), (429, Some("call_rate")));
    let ordinary = group_create(&dana, group_state(&[&dana, &carl], &dana, History::Shown));
    let ordinary_id = ordinary.hash().unwrap();
    let (status, v) = groups(&s, &dana, json!({"op":"create","change":ordinary})).await;
    assert_eq!(status, 200, "{v}");
    let (status, _) = groups(&s, &dana, json!({"op":"call_capable"})).await;
    assert_eq!(status, 200);
    let (status, v) = groups(
        &s,
        &dana,
        call_start(
            &s,
            &ordinary_id,
            &ordinary_id,
            &dana,
            &uuid::Uuid::new_v4().to_string(),
        )
        .await,
    )
    .await;
    assert_eq!((status, v["error"].as_str()), (429, Some("call_rate")));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_group_call_closes_for_a_phone_the_server_stops_serving() {
    // Nothing here waits for the server's next look at its calls.
    let s = calling_server(Default::default(), HOUR).await;
    let anna = member(&s, "anna_holds").await;
    let boris = member(&s, "boris_holds").await;
    let carl = member(&s, "carl_holds").await;
    let dana = member(&s, "dana_holds").await;
    let all = [&anna, &boris, &carl, &dana];
    let create = calling_group(&s, &all).await;
    let id = create.hash().unwrap();
    let call = uuid::Uuid::new_v4().to_string();
    let (status, v) = groups(&s, &anna, call_start(&s, &id, &id, &anna, &call).await).await;
    assert_eq!(status, 200, "{v}");
    let mut phones = Vec::new();
    for m in all {
        phones.push(CallPhone::join(&s, m, &id, &call).await.unwrap());
    }
    until_in_call(&s, &anna, &id, &all, &[Some(true); 4]).await;

    // A member removed from the group is out of its call with the change:
    // nothing is waited for.
    let remove = group_next(
        &create,
        Op::Remove,
        group_state(&[&anna, &boris, &dana], &anna, History::Shown),
        &anna,
    );
    let (status, v) = groups(&s, &anna, json!({"op":"change","change":remove})).await;
    assert_eq!(status, 200, "{v}");
    assert_eq!(
        in_call(&s, &anna, &id, &all).await,
        [Some(true), Some(true), None, Some(true)]
    );
    let (status, v) = CallPhone::join(&s, &carl, &id, &call).await.err().unwrap();
    assert_eq!((status, v["error"].as_str()), (404, Some("group_unknown")));

    // A nickname that moves to a new phone: the connection of the old one
    // closes before the move is answered.
    let (device, _) = card_device();
    let (status, v) = self::call(&s, &boris.user, &device, Purpose::Replace, "1", &op()).await;
    assert_eq!(status, 200, "{v}");
    assert_eq!(
        in_call(&s, &anna, &id, &all).await,
        [Some(true), None, None, Some(true)]
    );

    assert_eq!(call_view(&s, &anna, &id).await["id"], json!(call));
    drop(phones);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_look_at_the_calls_closes_what_no_request_closed() {
    let s = calling_server(Default::default(), std::time::Duration::from_millis(200)).await;
    let anna = member(&s, "anna_looks").await;
    let boris = member(&s, "boris_looks").await;
    let create = calling_group(&s, &[&anna, &boris]).await;
    let id = create.hash().unwrap();
    let call = uuid::Uuid::new_v4().to_string();
    let (status, v) = groups(&s, &anna, call_start(&s, &id, &id, &anna, &call).await).await;
    assert_eq!(status, 200, "{v}");
    let _anna_phone = CallPhone::join(&s, &anna, &id, &call).await.unwrap();
    let _boris_phone = CallPhone::join(&s, &boris, &id, &call).await.unwrap();
    until_in_call(&s, &anna, &id, &[&anna, &boris], &[Some(true); 2]).await;
    // A member banned from the command line, which reaches no running
    // server: the next look at the calls closes its connection.
    assert!(paranoid_server::reports::ban(&s.db, "boris_looks")
        .await
        .unwrap());
    until_in_call(&s, &anna, &id, &[&anna, &boris], &[Some(true), None]).await;
    // A call that is over by its row is over in the forwarder, whoever is
    // in it and whether or not anybody asks.
    sqlx::query("UPDATE gr_calls SET state='ended',ended=$2 WHERE call_id=$1")
        .bind(&call)
        .bind(unix_ms())
        .execute(&s.db)
        .await
        .unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(600)).await;
    let reopened = sqlx::query("UPDATE gr_calls SET state='open',ended=NULL WHERE call_id=$1")
        .bind(&call)
        .execute(&s.db)
        .await
        .unwrap();
    assert_eq!(reopened.rows_affected(), 1);
    assert_eq!(call_view(&s, &anna, &id).await, Value::Null);
    // The row of a call is forgotten a day after the call was over,
    // however long ago it began.
    let rows = || async {
        tokio::time::sleep(std::time::Duration::from_millis(600)).await;
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM gr_calls")
            .fetch_one(&s.db)
            .await
            .unwrap()
    };
    sqlx::query("UPDATE gr_calls SET opened=opened-48*3600*1000,ended=$1")
        .bind(unix_ms() - 24 * 3600 * 1000 + 60_000)
        .execute(&s.db)
        .await
        .unwrap();
    assert_eq!(rows().await, 1);
    sqlx::query("UPDATE gr_calls SET ended=$1")
        .bind(unix_ms() - 24 * 3600 * 1000 - 1)
        .execute(&s.db)
        .await
        .unwrap();
    assert_eq!(rows().await, 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_phone_stays_in_a_group_call_only_while_it_holds_a_session() {
    // Sessions of five seconds; a phone without one is given a moment and
    // then closed out at the next look.
    let second = std::time::Duration::from_secs(1);
    let s = calling_server_with(Default::default(), second / 5, (5 * second, second / 2)).await;
    let mut anna = member(&s, "anna_stays").await;
    let mut boris = member(&s, "boris_stays").await;
    let create = calling_group(&s, &[&anna, &boris]).await;
    let id = create.hash().unwrap();
    let opened = std::time::Instant::now();
    anna.session = open_session(&s, &anna.device).await;
    boris.session = open_session(&s, &boris.device).await;
    let call = uuid::Uuid::new_v4().to_string();
    let (status, v) = groups(&s, &anna, call_start(&s, &id, &id, &anna, &call).await).await;
    assert_eq!(status, 200, "{v}");
    let _anna_phone = CallPhone::join(&s, &anna, &id, &call).await.unwrap();
    let _boris_phone = CallPhone::join(&s, &boris, &id, &call).await.unwrap();
    until_in_call(&s, &anna, &id, &[&anna, &boris], &[Some(true); 2]).await;
    // anna's phone opens its next session in time, as a phone in a call
    // does; boris's opens none, as a phone would whose nickname the server
    // can no longer check.
    while opened.elapsed() < 4 * second {
        let both = in_call(&s, &anna, &id, &[&anna, &boris]).await;
        assert_eq!(both, [Some(true); 2], "both hold a session still");
        tokio::time::sleep(second / 4).await;
    }
    anna.session = open_session(&s, &anna.device).await;
    // While boris's session ends, the periodic work on the database waits
    // for a lock somebody else holds: who is let stay does not wait with
    // it, and boris is out when the lock is given back.
    let mut held = s.db.begin().await.unwrap();
    sqlx::query("SELECT id FROM ss_meta WHERE id=1 FOR UPDATE")
        .execute(&mut *held)
        .await
        .unwrap();
    tokio::time::sleep((7 * second).saturating_sub(opened.elapsed())).await;
    held.rollback().await.unwrap();
    let both = in_call(&s, &anna, &id, &[&anna, &boris]).await;
    assert_eq!(both, [Some(true), None], "a phone without a session is out");
    // And does not come back.
    anna.session = open_session(&s, &anna.device).await;
    tokio::time::sleep(second).await;
    let both = in_call(&s, &anna, &id, &[&anna, &boris]).await;
    assert_eq!(both, [Some(true), None]);
}

#[tokio::test]
async fn a_server_without_a_forwarder_still_forgets_its_calls() {
    let (db, _) = database().await;
    paranoid_server::identity_v3::initialize(
        &db,
        REALM,
        &"a".repeat(64),
        &paranoid_key_protocol::network::DEVNET,
    )
    .await
    .unwrap();
    let timing = paranoid_server::identity_v3::Timing {
        call_sweep: std::time::Duration::from_millis(200),
        ..Default::default()
    };
    let s = serve_timed(db, None, Arc::new(FakeRegistry::default()), timing).await;
    let anna = member(&s, "anna_forgets").await;
    let create = calling_group(&s, &[&anna]).await;
    let id = create.hash().unwrap();
    // No relay, no forwarder: nothing of a call is taken.
    let (status, v) = groups(&s, &anna, json!({"op":"call_view","group":id})).await;
    assert_eq!(
        (status, v["error"].as_str()),
        (409, Some("group_calls_off"))
    );
    // What the server kept from the time it had a relay: a call that
    // still rings, one whose ring has ended, and one long over.
    // And a call the server was not there to end: its row counts as over
    // since a call can last no longer, not since the server came back.
    let day = 24 * 3600 * 1000;
    for (call, opened, ring_end, ended, state) in [
        (
            "rings",
            unix_ms() - 60_000,
            unix_ms() + 30_000,
            None,
            "open",
        ),
        ("rang", unix_ms() - 60_000, unix_ms() - 5_001, None, "open"),
        ("left", unix_ms() - 2 * day, 1, None, "open"),
        (
            "old",
            unix_ms() - 60_000,
            1,
            Some(unix_ms() - day - 1),
            "ended",
        ),
    ] {
        sqlx::query("INSERT INTO gr_calls(group_id,call_id,starter,opened,ring_end,ended,state) VALUES($1,$2,'starter',$3,$4,$5,$6)")
            .bind(&id)
            .bind(call)
            .bind(opened)
            .bind(ring_end)
            .bind(ended)
            .bind(state)
            .execute(&s.db)
            .await
            .unwrap();
    }
    tokio::time::sleep(std::time::Duration::from_millis(800)).await;
    let rows: Vec<(String, String)> =
        sqlx::query_as("SELECT call_id,state FROM gr_calls ORDER BY call_id")
            .fetch_all(&s.db)
            .await
            .unwrap();
    assert_eq!(
        rows,
        [
            ("rang".to_owned(), "ended".to_owned()),
            ("rings".to_owned(), "open".to_owned())
        ]
    );
    // A restart ends the call a phone had joined, connected or not: its
    // forwarder is gone. The one nobody joined rings on.
    sqlx::query("INSERT INTO gr_calls(group_id,call_id,starter,opened,ring_end,state,joined) VALUES($1,'joined','starter',$2,$3,'open',true)")
        .bind(&id)
        .bind(unix_ms() - 1_000)
        .bind(unix_ms() + 30_000)
        .execute(&s.db)
        .await
        .unwrap();
    let s = restarted(s, None).await;
    let rows: Vec<(String, String)> =
        sqlx::query_as("SELECT call_id,state FROM gr_calls ORDER BY call_id")
            .fetch_all(&s.db)
            .await
            .unwrap();
    assert_eq!(
        rows,
        [
            ("joined".to_owned(), "ended".to_owned()),
            ("rang".to_owned(), "ended".to_owned()),
            ("rings".to_owned(), "open".to_owned())
        ]
    );
    // A table that does not say whether a phone had joined: its open
    // calls end at the start that adds the column, and a new row says
    // that nobody has.
    sqlx::query("ALTER TABLE gr_calls DROP COLUMN joined")
        .execute(&s.db)
        .await
        .unwrap();
    let s = restarted(s, None).await;
    sqlx::query("INSERT INTO gr_calls(group_id,call_id,starter,opened,ring_end,state) VALUES($1,'new','starter',$2,$3,'open')")
        .bind(&id)
        .bind(unix_ms() - 1_000)
        .bind(unix_ms() + 30_000)
        .execute(&s.db)
        .await
        .unwrap();
    let rows: Vec<(String, String, bool)> =
        sqlx::query_as("SELECT call_id,state,joined FROM gr_calls WHERE call_id IN('rings','new') ORDER BY call_id")
            .fetch_all(&s.db)
            .await
            .unwrap();
    assert_eq!(
        rows,
        [
            ("new".to_owned(), "open".to_owned(), false),
            ("rings".to_owned(), "ended".to_owned(), true)
        ]
    );
}

#[tokio::test]
async fn the_administrator_is_woken_when_the_host_needs_attention() {
    use base64::Engine as _;
    use paranoid_key_protocol::push_handle::{seal, Environment, Kind, Platform, WakeTarget};
    use paranoid_server::self_service::{PushConfig, RelayConfig};
    // A push relay that writes down every handle it is asked to wake.
    let seen = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let relay = {
        use axum::{extract::State, routing::post, Json, Router};
        let router = Router::new()
            .route(
                "/v1/address",
                axum::routing::get(|| async { Json(json!({"address":"127.0.0.3"})) }),
            )
            .route(
                "/v1/wake",
                post(
                    |State(seen): State<Arc<std::sync::Mutex<Vec<String>>>>,
                     Json(body): Json<Value>| async move {
                        // A wake is handles and nothing else: no word about a server.
                        assert_eq!(body.as_object().unwrap().len(), 1, "{body}");
                        let handles: Vec<String> = body["handles"]
                            .as_array()
                            .unwrap()
                            .iter()
                            .map(|h| h.as_str().unwrap().to_owned())
                            .collect();
                        let results: Vec<&str> = handles.iter().map(|_| "sent").collect();
                        seen.lock().unwrap().extend(handles);
                        Json(json!({ "results": results }))
                    },
                ),
            )
            .with_state(seen.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        url
    };
    // The host the server watches: a directory of this test, read five times a second.
    let host = std::env::temp_dir().join(format!("paranoid-alert-it-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(host.join("run")).unwrap();

    let admin_user = user("admin_alert");
    let (db, _) = database().await;
    paranoid_server::identity_v3::initialize(
        &db,
        REALM,
        &"a".repeat(64),
        &paranoid_key_protocol::network::DEVNET,
    )
    .await
    .unwrap();
    let registry = Arc::new(FakeRegistry::default());
    let router = paranoid_server::identity_v3::app_with_host(
        db.clone(),
        None,
        PushConfig::with_relay(None, RelayConfig::from_option(Some(&relay), true).unwrap()),
        registry.clone(),
        paranoid_server::identity_v3::Timing::default(),
        Some(record_of(&admin_user.name)),
        None,
        Some((host.clone(), std::time::Duration::from_millis(200))),
    )
    .await
    .unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let task = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    let s = Server {
        url,
        http: reqwest::Client::new(),
        db,
        registry,
        task,
    };
    let admin = administrator_of(&s, admin_user).await;
    // A member beside the administrator, with a wake handle of their own.
    let (_, code) = invite(&s, &admin).await;
    let bob = user("bob_alert");
    s.registry.register(&bob);
    let bob_device = device();
    let (status, v) = enroll_invited(&s, &bob, &bob_device, &code).await;
    assert_eq!(status, 200, "{v}");
    let bob_session = open_session(&s, &bob_device).await;
    let handle = |tail: &str| {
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
    };
    let (admin_handle, bob_handle) = (handle("admin"), handle("bob"));
    for (device, session, message) in [
        (&admin.device, &admin.session, &admin_handle),
        (&bob_device, &bob_session, &bob_handle),
    ] {
        let (status, v) = session_json(
            &s,
            device,
            session,
            "/v2/push",
            &json!({"relay":{"message":message,"call":handle("call")}}),
        )
        .await;
        assert_eq!(status, 200, "{v}");
    }
    let woken = || seen.lock().unwrap().len();
    let status = || async {
        session_json(
            &s,
            &admin.device,
            &admin.session,
            "/v3/admin/server/status",
            &json!({}),
        )
        .await
    };
    // The host as it is has been judged by now. Its disk is the disk of the
    // machine that runs this test, which may itself be nearly full: the
    // administrator's phone reads the status, which acknowledges whatever
    // that brought, and it is set aside.
    tokio::time::sleep(std::time::Duration::from_millis(900)).await;
    let (answered, v) = status().await;
    assert_eq!(answered, 200, "{v}");
    assert!(
        !v["alerts"]
            .as_array()
            .unwrap()
            .contains(&json!("restart_required")),
        "{v}"
    );
    tokio::time::sleep(std::time::Duration::from_secs(2)).await;
    seen.lock().unwrap().clear();
    tokio::time::sleep(std::time::Duration::from_secs(4)).await;
    assert_eq!(woken(), 0, "woken while nothing changed");
    // The system asks for a restart: the administrator's phone is woken,
    // once, with the administrator's message handle; no member's is.
    std::fs::write(host.join("run/reboot-required"), "").unwrap();
    // (A wake just before this one, for that disk, holds it back a little.)
    for _ in 0..300 {
        if seen.lock().unwrap().contains(&admin_handle) {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    tokio::time::sleep(std::time::Duration::from_millis(900)).await;
    assert_eq!(*seen.lock().unwrap(), std::slice::from_ref(&admin_handle));
    // The phone asks for the status and the server fails to put it together
    // (its samples cannot be read): nothing was acknowledged, so the wake is
    // sent again. This host is read five times a second, and an unread wake
    // is due again after fifteen readings.
    sqlx::query("ALTER TABLE id_status_samples RENAME TO id_status_samples_away")
        .execute(&s.db)
        .await
        .unwrap();
    let (failed, _) = status().await;
    assert!(failed >= 500, "{failed}");
    for _ in 0..400 {
        if woken() >= 2 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    assert!(woken() >= 2, "no wake after a status that failed");
    // A status that succeeds names the alert and ends the wakes for it.
    sqlx::query("ALTER TABLE id_status_samples_away RENAME TO id_status_samples")
        .execute(&s.db)
        .await
        .unwrap();
    let (answered, v) = status().await;
    assert_eq!(answered, 200, "{v}");
    assert!(
        v["alerts"]
            .as_array()
            .unwrap()
            .contains(&json!("restart_required")),
        "{v}"
    );
    // (A wake sent just before the read may still be on its way.)
    tokio::time::sleep(std::time::Duration::from_secs(2)).await;
    let settled = woken();
    tokio::time::sleep(std::time::Duration::from_secs(8)).await;
    assert_eq!(woken(), settled, "woken again after the status was read");
    assert!(seen.lock().unwrap().iter().all(|h| *h == admin_handle));
    std::fs::remove_dir_all(host).unwrap();
}

/// A closed server with its administrator and members `names`, each with a session.
async fn moderated(
    admin_name: &str,
    names: &[&str],
) -> (
    Server,
    Member,
    Vec<(User, Identity, paranoid_key_protocol::SessionV2)>,
) {
    let admin_user = user(admin_name);
    let s = closed_server(&admin_user).await;
    let admin = administrator_of(&s, admin_user).await;
    let mut members = Vec::new();
    for name in names {
        let (_, code) = invite(&s, &admin).await;
        let member = user(name);
        s.registry.register(&member);
        let phone = device();
        let (status, v) = enroll_invited(&s, &member, &phone, &code).await;
        assert_eq!(status, 200, "{v}");
        let session = open_session(&s, &phone).await;
        members.push((member, phone, session));
    }
    (s, admin, members)
}

async fn admin_ask(s: &Server, admin: &Member, path: &str, body: Value) -> (u16, Value) {
    session_json(s, &admin.device, &admin.session, path, &body).await
}

#[tokio::test]
async fn the_administrator_reads_and_closes_reports_in_the_app() {
    let (s, admin, members) = moderated("admin_reports", &["bob_reports", "carol_reports"]).await;
    let (_, bob, bob_session) = &members[0];
    let (_, carol, carol_session) = &members[1];
    let first = "ffffffff-ffff-4fff-bfff-ffffffffffff".to_owned();
    let report = json!({"id": first, "account": carol.credential.account, "reason": "harassment",
        "comment": "every evening", "messages": [{"from": "reported", "phone_time": 7, "text": "you again"}]});
    assert_eq!(
        session_call(
            &s,
            bob,
            bob_session,
            "POST",
            "/v2/report",
            &report.to_string()
        )
        .await,
        200
    );
    // The status counts it, and counts it as one the administrator has not seen.
    let (_, v) = admin_ask(&s, &admin, "/v3/admin/server/status", json!({})).await;
    assert_eq!(
        (&v["reports"], &v["reports_unread"]),
        (&json!(1), &json!(1)),
        "{v}"
    );

    // The list: who about whom, why, what the reporter disclosed, and that
    // the member it is about can be removed.
    let (status, v) = admin_ask(&s, &admin, "/v3/admin/server/reports", json!({})).await;
    assert_eq!(status, 200, "{v}");
    let listed = v["reports"].as_array().unwrap();
    assert_eq!(listed.len(), 1);
    let key = format!("{}.{first}", bob.credential.account);
    assert_eq!(
        listed[0],
        json!({"report": key, "created": listed[0]["created"], "reporter": "bob_reports",
            "reported": "carol_reports", "removed": false, "removable": true,
            "reason": "harassment", "comment": "every evening",
            "messages": [{"from": "reported", "phone_time": 7, "text": "you again"}]})
    );
    assert_eq!(v["next"], Value::Null);
    // The list was opened: nothing is unread; a report after it is, also one
    // that arrives within the same second under an id that sorts before the
    // report just read. Arrival counts, nothing else.
    let (_, v) = admin_ask(&s, &admin, "/v3/admin/server/status", json!({})).await;
    assert_eq!(
        (&v["reports"], &v["reports_unread"]),
        (&json!(1), &json!(0)),
        "{v}"
    );
    let second = json!({"id": "00000000-0000-4000-8000-000000000000", "account": bob.credential.account, "reason": "spam"});
    assert_eq!(
        session_call(
            &s,
            carol,
            carol_session,
            "POST",
            "/v2/report",
            &second.to_string()
        )
        .await,
        200
    );
    let (_, v) = admin_ask(&s, &admin, "/v3/admin/server/status", json!({})).await;
    assert_eq!(
        (&v["reports"], &v["reports_unread"]),
        (&json!(2), &json!(1)),
        "{v}"
    );

    // The member a report is about is removed through the report: the report
    // stays, says so, and offers no second removal.
    let (status, v) = admin_ask(
        &s,
        &admin,
        "/v3/admin/server/report/remove",
        json!({"report": key}),
    )
    .await;
    assert_eq!(
        (status, &v["name"], &v["state"]),
        (200, &json!("carol_reports"), &json!("removed")),
        "{v}"
    );
    assert_eq!(
        session_call(
            &s,
            carol,
            carol_session,
            "POST",
            "/v2/report",
            &second.to_string()
        )
        .await,
        401,
        "a removed member's session has ended"
    );
    let (status, v) = admin_ask(
        &s,
        &admin,
        "/v3/admin/server/report/remove",
        json!({"report": key}),
    )
    .await;
    assert_eq!((status, v["error"].as_str()), (409, Some("member_gone")));
    let (_, v) = admin_ask(&s, &admin, "/v3/admin/server/reports", json!({})).await;
    let about_carol = v["reports"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["report"] == key.as_str())
        .unwrap();
    assert_eq!(
        (
            &about_carol["reported"],
            &about_carol["removed"],
            &about_carol["removable"]
        ),
        (&json!("carol_reports"), &json!(true), &json!(false))
    );

    // A report that was dealt with is closed: once, and it is gone from the
    // list and from the counts.
    let (status, v) = admin_ask(
        &s,
        &admin,
        "/v3/admin/server/report/dismiss",
        json!({"report": key}),
    )
    .await;
    assert_eq!((status, &v["state"]), (200, &json!("dismissed")), "{v}");
    let (status, v) = admin_ask(
        &s,
        &admin,
        "/v3/admin/server/report/dismiss",
        json!({"report": key}),
    )
    .await;
    assert_eq!((status, v["error"].as_str()), (404, Some("report_unknown")));
    let (status, v) = admin_ask(
        &s,
        &admin,
        "/v3/admin/server/report/remove",
        json!({"report": key}),
    )
    .await;
    assert_eq!((status, v["error"].as_str()), (404, Some("report_unknown")));
    let (_, v) = admin_ask(&s, &admin, "/v3/admin/server/status", json!({})).await;
    assert_eq!(
        (&v["reports"], &v["reports_unread"]),
        (&json!(1), &json!(0)),
        "{v}"
    );
    // What the reporter disclosed is erased; a receipt stays.
    let kept: (String, Option<String>) =
        sqlx::query_as("SELECT body,digest FROM ss_reports WHERE report_id=$1")
            .bind(&first)
            .fetch_one(&s.db)
            .await
            .unwrap();
    assert_eq!(kept.0, "{}");
    assert_eq!(kept.1.map(|digest| digest.len()), Some(64));
    // The reporter's phone never got the answer to its report and sends it
    // again, also after it was started anew: the same answer, and the report
    // stays closed. Other words under the same id are a conflict.
    for _ in 0..2 {
        assert_eq!(
            session_call(
                &s,
                bob,
                bob_session,
                "POST",
                "/v2/report",
                &report.to_string()
            )
            .await,
            200
        );
    }
    let (_, v) = admin_ask(&s, &admin, "/v3/admin/server/status", json!({})).await;
    assert_eq!(
        (&v["reports"], &v["reports_unread"]),
        (&json!(1), &json!(0)),
        "{v}"
    );
    let (_, v) = admin_ask(&s, &admin, "/v3/admin/server/reports", json!({})).await;
    assert!(v["reports"]
        .as_array()
        .unwrap()
        .iter()
        .all(|r| r["report"] != key.as_str()));
    let mut other = report.clone();
    other["comment"] = json!("something else");
    assert_eq!(
        session_call(
            &s,
            bob,
            bob_session,
            "POST",
            "/v2/report",
            &other.to_string()
        )
        .await,
        409
    );
    // The operator's listing is of open reports too.
    assert_eq!(
        paranoid_server::reports::list(&s.db).await.unwrap().len(),
        1
    );

    // What names no report, or is no question, is refused.
    for (path, body) in [
        ("/v3/admin/server/report/dismiss", json!({"report": "x"})),
        (
            "/v3/admin/server/report/dismiss",
            json!({"report": format!("{}.not-a-uuid", "ab".repeat(32))}),
        ),
        ("/v3/admin/server/report/dismiss", json!({})),
        ("/v3/admin/server/report/remove", json!({"report": "x"})),
        (
            "/v3/admin/server/report/remove",
            json!({"name": "bob_reports"}),
        ),
        ("/v3/admin/server/reports", json!({"after": "x"})),
        ("/v3/admin/server/reports", json!({"after": "soon.1"})),
        ("/v3/admin/server/reports", json!({"after": "01.1"})),
        ("/v3/admin/server/reports", json!({"after": "1.-1"})),
        ("/v3/admin/server/reports", json!({"page": 2})),
    ] {
        let (status, v) = admin_ask(&s, &admin, path, body.clone()).await;
        assert_eq!(status, 400, "{path} {body} {v}");
    }
    // A member who is not the administrator reads, closes and removes nothing.
    let any = json!({"report": format!("{}.{}", bob.credential.account, uuid::Uuid::new_v4())});
    for (path, body) in [
        ("/v3/admin/server/reports", json!({})),
        ("/v3/admin/server/report/dismiss", any.clone()),
        ("/v3/admin/server/report/remove", any.clone()),
    ] {
        let (status, v) = session_json(&s, bob, bob_session, path, &body).await;
        assert_eq!(
            (status, v["error"].as_str()),
            (403, Some("not_administrator")),
            "{path}"
        );
    }
}

#[tokio::test]
async fn reports_of_one_second_are_listed_in_the_order_they_arrived() {
    let (s, admin, members) = moderated("admin_order", &["bob_order", "carol_order"]).await;
    let (_, bob, bob_session) = &members[0];
    let (_, carol, _) = &members[1];
    let report = json!({"id": uuid::Uuid::new_v4().to_string(), "account": carol.credential.account, "reason": "spam"});
    assert_eq!(
        session_call(
            &s,
            bob,
            bob_session,
            "POST",
            "/v2/report",
            &report.to_string()
        )
        .await,
        200
    );
    // Twenty-four more arrive within that very second, under ids that sort
    // the other way round than they arrived.
    let mut arrived = vec![report["id"].as_str().unwrap().to_owned()];
    for n in 0..24u32 {
        let id = format!("{:08x}-0000-4000-8000-000000000000", 0xffff_0000u32 - n);
        sqlx::query("INSERT INTO ss_reports(reporter,report_id,reported,created,body) SELECT reporter,$1,reported,created,body FROM ss_reports WHERE report_id=$2")
            .bind(&id)
            .bind(report["id"].as_str().unwrap())
            .execute(&s.db)
            .await
            .unwrap();
        arrived.push(id);
    }
    let (mut all, mut after) = (Vec::<String>::new(), None::<String>);
    let mut pages = 0;
    loop {
        let body = after.as_ref().map_or(json!({}), |a| json!({"after": a}));
        let (status, v) = admin_ask(&s, &admin, "/v3/admin/server/reports", body).await;
        assert_eq!(status, 200, "{v}");
        let page = v["reports"].as_array().unwrap();
        assert!(page.len() <= 20);
        all.extend(page.iter().map(|r| {
            r["report"]
                .as_str()
                .unwrap()
                .split_once('.')
                .unwrap()
                .1
                .to_owned()
        }));
        pages += 1;
        match v["next"].as_str() {
            Some(next) => after = Some(next.to_owned()),
            None => break,
        }
    }
    // The last to arrive is first, the page boundary inside the second loses
    // and repeats nothing.
    arrived.reverse();
    assert_eq!((pages, &all), (2, &arrived));
    // The first page was the newest twenty: the administrator has seen the
    // list, and nothing counts as unread although five were on page two.
    let (_, v) = admin_ask(&s, &admin, "/v3/admin/server/status", json!({})).await;
    assert_eq!(
        (&v["reports"], &v["reports_unread"]),
        (&json!(25), &json!(0)),
        "{v}"
    );
}

#[tokio::test]
async fn a_closed_report_still_counts_towards_the_reporters_day() {
    let (s, admin, members) = moderated("admin_quota", &["bob_quota", "carol_quota"]).await;
    let (_, bob, bob_session) = &members[0];
    let (_, carol, _) = &members[1];
    let server = &s;
    let send = |id: String| {
        let body =
            json!({"id": id, "account": carol.credential.account, "reason": "spam"}).to_string();
        async move { session_call(server, bob, bob_session, "POST", "/v2/report", &body).await }
    };
    let first = uuid::Uuid::new_v4().to_string();
    assert_eq!(send(first.clone()).await, 200);
    for _ in 0..19 {
        assert_eq!(send(uuid::Uuid::new_v4().to_string()).await, 200);
    }
    assert_eq!(
        send(uuid::Uuid::new_v4().to_string()).await,
        429,
        "twenty a day"
    );
    // The administrator closes one of the twenty: the day's count stays.
    let key = format!("{}.{first}", bob.credential.account);
    let (status, v) = admin_ask(
        &s,
        &admin,
        "/v3/admin/server/report/dismiss",
        json!({"report": key}),
    )
    .await;
    assert_eq!(status, 200, "{v}");
    assert_eq!(
        send(uuid::Uuid::new_v4().to_string()).await,
        429,
        "still twenty"
    );
    // Until a slot is a day old.
    sqlx::query("UPDATE ss_reports SET created=created-90000 WHERE report_id=$1")
        .bind(&first)
        .execute(&s.db)
        .await
        .unwrap();
    assert_eq!(send(uuid::Uuid::new_v4().to_string()).await, 200);
}

#[tokio::test]
async fn a_report_removes_the_member_it_is_about() {
    let (s, admin, members) =
        moderated("admin_bind", &["bob_bind", "carol_bind", "dave_bind"]).await;
    let (_, bob, bob_session) = &members[0];
    let (_, carol, carol_session) = &members[1];
    let (dave_user, dave, _) = &members[2];
    let server = &s;
    let send = |about: &Identity| {
        let id = uuid::Uuid::new_v4().to_string();
        let body =
            json!({"id": id, "account": about.credential.account, "reason": "other"}).to_string();
        async move {
            assert_eq!(
                session_call(server, bob, bob_session, "POST", "/v2/report", &body).await,
                200
            );
            format!("{}.{id}", bob.credential.account)
        }
    };
    let about_carol = send(carol).await;
    let about_dave = send(dave).await;
    let about_admin = send(&admin.device).await;
    let listed = |key: String| {
        let (s, admin) = (&s, &admin);
        async move {
            let (_, v) = admin_ask(s, admin, "/v3/admin/server/reports", json!({})).await;
            v["reports"]
                .as_array()
                .unwrap()
                .iter()
                .find(|r| r["report"] == key.as_str())
                .cloned()
                .unwrap()
        }
    };
    let active = |name: &'static str| {
        let s = &s;
        async move {
            sqlx::query_scalar::<_, i64>(
                "SELECT count(*) FROM id_memberships WHERE name=$1 AND state='active'",
            )
            .bind(name)
            .fetch_one(&s.db)
            .await
            .unwrap()
        }
    };

    // A report about the administrator can be read and closed; it offers no
    // removal, and asking for one is refused.
    assert_eq!(listed(about_admin.clone()).await["removable"], false);
    let (status, v) = admin_ask(
        &s,
        &admin,
        "/v3/admin/server/report/remove",
        json!({"report": about_admin}),
    )
    .await;
    assert_eq!(
        (status, v["error"].as_str()),
        (409, Some("member_is_administrator"))
    );
    let (status, _) = admin_ask(
        &s,
        &admin,
        "/v3/admin/server/report/dismiss",
        json!({"report": about_admin}),
    )
    .await;
    assert_eq!(status, 200);

    // Carol deletes her account and enrolls again. A nickname is not handed
    // from one person to another, so whoever holds it is Carol: the report
    // about her earlier account still names her and removes her as she is
    // on the server now.
    let (status, _) = session_json(
        &s,
        carol,
        carol_session,
        "/v3/account/delete",
        &json!({"name": "carol_bind"}),
    )
    .await;
    assert_eq!(status, 200);
    let gone = listed(about_carol.clone()).await;
    assert_eq!(
        (&gone["reported"], &gone["removed"], &gone["removable"]),
        (&json!("carol_bind"), &json!(false), &json!(false)),
        "nobody to remove while she is not a member"
    );
    let (status, v) = admin_ask(
        &s,
        &admin,
        "/v3/admin/server/report/remove",
        json!({"report": about_carol}),
    )
    .await;
    assert_eq!(
        (status, v["error"].as_str()),
        (409, Some("member_gone")),
        "{v}"
    );
    let (_, code) = invite(&s, &admin).await;
    let back = user("carol_bind");
    s.registry.register(&back);
    let (status, v) = enroll_invited(&s, &back, &device(), &code).await;
    assert_eq!(status, 200, "{v}");
    assert_eq!(active("carol_bind").await, 1);
    assert_eq!(listed(about_carol.clone()).await["removable"], true);
    let (status, v) = admin_ask(
        &s,
        &admin,
        "/v3/admin/server/report/remove",
        json!({"report": about_carol}),
    )
    .await;
    assert_eq!((status, &v["name"]), (200, &json!("carol_bind")), "{v}");
    assert_eq!(active("carol_bind").await, 0);
    let after = listed(about_carol.clone()).await;
    assert_eq!(
        (&after["removed"], &after["removable"]),
        (&json!(true), &json!(false))
    );
    // The report can be closed as any other.
    let (status, _) = admin_ask(
        &s,
        &admin,
        "/v3/admin/server/report/dismiss",
        json!({"report": about_carol}),
    )
    .await;
    assert_eq!(status, 200);

    // A report whose 90 days have ended is gone for the administrator, also
    // while its row waits for the cleanup: the id the app still holds
    // neither removes anybody nor closes anything.
    let (reporter, id) = about_dave.split_once('.').unwrap();
    let received: i64 =
        sqlx::query_scalar("SELECT created FROM ss_reports WHERE reporter=$1 AND report_id=$2")
            .bind(reporter)
            .bind(id)
            .fetch_one(&s.db)
            .await
            .unwrap();
    sqlx::query("UPDATE ss_reports SET created=floor(extract(epoch FROM clock_timestamp()))::bigint-7776000-5 WHERE reporter=$1 AND report_id=$2")
        .bind(reporter)
        .bind(id)
        .execute(&s.db)
        .await
        .unwrap();
    let (_, v) = admin_ask(&s, &admin, "/v3/admin/server/reports", json!({})).await;
    assert!(v["reports"]
        .as_array()
        .unwrap()
        .iter()
        .all(|r| r["report"] != about_dave.as_str()));
    for path in [
        "/v3/admin/server/report/remove",
        "/v3/admin/server/report/dismiss",
    ] {
        let (status, v) = admin_ask(&s, &admin, path, json!({"report": about_dave})).await;
        assert_eq!(
            (status, v["error"].as_str()),
            (404, Some("report_unknown")),
            "{path}"
        );
    }
    assert_eq!(
        active("dave_bind").await,
        1,
        "an expired report removes nobody"
    );
    sqlx::query("UPDATE ss_reports SET created=$3 WHERE reporter=$1 AND report_id=$2")
        .bind(reporter)
        .bind(id)
        .bind(received)
        .execute(&s.db)
        .await
        .unwrap();

    // Dave replaces his phone: he is the same member, and the report about
    // his earlier phone still removes him.
    let new_phone = device();
    assert_eq!(
        call(&s, dave_user, &new_phone, Purpose::Replace, "1", &op())
            .await
            .0,
        200
    );
    assert_eq!(listed(about_dave.clone()).await["removable"], true);
    let (status, v) = admin_ask(
        &s,
        &admin,
        "/v3/admin/server/report/remove",
        json!({"report": about_dave}),
    )
    .await;
    assert_eq!((status, &v["name"]), (200, &json!("dave_bind")), "{v}");
    assert_eq!(active("dave_bind").await, 0);
    assert_eq!(active("bob_bind").await, 1);
}

#[tokio::test]
async fn a_report_right_after_an_update_is_unread_and_wakes_the_administrator() {
    use base64::Engine as _;
    use paranoid_key_protocol::push_handle::{seal, Environment, Kind, Platform, WakeTarget};
    use paranoid_server::self_service::{PushConfig, RelayConfig};
    // The server as it ran before the update: a member reported another one.
    let (s, admin, members) = moderated("admin_upgrade", &["bob_upgrade", "carol_upgrade"]).await;
    let (_, bob, bob_session) = &members[0];
    let (_, carol, _) = &members[1];
    let before = json!({"id": uuid::Uuid::new_v4().to_string(), "account": carol.credential.account, "reason": "spam"});
    assert_eq!(
        session_call(
            &s,
            bob,
            bob_session,
            "POST",
            "/v2/report",
            &before.to_string()
        )
        .await,
        200
    );
    s.task.abort();
    // Its reports table is the one of a build that did not number reports.
    sqlx::raw_sql("ALTER TABLE ss_reports DROP COLUMN seq, DROP COLUMN dismissed, DROP COLUMN digest; DROP SEQUENCE ss_reports_seq")
        .execute(&s.db)
        .await
        .unwrap();

    // The updated server starts on that database, with a push relay that
    // writes down every handle it is asked to wake.
    let seen = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let relay = {
        use axum::{extract::State, routing::post, Json, Router};
        let router = Router::new()
            .route(
                "/v1/address",
                axum::routing::get(|| async { Json(json!({"address":"127.0.0.3"})) }),
            )
            .route(
                "/v1/wake",
                post(
                    |State(seen): State<Arc<std::sync::Mutex<Vec<String>>>>,
                     Json(body): Json<Value>| async move {
                        let handles: Vec<String> = body["handles"]
                            .as_array()
                            .unwrap()
                            .iter()
                            .map(|h| h.as_str().unwrap().to_owned())
                            .collect();
                        let results: Vec<&str> = handles.iter().map(|_| "sent").collect();
                        seen.lock().unwrap().extend(handles);
                        Json(json!({ "results": results }))
                    },
                ),
            )
            .with_state(seen.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        url
    };
    let host = std::env::temp_dir().join(format!("paranoid-upgrade-it-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&host).unwrap();
    let router = paranoid_server::identity_v3::app_with_host(
        s.db.clone(),
        None,
        PushConfig::with_relay(None, RelayConfig::from_option(Some(&relay), true).unwrap()),
        s.registry.clone(),
        paranoid_server::identity_v3::Timing::default(),
        Some(record_of(&admin.user.name)),
        None,
        Some((host.clone(), std::time::Duration::from_millis(200))),
    )
    .await
    .unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let task = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    let updated = Server {
        url,
        http: reqwest::Client::new(),
        db: s.db.clone(),
        registry: s.registry.clone(),
        task,
    };
    // As soon as it takes requests, another report arrives.
    let session = open_session(&updated, bob).await;
    let after = json!({"id": uuid::Uuid::new_v4().to_string(), "account": carol.credential.account, "reason": "threat"});
    assert_eq!(
        session_call(
            &updated,
            bob,
            &session,
            "POST",
            "/v2/report",
            &after.to_string()
        )
        .await,
        200
    );
    // Exactly that one is unread: the report from before the update is not news.
    let admin_session = open_session(&updated, &admin.device).await;
    let handle = {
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
        raw.extend_from_slice(b"admin");
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw)
    };
    let (status, v) = session_json(
        &updated,
        &admin.device,
        &admin_session,
        "/v2/push",
        &json!({"relay":{"message":handle,"call":handle}}),
    )
    .await;
    assert_eq!(status, 200, "{v}");
    // And the administrator's phone is woken for it (the wake is sent again
    // until the phone asks, so the handle registered just now receives it).
    for _ in 0..400 {
        if seen.lock().unwrap().contains(&handle) {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    assert!(
        seen.lock().unwrap().contains(&handle),
        "no wake for the report after the update"
    );
    let (_, v) = session_json(
        &updated,
        &admin.device,
        &admin_session,
        "/v3/admin/server/status",
        &json!({}),
    )
    .await;
    assert_eq!(
        (&v["reports"], &v["reports_unread"]),
        (&json!(2), &json!(1)),
        "{v}"
    );
    assert!(
        v["alerts"]
            .as_array()
            .unwrap()
            .contains(&json!("new_report")),
        "{v}"
    );
    std::fs::remove_dir_all(host).unwrap();
}

#[tokio::test]
async fn opening_the_list_acknowledges_a_report_that_was_deleted_meanwhile() {
    let (s, admin, members) = moderated("admin_mark", &["bob_mark", "carol_mark"]).await;
    let (_, bob, bob_session) = &members[0];
    let (_, carol, carol_session) = &members[1];
    let status = || async {
        let (_, v) = admin_ask(&s, &admin, "/v3/admin/server/status", json!({})).await;
        (
            v["reports_unread"].as_i64().unwrap(),
            v["reports_seen"].as_i64().unwrap(),
        )
    };
    let (_, start) = status().await;
    // A report arrives; the administrator's phone would be told at this mark.
    let report = json!({"id": uuid::Uuid::new_v4().to_string(), "account": carol.credential.account, "reason": "spam"});
    assert_eq!(
        session_call(
            &s,
            bob,
            bob_session,
            "POST",
            "/v2/report",
            &report.to_string()
        )
        .await,
        200
    );
    assert_eq!(status().await, (1, start));
    // Its reporter deletes the account, and the report goes with it.
    let (deleted, _) = session_json(
        &s,
        bob,
        bob_session,
        "/v3/account/delete",
        &json!({"name": "bob_mark"}),
    )
    .await;
    assert_eq!(deleted, 200);
    // The administrator opens the list, now empty: the mark still moves past
    // the report that had arrived, so the next one is news to the phone.
    let (_, v) = admin_ask(&s, &admin, "/v3/admin/server/reports", json!({})).await;
    assert_eq!(v["reports"], json!([]));
    let (unread, seen) = status().await;
    assert_eq!(unread, 0);
    assert!(seen > start, "{seen} {start}");
    let again = json!({"id": uuid::Uuid::new_v4().to_string(), "account": admin.device.credential.account, "reason": "other"});
    assert_eq!(
        session_call(
            &s,
            carol,
            carol_session,
            "POST",
            "/v2/report",
            &again.to_string()
        )
        .await,
        200
    );
    assert_eq!(status().await, (1, seen));
}

/// ADR-0027: new recovery words take effect. The record names the same device
/// key at its next generation; the phone stays the member's device and renews
/// the proof that contacts check, with a `replace` of itself.
#[tokio::test]
async fn new_words_keep_the_device_and_renew_its_proof() {
    let s = server().await;
    let alice = user("alice_words");
    s.registry.register(&alice);
    let phone = device();
    let (status, v) = call(&s, &alice, &phone, Purpose::Enroll, "0", &op()).await;
    assert_eq!(status, 200, "{v}");
    let (_, st) = call(&s, &alice, &phone, Purpose::Status, "0", &op()).await;
    assert_eq!(
        (st["mode"].as_str(), st["record_generation"].as_str()),
        (Some("active"), Some("1"))
    );
    // At the generation its proof is of, the bound device replaces nothing.
    let (status, v) = call_at(&s, &alice, &phone, Purpose::Replace, "1", 1).await;
    assert_eq!((status, v["error"].as_str()), (409, Some("binding_used")));

    // The registry: the same key, generation 2.
    s.registry.record(&alice, 2);
    // A generation the registry does not show renews nothing.
    let (status, v) = call_at(&s, &alice, &phone, Purpose::Replace, "1", 3).await;
    assert_eq!(
        (status, v["error"].as_str()),
        (403, Some("identity_invalid"))
    );
    // Nor does a wrong generation of the membership.
    let (status, v) = call_at(&s, &alice, &phone, Purpose::Replace, "2", 2).await;
    assert_eq!((status, v["error"].as_str()), (409, Some("binding_used")));
    let renewal = request_at(&alice, &phone, Purpose::Replace, "1", &op(), 2);
    let (status, ch) = challenge(&s, &renewal).await;
    assert_eq!(status, 200, "{ch}");
    let (status, v) = post(&s, Purpose::Replace.path(), &proofs(&alice, &phone, &ch)).await;
    assert_eq!(status, 200, "{v}");
    assert_eq!(
        (
            v["mode"].as_str(),
            v["generation"].as_str(),
            v["renewed"].as_bool()
        ),
        (Some("active"), Some("1"), Some(true))
    );
    // The answer was lost: the same operation again gets the same answer.
    let (status, ch) = challenge(&s, &renewal).await;
    assert_eq!(status, 200, "{ch}");
    let (status, again) = post(&s, Purpose::Replace.path(), &proofs(&alice, &phone, &ch)).await;
    assert_eq!((status, &again), (200, &v));
    assert_eq!(v["account"], phone.credential.account);
    // The phone was never out: one binding, not retired, the same account.
    assert_eq!(v2_status(&s, &phone).await, 200);
    let bindings: Vec<(String, bool)> = sqlx::query_as(
        "SELECT b.account,b.retired FROM id_bindings b JOIN id_memberships m USING(membership) WHERE m.name='alice_words'",
    )
    .fetch_all(&s.db)
    .await
    .unwrap();
    assert_eq!(bindings, [(phone.credential.account.clone(), false)]);
    let (generation, record, proof): (i64, i64, String) = sqlx::query_as(
        "SELECT generation,record_generation,proof FROM id_memberships WHERE name='alice_words'",
    )
    .fetch_one(&s.db)
    .await
    .unwrap();
    assert_eq!((generation, record), (1, 2));
    let proof: Value = serde_json::from_str(&proof).unwrap();
    assert_eq!(proof["challenge"]["record_generation"], "2");
    assert_eq!(
        proof["challenge"]["credential_fingerprint"],
        phone.credential.fingerprint()
    );
    let (_, st) = call(&s, &alice, &phone, Purpose::Status, "0", &op()).await;
    assert_eq!(st["record_generation"], "2");
    // Its operation is used for good, also once another one has taken its
    // place in the membership.
    let used: i64 =
        sqlx::query_scalar("SELECT count(*) FROM public.id_operations WHERE operation=$1")
            .bind(renewal.operation.as_str())
            .fetch_one(&s.db)
            .await
            .unwrap();
    assert_eq!(used, 1);
    // Renewed once; a repeat is a repeat.
    let (status, v) = call_at(&s, &alice, &phone, Purpose::Replace, "1", 2).await;
    assert_eq!((status, v["error"].as_str()), (409, Some("binding_used")));
    // A new phone of the same key still replaces this one as before.
    let (status, v) = call_at(&s, &alice, &device(), Purpose::Replace, "1", 2).await;
    assert_eq!(status, 200, "{v}");
    assert_eq!(v["generation"], "2");
    assert_ne!(v2_status(&s, &phone).await, 200);
    // The renewal's operation is not the membership's current one any more,
    // and still cannot be used again, by this membership or another.
    let other = device();
    let again = request_at(&alice, &other, Purpose::Replace, "2", &renewal.operation, 2);
    let (status, ch) = challenge(&s, &again).await;
    assert_eq!(status, 200, "{ch}");
    let (status, v) = post(&s, Purpose::Replace.path(), &proofs(&alice, &other, &ch)).await;
    assert_eq!(
        (status, v["error"].as_str()),
        (409, Some("operation_conflict"))
    );
}

// Profile photos (ADR-0034).

use paranoid_key_protocol::avatar_v1::Manifest;

/// A file with the structure of a JPEG of `side` pixels and `fill` bytes of
/// scan data, as the photo checks walk it. No decoder is involved.
fn photo_jpeg(side: u16, fill: usize) -> Vec<u8> {
    fn segment(marker: u8, body: &[u8]) -> Vec<u8> {
        let mut s = vec![0xff, marker];
        s.extend_from_slice(&((body.len() + 2) as u16).to_be_bytes());
        s.extend_from_slice(body);
        s
    }
    let mut frame = vec![8];
    frame.extend_from_slice(&side.to_be_bytes());
    frame.extend_from_slice(&side.to_be_bytes());
    frame.extend_from_slice(&[3, 1, 0x11, 0, 2, 0x11, 0, 3, 0x11, 0]);
    let mut j = vec![0xff, 0xd8];
    j.extend(segment(0xdb, &[0u8; 65]));
    j.extend(segment(0xc0, &frame));
    j.extend(segment(0xc4, &[0u8; 20]));
    j.extend(segment(0xda, &[3, 1, 0, 2, 0x11, 3, 0x11, 0, 63, 0]));
    j.extend(std::iter::repeat_n(0x55, fill.max(1)));
    j.extend_from_slice(&[0xff, 0xd9]);
    j
}

/// A photo: its two files, its manifest and the body of its upload.
struct Photo {
    small: Vec<u8>,
    large: Vec<u8>,
    manifest: Manifest,
    body: Vec<u8>,
}

fn photo_of_sizes(salt: u8, small_fill: usize, large_fill: usize) -> Photo {
    let (small, large) = (photo_jpeg(192, small_fill), photo_jpeg(640, large_fill));
    let manifest = Manifest::with_salt([salt; 32], &small, &large).unwrap();
    let mut body = manifest.encode().to_vec();
    body.extend_from_slice(&small);
    body.extend_from_slice(&large);
    Photo {
        small,
        large,
        manifest,
        body,
    }
}

fn photo(salt: u8) -> Photo {
    photo_of_sizes(salt, 100 + usize::from(salt), 3000)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn base64(bytes: &[u8]) -> String {
    use base64::{engine::general_purpose::STANDARD, Engine};
    STANDARD.encode(bytes)
}

async fn photo_upload(s: &Server, m: &Member, serial: i64, body: &[u8]) -> (u16, Value) {
    session_put(
        s,
        &m.device,
        &m.session,
        &format!("/v3/avatar/{serial}"),
        body,
    )
    .await
}

async fn photo_drop(s: &Server, m: &Member, serial: i64) -> (u16, Value) {
    session_json(
        s,
        &m.device,
        &m.session,
        "/v3/avatar",
        &json!({"op": "drop", "serial": serial}),
    )
    .await
}

/// The photo request of `m` about the member of `account`.
async fn photo_ask(s: &Server, m: &Member, account: &str, have: Option<&str>) -> (u16, Value) {
    session_json(
        s,
        &m.device,
        &m.session,
        "/v3/avatar",
        &json!({"op": "photo", "account": account, "have": have}),
    )
    .await
}

/// A signed `GET` inside the session: the status and the raw body.
async fn session_get(s: &Server, m: &Member, path: &str) -> (u16, Vec<u8>) {
    let nonce = uuid::Uuid::new_v4().to_string();
    let bytes = m
        .session
        .bytes(&nonce, "GET", path, &paranoid_key_protocol::digest(b""));
    let sig = Ed25519SecretKey::from_base64(&m.device.auth_secret)
        .unwrap()
        .sign(&bytes)
        .to_base64();
    tokio::time::sleep(std::time::Duration::from_millis(60)).await;
    let r = s
        .http
        .get(format!("{}{path}", s.url))
        .header(
            "authorization",
            format!("ParanoidSessionV2 {}.{nonce}.{sig}", m.session.id),
        )
        .send()
        .await
        .unwrap();
    (r.status().as_u16(), r.bytes().await.unwrap().to_vec())
}

async fn photo_file(s: &Server, m: &Member, account: &str, kind: &str) -> (u16, Vec<u8>) {
    session_get(s, m, &format!("/v3/avatar/{account}/{kind}")).await
}

fn account(m: &Member) -> &str {
    &m.device.credential.account
}

/// What a caller gets for a photo it may not have, or that is not there:
/// the same answer to the request and to both files.
async fn assert_no_photo(s: &Server, viewer: &Member, of: &str, why: &str) {
    assert_eq!(
        photo_ask(s, viewer, of, None).await,
        (200, json!({"photo": null})),
        "{why}"
    );
    for kind in ["small", "large"] {
        let (status, body) = photo_file(s, viewer, of, kind).await;
        assert_eq!(status, 404, "{why}");
        assert_eq!(
            serde_json::from_slice::<Value>(&body).unwrap(),
            json!({"error": "avatar_unknown"}),
            "{why}"
        );
    }
}

async fn assert_photo(s: &Server, viewer: &Member, of: &str, p: &Photo, why: &str) {
    assert_eq!(
        photo_ask(s, viewer, of, None).await,
        (
            200,
            json!({"photo": {"manifest": base64(&p.manifest.encode())}})
        ),
        "{why}"
    );
    assert_eq!(
        photo_file(s, viewer, of, "small").await,
        (200, p.small.clone())
    );
    assert_eq!(
        photo_file(s, viewer, of, "large").await,
        (200, p.large.clone())
    );
}

async fn set_visible(s: &Server, m: &Member, visible: bool) {
    let (status, v) = session_json(
        s,
        &m.device,
        &m.session,
        "/v3/directory/visibility",
        &json!({"visible": visible}),
    )
    .await;
    assert_eq!(status, 200, "{v}");
}

#[tokio::test]
async fn a_photo_is_served_to_members_only_while_its_owner_is_listed_in_search() {
    let s = server().await;
    let alice = member(&s, "alice_photo").await;
    let bob = member(&s, "bob_photo").await;
    let carol = member(&s, "carol_photo").await;
    let health: Value = s
        .http
        .get(format!("{}/health", s.url))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(health["avatars"], "avatar-v1");
    assert_no_photo(&s, &bob, account(&alice), "before any upload").await;

    let p = photo(1);
    let (status, v) = photo_upload(&s, &alice, 1, &p.body).await;
    assert_eq!(
        (status, v),
        (
            200,
            json!({"serial": 1, "manifest": hex(&p.manifest.digest())})
        )
    );
    assert_photo(
        &s,
        &bob,
        account(&alice),
        &p,
        "a member sees a listed member",
    )
    .await;
    assert_photo(&s, &alice, account(&alice), &p, "the owner").await;
    // The caller already has that manifest.
    let digest = hex(&p.manifest.digest());
    assert_eq!(
        photo_ask(&s, &bob, account(&alice), Some(&digest)).await,
        (200, json!({"photo": {"same": true}}))
    );
    let other = hex(&photo(2).manifest.digest());
    assert_eq!(
        photo_ask(&s, &bob, account(&alice), Some(&other)).await.1,
        json!({"photo": {"manifest": base64(&p.manifest.encode())}})
    );

    // A member hidden from search shows no photo to others and keeps its
    // own; a member without one and an account nobody has look the same.
    let q = photo(3);
    set_visible(&s, &carol, false).await;
    assert_eq!(photo_upload(&s, &carol, 1, &q.body).await.0, 200);
    assert_no_photo(&s, &bob, account(&carol), "hidden").await;
    assert_no_photo(&s, &alice, account(&bob), "no photo").await;
    assert_no_photo(&s, &alice, &"ab".repeat(32), "nobody").await;
    assert_photo(&s, &carol, account(&carol), &q, "hidden, the owner").await;
    assert_eq!(
        photo_ask(&s, &bob, account(&carol), Some(&hex(&q.manifest.digest()))).await,
        (200, json!({"photo": null})),
        "the right digest does not open a hidden photo"
    );
    set_visible(&s, &carol, true).await;
    assert_photo(&s, &bob, account(&carol), &q, "listed again").await;

    // A member the operator removed: no photo for anybody at once.
    sqlx::query("UPDATE id_memberships SET state='banned' WHERE name='alice_photo'")
        .execute(&s.db)
        .await
        .unwrap();
    assert_no_photo(&s, &bob, account(&alice), "banned").await;
    assert_eq!(photo_ask(&s, &alice, account(&bob), None).await.0, 401);
    assert_eq!(photo_upload(&s, &alice, 2, &p.body).await.0, 401);
    assert_eq!(photo_upload(&s, &alice, 2, b"not a photo").await.0, 401);
    assert_eq!(
        photo_file(&s, &alice, account(&alice), "small").await.0,
        401
    );

    // Strict requests.
    for bad in [
        json!({}),
        json!({"op": "photo"}),
        json!({"op": "photo", "account": "short", "have": null}),
        json!({"op": "photo", "account": account(&carol), "have": "zz"}),
        json!({"op": "photo", "account": account(&carol), "have": null, "x": 1}),
        json!({"op": "drop"}),
        json!({"op": "drop", "serial": 0}),
        json!({"op": "drop", "serial": -1}),
        json!({"op": "drop", "serial": "1"}),
        json!({"op": "other"}),
    ] {
        let (status, _) = session_json(&s, &bob.device, &bob.session, "/v3/avatar", &bad).await;
        assert_eq!(status, 400, "{bad}");
    }
    // Paths that are neither an upload nor a file, and a query, are not
    // session routes at all.
    for path in [
        format!("/v3/avatar/{}/medium", account(&carol)),
        format!("/v3/avatar/{}/small?x=1", account(&carol)),
        format!("/v3/avatar/{}/small", account(&carol).to_uppercase()),
    ] {
        assert_eq!(session_get(&s, &bob, &path).await.0, 401, "{path}");
    }
    for path in ["/v3/avatar/0", "/v3/avatar/01", "/v3/avatar/1?x=1"] {
        let (status, _) = session_put(&s, &bob.device, &bob.session, path, &q.body).await;
        assert_eq!(status, 401, "{path}");
    }
    // Without a session.
    let plain = s
        .http
        .get(format!("{}/v3/avatar/{}/small", s.url, account(&carol)))
        .send()
        .await
        .unwrap();
    assert_eq!(plain.status().as_u16(), 401);
}

#[tokio::test]
async fn a_photo_follows_the_serial_of_the_profile() {
    let s = server().await;
    let alice = member(&s, "alice_serial").await;
    let bob = member(&s, "bob_serial").await;
    let (a, b, c) = (photo(1), photo(2), photo(3));
    assert_eq!(photo_upload(&s, &alice, 3, &a.body).await.0, 200);
    // An older serial, and another photo at the same serial, are stale; the
    // same photo again is a retry.
    let stale = (409, json!({"error": "avatar_stale"}));
    assert_eq!(photo_upload(&s, &alice, 2, &b.body).await, stale);
    assert_eq!(photo_upload(&s, &alice, 3, &b.body).await, stale);
    assert_eq!(photo_upload(&s, &alice, 3, &a.body).await.0, 200);
    assert_photo(&s, &bob, account(&alice), &a, "still the first").await;
    assert_eq!(photo_upload(&s, &alice, 4, &b.body).await.0, 200);
    assert_photo(&s, &bob, account(&alice), &b, "replaced").await;

    // A drop: older is stale, the current or a later serial removes the
    // files, and again is a retry.
    assert_eq!(photo_drop(&s, &alice, 3).await, stale);
    assert_eq!(
        photo_drop(&s, &alice, 5).await,
        (200, json!({"serial": 5, "dropped": true}))
    );
    assert_no_photo(&s, &bob, account(&alice), "dropped").await;
    assert_no_photo(&s, &alice, account(&alice), "dropped, the owner").await;
    assert_eq!(photo_drop(&s, &alice, 5).await.0, 200);
    // An upload that was sent before the drop arrives late: refused at the
    // dropped serial and below it.
    assert_eq!(photo_upload(&s, &alice, 5, &b.body).await, stale);
    assert_eq!(photo_upload(&s, &alice, 4, &b.body).await, stale);
    assert_no_photo(&s, &bob, account(&alice), "a late upload").await;
    assert_eq!(photo_upload(&s, &alice, 6, &c.body).await.0, 200);
    assert_photo(&s, &bob, account(&alice), &c, "a later photo").await;

    // Leaving drops at the current serial. The same person back on the
    // server with a new phone brings the photo of that serial again.
    assert_eq!(photo_drop(&s, &alice, 6).await.0, 200);
    assert_eq!(photo_upload(&s, &alice, 6, &c.body).await, stale);
    let (phone, prekey) = card_device();
    let (status, v) = call(&s, &alice.user, &phone, Purpose::Replace, "1", &op()).await;
    assert_eq!(status, 200, "{v}");
    let session = open_session(&s, &phone).await;
    let (status, v) = session_json(
        &s,
        &phone,
        &session,
        "/v3/directory/card",
        &card(&phone, &prekey),
    )
    .await;
    assert_eq!(status, 200, "{v}");
    let back = Member {
        user: user("alice_serial"),
        device: phone,
        session,
    };
    assert_eq!(
        photo_upload(&s, &alice, 7, &c.body).await.0,
        401,
        "the old phone"
    );
    assert_eq!(photo_upload(&s, &back, 6, &c.body).await.0, 200);
    // From now on the new phone is held to the serials it told itself.
    assert_eq!(photo_upload(&s, &back, 5, &b.body).await, stale);
    assert_eq!(photo_upload(&s, &back, 6, &b.body).await, stale);
    assert_eq!(photo_drop(&s, &back, 7).await.0, 200);
    // A phone that tells a serial far above the profile's does not bind
    // the person's next phone: that one brings the true serial, and its
    // own late upload after its own drop is refused as any is.
    assert_eq!(photo_upload(&s, &back, 900, &b.body).await.0, 200);
    let (third, prekey) = card_device();
    let (status, v) = call(&s, &alice.user, &third, Purpose::Replace, "2", &op()).await;
    assert_eq!(status, 200, "{v}");
    let session = open_session(&s, &third).await;
    let (status, v) = session_json(
        &s,
        &third,
        &session,
        "/v3/directory/card",
        &card(&third, &prekey),
    )
    .await;
    assert_eq!(status, 200, "{v}");
    let back = Member {
        user: user("alice_serial"),
        device: third,
        session,
    };
    assert_eq!(photo_drop(&s, &back, 7).await.0, 200);
    assert_no_photo(&s, &bob, account(&back), "dropped by the third phone").await;
    assert_eq!(photo_upload(&s, &back, 7, &c.body).await, stale);
    assert_eq!(photo_upload(&s, &back, 8, &c.body).await.0, 200);
    assert_eq!(photo_drop(&s, &back, 7).await, stale);
    assert_photo(&s, &bob, account(&back), &c, "the new phone's upload").await;
    assert_photo(&s, &back, account(&back), &c, "the new phone's own").await;
    assert_no_photo(&s, &bob, account(&alice), "the retired account").await;
}

#[tokio::test]
async fn a_new_phone_finds_the_photo_the_old_one_brought() {
    let s = server().await;
    let alice = member(&s, "alice_restore").await;
    let p = photo(4);
    assert_eq!(photo_upload(&s, &alice, 2, &p.body).await.0, 200);
    let (phone, _) = card_device();
    let (status, v) = call(&s, &alice.user, &phone, Purpose::Replace, "1", &op()).await;
    assert_eq!(status, 200, "{v}");
    let session = open_session(&s, &phone).await;
    let new = Member {
        user: user("alice_restore"),
        device: phone,
        session,
    };
    // Before it has published a card, so before anybody else sees it.
    assert_photo(&s, &new, account(&new), &p, "its own photo").await;
    // It brings the same photo at the same serial: nothing is written
    // again, and the serial now binds this phone, so an older request of
    // its own is stale.
    assert_eq!(photo_upload(&s, &new, 2, &p.body).await.0, 200);
    let stale = (409, json!({"error": "avatar_stale"}));
    assert_eq!(photo_upload(&s, &new, 1, &photo(5).body).await, stale);
    assert_eq!(photo_drop(&s, &new, 1).await, stale);
    assert_photo(&s, &new, account(&new), &p, "still its photo").await;
    let writes: i64 = sqlx::query_scalar("SELECT write_count FROM id_avatar_budget")
        .fetch_one(&s.db)
        .await
        .unwrap();
    assert_eq!(writes, 1, "the repeat is not a write");
}

#[tokio::test]
async fn a_damaged_photo_upload_is_refused_and_stores_nothing() {
    let s = server().await;
    let alice = member(&s, "alice_damaged").await;
    let p = photo(5);
    let stored = |s: &Server| {
        let db = s.db.clone();
        async move {
            sqlx::query_scalar::<_, i64>("SELECT count(*) FROM id_avatars")
                .fetch_one(&db)
                .await
                .unwrap()
        }
    };
    let manifest = p.manifest.encode();
    // A manifest written by hand for files the library would not take.
    let forged = |small: &[u8], large: &[u8]| {
        use sha2::{Digest, Sha256};
        let mut body = b"paranoid-avatar-v1".to_vec();
        body.extend_from_slice(&[5u8; 32]);
        for file in [small, large] {
            body.extend_from_slice(&Sha256::digest(file));
            body.extend_from_slice(&(file.len() as u32).to_be_bytes());
        }
        body.extend_from_slice(small);
        body.extend_from_slice(large);
        body
    };
    let mut exif = p.small.clone();
    exif.splice(2..2, [0xff, 0xe1, 0, 8, b'E', b'x', b'i', b'f', 0, 0]);
    let mut cases: Vec<(&str, Vec<u8>, &str)> = vec![
        ("empty", vec![], "invalid_envelope"),
        ("the manifest alone", manifest.to_vec(), "invalid_envelope"),
        (
            "a short manifest",
            manifest[..100].to_vec(),
            "invalid_envelope",
        ),
        (
            "one byte short",
            p.body[..p.body.len() - 1].to_vec(),
            "invalid_envelope",
        ),
        (
            "one byte long",
            [&p.body[..], &[0]].concat(),
            "invalid_envelope",
        ),
        (
            "a small file of 640 pixels",
            forged(&p.large, &p.large),
            "picture_side",
        ),
        (
            "a large file of 2000 pixels",
            forged(&p.small, &photo_jpeg(2000, 9)),
            "picture_side",
        ),
        (
            "metadata in a file",
            forged(&exif, &p.large),
            "picture_metadata",
        ),
        (
            "not a picture",
            forged(b"not a picture", &p.large),
            "invalid_jpeg",
        ),
        (
            "a small file above its limit",
            forged(&photo_jpeg(192, 40_000), &p.large),
            "invalid_envelope",
        ),
    ];
    let mut label = p.body.clone();
    label[0] = b'q';
    cases.push(("another label", label, "invalid_envelope"));
    let mut swapped = p.body.clone();
    let last = swapped.len() - 3;
    swapped[last] ^= 1;
    cases.push(("a changed byte of a file", swapped, "file_mismatch"));
    for (why, body, code) in cases {
        let (status, v) = photo_upload(&s, &alice, 1, &body).await;
        assert_eq!((status, v), (400, json!({"error": code})), "{why}");
        assert_eq!(stored(&s).await, 0, "{why}");
    }
    // A body above the route's limit is turned away before it is read.
    let huge = vec![0u8; 122 + 32 * 1024 + 512 * 1024 + 1];
    assert_eq!(photo_upload(&s, &alice, 1, &huge).await.0, 413);
    // None of them used the member's budget: the photo itself is accepted
    // and every upload of the day is still there.
    assert_eq!(photo_upload(&s, &alice, 1, &p.body).await.0, 200);
    let used: i64 = sqlx::query_scalar("SELECT write_count FROM id_avatar_budget")
        .fetch_one(&s.db)
        .await
        .unwrap();
    assert_eq!(used, 1);
}

#[tokio::test]
async fn photo_requests_have_a_budget_of_their_own() {
    let s = server().await;
    let alice = member(&s, "alice_budget").await;
    let bob = member(&s, "bob_budget").await;
    // Twenty uploads and drops a day.
    for serial in 1..=20 {
        let p = photo(serial as u8);
        assert_eq!(
            photo_upload(&s, &alice, serial, &p.body).await.0,
            200,
            "{serial}"
        );
    }
    let busy = (429, json!({"error": "avatar_rate"}));
    assert_eq!(photo_upload(&s, &alice, 21, &photo(21).body).await, busy);
    assert_eq!(photo_drop(&s, &alice, 21).await, busy);
    // A retry of what is already there is not a write.
    assert_eq!(photo_upload(&s, &alice, 20, &photo(20).body).await.0, 200);
    assert_photo(&s, &bob, account(&alice), &photo(20), "the twentieth").await;
    // Reads: the window is filled directly; the next request is refused
    // and takes nothing, another member is not affected, and the directory
    // budget is untouched by any of it.
    let directory = |name: &'static str| {
        let db = s.db.clone();
        async move {
            sqlx::query_scalar::<_, i64>("SELECT directory_count FROM id_memberships WHERE name=$1")
                .bind(name)
                .fetch_one(&db)
                .await
                .unwrap()
        }
    };
    assert_eq!(directory("bob_budget").await, 1, "the card alone");
    sqlx::query("UPDATE id_avatar_budget SET read_count=600, read_window=floor(extract(epoch FROM clock_timestamp()))::bigint WHERE membership=(SELECT membership FROM id_memberships WHERE name='bob_budget')")
        .execute(&s.db)
        .await
        .unwrap();
    assert_eq!(photo_ask(&s, &bob, account(&alice), None).await, busy);
    let (status, body) = photo_file(&s, &bob, account(&alice), "small").await;
    assert_eq!(
        (status, serde_json::from_slice::<Value>(&body).unwrap()),
        busy
    );
    let reads: i64 = sqlx::query_scalar("SELECT read_count FROM id_avatar_budget WHERE membership=(SELECT membership FROM id_memberships WHERE name='bob_budget')")
        .fetch_one(&s.db)
        .await
        .unwrap();
    assert_eq!(reads, 600, "a refused request takes nothing");
    // A file that is not there is a read like any other: asking for it
    // again and again runs into the same limit.
    let before: i64 = sqlx::query_scalar("SELECT read_count FROM id_avatar_budget WHERE membership=(SELECT membership FROM id_memberships WHERE name='alice_budget')")
        .fetch_one(&s.db)
        .await
        .unwrap();
    assert_eq!(photo_file(&s, &alice, account(&bob), "small").await.0, 404);
    assert_eq!(
        photo_file(&s, &alice, &"cd".repeat(32), "large").await.0,
        404
    );
    let after: i64 = sqlx::query_scalar("SELECT read_count FROM id_avatar_budget WHERE membership=(SELECT membership FROM id_memberships WHERE name='alice_budget')")
        .fetch_one(&s.db)
        .await
        .unwrap();
    assert_eq!(after, before + 2);
    assert_eq!(photo_ask(&s, &alice, account(&alice), None).await.0, 200);
    // An hour later the window is new.
    sqlx::query("UPDATE id_avatar_budget SET read_window=read_window-3600")
        .execute(&s.db)
        .await
        .unwrap();
    assert_eq!(photo_ask(&s, &bob, account(&alice), None).await.0, 200);
    // A clock that went back refuses.
    sqlx::query("UPDATE id_avatar_budget SET read_window=read_window+100000")
        .execute(&s.db)
        .await
        .unwrap();
    assert_eq!(photo_ask(&s, &bob, account(&alice), None).await, busy);
}

async fn server_with_photo_bytes(bytes: i64) -> Server {
    let (db, _) = database().await;
    paranoid_server::identity_v3::initialize(
        &db,
        REALM,
        &"a".repeat(64),
        &paranoid_key_protocol::network::DEVNET,
    )
    .await
    .unwrap();
    let timing = paranoid_server::identity_v3::Timing {
        registry_period: std::time::Duration::from_millis(200),
        avatar_bytes: bytes,
        ..Default::default()
    };
    serve_timed(db, None, Arc::new(FakeRegistry::default()), timing).await
}

#[tokio::test]
async fn the_photos_of_a_server_have_a_total_limit() {
    let (a, b) = (photo_of_sizes(1, 500, 9000), photo_of_sizes(2, 400, 8000));
    let size = |p: &Photo| (p.small.len() + p.large.len()) as i64;
    // Room for both but for one byte.
    let s = server_with_photo_bytes(size(&a) + size(&b) - 1).await;
    let alice = member(&s, "alice_quota").await;
    let bob = member(&s, "bob_quota").await;
    assert_eq!(photo_upload(&s, &alice, 1, &a.body).await.0, 200);
    assert_eq!(
        photo_upload(&s, &bob, 1, &b.body).await,
        (507, json!({"error": "quota_exceeded"}))
    );
    assert_no_photo(&s, &alice, account(&bob), "refused for the limit").await;
    // A member's own photo is replaced within the limit: what it had does
    // not count against what it brings.
    assert_eq!(photo_upload(&s, &alice, 2, &a.body).await.0, 200);
    // One byte less fits; so does the first after a drop made room.
    let smaller = photo_of_sizes(2, 399, 8000);
    assert_eq!(photo_upload(&s, &bob, 1, &smaller.body).await.0, 200);
    assert_eq!(photo_drop(&s, &alice, 3).await.0, 200);
    assert_eq!(photo_upload(&s, &bob, 2, &b.body).await.0, 200);
    assert_photo(&s, &alice, account(&bob), &b, "after room was made").await;

    // The total the server keeps is what the table holds, after uploads,
    // a replacement, a drop and a refusal.
    let (kept, held): (i64, i64) = sqlx::query_as("SELECT (SELECT bytes FROM id_avatar_total),coalesce(sum(octet_length(small)+octet_length(large)),0)::bigint FROM id_avatars")
        .fetch_one(&s.db)
        .await
        .unwrap();
    assert_eq!((kept, held), (size(&b), size(&b)));

    // A limit of zero turns photos off, for photos the server already has
    // too: nothing is accepted and nothing is served, the server says so,
    // and a member can still have its files dropped.
    let (db, registry) = (s.db.clone(), s.registry.clone());
    drop(s);
    let timing = paranoid_server::identity_v3::Timing {
        registry_period: std::time::Duration::from_millis(200),
        avatar_bytes: 0,
        ..Default::default()
    };
    let off = serve_timed(db, None, registry, timing).await;
    let (alice, bob) = (
        Member {
            session: open_session(&off, &alice.device).await,
            ..alice
        },
        Member {
            session: open_session(&off, &bob.device).await,
            ..bob
        },
    );
    assert_no_photo(&off, &alice, account(&bob), "photos are off").await;
    assert_no_photo(&off, &bob, account(&bob), "photos are off, the owner").await;
    assert_eq!(
        photo_upload(&off, &alice, 4, &a.body).await,
        (404, json!({"error": "avatars_disabled"}))
    );
    assert_eq!(photo_drop(&off, &bob, 3).await.0, 200);
    let kept: i64 = sqlx::query_scalar("SELECT bytes FROM id_avatar_total")
        .fetch_one(&off.db)
        .await
        .unwrap();
    assert_eq!(kept, 0);
    let health: Value = off
        .http
        .get(format!("{}/health", off.url))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(health["avatars"], "off");
}

#[tokio::test]
async fn deleting_the_account_deletes_its_photo() {
    let s = server().await;
    let alice = member(&s, "alice_gone").await;
    let bob = member(&s, "bob_gone").await;
    assert_eq!(photo_upload(&s, &alice, 1, &photo(1).body).await.0, 200);
    assert_eq!(photo_upload(&s, &bob, 1, &photo(2).body).await.0, 200);
    let (status, v) = session_json(
        &s,
        &alice.device,
        &alice.session,
        "/v3/account/delete",
        &json!({"name": "alice_gone"}),
    )
    .await;
    assert_eq!(status, 200, "{v}");
    let left: Vec<String> = sqlx::query_scalar(
        "SELECT m.name FROM id_avatars v JOIN id_memberships m USING(membership) ORDER BY 1",
    )
    .fetch_all(&s.db)
    .await
    .unwrap();
    assert_eq!(left, ["bob_gone"]);
    let budgets: i64 = sqlx::query_scalar("SELECT count(*) FROM id_avatar_budget")
        .fetch_one(&s.db)
        .await
        .unwrap();
    assert_eq!(budgets, 1);
    assert_no_photo(&s, &bob, account(&alice), "deleted").await;
    let total = |s: &Server| {
        let db = s.db.clone();
        async move {
            sqlx::query_scalar::<_, i64>("SELECT bytes FROM id_avatar_total")
                .fetch_one(&db)
                .await
                .unwrap()
        }
    };
    let bobs = photo(2);
    assert_eq!(
        total(&s).await,
        (bobs.small.len() + bobs.large.len()) as i64
    );

    // A member the operator removed keeps a row without files after the
    // next start: its serial stays, its picture does not.
    sqlx::query("UPDATE id_memberships SET state='banned' WHERE name='bob_gone'")
        .execute(&s.db)
        .await
        .unwrap();
    let s = restarted(s, None).await;
    let kept: Vec<(i64, bool, bool, bool)> = sqlx::query_as(
        "SELECT serial,manifest IS NULL,small IS NULL,large IS NULL FROM id_avatars",
    )
    .fetch_all(&s.db)
    .await
    .unwrap();
    assert_eq!(kept, [(1, true, true, true)]);
    assert_eq!(total(&s).await, 0);
}

/// A signed `GET` inside the session, with its JSON answer.
async fn session_read(
    s: &Server,
    d: &Identity,
    session: &paranoid_key_protocol::SessionV2,
    path: &str,
) -> (u16, Value) {
    let nonce = uuid::Uuid::new_v4().to_string();
    let bytes = session.bytes(&nonce, "GET", path, &paranoid_key_protocol::digest(b""));
    let sig = Ed25519SecretKey::from_base64(&d.auth_secret)
        .unwrap()
        .sign(&bytes)
        .to_base64();
    tokio::time::sleep(std::time::Duration::from_millis(60)).await;
    let r = s
        .http
        .get(format!("{}{path}", s.url))
        .header(
            "authorization",
            format!("ParanoidSessionV2 {}.{nonce}.{sig}", session.id),
        )
        .send()
        .await
        .unwrap();
    let status = r.status().as_u16();
    (status, r.json().await.unwrap_or(Value::Null))
}

async fn signals(s: &Server, from: &Member, body: Value) -> (u16, Value) {
    session_json(s, &from.device, &from.session, "/v2/signals", &body).await
}

fn live_to(to: &Member, bytes: &[u8]) -> Value {
    use base64::Engine;
    json!({"recipient": to.device.credential.account, "kept": false,
        "ciphertext": base64::engine::general_purpose::STANDARD.encode(bytes)})
}

fn note_to(to: &Member, version: i64, bytes: &[u8]) -> Value {
    use base64::Engine;
    json!({"recipient": to.device.credential.account, "kept": true, "version": version,
        "ciphertext": base64::engine::general_purpose::STANDARD.encode(bytes)})
}

/// The signals of `m`'s next answer to `GET /v2/messages?signals=1`.
async fn signals_of(s: &Server, m: &Member) -> Vec<Value> {
    let (status, v) =
        session_read(s, &m.device, &m.session, "/v2/messages?after=0&signals=1").await;
    assert_eq!(status, 200, "{v}");
    v["signals"].as_array().unwrap().clone()
}

#[tokio::test]
async fn signals_are_forwarded_live_once_and_kept_notes_until_acknowledged() {
    let s = server().await;
    let health: Value = s
        .http
        .get(format!("{}/health", s.url))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(health["signals"], "signals-v1");
    let anna = member(&s, "anna").await;
    let boris = member(&s, "boris").await;
    let from_anna = anna.device.credential.account.clone();

    // A live signal is in one answer that asks for signals, and then gone.
    let (status, v) = signals(&s, &anna, json!({"signals": [live_to(&boris, b"typing")]})).await;
    assert_eq!((status, v["results"].clone()), (200, json!(["ok"])), "{v}");
    let (status, plain) =
        session_read(&s, &boris.device, &boris.session, "/v2/messages?after=0").await;
    assert_eq!(status, 200);
    assert!(plain.get("signals").is_none(), "{plain}");
    let got = signals_of(&s, &boris).await;
    assert_eq!(
        got,
        vec![json!({"sender": from_anna, "ciphertext": "dHlwaW5n", "kept": false})]
    );
    assert!(signals_of(&s, &boris).await.is_empty());

    // A kept note is served until its version is acknowledged; a version
    // not above the one held is stale.
    let (_, v) = signals(&s, &anna, json!({"signals": [note_to(&boris, 5, b"seen")]})).await;
    assert_eq!(v["results"], json!(["ok"]));
    let (_, v) = signals(
        &s,
        &anna,
        json!({"signals": [note_to(&boris, 5, b"seen"), note_to(&boris, 4, b"old")]}),
    )
    .await;
    assert_eq!(v["results"], json!(["stale", "stale"]));
    let note = json!({"sender": from_anna, "ciphertext": "c2Vlbg==", "kept": true, "version": 5});
    assert_eq!(signals_of(&s, &boris).await, vec![note.clone()]);
    assert_eq!(signals_of(&s, &boris).await, vec![note]);
    // Acknowledging another version, or as the sender, changes nothing.
    let (_, v) = signals(
        &s,
        &boris,
        json!({"ack": [{"sender": from_anna, "version": 4}]}),
    )
    .await;
    assert_eq!(v["results"], json!([]));
    let (_, v) = signals(
        &s,
        &anna,
        json!({"ack": [{"sender": boris.device.credential.account, "version": 5}]}),
    )
    .await;
    assert_eq!(v["results"], json!([]));
    assert_eq!(signals_of(&s, &boris).await.len(), 1);
    let (status, _) = signals(
        &s,
        &boris,
        json!({"ack": [{"sender": from_anna, "version": 5}]}),
    )
    .await;
    assert_eq!(status, 200);
    assert!(signals_of(&s, &boris).await.is_empty());
    // Acknowledged, the version still holds an older note back.
    let (_, v) = signals(&s, &anna, json!({"signals": [note_to(&boris, 5, b"seen")]})).await;
    assert_eq!(v["results"], json!(["stale"]));
    let (_, v) = signals(
        &s,
        &anna,
        json!({"signals": [note_to(&boris, 6, b"later")]}),
    )
    .await;
    assert_eq!(v["results"], json!(["ok"]));
    assert_eq!(signals_of(&s, &boris).await[0]["version"], 6);

    // Someone who is not a member is gone, for that signal only.
    let stranger = json!({"recipient": "c".repeat(64), "kept": false, "ciphertext": "AQ=="});
    let (_, v) = signals(
        &s,
        &anna,
        json!({"signals": [stranger, live_to(&boris, b"x")]}),
    )
    .await;
    assert_eq!(v["results"], json!(["gone", "ok"]));

    // Signals are not messages: no record, no sequence.
    let records: i64 = sqlx::query_scalar("SELECT count(*) FROM ss_messages")
        .fetch_one(&s.db)
        .await
        .unwrap();
    assert_eq!(records, 0);

    // What is not a signal is refused whole.
    let big = vec![0u8; 257];
    let mut many = Vec::new();
    for _ in 0..65 {
        many.push(live_to(&boris, b"x"));
    }
    let own = json!({"recipient": from_anna, "kept": false, "ciphertext": "AQ=="});
    for body in [
        json!({"signals": [{"recipient": boris.device.credential.account, "kept": true, "ciphertext": "AQ=="}]}),
        json!({"signals": [{"recipient": boris.device.credential.account, "kept": false, "version": 1, "ciphertext": "AQ=="}]}),
        json!({"signals": [note_to(&boris, 0, b"x")]}),
        json!({"signals": [note_to(&boris, 1 << 53, b"x")]}),
        json!({"signals": [live_to(&boris, &big)]}),
        json!({"signals": [live_to(&boris, b"")]}),
        json!({"signals": [own]}),
        json!({"signals": many}),
        json!({"ack": [{"sender": "x", "version": 1}]}),
        json!({"ack": [[from_anna, 6]]}),
        json!({"signals": [{"recipient": boris.device.credential.account, "kept": false, "version": null, "ciphertext": "AQ=="}]}),
        json!({"other": []}),
    ] {
        let (status, v) = signals(&s, &anna, body.clone()).await;
        assert_eq!(status, 400, "{body}: {v}");
    }
    let (status, _) = session_read(
        &s,
        &boris.device,
        &boris.session,
        "/v2/messages?after=0&signals=2",
    )
    .await;
    assert_eq!(status, 400);

    // A pair has 20 signals a minute.
    let mut results = Vec::new();
    for _ in 0..2 {
        let batch: Vec<Value> = (0..15).map(|_| live_to(&boris, b"t")).collect();
        let (_, v) = signals(&s, &anna, json!({"signals": batch})).await;
        results.extend(v["results"].as_array().unwrap().clone());
    }
    let ok = results.iter().filter(|r| *r == "ok").count();
    // Seven went before this minute: refused requests and the one to a
    // stranger take nothing from it.
    assert_eq!(ok, 20 - 7, "{results:?}");
    assert!(results[ok..].iter().all(|r| r == "limit"), "{results:?}");
    let (_, v) = signals(&s, &boris, json!({"signals": [live_to(&anna, b"t")]})).await;
    assert_eq!(v["results"], json!(["ok"]));

    // A row past its 30 days holds no version back, and its place is freed.
    // (Anna's minute toward Boris is spent above.)
    let (_, v) = signals(&s, &boris, json!({"signals": [note_to(&anna, 5, b"b")]})).await;
    assert_eq!(v["results"], json!(["ok"]));
    sqlx::query("UPDATE ss_signal_notes SET updated=updated-2678400")
        .execute(&s.db)
        .await
        .unwrap();
    let (_, v) = signals(&s, &boris, json!({"signals": [note_to(&anna, 1, b"b")]})).await;
    assert_eq!(v["results"], json!(["ok"]));
    let rows = |who: String| {
        sqlx::query_scalar::<_, i64>("SELECT rows FROM ss_signal_totals WHERE sender=$1")
            .bind(who)
            .fetch_one(&s.db)
    };
    assert_eq!(
        rows(boris.device.credential.account.clone()).await.unwrap(),
        1
    );
    // Anna's expired row still counts for the server until a sweep.
    assert_eq!(rows("server".to_owned()).await.unwrap(), 2);
    // The hourly sweep takes it off the totals of its sender and of the
    // server, and leaves the live row.
    assert_eq!(paranoid_server::sweep_signal_notes(&s.db).await.unwrap(), 1);
    assert_eq!(rows("server".to_owned()).await.unwrap(), 1);
    assert_eq!(
        rows(anna.device.credential.account.clone()).await.unwrap(),
        0
    );
    assert_eq!(paranoid_server::sweep_signal_notes(&s.db).await.unwrap(), 0);
    // A note of Anna's again, so that her deletion below has rows of hers
    // as sender and as recipient to take.
    sqlx::query("INSERT INTO ss_signal_notes VALUES($1,$2,1,'\\x00',$3)")
        .bind(&anna.device.credential.account)
        .bind(&boris.device.credential.account)
        .bind(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs() as i64,
        )
        .execute(&s.db)
        .await
        .unwrap();

    // The notes of a deleted account go with it.
    let (status, v) = session_json(
        &s,
        &anna.device,
        &anna.session,
        "/v3/account/delete",
        &json!({"name": "anna"}),
    )
    .await;
    assert_eq!(status, 200, "{v}");
    let left: i64 = sqlx::query_scalar("SELECT count(*) FROM ss_signal_notes")
        .fetch_one(&s.db)
        .await
        .unwrap();
    assert_eq!(left, 0);
}

#[tokio::test]
async fn a_live_signal_ends_a_wait_that_asked_for_signals_and_a_kept_note_does_not() {
    // With the tick past the wait, only a wake ends a wait early; each step
    // waits for the note that says the long poll waits (`Timing::looks`).
    static NOTES: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());
    let timing = paranoid_server::identity_v3::Timing {
        registry_period: std::time::Duration::from_millis(200),
        wait: std::time::Duration::from_secs(4),
        tick: std::time::Duration::from_secs(30),
        looks: Some(&NOTES),
        ..Default::default()
    };
    let (db, _) = database().await;
    paranoid_server::identity_v3::initialize(
        &db,
        REALM,
        &"a".repeat(64),
        &paranoid_key_protocol::network::DEVNET,
    )
    .await
    .unwrap();
    let s = Arc::new(serve_timed(db, None, Arc::new(FakeRegistry::default()), timing).await);
    let anna = Arc::new(member(&s, "anna").await);
    let boris = Arc::new(member(&s, "boris").await);
    let wait = |path: &'static str| {
        let (s, boris) = (s.clone(), boris.clone());
        tokio::spawn(async move {
            let started = std::time::Instant::now();
            let (status, v) = session_read(&s, &boris.device, &boris.session, path).await;
            assert_eq!(status, 200, "{v}");
            (started.elapsed(), v)
        })
    };
    let waits = |boris: &Member| {
        let note = format!("wait {}", boris.device.credential.account);
        NOTES.lock().unwrap().iter().filter(|n| **n == note).count()
    };
    // Until the long poll of Boris has started to wait `times` times.
    let waiting_for = |times: usize| {
        let boris = boris.clone();
        async move {
            for _ in 0..500 {
                if waits(&boris) >= times {
                    return;
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
            panic!("the long poll never started to wait");
        }
    };

    // A kept note comes with the answer, but does not end the wait.
    let waiting = wait("/v2/events?after=0&signals=1");
    waiting_for(1).await;
    let (_, v) = signals(&s, &anna, json!({"signals": [note_to(&boris, 1, b"n")]})).await;
    assert_eq!(v["results"], json!(["ok"]));
    let (took, v) = waiting.await.unwrap();
    assert!(took >= std::time::Duration::from_secs(3), "{took:?}");
    assert_eq!(v["signals"].as_array().unwrap().len(), 1, "{v}");

    // A live signal ends it at once.
    let waiting = wait("/v2/events?after=0&signals=1");
    waiting_for(2).await;
    signals(&s, &anna, json!({"signals": [live_to(&boris, b"typing")]})).await;
    let (took, v) = waiting.await.unwrap();
    assert!(took < std::time::Duration::from_secs(3), "{took:?}");
    assert!(v["signals"]
        .as_array()
        .unwrap()
        .iter()
        .any(|signal| signal["kept"] == false));

    // A wait that did not ask for signals is not ended by one.
    let waiting = wait("/v2/events?after=0");
    waiting_for(3).await;
    signals(&s, &anna, json!({"signals": [live_to(&boris, b"typing")]})).await;
    let (took, v) = waiting.await.unwrap();
    assert!(took >= std::time::Duration::from_secs(3), "{took:?}");
    assert!(v.get("signals").is_none(), "{v}");
}

async fn attachments(s: &Server, m: &Member, body: Value) -> (u16, Value) {
    session_json(s, &m.device, &m.session, "/v2/attachments", &body).await
}

/// A reservation for `recipient` (a padded size of 4096).
async fn reserve(s: &Server, m: &Member, id: &str, recipient: &str) -> (u16, Value) {
    attachments(
        s,
        m,
        json!({"op":"create","id":id,"recipient":recipient,"size":4096}),
    )
    .await
}

/// ADR-0029, Delivery 5: an object is reserved for a group by a member's
/// phone, announced by the group message with its ID, read by the phones
/// that message went to while their nickname is in the group, and gone
/// when the last of them has it.
#[tokio::test]
async fn a_groups_object_is_read_by_the_phones_its_message_went_to() {
    let s = server().await;
    let anna = member(&s, "anna_gfile").await;
    let boris = member(&s, "boris_gfile").await;
    let carl = member(&s, "carl_gfile").await;
    let dora = member(&s, "dora_gfile").await;
    let eve = member(&s, "eve_gfile").await;
    capable(&s, &[&anna, &boris, &carl, &dora]).await;
    let create = group_create(
        &anna,
        group_state(&[&anna, &boris, &carl, &dora], &anna, History::Shown),
    );
    let group = create.hash().unwrap();
    let (status, v) = groups(&s, &anna, json!({"op":"create","change":create})).await;
    assert_eq!(status, 200, "{v}");
    let health: Value = s
        .http
        .get(format!("{}/health", s.url))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(health["group_attachments"], "group-attachment-v1");
    let reserve = |id: &str| json!({"op":"create","id":id,"group":group,"size":4096});
    let exists = |id: String| {
        let db = s.db.clone();
        async move {
            sqlx::query_scalar::<_, bool>("SELECT EXISTS(SELECT 1 FROM ss_attachments WHERE id=$1)")
                .bind(id)
                .fetch_one(&db)
                .await
                .unwrap()
        }
    };
    let id = uuid::Uuid::new_v4().to_string();
    // Not for a stranger, not before the phone acknowledged its welcome,
    // and for a group or an account, never both or neither.
    let (status, v) = attachments(&s, &eve, reserve(&id)).await;
    assert_eq!((status, v["error"].as_str()), (404, Some("group_unknown")));
    let (status, v) = attachments(&s, &boris, reserve(&id)).await;
    assert_eq!(
        (status, v["error"].as_str()),
        (409, Some("group_unwelcomed"))
    );
    for body in [
        json!({"op":"create","id":id,"size":4096}),
        json!({"op":"create","id":id,"group":group,"recipient":boris.device.credential.account,"size":4096}),
        json!({"op":"create","id":id,"group":null,"recipient":boris.device.credential.account,"size":4096}),
        json!({"op":"create","id":id,"group":group,"size":4096,"fact":"transient"}),
        json!({"op":"create","id":id,"group":"nogroup","size":4096}),
    ] {
        let (status, v) = attachments(&s, &anna, body.clone()).await;
        assert_eq!(status, 400, "{body}: {v}");
    }
    assert!(!exists(id.clone()).await);
    for m in [&boris, &carl] {
        let (status, _) = groups(&s, m, json!({"op":"ack","group":group})).await;
        assert_eq!(status, 200);
    }
    // Boris and Dora read a group's attachments, Carl's app does not; Dora
    // has not acknowledged her welcome yet.
    for m in [&boris, &dora] {
        let (status, v) = attachments(&s, m, json!({"op":"group_capable"})).await;
        assert_eq!((status, v), (200, json!({"group_capable":true})));
    }
    let (status, v) = attachments(&s, &anna, json!({"op":"group_capable","enabled":true})).await;
    assert_eq!(status, 400, "{v}");
    for _ in 0..2 {
        let (status, v) = attachments(&s, &anna, reserve(&id)).await;
        assert_eq!(
            (status, v),
            (
                200,
                json!({"id":id,"chunks":1,"completed":false,"albums":true})
            )
        );
    }
    // The same ID for an account, or for the group by another member, is
    // another reservation.
    let (status, v) = self::reserve(&s, &anna, &id, &boris.device.credential.account).await;
    assert_eq!((status, v), (409, json!({"error":"idempotency_conflict"})));
    let (status, v) = attachments(&s, &boris, reserve(&id)).await;
    assert_eq!((status, v), (409, json!({"error":"idempotency_conflict"})));

    // Its message is not taken before the object is whole.
    let roster = roster_now(&s, &anna, &group).await;
    let frame = group_frame_as(&id, &group, &group, &roster, &anna, b"photo");
    let send = json!({"op":"send","group":group,"id":id,"ciphertext":frame,"attachment":true});
    let (status, v) = groups(&s, &anna, send.clone()).await;
    assert_eq!(
        (status, v["error"].as_str()),
        (409, Some("attachment_incomplete"))
    );
    // Nor a message that announces an object nobody reserved, or one
    // another phone reserved, or one that also starts a call.
    let stray = uuid::Uuid::new_v4().to_string();
    let stray_frame = group_frame_as(&stray, &group, &group, &roster, &anna, b"none");
    let (status, v) = groups(
        &s,
        &anna,
        json!({"op":"send","group":group,"id":stray,"ciphertext":stray_frame,"attachment":true}),
    )
    .await;
    assert_eq!(
        (status, v["error"].as_str()),
        (404, Some("attachment_unknown"))
    );
    let theirs = group_frame_as(&id, &group, &group, &roster, &boris, b"theirs");
    let (status, v) = groups(
        &s,
        &boris,
        json!({"op":"send","group":group,"id":id,"ciphertext":theirs,"attachment":true}),
    )
    .await;
    assert_eq!(
        (status, v["error"].as_str()),
        (404, Some("attachment_unknown"))
    );
    // Nor the same message without the word that it announces its object.
    let (status, v) = groups(
        &s,
        &anna,
        json!({"op":"send","group":group,"id":id,"ciphertext":frame}),
    )
    .await;
    assert_eq!(
        (status, v["error"].as_str()),
        (409, Some("attachment_expected"))
    );
    // A UUID of another version is no message's ID, so no object's.
    let (status, v) = attachments(&s, &anna, reserve("018f4e2a-7b1c-7def-8abc-0123456789ab")).await;
    assert_eq!(status, 400, "{v}");
    let chunk = vec![7u8; 4096 + 16];
    let path = format!("/v2/attachments/{id}/0");
    let (status, v) = session_put(&s, &anna.device, &anna.session, &path, &chunk).await;
    assert_eq!(status, 200, "{v}");
    let (status, v) = attachments(&s, &anna, json!({"op":"complete","id":id})).await;
    assert_eq!(status, 200, "{v}");
    // Before its message nobody but the sender reads it.
    assert_eq!(session_get(&s, &boris, &path).await.0, 404);
    assert_eq!(session_get(&s, &anna, &path).await, (200, chunk.clone()));
    let (status, v) = groups(&s, &anna, send.clone()).await;
    assert_eq!(status, 200, "{v}");
    let sequence = v["sequence"].as_i64().unwrap();
    let (status, v) = groups(&s, &anna, send).await;
    assert_eq!((status, v["sequence"].as_i64()), (200, Some(sequence)));
    // A retry says of the object what the first upload said.
    let (status, v) = groups(
        &s,
        &anna,
        json!({"op":"send","group":group,"id":id,"ciphertext":frame}),
    )
    .await;
    assert_eq!((status, v), (409, json!({"error":"idempotency_conflict"})));

    // The message goes to the phones that read a group's attachments, and
    // those read the object: not Carl, whose app would refuse the message.
    assert_eq!(
        inbox(&s, &boris, 0).await["messages"][0]["ciphertext"],
        json!(frame)
    );
    assert!(inbox(&s, &carl, 0).await["messages"]
        .as_array()
        .unwrap()
        .is_empty());
    assert_eq!(session_get(&s, &boris, &path).await, (200, chunk.clone()));
    for m in [&carl, &eve] {
        assert_eq!(session_get(&s, m, &path).await.0, 404);
    }
    // Nor does the shown history give it to Carl's app.
    async fn history(s: &Server, m: &Member, group: &str) -> usize {
        let (status, v) = groups(s, m, json!({"op":"history","group":group})).await;
        assert_eq!(status, 200, "{v}");
        v["messages"].as_array().unwrap().len()
    }
    assert_eq!(
        (
            history(&s, &boris, &group).await,
            history(&s, &carl, &group).await
        ),
        (1, 0)
    );
    // A message of the same phone that is no object's goes to all three.
    let (status, v) = group_send(&s, &group, &group, &anna, b"text").await;
    assert_eq!(status, 200, "{v}");
    assert_eq!(
        inbox(&s, &carl, 0).await["messages"]
            .as_array()
            .unwrap()
            .len(),
        1
    );

    // Dora's message is held until she is in; she is a reader meanwhile.
    // Only the sender cancels; a reader gives up its own reading, also
    // twice, and the object stays for the others.
    let (status, _) = attachments(&s, &boris, json!({"op":"cancel","id":id})).await;
    assert_eq!(status, 404);
    let (status, _) = attachments(&s, &anna, json!({"op":"received","id":id})).await;
    assert_eq!(status, 404);
    let (status, _) = attachments(
        &s,
        &boris,
        json!({"op":"received","id":id,"sender":carl.device.credential.account}),
    )
    .await;
    assert_eq!(status, 404);
    assert_eq!(session_get(&s, &boris, &path).await.0, 200);
    for _ in 0..2 {
        let (status, v) = attachments(
            &s,
            &boris,
            json!({"op":"received","id":id,"sender":anna.device.credential.account}),
        )
        .await;
        assert_eq!((status, v), (200, json!({"id":id,"deleted":true})));
    }
    assert_eq!(session_get(&s, &boris, &path).await.0, 404);
    assert!(exists(id.clone()).await);
    let (status, _) = groups(&s, &dora, json!({"op":"ack","group":group})).await;
    assert_eq!(status, 200);
    assert_eq!(session_get(&s, &dora, &path).await, (200, chunk.clone()));

    // A removed member reads no more and is not waited for: with no reader
    // left the object is gone, and nothing is reserved under the ID of a
    // message the group took. The history still keeps it from Carl.
    let remove = group_next(
        &create,
        Op::Remove,
        group_state(&[&anna, &boris, &carl], &anna, History::Shown),
        &anna,
    );
    let (status, v) = groups(&s, &anna, json!({"op":"change","change":remove})).await;
    assert_eq!(status, 200, "{v}");
    assert_eq!(session_get(&s, &dora, &path).await.0, 404);
    // Nor when its nickname comes back: it reads what is sent from then.
    let back = group_next(
        &remove,
        Op::Add,
        group_state(&[&anna, &boris, &carl, &dora], &anna, History::Shown),
        &anna,
    );
    let (status, v) = groups(&s, &anna, json!({"op":"change","change":back})).await;
    assert_eq!(status, 200, "{v}");
    assert_eq!(session_get(&s, &dora, &path).await.0, 404);
    let remove = group_next(
        &back,
        Op::Remove,
        group_state(&[&anna, &boris, &carl], &anna, History::Shown),
        &anna,
    );
    let (status, v) = groups(&s, &anna, json!({"op":"change","change":remove})).await;
    assert_eq!(status, 200, "{v}");
    // The cleanup ends her reading, and the object goes with the last.
    assert!(exists(id.clone()).await);
    paranoid_server::sweep_attachment_readers(&s.db)
        .await
        .unwrap();
    assert!(!exists(id.clone()).await);
    let (status, v) = attachments(&s, &anna, reserve(&id)).await;
    assert_eq!((status, v), (409, json!({"error":"idempotency_conflict"})));
    assert_eq!(
        (
            history(&s, &boris, &group).await,
            history(&s, &carl, &group).await
        ),
        (2, 1)
    );

    // An object whose message nobody could be given is gone with it, and
    // one whose last reader has it is gone at once.
    let head = remove.hash().unwrap();
    for (readers, by) in [(0, &boris), (1, &anna)] {
        let id = uuid::Uuid::new_v4().to_string();
        let (status, v) = attachments(&s, by, reserve(&id)).await;
        assert_eq!(status, 200, "{v}");
        let path = format!("/v2/attachments/{id}/0");
        let (status, v) = session_put(&s, &by.device, &by.session, &path, &chunk).await;
        assert_eq!(status, 200, "{v}");
        let (status, v) = attachments(&s, by, json!({"op":"complete","id":id})).await;
        assert_eq!(status, 200, "{v}");
        let roster = roster_now(&s, by, &group).await;
        let frame = group_frame_as(&id, &group, &head, &roster, by, b"voice");
        let (status, v) = groups(
            &s,
            by,
            json!({"op":"send","group":group,"id":id,"ciphertext":frame,"attachment":true}),
        )
        .await;
        assert_eq!(status, 200, "{v}");
        assert_eq!(exists(id.clone()).await, readers == 1);
        if readers == 1 {
            let (status, _) = attachments(&s, &boris, json!({"op":"received","id":id})).await;
            assert_eq!(status, 200);
            assert!(!exists(id).await);
        }
    }

    // An object past its time is not announced, also before the cleanup
    // took it.
    let id = uuid::Uuid::new_v4().to_string();
    let (status, v) = attachments(&s, &anna, reserve(&id)).await;
    assert_eq!(status, 200, "{v}");
    let path = format!("/v2/attachments/{id}/0");
    let (status, v) = session_put(&s, &anna.device, &anna.session, &path, &chunk).await;
    assert_eq!(status, 200, "{v}");
    let (status, v) = attachments(&s, &anna, json!({"op":"complete","id":id})).await;
    assert_eq!(status, 200, "{v}");
    let roster = roster_now(&s, &anna, &group).await;
    let frame = group_frame_as(&id, &group, &head, &roster, &anna, b"late");
    // Finished and past its keeping time, then unfinished and past the
    // time of an upload.
    for past in [
        "UPDATE ss_attachments SET completed=completed-keep-1 WHERE id=$1",
        "UPDATE ss_attachments SET completed=NULL,created=created-8*24*3600 WHERE id=$1",
    ] {
        sqlx::query(past).bind(&id).execute(&s.db).await.unwrap();
        let (status, v) = groups(
            &s,
            &anna,
            json!({"op":"send","group":group,"id":id,"ciphertext":frame,"attachment":true}),
        )
        .await;
        assert_eq!(
            (status, v["error"].as_str()),
            (404, Some("attachment_unknown")),
            "{past}"
        );
    }
    // It is gone for every request alike, so the same ID is reserved,
    // uploaded and finished anew without waiting for the cleanup.
    let (status, v) = attachments(&s, &anna, json!({"op":"complete","id":id})).await;
    assert_eq!(
        (status, v["error"].as_str()),
        (404, Some("attachment_unknown"))
    );
    assert_eq!(session_get(&s, &anna, &path).await.0, 404);
    let (status, v) = attachments(&s, &anna, reserve(&id)).await;
    assert_eq!((status, &v["completed"]), (200, &json!(false)), "{v}");
    let (status, v) = session_put(&s, &anna.device, &anna.session, &path, &chunk).await;
    assert_eq!(status, 200, "{v}");
    let (status, v) = attachments(&s, &anna, json!({"op":"complete","id":id})).await;
    assert_eq!(status, 200, "{v}");
    let (status, _) = attachments(&s, &anna, json!({"op":"cancel","id":id})).await;
    assert_eq!(status, 200);

    // An account's deletion ends its readings and deletes, in the same
    // transaction, the object that waited only for it.
    let (status, v) = attachments(&s, &carl, json!({"op":"group_capable"})).await;
    assert_eq!(status, 200, "{v}");
    let id = uuid::Uuid::new_v4().to_string();
    let (status, v) = attachments(&s, &anna, reserve(&id)).await;
    assert_eq!(status, 200, "{v}");
    let path = format!("/v2/attachments/{id}/0");
    let (status, v) = session_put(&s, &anna.device, &anna.session, &path, &chunk).await;
    assert_eq!(status, 200, "{v}");
    let (status, v) = attachments(&s, &anna, json!({"op":"complete","id":id})).await;
    assert_eq!(status, 200, "{v}");
    let roster = roster_now(&s, &anna, &group).await;
    let frame = group_frame_as(&id, &group, &head, &roster, &anna, b"last");
    let (status, v) = groups(
        &s,
        &anna,
        json!({"op":"send","group":group,"id":id,"ciphertext":frame,"attachment":true}),
    )
    .await;
    assert_eq!(status, 200, "{v}");
    let (status, _) = attachments(&s, &boris, json!({"op":"received","id":id})).await;
    assert_eq!(status, 200);
    assert_eq!(session_get(&s, &carl, &path).await.0, 200);
    let (status, v) = session_json(
        &s,
        &carl.device,
        &carl.session,
        "/v3/account/delete",
        &json!({"name": "carl_gfile"}),
    )
    .await;
    assert_eq!((status, v), (200, json!({"deleted": true})));
    assert!(!exists(id.clone()).await);

    // The cleanup stops waiting for a phone the server serves no more.
    let id = uuid::Uuid::new_v4().to_string();
    let (status, v) = attachments(&s, &anna, reserve(&id)).await;
    assert_eq!(status, 200, "{v}");
    let path = format!("/v2/attachments/{id}/0");
    let (status, v) = session_put(&s, &anna.device, &anna.session, &path, &chunk).await;
    assert_eq!(status, 200, "{v}");
    let (status, v) = attachments(&s, &anna, json!({"op":"complete","id":id})).await;
    assert_eq!(status, 200, "{v}");
    let roster = roster_now(&s, &anna, &group).await;
    let frame = group_frame_as(&id, &group, &head, &roster, &anna, b"file");
    let (status, v) = groups(
        &s,
        &anna,
        json!({"op":"send","group":group,"id":id,"ciphertext":frame,"attachment":true}),
    )
    .await;
    assert_eq!(status, 200, "{v}");
    assert_eq!(
        paranoid_server::sweep_attachment_readers(&s.db)
            .await
            .unwrap(),
        0
    );
    assert!(exists(id.clone()).await);
    sqlx::query("UPDATE ss_accounts SET mode='revoked' WHERE account=$1")
        .bind(&boris.device.credential.account)
        .execute(&s.db)
        .await
        .unwrap();
    assert_eq!(
        paranoid_server::sweep_attachment_readers(&s.db)
            .await
            .unwrap(),
        1
    );
    assert!(!exists(id).await);
}

/// ADR-0042: a reservation tells whether the recipient's app reads albums,
/// as the app said before it was made, and a retry answers the same.
#[tokio::test]
async fn a_reservation_tells_whether_the_recipients_app_reads_albums() {
    let s = server().await;
    let alice = member(&s, "alice_album").await;
    let bob = member(&s, "bob_album").await;
    for m in [&alice, &bob] {
        let (status, v) = attachments(&s, m, json!({"op":"capable"})).await;
        assert_eq!(status, 200, "{v}");
    }
    // Unknown fields are refused and record nothing.
    let (status, v) = attachments(&s, &bob, json!({"op":"albums_capable","enabled":false})).await;
    assert_eq!(status, 400, "{v}");
    let first = uuid::Uuid::new_v4().to_string();
    let (status, v) = reserve(&s, &alice, &first, account(&bob)).await;
    assert_eq!((status, &v["albums"]), (200, &json!(false)), "{v}");

    let (status, v) = attachments(&s, &bob, json!({"op":"albums_capable"})).await;
    assert_eq!((status, v), (200, json!({"albums_capable": true})));
    // Saying it again changes nothing.
    let (status, v) = attachments(&s, &bob, json!({"op":"albums_capable"})).await;
    assert_eq!((status, v), (200, json!({"albums_capable": true})));
    let second = uuid::Uuid::new_v4().to_string();
    let (status, v) = reserve(&s, &alice, &second, account(&bob)).await;
    assert_eq!((status, &v["albums"]), (200, &json!(true)), "{v}");
    // An exact retry answers what was stored with the reservation, also
    // for the one made before the app said it.
    let (status, v) = reserve(&s, &alice, &first, account(&bob)).await;
    assert_eq!(
        (status, v),
        (
            200,
            json!({"id":first,"chunks":1,"completed":false,"albums":false})
        )
    );
    let (status, v) = reserve(&s, &alice, &second, account(&bob)).await;
    assert_eq!(
        (status, v),
        (
            200,
            json!({"id":second,"chunks":1,"completed":false,"albums":true})
        )
    );
    // The flag is the caller's own: Alice's app did not say it.
    let third = uuid::Uuid::new_v4().to_string();
    let (status, v) = reserve(&s, &bob, &third, account(&alice)).await;
    assert_eq!((status, &v["albums"]), (200, &json!(false)), "{v}");
}

/// ADR-0042: the flag belongs to the account's current phone and goes with
/// the account.
#[tokio::test]
async fn the_album_flag_goes_with_a_replaced_phone_and_a_deleted_account() {
    let s = server().await;
    let alice = member(&s, "alice_albflag").await;
    let bob = member(&s, "bob_albflag").await;
    for m in [&alice, &bob] {
        for op in ["capable", "albums_capable", "large_capable"] {
            let (status, v) = attachments(&s, m, json!({"op":op})).await;
            assert_eq!(status, 200, "{v}");
        }
    }
    let flags = |s: &Server| {
        let db = s.db.clone();
        async move {
            let albums =
                sqlx::query_scalar::<_, String>("SELECT account FROM ss_album_clients ORDER BY 1")
                    .fetch_all(&db)
                    .await
                    .unwrap();
            // ADR-0050: the large-file flag goes the same way.
            let large =
                sqlx::query_scalar::<_, String>("SELECT account FROM ss_large_clients ORDER BY 1")
                    .fetch_all(&db)
                    .await
                    .unwrap();
            assert_eq!(albums, large);
            albums
        }
    };
    let mut both = vec![account(&alice).to_string(), account(&bob).to_string()];
    both.sort();
    assert_eq!(flags(&s).await, both);

    // Bob's account moves to another phone: its app has not said it.
    let new = device();
    let (status, v) = call(&s, &bob.user, &new, Purpose::Replace, "1", &op()).await;
    assert_eq!(status, 200, "{v}");
    let bob_new = Member {
        session: open_session(&s, &new).await,
        device: new,
        user: bob.user,
    };
    let (status, v) = attachments(&s, &bob_new, json!({"op":"capable"})).await;
    assert_eq!(status, 200, "{v}");
    let id = uuid::Uuid::new_v4().to_string();
    let (status, v) = reserve(&s, &alice, &id, account(&bob_new)).await;
    assert_eq!((status, &v["albums"]), (200, &json!(false)), "{v}");
    // The old phone's flag goes when the server next cleans up, as at a
    // start.
    let s = restarted(s, None).await;
    assert_eq!(flags(&s).await, [account(&alice).to_string()]);

    // Deleting the account deletes its flag at once.
    let alice = Member {
        session: open_session(&s, &alice.device).await,
        ..alice
    };
    let (status, v) = session_json(
        &s,
        &alice.device,
        &alice.session,
        "/v3/account/delete",
        &json!({"name": "alice_albflag"}),
    )
    .await;
    assert_eq!(status, 200, "{v}");
    assert!(flags(&s).await.is_empty());
}

/// ADR-0077 point 3: that a phone's read said its app passes repeated 1:1
/// messages over is kept for its account.
#[tokio::test]
async fn the_repeats_flag_is_set_by_a_read_and_goes_with_the_account() {
    let s = server().await;
    let alice = member(&s, "alice_repflag").await;
    let bob = member(&s, "bob_repflag").await;
    let flags = |s: &Server| {
        let db = s.db.clone();
        async move {
            sqlx::query_scalar::<_, String>("SELECT account FROM ss_repeat_clients ORDER BY 1")
                .fetch_all(&db)
                .await
                .unwrap()
        }
    };
    async fn read(s: &Server, m: &Member, query: &str) -> u16 {
        session_read(s, &m.device, &m.session, query).await.0
    }
    // Only `1` is a value.
    for query in [
        "/v2/messages?after=0&repeats=0",
        "/v2/messages?after=0&repeats=2",
        "/v2/events?after=0&repeats=yes",
    ] {
        assert_eq!(read(&s, &alice, query).await, 400, "{query}");
    }
    assert_eq!(read(&s, &alice, "/v2/messages?after=0").await, 200);
    assert!(flags(&s).await.is_empty());
    // Said in every read: a second time changes nothing.
    for m in [&alice, &bob] {
        for query in [
            "/v2/messages?after=0&limit=20&repeats=1",
            "/v2/messages?after=0&limit=20&signals=1&repeats=1",
        ] {
            assert_eq!(read(&s, m, query).await, 200, "{query}");
        }
    }
    let mut both = vec![account(&alice).to_string(), account(&bob).to_string()];
    both.sort();
    assert_eq!(flags(&s).await, both);
    // A read without it takes nothing back: it may be one that overlaps, or
    // one that only looks for a notification.
    assert_eq!(read(&s, &bob, "/v2/messages?after=0&limit=20").await, 200);
    assert_eq!(flags(&s).await, both);

    // Bob's account moves to another phone, which has read nothing yet. The
    // old phone's flag goes when the server next cleans up, as at a start.
    let new = device();
    let (status, v) = call(&s, &bob.user, &new, Purpose::Replace, "1", &op()).await;
    assert_eq!(status, 200, "{v}");
    let s = restarted(s, None).await;
    assert_eq!(flags(&s).await, [account(&alice).to_string()]);

    // Deleting the account deletes its flag at once.
    let alice = Member {
        session: open_session(&s, &alice.device).await,
        ..alice
    };
    let (status, v) = session_json(
        &s,
        &alice.device,
        &alice.session,
        "/v3/account/delete",
        &json!({"name": "alice_repflag"}),
    )
    .await;
    assert_eq!(status, 200, "{v}");
    assert!(flags(&s).await.is_empty());
}

/// ADR-0050: a large object only for an app that said `large_capable`,
/// refused before any quota is used; up to 1 GiB and 1024 chunks.
#[tokio::test]
async fn a_large_object_goes_only_to_an_app_that_reads_one() {
    let s = server().await;
    let alice = member(&s, "alice_large").await;
    let bob = member(&s, "bob_large").await;
    for m in [&alice, &bob] {
        let (status, v) = attachments(&s, m, json!({"op":"capable"})).await;
        assert_eq!(status, 200, "{v}");
    }
    // A large size goes with `large: true`, an ordinary one without.
    let create = |id: &str, size: i64| {
        if size > 104_857_600 {
            json!({"op":"create","id":id,"recipient":account(&bob),"size":size,"large":true})
        } else {
            json!({"op":"create","id":id,"recipient":account(&bob),"size":size})
        }
    };
    // The largest ordinary object (a file of 100 MiB) goes to any app that
    // takes attachments.
    let ordinary = uuid::Uuid::new_v4().to_string();
    let (status, v) = attachments(&s, &alice, create(&ordinary, 104_857_600)).await;
    assert_eq!((status, &v["chunks"]), (200, &json!(100)), "{v}");
    // One step more is large: refused while Bob's app has not said it.
    let large = uuid::Uuid::new_v4().to_string();
    let (status, v) = attachments(&s, &alice, create(&large, 104_861_696)).await;
    assert_eq!(
        (status, v),
        (409, json!({"error":"recipient_large_unsupported"}))
    );
    let stored: i64 = sqlx::query_scalar("SELECT count(*) FROM ss_attachments WHERE id=$1")
        .bind(&large)
        .fetch_one(&s.db)
        .await
        .unwrap();
    assert_eq!(stored, 0);
    // The field must say exactly whether the size is large.
    for body in [
        json!({"op":"create","id":large,"recipient":account(&bob),"size":104_861_696}),
        json!({"op":"create","id":large,"recipient":account(&bob),"size":104_861_696,"large":false}),
        json!({"op":"create","id":large,"recipient":account(&bob),"size":4096,"large":true}),
        json!({"op":"create","id":large,"recipient":account(&bob),"size":4096,"large":false}),
        json!({"op":"create","id":large,"recipient":account(&bob),"size":4096,"large":null}),
        json!({"op":"create","id":large,"recipient":account(&bob),"size":104_861_696,"large":null}),
    ] {
        let (status, v) = attachments(&s, &alice, body.clone()).await;
        assert_eq!(status, 400, "{body} {v}");
    }
    // Unknown fields are refused and record nothing.
    let (status, v) = attachments(&s, &bob, json!({"op":"large_capable","enabled":true})).await;
    assert_eq!(status, 400, "{v}");
    let (status, v) = attachments(&s, &alice, create(&large, 104_861_696)).await;
    assert_eq!(status, 409, "{v}");

    let (status, v) = attachments(&s, &bob, json!({"op":"large_capable"})).await;
    assert_eq!((status, v), (200, json!({"large_capable": true})));
    let (status, v) = attachments(&s, &alice, create(&large, 104_861_696)).await;
    assert_eq!((status, &v["chunks"]), (200, &json!(101)), "{v}");
    // 1 GiB is the largest; one step more is malformed.
    let (status, v) = attachments(&s, &alice, json!({"op":"cancel","id":large})).await;
    assert_eq!(status, 200, "{v}");
    let largest = uuid::Uuid::new_v4().to_string();
    let (status, v) = attachments(&s, &alice, create(&largest, 1 << 30)).await;
    assert_eq!((status, &v["chunks"]), (200, &json!(1024)), "{v}");
    let over = uuid::Uuid::new_v4().to_string();
    let (status, v) = attachments(&s, &alice, create(&over, (1 << 30) + 4096)).await;
    assert_eq!(status, 400, "{v}");
    // The last chunk of the largest object is stored; past it is no path.
    let tail = vec![7u8; (1 << 20) + 16];
    let (status, v) = session_put(
        &s,
        &alice.device,
        &alice.session,
        &format!("/v2/attachments/{largest}/1023"),
        &tail,
    )
    .await;
    assert_eq!(status, 200, "{v}");
    let (status, _) = session_put(
        &s,
        &alice.device,
        &alice.session,
        &format!("/v2/attachments/{largest}/1024"),
        &tail,
    )
    .await;
    assert_ne!(status, 200);
    // The flag is Bob's own: Alice's app did not say it.
    let back = uuid::Uuid::new_v4().to_string();
    let (status, v) = attachments(
        &s,
        &bob,
        json!({"op":"create","id":back,"recipient":account(&alice),"size":104_861_696,"large":true}),
    )
    .await;
    assert_eq!(status, 409, "{v}");
}

/// ADR-0050: a table made before it has the checks of 100 MiB and 105
/// chunks; a start replaces them, and a later start leaves them alone.
#[tokio::test]
async fn a_start_lifts_the_size_checks_of_an_older_table() {
    let s = server().await;
    sqlx::raw_sql("ALTER TABLE ss_attachments DROP CONSTRAINT ss_attachments_size_check, ADD CONSTRAINT ss_attachments_size_check CHECK(size BETWEEN 1 AND 110100480), DROP CONSTRAINT ss_attachments_chunks_check, ADD CONSTRAINT ss_attachments_chunks_check CHECK(chunks BETWEEN 1 AND 105)")
        .execute(&s.db)
        .await
        .unwrap();
    let checks = |db: sqlx::PgPool| async move {
        sqlx::query_as::<_, (String, i64, String)>("SELECT conname::text,oid::bigint,pg_get_constraintdef(oid) FROM pg_constraint WHERE conrelid='ss_attachments'::regclass AND conname IN ('ss_attachments_size_check','ss_attachments_chunks_check') ORDER BY 1")
            .fetch_all(&db)
            .await
            .unwrap()
    };
    let s = restarted(s, None).await;
    let lifted = checks(s.db.clone()).await;
    let defs: Vec<_> = lifted
        .iter()
        .map(|(n, _, d)| (n.as_str(), d.as_str()))
        .collect();
    assert_eq!(
        defs,
        [
            (
                "ss_attachments_chunks_check",
                "CHECK (((chunks >= 1) AND (chunks <= 1024)))"
            ),
            (
                "ss_attachments_size_check",
                "CHECK (((size >= 1) AND (size <= 1073741824)))"
            ),
        ]
    );
    // Nothing is replaced again: the same constraints, by their oids.
    let s = restarted(s, None).await;
    assert_eq!(checks(s.db.clone()).await, lifted);
}

/// ADR-0050: a finished object is kept 7 days when its sender's app said
/// `large_capable`, 30 days otherwise, and one reserved before the change
/// (the column's default) keeps its 30.
#[tokio::test]
async fn an_object_keeps_the_time_it_was_reserved_with() {
    let s = server().await;
    let alice = member(&s, "alice_keep").await;
    let bob = member(&s, "bob_keep").await;
    for m in [&alice, &bob] {
        let (status, v) = attachments(&s, m, json!({"op":"capable"})).await;
        assert_eq!(status, 200, "{v}");
    }
    let keep = |id: String| {
        let db = s.db.clone();
        async move {
            sqlx::query_scalar::<_, i64>("SELECT keep FROM ss_attachments WHERE id=$1")
                .bind(id)
                .fetch_one(&db)
                .await
                .unwrap()
        }
    };
    // Alice's app has not said it (an older app): 30 days.
    let older = uuid::Uuid::new_v4().to_string();
    let (status, v) = reserve(&s, &alice, &older, account(&bob)).await;
    assert_eq!(status, 200, "{v}");
    assert_eq!(keep(older.clone()).await, 30 * 24 * 3600);
    let (status, v) = attachments(&s, &alice, json!({"op":"large_capable"})).await;
    assert_eq!(status, 200, "{v}");
    let new = uuid::Uuid::new_v4().to_string();
    let (status, v) = reserve(&s, &alice, &new, account(&bob)).await;
    assert_eq!(status, 200, "{v}");
    assert_eq!(keep(new.clone()).await, 7 * 24 * 3600);
    let old = uuid::Uuid::new_v4().to_string();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    // As an older binary writes it: without `keep`.
    sqlx::query("INSERT INTO ss_attachments(id,sender,recipient,size,chunks,created) VALUES($1,$2,$3,4096,1,$4)")
        .bind(&old)
        .bind(account(&alice))
        .bind(account(&bob))
        .bind(now)
        .execute(&s.db)
        .await
        .unwrap();
    // Both finished ten days ago.
    sqlx::query("UPDATE ss_attachments SET completed=$1 WHERE id=ANY($2)")
        .bind(now - 10 * 24 * 3600)
        .bind(vec![new.clone(), old.clone(), older.clone()])
        .execute(&s.db)
        .await
        .unwrap();
    let s = restarted(s, None).await;
    let mut left: Vec<String> = sqlx::query_scalar("SELECT id FROM ss_attachments")
        .fetch_all(&s.db)
        .await
        .unwrap();
    left.sort();
    let mut kept = vec![old, older];
    kept.sort();
    assert_eq!(left, kept);
}

/// ADR-0065: a reservation keeps the fact `transient` the phone told, a
/// retry may leave it out but never add it (ADR-0068), and such an object
/// goes as soon as it is received.
#[tokio::test]
async fn a_transient_object_keeps_its_fact_and_goes_when_received() {
    let s = server().await;
    let alice = member(&s, "alice_transient").await;
    let bob = member(&s, "bob_transient").await;
    for m in [&alice, &bob] {
        let (status, v) = attachments(&s, m, json!({"op":"capable"})).await;
        assert_eq!(status, 200, "{v}");
    }
    let transient = |id: &str| json!({"op":"create","id":id,"recipient":account(&bob),"size":4096,"fact":"transient"});
    let stored = |id: String| {
        let db = s.db.clone();
        async move {
            sqlx::query_scalar::<_, bool>("SELECT transient FROM ss_attachments WHERE id=$1")
                .bind(id)
                .fetch_optional(&db)
                .await
                .unwrap()
        }
    };
    // Any other fact, or `null`, is refused and reserves nothing.
    let refused = uuid::Uuid::new_v4().to_string();
    for fact in [
        json!(null),
        json!("media"),
        json!("file"),
        json!(true),
        json!({"transient": null}),
    ] {
        let (status, v) = attachments(
            &s,
            &alice,
            json!({"op":"create","id":refused,"recipient":account(&bob),"size":4096,"fact":fact}),
        )
        .await;
        assert_eq!(status, 400, "{fact}: {v}");
    }
    assert_eq!(stored(refused).await, None);

    let id = uuid::Uuid::new_v4().to_string();
    let (status, v) = attachments(&s, &alice, transient(&id)).await;
    assert_eq!(
        (status, v),
        (
            200,
            json!({"id":id,"chunks":1,"completed":false,"albums":false})
        )
    );
    assert_eq!(stored(id.clone()).await, Some(true));
    // An exact retry answers the same; one without the fact answers too
    // (ADR-0068) and changes nothing stored.
    let (status, v) = attachments(&s, &alice, transient(&id)).await;
    assert_eq!((status, &v["chunks"]), (200, &json!(1)), "{v}");
    let (status, v) = reserve(&s, &alice, &id, account(&bob)).await;
    assert_eq!((status, &v["chunks"]), (200, &json!(1)), "{v}");
    assert_eq!(stored(id.clone()).await, Some(true));
    // And the other way round: an ordinary reservation is not made
    // transient by a retry.
    let ordinary = uuid::Uuid::new_v4().to_string();
    let (status, v) = reserve(&s, &alice, &ordinary, account(&bob)).await;
    assert_eq!(status, 200, "{v}");
    assert_eq!(stored(ordinary.clone()).await, Some(false));
    let (status, v) = attachments(&s, &alice, transient(&ordinary)).await;
    assert_eq!((status, v), (409, json!({"error":"idempotency_conflict"})));
    assert_eq!(stored(ordinary).await, Some(false));

    // Uploaded, finished and received: it is gone.
    let chunk = vec![7u8; 4096 + 16];
    let (status, v) = session_put(
        &s,
        &alice.device,
        &alice.session,
        &format!("/v2/attachments/{id}/0"),
        &chunk,
    )
    .await;
    assert_eq!(status, 200, "{v}");
    let (status, v) = attachments(&s, &alice, json!({"op":"complete","id":id})).await;
    assert_eq!(status, 200, "{v}");
    let (status, v) = attachments(&s, &bob, json!({"op":"received","id":id})).await;
    assert_eq!(status, 200, "{v}");
    assert_eq!(stored(id).await, None);
}

/// ADR-0065 point 1: an app that takes objects only as `transient` gets
/// every object so, whatever the sender's phone told, and a retry without
/// the fact still answers; the flag goes with the account.
#[tokio::test]
async fn a_transient_only_recipient_gets_every_object_transient() {
    let s = server().await;
    let alice = member(&s, "alice_tonly").await;
    let bob = member(&s, "bob_tonly").await;
    for m in [&alice, &bob] {
        let (status, v) = attachments(&s, m, json!({"op":"capable"})).await;
        assert_eq!(status, 200, "{v}");
    }
    let stored = |id: String| {
        let db = s.db.clone();
        async move {
            sqlx::query_scalar::<_, bool>("SELECT transient FROM ss_attachments WHERE id=$1")
                .bind(id)
                .fetch_optional(&db)
                .await
                .unwrap()
        }
    };
    // Reserved before it said so: kept as told, and a retry still answers.
    let before = uuid::Uuid::new_v4().to_string();
    let (status, v) = reserve(&s, &alice, &before, account(&bob)).await;
    assert_eq!(status, 200, "{v}");
    let (status, v) = attachments(&s, &bob, json!({"op":"transient_only","x":1})).await;
    assert_eq!(status, 400, "{v}");
    let (status, v) = attachments(&s, &bob, json!({"op":"transient_only"})).await;
    assert_eq!((status, v), (200, json!({"transient_only": true})));
    let (status, v) = reserve(&s, &alice, &before, account(&bob)).await;
    assert_eq!(status, 200, "{v}");
    assert_eq!(stored(before).await, Some(false));
    // From now on: transient without the fact, and a retry with or without
    // it answers the same.
    let id = uuid::Uuid::new_v4().to_string();
    let (status, v) = reserve(&s, &alice, &id, account(&bob)).await;
    assert_eq!(status, 200, "{v}");
    assert_eq!(stored(id.clone()).await, Some(true));
    let (status, v) = reserve(&s, &alice, &id, account(&bob)).await;
    assert_eq!(status, 200, "{v}");
    let (status, v) = attachments(
        &s,
        &alice,
        json!({"op":"create","id":id,"recipient":account(&bob),"size":4096,"fact":"transient"}),
    )
    .await;
    assert_eq!(status, 200, "{v}");
    // Not for anyone else: alice did not say it.
    let back = uuid::Uuid::new_v4().to_string();
    let (status, v) = reserve(&s, &bob, &back, account(&alice)).await;
    assert_eq!(status, 200, "{v}");
    assert_eq!(stored(back).await, Some(false));
    // Still answered without the fact once the flag is gone (a replaced
    // phone swept), and still transient.
    sqlx::query("DELETE FROM ss_transient_clients")
        .execute(&s.db)
        .await
        .unwrap();
    let (status, v) = reserve(&s, &alice, &id, account(&bob)).await;
    assert_eq!(status, 200, "{v}");
    assert_eq!(stored(id.clone()).await, Some(true));
    let (status, v) = attachments(&s, &bob, json!({"op":"transient_only"})).await;
    assert_eq!(status, 200, "{v}");
    // Gone with the account.
    assert!(
        paranoid_server::account_deletion::delete_by_name(&s.db, "bob_tonly")
            .await
            .unwrap()
    );
    let left: i64 = sqlx::query_scalar("SELECT count(*) FROM ss_transient_clients")
        .fetch_one(&s.db)
        .await
        .unwrap();
    assert_eq!(left, 0);
}

/// ADR-0042: `account-delete` on a database the server with albums has not
/// started on yet: the flag table is not there, and deletion still works.
#[tokio::test]
async fn an_account_is_deleted_before_the_album_table_exists() {
    let s = server().await;
    let _alice = member(&s, "alice_noalb").await;
    sqlx::query("DROP TABLE ss_album_clients")
        .execute(&s.db)
        .await
        .unwrap();
    assert!(
        paranoid_server::account_deletion::delete_by_name(&s.db, "alice_noalb")
            .await
            .unwrap()
    );
}

/// ADR-0055: members read the server's routes signed by its routes key; the
/// administrator names them; every new list raises the version; a list past
/// a third of its lifetime is signed again when read; the key stays across
/// a restart.
#[tokio::test]
async fn members_read_the_signed_routes_and_the_administrator_names_them() {
    use paranoid_key_protocol::routes_v1::RouteList;
    let admin_user = user("admin_routes");
    let admin_address = record_of(&admin_user.name);
    let s = closed_server(&admin_user).await;
    let admin = administrator_of(&s, admin_user).await;
    let (_, code) = invite(&s, &admin).await;
    let bob = user("bob_routes");
    s.registry.register(&bob);
    let bob_device = device();
    assert_eq!(enroll_invited(&s, &bob, &bob_device, &code).await.0, 200);
    let bob_session = open_session(&s, &bob_device).await;
    let pin = "a".repeat(64);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let read = |session: &paranoid_key_protocol::SessionV2| {
        let (s, device, session) = (&s, &bob_device, session.clone());
        async move {
            let (status, v) = session_json(s, device, &session, "/v3/routes", &json!({})).await;
            assert_eq!(status, 200, "{v}");
            let list: RouteList = serde_json::from_value(v).unwrap();
            list.verify(REALM, &"a".repeat(64)).unwrap();
            list
        }
    };

    // Nobody without a session learns the routes.
    assert_ne!(post(&s, "/v3/routes", &json!({})).await.0, 200);
    // Until the administrator names some, the realm's own route.
    let first = read(&bob_session).await;
    // The first version is the time the server signed it.
    assert_eq!(first.routes, vec!["127.0.0.3:38444".to_owned()]);
    assert!(
        (now - 600..=now + 5).contains(&first.version),
        "{}",
        first.version
    );
    assert!((now + 89 * 86400..=now + 91 * 86400).contains(&first.expires));
    assert_eq!(read(&bob_session).await, first, "read again, unchanged");
    for body in [json!([]), json!({"x": 1}), json!(null)] {
        assert_eq!(
            session_json(&s, &bob_device, &bob_session, "/v3/routes", &body)
                .await
                .0,
            400,
            "{body}"
        );
    }

    // A member who is not the administrator names nothing.
    let routes = json!({"routes": ["198.51.100.2:443", "127.0.0.3:38444"], "days": 30, "held": first.version});
    let (status, v) =
        session_json(&s, &bob_device, &bob_session, "/v3/admin/routes", &routes).await;
    assert_eq!(
        (status, v["error"].as_str()),
        (403, Some("not_administrator"))
    );
    for body in [
        json!({}),
        json!({"routes": ["198.51.100.2:443"]}),
        json!({"routes": [], "held": 0}),
        json!({"routes": ["example.com:443"], "held": 0}),
        json!({"routes": ["198.51.100.2:443"], "days": 0, "held": 0}),
        json!({"routes": ["198.51.100.2:443"], "days": 366, "held": 0}),
        json!({"routes": ["198.51.100.2:443"], "x": 1, "held": 0}),
        json!({"routes": ["198.51.100.2:443"], "days": null, "held": 0}),
    ] {
        assert_eq!(
            session_json(&s, &admin.device, &admin.session, "/v3/admin/routes", &body)
                .await
                .0,
            400,
            "{body}"
        );
    }
    let (status, v) = session_json(
        &s,
        &admin.device,
        &admin.session,
        "/v3/admin/routes",
        &routes,
    )
    .await;
    assert_eq!(status, 200, "{v}");
    let named: RouteList = serde_json::from_value(v).unwrap();
    named.verify(REALM, &pin).unwrap();
    assert!(named.version > first.version);
    assert_eq!(
        (named.routes.clone(), named.key.clone()),
        (
            vec!["198.51.100.2:443".to_owned(), "127.0.0.3:38444".to_owned()],
            first.key.clone()
        )
    );
    assert!((now + 29 * 86400..=now + 31 * 86400).contains(&named.expires));
    assert_eq!(read(&bob_session).await, named);
    // A save that names an older version than the server's is refused: the
    // app reads the list first.
    let (status, v) = session_json(
        &s,
        &admin.device,
        &admin.session,
        "/v3/admin/routes",
        &json!({"routes": ["198.51.100.9:443"], "held": first.version}),
    )
    .await;
    assert_eq!((status, v["error"].as_str()), (409, Some("routes_stale")));
    // Nor does a save name a version more than a day ahead.
    let (status, _) = session_json(
        &s,
        &admin.device,
        &admin.session,
        "/v3/admin/routes",
        &json!({"routes": ["198.51.100.9:443"], "held": now + 3 * 86400}),
    )
    .await;
    assert_eq!(status, 400);
    assert_eq!(read(&bob_session).await, named);

    // The server never signs a list on its own: a copy of the database
    // put back with an older list, run out, gives that list as it is, and
    // the administrator's app, which holds the newer list, saves its routes
    // back above the version it holds.
    let secret: String = sqlx::query_scalar("SELECT secret FROM public.id_routes")
        .fetch_one(&s.db)
        .await
        .unwrap();
    let older = paranoid_key_protocol::routes_v1::RoutesKey::from_base64(&secret)
        .unwrap()
        .sign(
            REALM,
            &pin,
            first.version,
            first.version + 1,
            first.routes.clone(),
        )
        .unwrap();
    sqlx::query("UPDATE public.id_routes SET version=$1, list=$2")
        .bind(older.version as i64)
        .bind(serde_json::to_string(&older).unwrap())
        .execute(&s.db)
        .await
        .unwrap();
    assert_eq!(read(&bob_session).await, older);
    assert_eq!(read(&bob_session).await, older);
    let back = json!({"routes": named.routes, "days": 30, "held": named.version});
    let (status, v) =
        session_json(&s, &admin.device, &admin.session, "/v3/admin/routes", &back).await;
    assert_eq!(status, 200, "{v}");
    let renewed: RouteList = serde_json::from_value(v).unwrap();
    assert!(renewed.version > named.version);
    assert_eq!((&renewed.routes, &renewed.key), (&named.routes, &named.key));
    assert!((now + 29 * 86400..=now + 31 * 86400).contains(&renewed.expires));
    assert_eq!(read(&bob_session).await, renewed);

    // A restart keeps the key and the list.
    let s = restarted(s, Some(admin_address)).await;
    let bob_session = open_session(&s, &bob_device).await;
    let (status, v) = session_json(&s, &bob_device, &bob_session, "/v3/routes", &json!({})).await;
    assert_eq!(status, 200, "{v}");
    assert_eq!(serde_json::from_value::<RouteList>(v).unwrap(), renewed);
}

// ADR-0069: linked devices (docs/protocol/devices.md).

use paranoid_key_protocol::device_link_v1::{
    Leave, LinkChallenge, LinkProof, LinkRequest, LinkRole,
};
use paranoid_key_protocol::devices_v1::{DeviceList, Removed};

/// A phone or computer that wants to be linked: its link key and what it
/// brings to this server.
struct Linked {
    link: Ed25519SecretKey,
    device: Identity,
    prekey: String,
}
fn linked() -> Linked {
    let (device, prekey) = card_device();
    Linked {
        link: Ed25519SecretKey::new(),
        device,
        prekey,
    }
}
impl Linked {
    fn key(&self) -> String {
        self.link.public_key().to_base64()
    }
    fn account(&self) -> String {
        self.device.credential.account.clone()
    }
}

/// The list of `main` at `version`, signed by its nickname's device key.
fn device_list(main: &Member, version: u64, keys: &[&Linked], removed: Vec<Removed>) -> DeviceList {
    let net = &paranoid_key_protocol::network::DEVNET;
    let mut devices: Vec<String> = keys.iter().map(|l| l.key()).collect();
    devices.sort();
    signed(
        main,
        DeviceList {
            genesis: net.genesis.into(),
            program: net.v2.as_ref().unwrap().program.into(),
            identity: record_of(&main.user.name),
            owner: base58_encode(main.user.owner.public_key().as_bytes()),
            record_generation: 1,
            realm: REALM.into(),
            pin: "a".repeat(64),
            account: main.device.credential.account.clone(),
            version,
            signed: 1_800_000_000,
            leaves: false,
            devices,
            removed,
            signature: String::new(),
        },
    )
}
fn signed(main: &Member, mut list: DeviceList) -> DeviceList {
    list.signature = main.user.owner.sign(&list.transcript()).to_base64();
    list
}
fn gone(l: &Linked, through: u64) -> Removed {
    Removed {
        key: l.key(),
        account: Some(l.account()),
        through,
    }
}

async fn as_member(s: &Server, m: &Member, path: &str, body: Value) -> (u16, Value) {
    session_json(s, &m.device, &m.session, path, &body).await
}
async fn hand_in(s: &Server, m: &Member, list: &DeviceList) -> (u16, Value) {
    as_member(
        s,
        m,
        "/v3/devices/list",
        serde_json::to_value(list).unwrap(),
    )
    .await
}
async fn stop(s: &Server, m: &Member, l: &Linked) -> (u16, Value) {
    as_member(s, m, "/v3/devices/stop", json!({"key": l.key()})).await
}
fn error(answer: &(u16, Value)) -> (u16, &str) {
    (answer.0, answer.1["error"].as_str().unwrap_or(""))
}

fn link_request(main: &Member, l: &Linked) -> LinkRequest {
    let list = device_list(main, 1, &[], vec![]);
    LinkRequest {
        genesis: list.genesis,
        program: list.program,
        identity: list.identity,
        owner: list.owner,
        main: list.account,
        key: l.key(),
        credential_object: l.device.credential.clone(),
    }
}
async fn link_proof(s: &Server, main: &Member, l: &Linked) -> Value {
    let r = link_request(main, l);
    let (status, ch) = post(
        s,
        "/v3/devices/challenge",
        &serde_json::to_value(&r).unwrap(),
    )
    .await;
    assert_eq!(status, 200, "{ch}");
    let ch: LinkChallenge = serde_json::from_value(ch).unwrap();
    assert!(ch.matches_request(
        &paranoid_key_protocol::network::DEVNET,
        &r,
        REALM,
        &"a".repeat(64),
        unix_ms() / 1000
    ));
    let auth = Ed25519SecretKey::from_base64(&l.device.auth_secret).unwrap();
    json!({"id": ch.id,
        "link_signature": l.link.sign(&ch.transcript(LinkRole::Link)).to_base64(),
        "device_signature": auth.sign(&ch.transcript(LinkRole::Device)).to_base64(),
        "card": card(&l.device, &l.prekey)})
}
async fn enrol(s: &Server, main: &Member, l: &Linked) -> (u16, Value) {
    let proof = link_proof(s, main, l).await;
    post(s, "/v3/devices/enrol", &proof).await
}
async fn leave(s: &Server, main: &Member, l: &Linked) -> (u16, Value) {
    let mut leave = Leave {
        main: main.device.credential.account.clone(),
        key: l.key(),
        signature: String::new(),
    };
    leave.signature = l
        .link
        .sign(&leave.transcript(REALM, &"a".repeat(64)))
        .to_base64();
    post(
        s,
        "/v3/devices/leave",
        &serde_json::to_value(leave).unwrap(),
    )
    .await
}

/// `main` with these devices on its first list, each enrolled.
async fn with_devices(s: &Server, main: &Member, devices: &[&Linked]) {
    let answer = hand_in(s, main, &device_list(main, 1, devices, vec![])).await;
    assert_eq!(answer.0, 200, "{}", answer.1);
    for l in devices {
        let answer = enrol(s, main, l).await;
        assert_eq!(answer.0, 200, "{}", answer.1);
    }
}

#[tokio::test]
async fn a_listed_device_enrols_with_its_link_key_and_peers_can_check_it() {
    let s = server().await;
    let health: Value = s
        .http
        .get(format!("{}/health", s.url))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(health["devices"], "devices-v1");
    let anna = member(&s, "anna_dev").await;
    let boris = member(&s, "boris_dev").await;
    reads_lists(&s, &boris).await;
    let tablet = linked();
    // Not on any list yet: the registry is not even asked.
    let asked = s.registry.calls.load(Ordering::SeqCst);
    assert_eq!(
        error(&enrol(&s, &anna, &tablet).await),
        (403, "device_not_listed")
    );
    assert_eq!(s.registry.calls.load(Ordering::SeqCst), asked);
    // An entry of a member without a list says so.
    let entry = |name: &'static str| json!({"name": name, "attested": true, "devices": true});
    let (_, v) = as_member(&s, &boris, "/v3/directory/member", entry("anna_dev")).await;
    assert_eq!(v["member"]["devices"], Value::Null, "{v}");

    let list = device_list(&anna, 1, &[&tablet], vec![]);
    let taken = json!({"version": 1, "digest": list.digest()});
    assert_eq!(hand_in(&s, &anna, &list).await, (200, taken.clone()));
    assert_eq!(hand_in(&s, &anna, &list).await, (200, taken), "repeated");
    // Listed, but not there yet.
    let (_, v) = as_member(&s, &boris, "/v3/directory/member", entry("anna_dev")).await;
    assert_eq!(v["member"]["devices"]["active"], json!([]), "{v}");

    let (_, sent) = send_message(&s, &boris.device, &anna.device.credential.account).await;
    let proof = link_proof(&s, &anna, &tablet).await;
    let (status, v) = post(&s, "/v3/devices/enrol", &proof).await;
    assert_eq!(status, 200, "{v}");
    assert_eq!(s.registry.calls.load(Ordering::SeqCst), asked + 1);
    assert_eq!(
        v,
        json!({"key": tablet.key(), "account": tablet.account(), "since": sent["sequence"]})
    );
    // A proof counts once; the same device with a new one gets its answer.
    assert_eq!(post(&s, "/v3/devices/enrol", &proof).await.0, 401);
    assert_eq!(enrol(&s, &anna, &tablet).await, (200, v));
    // The key with another credential does not take the device's place.
    let other = Linked {
        link: Ed25519SecretKey::from_base64(&tablet.link.to_base64()).unwrap(),
        ..linked()
    };
    assert_eq!(
        error(&enrol(&s, &anna, &other).await),
        (409, "device_bound")
    );

    // A peer checks the whole way.
    let (_, v) = as_member(&s, &boris, "/v3/directory/member", entry("anna_dev")).await;
    let shown = &v["member"]["devices"];
    let list: DeviceList = serde_json::from_value(shown["list"].clone()).unwrap();
    let net = &paranoid_key_protocol::network::DEVNET;
    let owner = v["member"]["owner"].as_str().unwrap();
    list.verify(
        net,
        REALM,
        &"a".repeat(64),
        &record_of("anna_dev"),
        owner,
        1,
    )
    .unwrap();
    assert_eq!(shown["active"].as_array().unwrap().len(), 1);
    let device = &shown["active"][0];
    let proof: LinkProof = serde_json::from_value(device["proof"].clone()).unwrap();
    let credential = serde_json::from_value(device["contact"]["credential"].clone()).unwrap();
    assert_eq!(proof.verify(&list, &credential), Ok(()));
    assert_eq!(proof.challenge.key, device["key"].as_str().unwrap());
    // By the account a message of the device comes from, too.
    let ask = json!({"account": tablet.account(), "attested": true, "devices": true});
    let (_, by_device) = as_member(&s, &boris, "/v3/directory/member", ask).await;
    assert_eq!(by_device, v);
    let ask = json!({"account": tablet.account(), "attested": true});
    let (_, nobody) = as_member(&s, &boris, "/v3/directory/member", ask).await;
    assert_eq!(nobody["member"], Value::Null);
    // She hides from search: only by the account of one of her devices is she
    // still found, or a message of a new one could not be checked.
    let hide = |hidden: bool| json!({"visible": !hidden});
    let as_anna = |body: Value| as_member(&s, &anna, "/v3/directory/visibility", body);
    assert_eq!(as_anna(hide(true)).await.0, 200);
    for account in [tablet.account(), anna.device.credential.account.clone()] {
        let ask = json!({"account": account, "attested": true, "devices": true});
        let hidden = as_member(&s, &boris, "/v3/directory/member", ask).await;
        assert_eq!(hidden, (200, by_device.clone()));
        for ask in [
            json!({"account": account, "attested": true}),
            json!({"account": account}),
        ] {
            let nobody = as_member(&s, &boris, "/v3/directory/member", ask).await;
            assert_eq!(nobody, (200, json!({"member": null})));
        }
    }
    let nobody = as_member(&s, &boris, "/v3/directory/member", entry("anna_dev")).await;
    assert_eq!(nobody, (200, json!({"member": null})));
    // One without a list is hidden as before.
    let clara = member(&s, "clara_dev").await;
    let (status, _) = as_member(&s, &clara, "/v3/directory/visibility", hide(true)).await;
    assert_eq!(status, 200);
    let ask =
        json!({"account": clara.device.credential.account, "attested": true, "devices": true});
    let nobody = as_member(&s, &boris, "/v3/directory/member", ask).await;
    assert_eq!(nobody, (200, json!({"member": null})));
    assert_eq!(as_anna(hide(false)).await.0, 200);
    // An application that does not ask sees the entry it always saw.
    let ask = json!({"name": "anna_dev", "attested": true});
    let (_, v) = as_member(&s, &boris, "/v3/directory/member", ask).await;
    assert!(v["member"].get("devices").is_none(), "{v}");
    let ask = json!({"account": anna.device.credential.account, "devices": true});
    assert_eq!(
        as_member(&s, &boris, "/v3/directory/member", ask).await.0,
        400
    );

    // The device writes and reads by itself, and reads the directory.
    assert_eq!(v2_status(&s, &tablet.device).await, 200);
    let boris_account = &boris.device.credential.account;
    assert_eq!(send_message(&s, &tablet.device, boris_account).await.0, 200);
    // Two signed requests of one device a second.
    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    let session = open_session(&s, &tablet.device).await;
    let as_tablet = |path: &'static str, body: Value| {
        let (s, tablet, session) = (&s, &tablet, &session);
        async move { session_json(s, &tablet.device, session, path, &body).await }
    };
    let (status, v) = as_tablet("/v3/directory/search", json!({"query": "", "after": null})).await;
    assert_eq!((status, names(&v)), (200, vec!["boris_dev".into()]), "{v}");
    let new_card = card(&tablet.device, &tablet.prekey);
    assert_eq!(as_tablet("/v3/directory/card", new_card).await.0, 200);
    let (status, v) = as_tablet("/v3/devices/own", json!({})).await;
    assert_eq!(status, 200, "{v}");
    assert_eq!(v["main"]["account"], json!(anna.device.credential.account));
    assert_eq!(v["active"][0]["account"], json!(tablet.account()));
    assert_eq!(v["list"]["version"], 1);
    // The rest is the main phone's.
    for (path, body, status) in [
        ("/v3/directory/visibility", json!({"visible": false}), 401),
        ("/v3/directory/own", json!({}), 401),
        ("/v3/account/delete", json!({"name": "anna_dev"}), 401),
        ("/v3/devices/stop", json!({"key": tablet.key()}), 403),
        ("/v3/avatar", json!({"op": "status"}), 401),
    ] {
        let (got, v) = as_tablet(path, body).await;
        assert!(
            got == status || path == "/v3/avatar" && got >= 400,
            "{path} {v}"
        );
    }
    let list = serde_json::to_value(device_list(&anna, 2, &[&tablet], vec![])).unwrap();
    assert_eq!(as_tablet("/v3/devices/list", list).await.0, 403);
    // Its own list is not a stranger's to read.
    let r = post(&s, "/v3/devices/own", &json!({})).await;
    assert_eq!(r.0, 401);
}

#[tokio::test]
async fn an_enrolment_needs_both_keys_and_the_registry() {
    let s = server().await;
    let anna = member(&s, "anna_two").await;
    let boris = member(&s, "boris_two").await;
    let tablet = linked();
    let list = device_list(&anna, 1, &[&tablet], vec![]);
    assert_eq!(hand_in(&s, &anna, &list).await.0, 200);
    let good = link_proof(&s, &anna, &tablet).await;
    let mut swapped = good.clone();
    swapped["link_signature"] = good["device_signature"].clone();
    assert_eq!(post(&s, "/v3/devices/enrol", &swapped).await.0, 401);
    // The key of one person's list is nobody's under another main phone.
    assert_eq!(
        error(&enrol(&s, &boris, &tablet).await),
        (403, "device_not_listed")
    );
    // A card of another credential.
    let mut wrong = good.clone();
    wrong["card"] = card(&boris.device, "x");
    assert_eq!(
        error(&post(&s, "/v3/devices/enrol", &wrong).await),
        (409, "card_mismatch")
    );
    // The registry names another device now, or cannot be asked.
    *s.registry.outage.lock().unwrap() = true;
    assert_eq!(
        error(&enrol(&s, &anna, &tablet).await),
        (503, "registry_unavailable")
    );
    *s.registry.outage.lock().unwrap() = false;
    s.registry.record(&recovered(&anna.user), 2);
    assert_eq!(
        error(&enrol(&s, &anna, &tablet).await),
        (403, "identity_invalid")
    );
    s.registry.record(&anna.user, 1);
    // A credential that is somebody's already.
    let thief = Linked {
        link: Ed25519SecretKey::from_base64(&tablet.link.to_base64()).unwrap(),
        device: Identity {
            root_secret: boris.device.root_secret.clone(),
            auth_secret: boris.device.auth_secret.clone(),
            credential: boris.device.credential.clone(),
        },
        prekey: String::new(),
    };
    let mut proof = link_proof(&s, &anna, &thief).await;
    let own_card: String = sqlx::query_scalar("SELECT card FROM id_memberships WHERE account=$1")
        .bind(&boris.device.credential.account)
        .fetch_one(&s.db)
        .await
        .unwrap();
    proof["card"] = serde_json::from_str(&own_card).unwrap();
    assert_eq!(
        error(&post(&s, "/v3/devices/enrol", &proof).await),
        (403, "identity_invalid")
    );
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM id_devices")
        .fetch_one(&s.db)
        .await
        .unwrap();
    assert_eq!(count, 0);
}

#[tokio::test]
async fn a_removed_device_ends_at_one_sequence_for_everybody() {
    let s = server().await;
    let anna = member(&s, "anna_stop").await;
    let boris = member(&s, "boris_stop").await;
    reads_lists(&s, &boris).await;
    let (tablet, laptop) = (linked(), linked());
    with_devices(&s, &anna, &[&tablet, &laptop]).await;
    let session = open_session(&s, &tablet.device).await;
    let boris_account = &boris.device.credential.account;
    let (_, last) = send_message(&s, &tablet.device, boris_account).await;
    let last = last["sequence"].as_u64().unwrap();
    assert_eq!(
        send_message(&s, &boris.device, &tablet.account()).await.0,
        200
    );

    // Not before the server has stopped it.
    let early = device_list(&anna, 2, &[&laptop], vec![gone(&tablet, last)]);
    assert_eq!(
        error(&hand_in(&s, &anna, &early).await),
        (409, "device_not_stopped")
    );
    assert_eq!(
        error(&stop(&s, &boris, &tablet).await),
        (404, "device_unknown")
    );
    let stopped = json!({"key": tablet.key(), "account": tablet.account(), "through": last});
    assert_eq!(stop(&s, &anna, &tablet).await, (200, stopped.clone()));
    // From here on it is over, whether or not the list follows.
    let gone_session = session_call(
        &s,
        &tablet.device,
        &session,
        "GET",
        "/v2/messages?after=0",
        "",
    )
    .await;
    assert_eq!(gone_session, 401);
    assert_ne!(v2_status(&s, &tablet.device).await, 200);
    assert_eq!(
        error(&send_message(&s, &boris.device, &tablet.account()).await),
        (409, "recipient_retired")
    );
    let waiting =
        "SELECT count(*) FROM ss_messages WHERE recipient=ANY($1) AND ciphertext IS NOT NULL";
    assert_eq!(count(&s, waiting, &[&tablet.account()]).await, 0);
    assert_eq!(
        error(&enrol(&s, &anna, &tablet).await),
        (409, "device_ended")
    );
    let shown = json!({"name": "anna_stop", "attested": true, "devices": true});
    let (_, v) = as_member(&s, &boris, "/v3/directory/member", shown).await;
    let active = v["member"]["devices"]["active"].as_array().unwrap().clone();
    assert_eq!(active.len(), 1, "{v}");
    assert_eq!(active[0]["key"], json!(laptop.key()));
    // The answer is the same on every retry.
    assert_eq!(send_message(&s, &anna.device, boris_account).await.0, 200);
    assert_eq!(stop(&s, &anna, &tablet).await, (200, stopped));

    // The next list names the device as removed, there or at 0.
    let still = device_list(&anna, 2, &[&tablet, &laptop], vec![]);
    let mut nobody = gone(&tablet, last);
    nobody.account = Some("9".repeat(64));
    for (list, code) in [
        (still, "device_ended"),
        (
            device_list(&anna, 2, &[&laptop], vec![gone(&tablet, last + 1)]),
            "device_boundary",
        ),
        (
            device_list(&anna, 2, &[&laptop], vec![nobody]),
            "device_boundary",
        ),
        (device_list(&anna, 2, &[&laptop], vec![]), "devices_missing"),
        (
            device_list(&anna, 1, &[&laptop], vec![]),
            "devices_conflict",
        ),
    ] {
        assert_eq!(error(&hand_in(&s, &anna, &list).await), (409, code));
    }
    assert_eq!(hand_in(&s, &anna, &early).await.0, 200);
    // Found to be stolen: nothing of it counts.
    let stolen = device_list(&anna, 3, &[&laptop], vec![gone(&tablet, 0)]);
    assert_eq!(hand_in(&s, &anna, &stolen).await.0, 200);
    assert_eq!(v2_status(&s, &laptop.device).await, 200);

    // A device that never enrolled is stopped all the same.
    let watch = linked();
    let list = device_list(&anna, 4, &[&laptop, &watch], vec![gone(&tablet, 0)]);
    assert_eq!(hand_in(&s, &anna, &list).await.0, 200);
    let never = json!({"key": watch.key(), "account": null, "through": 0});
    assert_eq!(stop(&s, &anna, &watch).await, (200, never));
    assert_eq!(
        error(&enrol(&s, &anna, &watch).await),
        (409, "device_ended")
    );
    let mut absent = gone(&watch, 0);
    absent.account = None;
    let list = device_list(&anna, 5, &[&laptop], vec![gone(&tablet, 0), absent]);
    assert_eq!(hand_in(&s, &anna, &list).await.0, 200);
}

#[tokio::test]
async fn a_list_is_taken_only_from_the_main_phone_it_names() {
    let s = server().await;
    let anna = member(&s, "anna_list").await;
    let boris = member(&s, "boris_list").await;
    let tablet = linked();
    let list = device_list(&anna, 1, &[&tablet], vec![]);
    assert_eq!(
        error(&hand_in(&s, &boris, &list).await),
        (409, "devices_other_person")
    );
    let mut forged = list.clone();
    forged.version = 2;
    assert_eq!(
        error(&hand_in(&s, &anna, &forged).await),
        (409, "devices_signature")
    );
    for (code, status, change) in [
        (
            "devices_ahead",
            409,
            (|l| l.record_generation = 2) as fn(&mut DeviceList),
        ),
        ("devices_other_server", 409, |l| l.pin = "b".repeat(64)),
        ("devices_other_person", 409, |l| l.account = "b".repeat(64)),
        ("devices_invalid", 400, |l| l.version = 0),
    ] {
        let mut other = list.clone();
        change(&mut other);
        let answer = hand_in(&s, &anna, &signed(&anna, other)).await;
        assert_eq!(error(&answer), (status, code));
    }
    // A list of another form, also one whose fields cannot be read.
    for (field, value) in [
        ("version", json!(-1)),
        ("extra", json!(1)),
        ("devices", Value::Null),
    ] {
        let mut other = serde_json::to_value(&list).unwrap();
        other[field] = value;
        let answer = as_member(&s, &anna, "/v3/devices/list", other).await;
        assert_eq!(error(&answer), (400, "devices_invalid"), "{field}");
    }
    // The longest list there can be passes the limit of a request.
    let named: Vec<Removed> = (0..128)
        .map(|i| Removed {
            key: linked().key(),
            account: Some(format!("{i:064x}")),
            through: (1 << 53) - 1,
        })
        .collect();
    assert_eq!(
        error(&hand_in(&s, &anna, &device_list(&anna, 1, &[], named)).await),
        (409, "device_not_stopped")
    );
    // New words: the lists go on at the next generation of the record once
    // the phone has renewed its proof; the devices stay.
    with_devices(&s, &anna, &[&tablet]).await;
    let mut next = device_list(&anna, 2, &[&tablet], vec![]);
    next.record_generation = 2;
    let next = signed(&anna, next);
    s.registry.record(&anna.user, 2);
    assert_eq!(
        error(&hand_in(&s, &anna, &next).await),
        (409, "devices_ahead")
    );
    let (status, v) = call_at(&s, &anna.user, &anna.device, Purpose::Replace, "1", 2).await;
    assert_eq!(status, 200, "{v}");
    assert_eq!(hand_in(&s, &anna, &next).await.0, 200);
    assert_eq!(v2_status(&s, &tablet.device).await, 200);
}

#[tokio::test]
async fn a_device_leaves_by_its_own_key_and_never_comes_back() {
    let s = server().await;
    let anna = member(&s, "anna_leave").await;
    let boris = member(&s, "boris_leave").await;
    reads_lists(&s, &boris).await;
    let (tablet, stranger) = (linked(), linked());
    with_devices(&s, &anna, &[&tablet]).await;
    let boris_account = &boris.device.credential.account;
    let (_, last) = send_message(&s, &tablet.device, boris_account).await;
    assert_eq!(
        error(&leave(&s, &anna, &stranger).await),
        (403, "device_not_listed")
    );
    assert_eq!(
        error(&leave(&s, &boris, &tablet).await),
        (403, "device_not_listed")
    );
    let left = (200, json!({"key": tablet.key(), "left": true}));
    assert_eq!(leave(&s, &anna, &tablet).await, left);
    assert_ne!(v2_status(&s, &tablet.device).await, 200);
    assert_eq!(leave(&s, &anna, &tablet).await, left, "the answer was lost");
    assert_eq!(
        error(&enrol(&s, &anna, &tablet).await),
        (409, "device_ended")
    );
    // The main phone learns of it, and its next list has to name it.
    let (_, v) = as_member(&s, &anna, "/v3/devices/own", json!({})).await;
    assert_eq!(
        v["ended"],
        json!([{"key": tablet.key(), "account": tablet.account(),
            "through": last["sequence"], "left": true}])
    );
    let list = device_list(&anna, 2, &[&tablet], vec![]);
    assert_eq!(
        error(&hand_in(&s, &anna, &list).await),
        (409, "device_ended")
    );
    let through = last["sequence"].as_u64().unwrap();
    let list = device_list(&anna, 2, &[], vec![gone(&tablet, through)]);
    assert_eq!(hand_in(&s, &anna, &list).await.0, 200);
}

#[tokio::test]
async fn linked_devices_go_with_their_main_phone() {
    let s = server().await;
    let boris = member(&s, "boris_cut").await;
    let serves = "SELECT count(*) FROM ss_accounts WHERE account=ANY($1) AND mode='active'";
    let bound = "SELECT count(*) FROM id_bindings WHERE account=ANY($1) AND NOT retired";

    // Another phone takes the nickname over.
    let anna = member(&s, "anna_cut").await;
    let tablet = linked();
    with_devices(&s, &anna, &[&tablet]).await;
    let session = open_session(&s, &tablet.device).await;
    let (status, v) = call(&s, &anna.user, &device(), Purpose::Replace, "1", &op()).await;
    assert_eq!(status, 200, "{v}");
    let read = "/v2/messages?after=0";
    assert_eq!(
        session_call(&s, &tablet.device, &session, "GET", read, "").await,
        401
    );
    for sql in [serves, bound] {
        assert_eq!(count(&s, sql, &[&tablet.account()]).await, 0);
    }
    assert_eq!(
        error(&enrol(&s, &anna, &linked()).await),
        (403, "device_not_listed")
    );
    let shown = json!({"name": "anna_cut", "attested": true, "devices": true});
    let (_, v) = as_member(&s, &boris, "/v3/directory/member", shown).await;
    assert!(
        v["member"].is_null() || v["member"]["devices"].is_null(),
        "{v}"
    );

    let shown = json!({"account": tablet.account(), "attested": true, "devices": true});
    let (_, v) = as_member(&s, &boris, "/v3/directory/member", shown).await;
    assert_eq!(v["member"], Value::Null, "of an earlier main phone");

    // The registry feed sees that the words moved the nickname.
    let s = server().await;
    let clara = member(&s, "clara_cut").await;
    let tablet = linked();
    with_devices(&s, &clara, &[&tablet]).await;
    paranoid_server::registry_feed::pass(&s.db, &*history_of(&s))
        .await
        .unwrap();
    s.registry.record(&recovered(&clara.user), 2);
    let touched = ("moved".into(), vec![record_of("clara_cut")]);
    s.registry.history.lock().unwrap().push(touched);
    let revoked = paranoid_server::registry_feed::pass(&s.db, &*history_of(&s))
        .await
        .unwrap()
        .revoked;
    assert_eq!(count(&s, serves, &[&tablet.account()]).await, 0);
    let both = [tablet.account(), clara.device.credential.account.clone()];
    assert_eq!(revoked, both);

    // A ban by application SQL alone, which knows nothing of devices.
    let s = server().await;
    let dora = member(&s, "dora_cut").await;
    let tablet = linked();
    with_devices(&s, &dora, &[&tablet]).await;
    let waits =
        "SELECT count(*) FROM ss_messages WHERE recipient=ANY($1) AND ciphertext IS NOT NULL";
    assert_eq!(
        send_message(&s, &dora.device, &tablet.account()).await.0,
        200
    );
    sqlx::query("UPDATE id_memberships SET state='banned' WHERE name='dora_cut'")
        .execute(&s.db)
        .await
        .unwrap();
    for sql in [serves, bound] {
        assert_eq!(count(&s, sql, &[&tablet.account()]).await, 0);
    }

    // What waited for the device goes when the server starts again.
    assert_eq!(count(&s, waits, &[&tablet.account()]).await, 1);
    let s = restarted(s, None).await;
    assert_eq!(count(&s, waits, &[&tablet.account()]).await, 0);

    // The main phone takes its devices off the server.
    let s = server().await;
    let emma = member(&s, "emma_cut").await;
    let boris = member(&s, "boris_cut").await;
    let tablet = linked();
    with_devices(&s, &emma, &[&tablet]).await;
    let mut last = device_list(&emma, 2, &[], vec![]);
    last.leaves = true;
    assert_eq!(hand_in(&s, &emma, &signed(&emma, last)).await.0, 200);
    assert_eq!(count(&s, serves, &[&tablet.account()]).await, 0);
    let again = device_list(&emma, 3, &[&linked()], vec![]);
    assert_eq!(
        error(&hand_in(&s, &emma, &again).await),
        (409, "devices_left")
    );
    // The main phone itself is still a member.
    assert_eq!(
        send_message(&s, &emma.device, &boris.device.credential.account)
            .await
            .0,
        200
    );
}

#[tokio::test]
async fn a_deleted_account_takes_its_devices_along_and_reports_name_the_person() {
    let s = server().await;
    let anna = member(&s, "anna_gone").await;
    let boris = member(&s, "boris_gone").await;
    reads_lists(&s, &boris).await;
    let tablet = linked();
    with_devices(&s, &anna, &[&tablet]).await;
    let boris_account = boris.device.credential.account.clone();
    assert_eq!(
        send_message(&s, &tablet.device, &boris_account).await.0,
        200
    );

    // A report about a device is one about its person, and so is one by it.
    let report = |account: &str| json!({"id": uuid::Uuid::new_v4().to_string(), "account": account, "reason": "spam"});
    let (status, v) = as_member(&s, &boris, "/v2/report", report(&tablet.account())).await;
    assert_eq!(status, 200, "{v}");
    let session = open_session(&s, &tablet.device).await;
    let by_device = |account: String| {
        let (s, tablet, session) = (&s, &tablet, &session);
        let body = report(&account);
        async move { session_json(s, &tablet.device, session, "/v2/report", &body).await }
    };
    assert_eq!(by_device(boris_account.clone()).await.0, 200);
    let main = anna.device.credential.account.clone();
    assert_eq!(by_device(main.clone()).await.0, 400, "of oneself");
    let named: Vec<(String, String)> =
        sqlx::query_as("SELECT reporter,reported FROM ss_reports ORDER BY seq")
            .fetch_all(&s.db)
            .await
            .unwrap();
    let expected = [
        (boris_account.clone(), main.clone()),
        (main.clone(), boris_account.clone()),
    ];
    assert_eq!(named, expected);

    let body = json!({"name": "anna_gone"});
    assert_eq!(
        as_member(&s, &anna, "/v3/account/delete", body).await.0,
        200
    );
    let both = [main.as_str(), &tablet.account()];
    for (sql, expected) in [
        ("SELECT count(*) FROM ss_messages WHERE sender=ANY($1) OR recipient=ANY($1)", 0),
        ("SELECT count(*) FROM ss_devices WHERE account=ANY($1)", 0),
        ("SELECT count(*) FROM id_devices WHERE account=ANY($1) OR main=ANY($1)", 0),
        ("SELECT count(*) FROM ss_accounts WHERE account=ANY($1) AND mode<>'revoked'", 0),
        ("SELECT count(*) FROM id_bindings WHERE account=ANY($1) AND retired AND membership IS NULL", 2),
    ] {
        assert_eq!(count(&s, sql, &both).await, expected, "{sql}");
    }
    let lists: i64 = sqlx::query_scalar("SELECT count(*) FROM id_device_lists")
        .fetch_one(&s.db)
        .await
        .unwrap();
    assert_eq!(lists, 0);
}

#[tokio::test]
async fn an_operators_deletion_and_ban_know_linked_devices() {
    let s = server().await;
    let anna = member(&s, "anna_cli").await;
    let boris = member(&s, "boris_cli").await;
    reads_lists(&s, &boris).await;
    let clara = member(&s, "clara_cli").await;
    let tablet = linked();
    with_devices(&s, &anna, &[&tablet]).await;
    let (_, last) = send_message(&s, &tablet.device, &boris.device.credential.account).await;
    let report = json!({"id": uuid::Uuid::new_v4().to_string(), "account": tablet.account(),
        "reason": "spam"});
    let first = as_member(&s, &clara, "/v2/report", report.clone()).await;
    assert_eq!(first.0, 200, "{}", first.1);
    // Whom the device wrote to last is gone; the boundary is not.
    let delete = paranoid_server::account_deletion::delete_by_name;
    assert!(delete(&s.db, "boris_cli").await.unwrap());
    let stopped = stop(&s, &anna, &tablet).await;
    assert_eq!(stopped.1["through"], last["sequence"], "{}", stopped.1);
    // The answer to a report was lost, and then the member left.
    assert!(delete(&s.db, "anna_cli").await.unwrap());
    assert_eq!(as_member(&s, &clara, "/v2/report", report).await, first);

    let dora = member(&s, "dora_cli").await;
    let laptop = linked();
    with_devices(&s, &dora, &[&laptop]).await;
    assert_eq!(
        send_message(&s, &clara.device, &laptop.account()).await.0,
        200
    );
    assert!(paranoid_server::reports::ban(&s.db, "dora_cli")
        .await
        .unwrap());
    let waiting =
        "SELECT count(*) FROM ss_messages WHERE recipient=ANY($1) AND ciphertext IS NOT NULL";
    assert_eq!(count(&s, waiting, &[&laptop.account()]).await, 0);

    let to_banned = send_message(&s, &clara.device, &laptop.account()).await;
    assert_eq!(error(&to_banned), (409, "recipient_removed"));

    // The commands of a new build on the database of an earlier one.
    sqlx::raw_sql(
        "DROP TRIGGER id_devices_main ON ss_accounts; DROP TRIGGER id_devices_sent ON ss_messages; DROP TABLE id_devices, id_device_lists",
    )
    .execute(&s.db)
    .await
    .unwrap();
    assert!(delete(&s.db, "clara_cli").await.unwrap());
}

/// Until the feed has applied this generation of the member's record.
async fn seen(s: &Server, name: &str, generation: i64) {
    for _ in 0..100 {
        let floor: i64 =
            sqlx::query_scalar("SELECT record_floor FROM id_memberships WHERE name=$1")
                .bind(name)
                .fetch_one(&s.db)
                .await
                .unwrap();
        if floor >= generation {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    panic!("the feed did not get to generation {generation}");
}

#[tokio::test]
async fn new_words_hold_an_enrolment_up_only_until_the_feed_has_seen_them() {
    let s = following_server(false).await;
    let anna = member(&s, "anna_words").await;
    let tablet = linked();
    let list = device_list(&anna, 1, &[&tablet], vec![]);
    assert_eq!(hand_in(&s, &anna, &list).await.0, 200);
    // New words: the same phone at the next generation of the record.
    // The feed cannot read the registry yet.
    s.registry.feed_outage.store(true, Ordering::SeqCst);
    tokio::time::sleep(std::time::Duration::from_millis(400)).await;
    s.registry.record(&anna.user, 2);
    let waits = enrol(&s, &anna, &tablet).await;
    assert_eq!(error(&waits), (503, "registry_unavailable"));
    s.registry.feed_outage.store(false, Ordering::SeqCst);
    let touched = ("words".into(), vec![record_of("anna_words")]);
    s.registry.history.lock().unwrap().push(touched);
    seen(&s, "anna_words", 2).await;
    let answer = enrol(&s, &anna, &tablet).await;
    assert_eq!(answer.0, 200, "{}", answer.1);

    // The words on another phone: this one is over, and so is its list.
    s.registry.feed_outage.store(true, Ordering::SeqCst);
    tokio::time::sleep(std::time::Duration::from_millis(400)).await;
    s.registry.record(&recovered(&anna.user), 3);
    let laptop = linked();
    let list = device_list(&anna, 2, &[&tablet, &laptop], vec![]);
    assert_eq!(hand_in(&s, &anna, &list).await.0, 200);
    let waits = enrol(&s, &anna, &laptop).await;
    assert_eq!(error(&waits), (503, "registry_unavailable"));
    s.registry.feed_outage.store(false, Ordering::SeqCst);
    let touched = ("moved".into(), vec![record_of("anna_words")]);
    s.registry.history.lock().unwrap().push(touched);
    seen(&s, "anna_words", 3).await;
    assert_eq!(
        error(&enrol(&s, &anna, &laptop).await),
        (403, "device_not_listed")
    );
}

#[tokio::test]
async fn a_key_bound_once_is_bound_in_no_other_role() {
    let s = server().await;
    let anna = member(&s, "anna_roles").await;
    let boris = member(&s, "boris_roles").await;
    let tablet = linked();
    let list = device_list(&anna, 1, &[&tablet], vec![]);
    assert_eq!(hand_in(&s, &anna, &list).await.0, 200);
    let proof = link_proof(&s, &anna, &tablet).await;
    // The binding of somebody long gone had this device-auth key as its root.
    sqlx::query("UPDATE id_bindings SET root=$2 WHERE account=$1")
        .bind(&boris.device.credential.account)
        .bind(&tablet.device.credential.auth)
        .execute(&s.db)
        .await
        .unwrap();
    assert_eq!(
        error(&post(&s, "/v3/devices/enrol", &proof).await),
        (403, "identity_invalid")
    );
}

#[tokio::test]
async fn nobody_reports_a_device_of_an_own_earlier_phone() {
    let s = server().await;
    let anna = member(&s, "anna_own").await;
    let tablet = linked();
    with_devices(&s, &anna, &[&tablet]).await;
    let (phone, _) = card_device();
    let (status, v) = call(&s, &anna.user, &phone, Purpose::Replace, "1", &op()).await;
    assert_eq!(status, 200, "{v}");
    let session = open_session(&s, &phone).await;
    let report = json!({"id": uuid::Uuid::new_v4().to_string(), "account": tablet.account(),
        "reason": "spam"});
    let (status, v) = session_json(&s, &phone, &session, "/v2/report", &report).await;
    assert_eq!(status, 400, "{v}");
}

/// What the build before linked devices does when a member deletes the
/// account: it knows the accounts of the member's own phones only.
async fn deleted_by_an_earlier_build(s: &Server, m: &Member) {
    let account = &m.device.credential.account;
    for sql in [
        "DELETE FROM ss_messages WHERE sender=$1 OR recipient=$1",
        "DELETE FROM ss_conversations WHERE first_account=$1 OR second_account=$1",
        "DELETE FROM ss_devices WHERE account=$1",
        "UPDATE ss_accounts SET mode='revoked' WHERE account=$1",
        "UPDATE id_bindings SET retired=true, membership=NULL WHERE account=$1",
        "DELETE FROM id_memberships WHERE account=$1",
    ] {
        sqlx::query(sql).bind(account).execute(&s.db).await.unwrap();
    }
}

#[tokio::test]
async fn a_rollback_loses_neither_the_boundary_nor_what_has_to_go() {
    let s = server().await;
    let anna = member(&s, "anna_back").await;
    let boris = member(&s, "boris_back").await;
    reads_lists(&s, &boris).await;
    let clara = member(&s, "clara_back").await;
    let (tablet, laptop) = (linked(), linked());
    with_devices(&s, &anna, &[&tablet]).await;
    with_devices(&s, &clara, &[&laptop]).await;
    let (_, last) = send_message(&s, &tablet.device, &boris.device.credential.account).await;
    deleted_by_an_earlier_build(&s, &boris).await;
    assert_eq!(
        send_message(&s, &anna.device, &laptop.account()).await.0,
        200
    );
    deleted_by_an_earlier_build(&s, &clara).await;
    let kept = [
        "SELECT count(*) FROM ss_messages WHERE recipient=ANY($1)",
        "SELECT count(*) FROM ss_devices WHERE account=ANY($1)",
    ];
    for sql in kept {
        assert_eq!(count(&s, sql, &[&laptop.account()]).await, 1);
    }
    let s = restarted(s, None).await;
    for sql in kept {
        assert_eq!(count(&s, sql, &[&laptop.account()]).await, 0);
    }
    assert_eq!(v2_status(&s, &tablet.device).await, 200);
    let session = open_session(&s, &anna.device).await;
    let body = json!({"key": tablet.key()});
    let (status, v) = session_json(&s, &anna.device, &session, "/v3/devices/stop", &body).await;
    assert_eq!((status, &v["through"]), (200, &last["sequence"]), "{v}");
}

use base64::{engine::general_purpose::STANDARD, Engine as _};

/// How a message names a device list, or `null` for a person without one.
fn named(list: Option<&DeviceList>) -> Value {
    list.map_or(
        Value::Null,
        |list| json!({"version": list.version, "digest": list.digest()}),
    )
}
/// A message for several devices, each copy with a text of its own.
fn copies(from: Option<&DeviceList>, to: Value, accounts: &[&str]) -> Value {
    let copies: Vec<Value> = accounts
        .iter()
        .map(|account| json!({"account": account, "ciphertext": STANDARD.encode(account)}))
        .collect();
    json!({"id": op(), "from": named(from), "to": to, "copies": copies})
}
async fn send_copies(
    s: &Server,
    d: &Identity,
    session: &paranoid_key_protocol::SessionV2,
    body: &Value,
) -> (u16, Value) {
    session_json(s, d, session, "/v3/devices/message", body).await
}
async fn reads_lists(s: &Server, m: &Member) {
    let answer = as_member(s, m, "/v3/devices/capable", json!({})).await;
    assert_eq!(answer, (200, json!({"capable": true})));
}
/// What waits for an account: message, sequence, sender, text.
async fn waiting_for(s: &Server, account: &str) -> Vec<(String, i64, String, Vec<u8>)> {
    sqlx::query_as("SELECT message_id,sequence,sender,ciphertext FROM ss_messages WHERE recipient=$1 AND ciphertext IS NOT NULL ORDER BY sequence")
        .bind(account)
        .fetch_all(&s.db)
        .await
        .unwrap()
}
async fn stored(s: &Server) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM ss_messages")
        .fetch_one(&s.db)
        .await
        .unwrap()
}

#[tokio::test]
async fn one_message_reaches_every_device_under_one_sequence() {
    let s = server().await;
    let health: Value = s
        .http
        .get(format!("{}/health", s.url))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(health["device_messages"], "device-messages-v2");
    let anna = member(&s, "anna_fan").await;
    let boris = member(&s, "boris_fan").await;
    let (tablet, laptop) = (linked(), linked());
    with_devices(&s, &anna, &[&tablet]).await;
    with_devices(&s, &boris, &[&laptop]).await;
    let (annas, boriss) = (
        device_list(&anna, 1, &[&tablet], vec![]),
        device_list(&boris, 1, &[&laptop], vec![]),
    );
    let (anna_main, boris_main) = (
        anna.device.credential.account.clone(),
        boris.device.credential.account.clone(),
    );
    let (tablet_account, laptop_account) = (tablet.account(), laptop.account());
    let to = json!({"account": boris_main, "list": named(Some(&boriss))});
    let all = [
        anna_main.as_str(),
        boris_main.as_str(),
        laptop_account.as_str(),
    ];
    let body = copies(Some(&annas), to, &all);

    // Not to an app that never said that it reads device lists.
    let session = open_session(&s, &tablet.device).await;
    let early = send_copies(&s, &tablet.device, &session, &body).await;
    assert_eq!(error(&early), (409, "recipient_unsupported"));
    // Two signed requests of one device a second.
    let second = std::time::Duration::from_secs(1);
    tokio::time::sleep(second).await;
    let early = send_message(&s, &tablet.device, &boris_main).await;
    assert_eq!(error(&early), (409, "recipient_unsupported"));
    assert_eq!(send_message(&s, &tablet.device, &anna_main).await.0, 200);
    assert_eq!(send_message(&s, &anna.device, &boris_main).await.0, 200);
    sqlx::raw_sql("DELETE FROM ss_messages; DELETE FROM ss_message_totals")
        .execute(&s.db)
        .await
        .unwrap();
    reads_lists(&s, &boris).await;
    let (status, sent) = send_copies(&s, &tablet.device, &session, &body).await;
    assert_eq!(status, 200, "{sent}");
    let (id, sequence) = (
        body["id"].as_str().unwrap().to_owned(),
        sent["sequence"].as_i64().unwrap(),
    );
    for account in all {
        let expected = (
            id.clone(),
            sequence,
            tablet_account.clone(),
            account.as_bytes().to_vec(),
        );
        assert_eq!(waiting_for(&s, account).await, [expected], "{account}");
    }

    // Each copy waits for its own device.
    let fetched = format!("/v2/messages?after={sequence}");
    let laptop_session = open_session(&s, &laptop.device).await;
    let status = session_call(&s, &laptop.device, &laptop_session, "GET", &fetched, "").await;
    assert_eq!(status, 200);
    assert_eq!(waiting_for(&s, &laptop_account).await, []);
    assert_eq!(waiting_for(&s, &boris_main).await.len(), 1);
    // The person is part of what a retry repeats, also a malformed one.
    let mut empty = body.clone();
    empty["to"] = json!({"account": "", "list": null});
    let empty = send_copies(&s, &tablet.device, &session, &empty).await;
    assert_eq!(error(&empty), (400, "invalid_envelope"));
    // Delivered to all, it leaves one record, by which a retry is answered.
    for m in [&anna, &boris] {
        let status = session_call(&s, &m.device, &m.session, "GET", &fetched, "").await;
        assert_eq!(status, 200);
    }
    assert_eq!(stored(&s).await, 1);
    let totals: Vec<(String, i64, i64, i64)> =
        sqlx::query_as("SELECT sender,rows,bytes,records FROM ss_message_totals ORDER BY sender")
            .fetch_all(&s.db)
            .await
            .unwrap();
    assert_eq!(
        totals,
        [
            (tablet_account.clone(), 0, 0, 1),
            ("server".into(), 0, 0, 1)
        ]
        .into_iter()
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .collect::<Vec<_>>()
    );
    // Also after the lists have moved on.
    let newer = device_list(&anna, 2, &[&tablet], vec![]);
    assert_eq!(hand_in(&s, &anna, &newer).await.0, 200);
    let again = send_copies(&s, &tablet.device, &session, &body).await;
    assert_eq!(again, (200, sent.clone()));
    let mut other = body.clone();
    other["copies"][0]["ciphertext"] = json!("AQID");
    let mut nobody = body.clone();
    nobody["to"] = Value::Null;
    // Other copies under the ID of a message taken before are that message
    // encrypted anew: its sequence, and nothing stored or sent again. For
    // the person's own devices only it is another message.
    let before = (stored(&s).await, waiting_for(&s, &boris_main).await.len());
    let anew = send_copies(&s, &tablet.device, &session, &other).await;
    assert_eq!(anew, (200, sent.clone()));
    let (status, v) = send_copies(&s, &tablet.device, &session, &nobody).await;
    assert_eq!((status, v), (409, json!({"error":"idempotency_conflict"})));
    // The server keeps no mark of whom the message was for: named for
    // another account, the ID is still the message it took.
    let mut elsewhere = body.clone();
    elsewhere["to"]["account"] = json!(anna_main);
    let named = send_copies(&s, &tablet.device, &session, &elsewhere).await;
    assert_eq!(named, (200, sent.clone()));
    let after = (stored(&s).await, waiting_for(&s, &boris_main).await.len());
    assert_eq!(after, before);
    // Also after the person written to is gone.
    let delete = paranoid_server::account_deletion::delete_by_name;
    assert!(delete(&s.db, "boris_fan").await.unwrap());
    let again = send_copies(&s, &tablet.device, &session, &body).await;
    assert_eq!(again.0, 200, "{}", again.1);
    assert_eq!(again.1["sequence"], json!(sequence));
    // The same ID and bytes as a plain message is another message.
    let plain =
        json!({"id": id, "recipient": boris_main, "ciphertext": STANDARD.encode(&boris_main)});
    let plain = session_json(&s, &tablet.device, &session, "/v2/messages", &plain).await;
    assert_eq!(error(&plain), (409, "idempotency_conflict"));

    // For the person's own devices only, from the main phone.
    let own = copies(Some(&newer), Value::Null, &[&tablet_account]);
    let (status, v) = send_copies(&s, &anna.device, &anna.session, &own).await;
    assert_eq!(status, 200, "{v}");
    assert_eq!(waiting_for(&s, &tablet_account).await.len(), 1);
    // The end of a device is still at one sequence.
    let stopped = stop(&s, &anna, &tablet).await;
    assert_eq!(stopped.1["through"], json!(sequence), "{}", stopped.1);
    assert_eq!(waiting_for(&s, &tablet_account).await, []);
}

#[tokio::test]
async fn a_message_for_other_devices_than_the_newest_is_refused_with_them() {
    let s = server().await;
    let anna = member(&s, "anna_old").await;
    let boris = member(&s, "boris_old").await;
    reads_lists(&s, &boris).await;
    let (anna_main, boris_main) = (
        anna.device.credential.account.clone(),
        boris.device.credential.account.clone(),
    );
    let send = |body: Value| {
        let (s, anna) = (&s, &anna);
        async move { send_copies(s, &anna.device, &anna.session, &body).await }
    };
    // Two people without lists: a message as any other.
    let to = |list: Option<&DeviceList>| json!({"account": boris_main, "list": named(list)});
    let plain = copies(None, to(None), &[&boris_main]);
    assert_eq!(send(plain.clone()).await.0, 200);
    let before = stored(&s).await;

    // A device added, but not enrolled yet: the list is newer.
    let laptop = linked();
    let laptop_account = laptop.account();
    let first = device_list(&boris, 1, &[&laptop], vec![]);
    assert_eq!(hand_in(&s, &boris, &first).await.0, 200);
    let mut unlisted = plain.clone();
    unlisted["id"] = json!(op());
    let refused = send(unlisted).await;
    assert_eq!(error(&refused), (409, "devices_changed"));
    assert_eq!(
        refused.1["to"]["list"],
        serde_json::to_value(&first).unwrap()
    );
    assert_eq!(refused.1["to"]["active"], json!([]));
    assert_eq!(refused.1["from"], Value::Null);
    // Enrolled: the same list, another set of devices.
    assert_eq!(enrol(&s, &boris, &laptop).await.0, 200);
    let refused = send(copies(None, to(Some(&first)), &[&boris_main])).await;
    assert_eq!(error(&refused), (409, "devices_changed"));
    let active = &refused.1["to"]["active"][0];
    assert_eq!(active["account"], json!(laptop_account));
    assert_eq!(
        active["contact"]["credential"]["account"],
        active["account"]
    );
    assert!(active["proof"]["link_signature"].is_string(), "{active}");
    // A list with the right number and another content, and a copy too many.
    let mut forged = to(Some(&first));
    forged["list"]["digest"] = json!("0".repeat(64));
    let both = [boris_main.as_str(), laptop_account.as_str()];
    let clara = member(&s, "clara_old").await;
    let clara_main = clara.device.credential.account.clone();
    let three = [both[0], both[1], clara_main.as_str()];
    for body in [
        copies(None, forged, &both),
        copies(None, to(Some(&first)), &three),
        copies(Some(&first), to(Some(&first)), &both),
    ] {
        let refused = send(body).await;
        assert_eq!(error(&refused), (409, "devices_changed"), "{}", refused.1);
    }
    assert_eq!(stored(&s).await, before, "nothing of a refused one is kept");
    assert_eq!(send(copies(None, to(Some(&first)), &both)).await.0, 200);

    // Stopped, before the next list says so.
    assert_eq!(stop(&s, &boris, &laptop).await.0, 200);
    let refused = send(copies(None, to(Some(&first)), &both)).await;
    assert_eq!(error(&refused), (409, "devices_changed"));
    assert_eq!(refused.1["to"]["active"], json!([]));

    // The form of a request.
    let whole = copies(None, to(Some(&first)), &[&boris_main]);
    let missing = |field: &str| {
        let mut body = whole.clone();
        body.as_object_mut().unwrap().remove(field);
        body
    };
    let mut listless = whole.clone();
    listless["to"] = json!({"account": boris_main});
    let mut hinted = whole.clone();
    hinted["copies"][0]["hint"] = json!("AQID");
    let mut unnamed = whole.clone();
    unnamed["id"] = json!("1");
    // A version of UUID that no phone takes.
    let mut seventh = whole.clone();
    seventh["id"] = json!("01890a5d-ac96-774b-bcce-b302099a8057");
    let mut listed = whole.clone();
    listed["copies"][0] = json!([boris_main, "AQID", "none"]);
    let mut positional = whole.clone();
    positional["to"] = json!([boris_main, null]);
    for body in [
        missing("from"),
        missing("to"),
        listless,
        hinted,
        unnamed,
        seventh,
        listed,
        positional,
        json!([op(), null, null, []]),
        copies(None, to(Some(&first)), &[]),
        copies(None, to(Some(&first)), &[&boris_main, &boris_main]),
        copies(None, to(Some(&first)), &["b"]),
        copies(
            None,
            json!({"account": anna_main, "list": null}),
            &[&anna_main],
        ),
        copies(
            None,
            json!({"account": "7".repeat(64), "list": null}),
            &[&anna_main],
        ),
        // A linked device is no main phone, also after its end.
        copies(
            None,
            json!({"account": laptop_account, "list": null}),
            &[&laptop_account],
        ),
    ] {
        let refused = send(body.clone()).await;
        assert_eq!(error(&refused), (400, "invalid_envelope"), "{body}");
    }
    for body in ["[]", "null", "{\"a\":1}"] {
        for path in ["/v3/devices/own", "/v3/devices/capable"] {
            let (status, _) =
                session_text(&s, &anna.device, &anna.session, path, body.into()).await;
            assert_eq!(status, 400, "{path} {body}");
        }
    }

    // An account that is over by itself, as for a plain message.
    reads_lists(&s, &clara).await;
    let to = json!({"account": clara_main, "list": null});
    let body = copies(None, to, &[&clara_main]);
    sqlx::query("UPDATE ss_accounts SET mode='revoked' WHERE account=$1")
        .bind(&clara_main)
        .execute(&s.db)
        .await
        .unwrap();
    let before = stored(&s).await;
    assert_eq!(error(&send(body).await), (400, "invalid_envelope"));
    assert_eq!(stored(&s).await, before);

    // Another phone took the nickname over.
    let (phone, _) = card_device();
    let (status, v) = call(&s, &boris.user, &phone, Purpose::Replace, "1", &op()).await;
    assert_eq!(status, 200, "{v}");
    let refused = send(whole.clone()).await;
    assert_eq!(error(&refused), (409, "recipient_retired"));
}

#[tokio::test]
async fn the_devices_of_a_member_share_its_quotas() {
    let s = server().await;
    let anna = member(&s, "anna_quota").await;
    let boris = member(&s, "boris_quota").await;
    reads_lists(&s, &boris).await;
    let tablet = linked();
    with_devices(&s, &anna, &[&tablet]).await;
    let list = device_list(&anna, 1, &[&tablet], vec![]);
    let (tablet_account, boris_main) = (tablet.account(), boris.device.credential.account.clone());
    assert_eq!(send_message(&s, &tablet.device, &boris_main).await.0, 200);
    // The tablet's messages leave room for one more of the main phone.
    sqlx::query("UPDATE ss_message_totals SET rows=9999 WHERE sender=$1")
        .bind(&tablet_account)
        .execute(&s.db)
        .await
        .unwrap();
    let to = json!({"account": boris_main, "list": null});
    let two = copies(Some(&list), to, &[&boris_main, &tablet_account]);
    let before = stored(&s).await;
    let refused = send_copies(&s, &anna.device, &anna.session, &two).await;
    assert_eq!(error(&refused), (507, "quota_exceeded"));
    assert_eq!(stored(&s).await, before, "all copies or none");
    assert_eq!(send_message(&s, &anna.device, &boris_main).await.0, 200);
    assert_eq!(
        error(&send_message(&s, &anna.device, &boris_main).await),
        (507, "quota_exceeded")
    );

    // Unfinished uploads, 8 a member.
    let capable = json!({"op": "capable"});
    let answer = as_member(&s, &boris, "/v2/attachments", capable).await;
    assert_eq!(answer.0, 200, "{}", answer.1);
    let session = open_session(&s, &tablet.device).await;
    // Nothing is reserved for whom a linked device cannot write to.
    let clara = member(&s, "clara_quota").await;
    let capable = json!({"op": "capable"});
    let answer = as_member(&s, &clara, "/v2/attachments", capable).await;
    assert_eq!(answer.0, 200, "{}", answer.1);
    let clara_main = &clara.device.credential.account;
    let body = json!({"op": "create", "id": op(), "recipient": clara_main, "size": 4096});
    let refused = session_json(&s, &tablet.device, &session, "/v2/attachments", &body).await;
    assert_eq!(error(&refused), (409, "recipient_unsupported"));
    let create = || json!({"op": "create", "id": op(), "recipient": boris_main, "size": 4096});
    for upload in 0..8 {
        let answer = match upload % 2 {
            0 => as_member(&s, &anna, "/v2/attachments", create()).await,
            _ => session_json(&s, &tablet.device, &session, "/v2/attachments", &create()).await,
        };
        assert_eq!(answer.0, 200, "{}", answer.1);
    }
    for answer in [
        as_member(&s, &anna, "/v2/attachments", create()).await,
        session_json(&s, &tablet.device, &session, "/v2/attachments", &create()).await,
    ] {
        assert_eq!(error(&answer), (429, "too_many_uploads"));
    }
    // Uploads past their time hold their room until the cleanup.
    sqlx::query("UPDATE ss_attachments SET created=1 WHERE completed IS NULL")
        .execute(&s.db)
        .await
        .unwrap();
    let answer = as_member(&s, &anna, "/v2/attachments", create()).await;
    assert_eq!(error(&answer), (429, "too_many_uploads"));
    paranoid_server::sweep_attachment_readers(&s.db)
        .await
        .unwrap();
    let answer = as_member(&s, &anna, "/v2/attachments", create()).await;
    assert_eq!(answer.0, 200, "{}", answer.1);
}

#[tokio::test]
async fn a_database_from_before_copies_gets_them_and_loses_nothing() {
    let s = server().await;
    let anna = member(&s, "anna_mig").await;
    let boris = member(&s, "boris_mig").await;
    let clara = member(&s, "clara_mig").await;
    let boris_main = boris.device.credential.account.clone();
    let dora = member(&s, "dora_mig").await;
    let laptop = linked();
    with_devices(&s, &dora, &[&laptop]).await;
    let to_laptop = send_message(&s, &boris.device, &laptop.account()).await;
    assert_eq!(to_laptop.0, 200);
    let (_, sent) = send_message(&s, &anna.device, &boris_main).await;
    // An operator's command on the tables of a build before release 62.
    let erik = member(&s, "erik_mig").await;
    let erik_main = erik.device.credential.account.clone();
    assert_eq!(send_message(&s, &boris.device, &erik_main).await.0, 200);
    sqlx::raw_sql("ALTER TABLE ss_messages DROP COLUMN wake")
        .execute(&s.db)
        .await
        .unwrap();
    let ban = paranoid_server::reports::ban(&s.db, "erik_mig").await;
    assert!(ban.unwrap());
    assert_eq!(waiting_for(&s, &erik_main).await, []);
    sqlx::raw_sql("ALTER TABLE ss_messages DROP COLUMN accepted, DROP COLUMN request, DROP COLUMN record, DROP CONSTRAINT ss_messages_pkey, DROP CONSTRAINT ss_messages_sender_message_id_recipient_key, ADD PRIMARY KEY(sequence), ADD UNIQUE(sender,message_id); DROP TABLE id_device_clients")
        .execute(&s.db)
        .await
        .unwrap();
    // An operator's commands before the new build's first start.
    let delete = paranoid_server::account_deletion::delete_by_name;
    assert!(delete(&s.db, "clara_mig").await.unwrap());
    assert_eq!(waiting_for(&s, &laptop.account()).await.len(), 1);
    let ban = paranoid_server::reports::ban(&s.db, "dora_mig").await;
    assert!(ban.unwrap());
    assert_eq!(waiting_for(&s, &laptop.account()).await, []);
    drop(clara);
    let s = restarted(s, None).await;
    let waiting = waiting_for(&s, &boris_main).await;
    assert_eq!(json!(waiting[0].1), sent["sequence"]);
    let records: i64 =
        sqlx::query_scalar("SELECT records FROM ss_message_totals WHERE sender='server'")
            .fetch_one(&s.db)
            .await
            .unwrap();
    assert_eq!(records, 3, "the removed device's and erik's stay");

    let tablet = linked();
    let anna_session = open_session(&s, &anna.device).await;
    let boris_session = open_session(&s, &boris.device).await;
    let anna = Member {
        session: anna_session,
        ..anna
    };
    with_devices(&s, &anna, &[&tablet]).await;
    let capable = "/v3/devices/capable";
    let answer = session_json(&s, &boris.device, &boris_session, capable, &json!({})).await;
    assert_eq!(answer.0, 200);
    let list = device_list(&anna, 1, &[&tablet], vec![]);
    let to = json!({"account": boris_main, "list": null});
    let body = copies(Some(&list), to, &[&boris_main, &tablet.account()]);
    slowed(&s, "ss_messages").await;
    let answer = send_copies(&s, &anna.device, &anna.session, &body).await;
    assert_eq!(answer.0, 200, "{}", answer.1);
    let sequence = answer.1["sequence"].as_i64().unwrap();
    assert_eq!(times_of(&s, "ss_messages", sequence).await, (2, 1));
    // A build without copies keeps the row of one it delivered.
    let delivered = sqlx::query("UPDATE ss_messages SET ciphertext=NULL WHERE NOT record")
        .execute(&s.db)
        .await
        .unwrap();
    assert_eq!(delivered.rows_affected(), 1);
    assert_eq!(stored(&s).await, 5);
    let s = restarted(s, None).await;
    assert_eq!(stored(&s).await, 4);
    assert_eq!(waiting_for(&s, &boris_main).await.len(), 1);
    assert_eq!(waiting_for(&s, &tablet.account()).await.len(), 1);
}

#[tokio::test]
async fn a_report_stored_under_a_device_goes_with_its_deleted_member() {
    let s = server().await;
    let anna = member(&s, "anna_rep").await;
    let boris = member(&s, "boris_rep").await;
    let tablet = linked();
    with_devices(&s, &anna, &[&tablet]).await;
    let report = json!({"id": op(), "account": boris.device.credential.account, "reason": "spam"});
    let answer = as_member(&s, &anna, "/v2/report", report).await;
    assert_eq!(answer.0, 200, "{}", answer.1);
    // As a build without linked devices stores and deletes.
    sqlx::query("UPDATE ss_reports SET reporter=$1")
        .bind(tablet.account())
        .execute(&s.db)
        .await
        .unwrap();
    deleted_by_an_earlier_build(&s, &anna).await;
    let s = restarted(s, None).await;
    let reports: i64 = sqlx::query_scalar("SELECT count(*) FROM ss_reports")
        .fetch_one(&s.db)
        .await
        .unwrap();
    assert_eq!(reports, 0);
}

/// Whether `page` has `count` messages and says of each that it has waited
/// `seconds`, and no more than the few this test takes besides.
fn all_waited(page: &Value, count: usize, seconds: i64) -> bool {
    let waited = page["waited"].as_array().unwrap();
    let near = |w: &Value| (seconds..seconds + 60).contains(&w.as_i64().unwrap());
    page["messages"].as_array().unwrap().len() == count
        && waited.len() == count
        && waited.iter().all(near)
}
/// Ages what waits by `seconds`.
async fn waited(s: &Server, seconds: i64) {
    for shift in [
        "UPDATE ss_messages SET accepted=accepted-$1 WHERE ciphertext IS NOT NULL",
        "UPDATE gr_inbox SET accepted=accepted-$1",
    ] {
        let shift = sqlx::query(shift).bind(seconds);
        shift.execute(&s.db).await.unwrap();
    }
}
/// From here on every row of `table` takes over a second to store.
async fn slowed(s: &Server, table: &str) {
    let slow = format!("CREATE OR REPLACE FUNCTION test_slow() RETURNS trigger LANGUAGE plpgsql AS $$BEGIN PERFORM pg_sleep(1.1); RETURN NEW; END$$; CREATE TRIGGER test_slow BEFORE INSERT ON {table} FOR EACH ROW EXECUTE FUNCTION test_slow()");
    sqlx::raw_sql(sqlx::AssertSqlSafe(slow))
        .execute(&s.db)
        .await
        .unwrap();
}
/// The rows of `table` with this sequence, and how many times of acceptance
/// they have.
async fn times_of(s: &Server, table: &str, sequence: i64) -> (i64, i64) {
    let times = format!("SELECT count(*),count(DISTINCT accepted) FROM {table} WHERE sequence=$1");
    sqlx::query_as(sqlx::AssertSqlSafe(times))
        .bind(sequence)
        .fetch_one(&s.db)
        .await
        .unwrap()
}
/// The totals of a sender: messages and bytes that wait, and records.
async fn totals_of(s: &Server, sender: &str) -> (i64, i64, i64) {
    sqlx::query_as("SELECT rows,bytes,records FROM ss_message_totals WHERE sender=$1")
        .bind(sender)
        .fetch_one(&s.db)
        .await
        .unwrap()
}

#[tokio::test]
async fn a_message_nobody_fetched_goes_after_45_days() {
    let s = server().await;
    let anna = member(&s, "anna_30").await;
    let boris = member(&s, "boris_30").await;
    let tablet = linked();
    with_devices(&s, &anna, &[&tablet]).await;
    reads_lists(&s, &boris).await;
    let (main, account) = (
        anna.device.credential.account.clone(),
        boris.device.credential.account.clone(),
    );
    // The server sweeps by itself as well, right after its start among others,
    // so only what is left says something, not what this call found.
    let sweep = || paranoid_server::sweep_messages(&s.db);

    // One plain message, and one with a copy for each device.
    let plain = json!({"id": op(), "recipient": account, "ciphertext": "AQID"});
    let (status, first) = as_member(&s, &anna, "/v2/messages", plain.clone()).await;
    assert_eq!(status, 200, "{first}");
    let list = device_list(&anna, 1, &[&tablet], vec![]);
    let to = json!({"account": account, "list": null});
    let several = copies(Some(&list), to, &[&account, &tablet.account()]);
    let (status, second) = send_copies(&s, &anna.device, &anna.session, &several).await;
    assert_eq!(status, 200, "{second}");
    waited(&s, 45 * 86400 - 60).await;
    sweep().await.unwrap();
    assert_eq!(waiting_for(&s, &account).await.len(), 2);
    // The recipient is told for how long each has waited.
    assert!(all_waited(&inbox(&s, &boris, 0).await, 2, 45 * 86400 - 60));

    // What came later has not waited long enough.
    waited(&s, 120).await;
    let (_, last) = send_message(&s, &anna.device, &account).await;
    sweep().await.unwrap();
    assert_eq!(waiting_for(&s, &tablet.account()).await, []);
    let left = inbox(&s, &boris, 0).await;
    assert_eq!(left["messages"].as_array().unwrap().len(), 1, "{left}");
    assert_eq!(left["messages"][0]["sequence"], last["sequence"]);
    assert!(all_waited(&left, 1, 0), "{left}");
    // Only the last one takes a place; each submission keeps its record.
    assert_eq!(totals_of(&s, &main).await, (1, 3, 3));
    assert_eq!(totals_of(&s, "server").await, (1, 3, 3));
    assert_eq!(stored(&s).await, 3);
    // A retry still gets its acceptance and stores nothing anew.
    let retry = as_member(&s, &anna, "/v2/messages", plain).await;
    assert_eq!(retry, (200, first));
    let retry = send_copies(&s, &anna.device, &anna.session, &several).await;
    assert_eq!(retry, (200, second));
    assert_eq!(waiting_for(&s, &account).await.len(), 1);

    // What an earlier build stored has no time: its 45 days begin with the
    // first start of this one.
    sqlx::raw_sql("ALTER TABLE ss_messages DROP COLUMN accepted")
        .execute(&s.db)
        .await
        .unwrap();
    let s = restarted(s, None).await;
    let sweep = || paranoid_server::sweep_messages(&s.db);
    waited(&s, 45 * 86400 - 60).await;
    sweep().await.unwrap();
    assert_eq!(waiting_for(&s, &account).await.len(), 1);
    waited(&s, 120).await;
    sweep().await.unwrap();
    assert_eq!(waiting_for(&s, &account).await, []);
    assert_eq!(totals_of(&s, "server").await, (0, 0, 3));
}

#[tokio::test]
async fn a_group_message_waits_30_days_and_its_key_outlives_it() {
    const DAY: i64 = 86400;
    let s = server().await;
    let anna = member(&s, "anna_key").await;
    let boris = member(&s, "boris_key").await;
    let carl = member(&s, "carl_key").await;
    capable(&s, &[&anna, &boris, &carl]).await;
    let everyone = [&anna, &boris, &carl];
    let mut ids = Vec::new();
    for history in [History::Hidden, History::Shown] {
        let create = group_create(&anna, group_state(&everyone, &anna, history));
        ids.push(create.hash().unwrap());
        let (status, v) = groups(&s, &anna, json!({"op":"create","change":create})).await;
        assert_eq!(status, 200, "{v}");
        // Boris is in; for Carl, who is not yet, messages are held.
        let ack = json!({"op":"ack","group":ids.last()});
        assert_eq!(groups(&s, &boris, ack).await.0, 200);
    }
    let account = &boris.device.credential.account;
    let sweep = || paranoid_server::sweep_messages(&s.db);
    let left = || async {
        let page = inbox(&s, &boris, 0).await;
        let messages = page["messages"].as_array().unwrap().iter();
        messages
            .map(|m| m["sequence"].as_i64().unwrap())
            .collect::<Vec<_>>()
    };
    let write = |id: String| {
        let (s, anna) = (&s, &anna);
        async move {
            let roster = roster_now(s, anna, &id).await;
            let (frame, ciphertext) = group_frame(&id, &id, &roster, anna, b"text");
            let send = json!({"op":"send","group":id,"id":frame,"ciphertext":ciphertext});
            let (status, v) = groups(s, anna, send).await;
            assert_eq!(status, 200, "{v}");
            v["sequence"].as_i64().unwrap()
        }
    };
    let stored = |sequence: i64| {
        sqlx::query_scalar::<_, bool>(
            "SELECT ciphertext IS NOT NULL FROM gr_messages WHERE sequence=$1",
        )
        .bind(sequence)
        .fetch_one(&s.db)
    };
    let held = |id: String| {
        let (s, carl) = (&s, &carl);
        async move {
            let (status, v) = groups(s, carl, json!({"op":"list"})).await;
            assert_eq!(status, 200, "{v}");
            let listed = v["groups"].as_array().unwrap().iter();
            let group = listed.clone().find(|g| g["group"] == json!(id)).unwrap();
            group["held"].as_i64().unwrap()
        }
    };

    // Anna's phone hands out a key, writes with it at once and seven days
    // later, the last of which took another eight days to arrive.
    let (_, key) = send_message(&s, &anna.device, account).await;
    let key = key["sequence"].as_i64().unwrap();
    let first = write(ids[0].clone()).await;
    let shown = write(ids[1].clone()).await;
    waited(&s, 15 * DAY - 60).await;
    let late = write(ids[0].clone()).await;
    waited(&s, 15 * DAY).await;
    sweep().await.unwrap();
    assert_eq!(left().await, [key, first, shown, late]);

    // The first ones are past; the key waits for the late one.
    waited(&s, 120).await;
    sweep().await.unwrap();
    assert_eq!(left().await, [key, late]);
    assert_eq!(held(ids[0].clone()).await, 1);
    assert_eq!(held(ids[1].clone()).await, 0);
    assert!(!stored(first).await.unwrap());
    assert!(stored(shown).await.unwrap(), "kept for the group's history");
    waited(&s, 15 * DAY - 180).await;
    sweep().await.unwrap();
    assert_eq!(left().await, [key, late]);
    waited(&s, 180).await;
    sweep().await.unwrap();
    assert!(left().await.is_empty());
    assert!(!stored(late).await.unwrap());

    // All claims on one message have one time, however long storing them took.
    slowed(&s, "gr_inbox").await;
    let old = write(ids[0].clone()).await;
    assert_eq!(times_of(&s, "gr_inbox", old).await, (2, 1));
    sqlx::raw_sql("DROP TRIGGER test_slow ON gr_inbox")
        .execute(&s.db)
        .await
        .unwrap();

    // A claim an earlier build stored gets its time with the next start.
    sqlx::raw_sql("ALTER TABLE gr_inbox DROP COLUMN accepted")
        .execute(&s.db)
        .await
        .unwrap();
    let db = s.db.clone();
    let waits = || {
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM gr_inbox WHERE sequence=$1")
            .bind(old)
            .fetch_one(&db)
    };
    let s = restarted(s, None).await;
    let age = "SELECT extract(epoch FROM now())::bigint-accepted FROM gr_inbox WHERE sequence=$1";
    let ages: Vec<i64> = sqlx::query_scalar(age)
        .bind(old)
        .fetch_all(&s.db)
        .await
        .unwrap();
    assert!(ages.len() == 2 && ages.iter().all(|age| (0..600).contains(age)));
    // So does one that an earlier build stores after a rollback.
    sqlx::query("DELETE FROM gr_inbox WHERE sequence=$1")
        .bind(old)
        .execute(&s.db)
        .await
        .unwrap();
    let again = "INSERT INTO gr_inbox(account,sequence,held) SELECT unnest($1::text[]),$2,false";
    sqlx::query(again)
        .bind([account, &carl.device.credential.account].map(String::clone))
        .bind(old)
        .execute(&s.db)
        .await
        .unwrap();
    waited(&s, 30 * DAY - 60).await;
    paranoid_server::sweep_messages(&s.db).await.unwrap();
    assert_eq!(waits().await.unwrap(), 2);
    waited(&s, 120).await;
    paranoid_server::sweep_messages(&s.db).await.unwrap();
    assert_eq!(waits().await.unwrap(), 0);
}

#[tokio::test]
async fn a_message_waits_by_its_own_age_also_when_the_clock_stepped_back() {
    let s = server().await;
    let anna = member(&s, "anna_step").await;
    let boris = member(&s, "boris_step").await;
    let account = &boris.device.credential.account;
    let (_, first) = send_message(&s, &anna.device, account).await;
    let (_, second) = send_message(&s, &anna.device, account).await;
    sqlx::query("UPDATE ss_messages SET accepted=accepted-$1 WHERE sequence=$2")
        .bind(46i64 * 86400)
        .bind(second["sequence"].as_i64().unwrap())
        .execute(&s.db)
        .await
        .unwrap();
    paranoid_server::sweep_messages(&s.db).await.unwrap();
    let left = waiting_for(&s, account).await;
    assert_eq!(left.len(), 1);
    assert_eq!(json!(left[0].1), first["sequence"]);
    // The record does not keep the time a message was accepted, nor does one
    // that an earlier build delivered after a rollback.
    let timed = |db: PgPool| async move {
        sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM ss_messages WHERE ciphertext IS NULL AND accepted IS NOT NULL",
        )
        .fetch_one(&db)
        .await
        .unwrap()
    };
    assert_eq!(timed(s.db.clone()).await, 0);
    sqlx::query("UPDATE ss_messages SET ciphertext=NULL")
        .execute(&s.db)
        .await
        .unwrap();
    assert_eq!(timed(s.db.clone()).await, 1);
    let s = restarted(s, None).await;
    assert_eq!(timed(s.db.clone()).await, 0);
}

#[tokio::test]
async fn what_waits_for_an_ended_account_goes_at_once() {
    let s = server().await;
    let anna = member(&s, "anna_end").await;
    let main = anna.device.credential.account.clone();

    // The recovery words on a new phone. The last member a group message
    // waited for takes its content along.
    let boris = member(&s, "boris_end").await;
    let account = &boris.device.credential.account;
    assert_eq!(send_message(&s, &anna.device, account).await.0, 200);
    capable(&s, &[&anna, &boris]).await;
    let create = group_create(&anna, group_state(&[&anna, &boris], &anna, History::Hidden));
    let id = create.hash().unwrap();
    let (status, v) = groups(&s, &anna, json!({"op":"create","change":create})).await;
    assert_eq!(status, 200, "{v}");
    let roster = roster_now(&s, &anna, &id).await;
    let (frame, ciphertext) = group_frame(&id, &id, &roster, &anna, b"text");
    let send = json!({"op":"send","group":id,"id":frame,"ciphertext":ciphertext});
    let (status, v) = groups(&s, &anna, send).await;
    assert_eq!(status, 200, "{v}");
    let kept = || {
        sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM gr_messages WHERE ciphertext IS NOT NULL",
        )
        .fetch_one(&s.db)
    };
    assert_eq!(kept().await.unwrap(), 1);
    let (phone, _) = card_device();
    let (status, v) = call(&s, &boris.user, &phone, Purpose::Replace, "1", &op()).await;
    assert_eq!(status, 200, "{v}");
    assert_eq!(waiting_for(&s, account).await, []);
    assert_eq!(totals_of(&s, &main).await, (0, 0, 1));
    assert_eq!(kept().await.unwrap(), 0);

    // The registry names another phone.
    let clara = member(&s, "clara_end").await;
    let account = &clara.device.credential.account;
    assert_eq!(send_message(&s, &anna.device, account).await.0, 200);
    let feed = history_of(&s);
    paranoid_server::registry_feed::pass(&s.db, &*feed)
        .await
        .unwrap();
    s.registry.record(&recovered(&clara.user), 2);
    let touched = ("clara-moved".into(), vec![record_of("clara_end")]);
    s.registry.history.lock().unwrap().push(touched);
    paranoid_server::registry_feed::pass(&s.db, &*feed)
        .await
        .unwrap();
    assert_eq!(waiting_for(&s, account).await, []);

    // The operator's command.
    let dora = member(&s, "dora_end").await;
    let account = &dora.device.credential.account;
    assert_eq!(send_message(&s, &anna.device, account).await.0, 200);
    let ban = paranoid_server::reports::ban(&s.db, "dora_end").await;
    assert!(ban.unwrap());
    assert_eq!(waiting_for(&s, account).await, []);

    // Application SQL, or a build before this one: the next sweep sees to it.
    let egon = member(&s, "egon_end").await;
    let account = &egon.device.credential.account;
    assert_eq!(send_message(&s, &anna.device, account).await.0, 200);
    sqlx::query("UPDATE id_memberships SET state='banned' WHERE name='egon_end'")
        .execute(&s.db)
        .await
        .unwrap();
    paranoid_server::sweep_messages(&s.db).await.unwrap();
    assert_eq!(waiting_for(&s, account).await, []);
    assert_eq!(totals_of(&s, &main).await, (0, 0, 4));
    assert_eq!(totals_of(&s, "server").await, (0, 0, 4));
}

// ADR-0099: a member's archive of sealed records (docs/protocol/archive.md).

/// A member admitted to the closed server of `admin` by an invitation.
async fn invited(s: &Server, admin: &Member, name: &str) -> Member {
    let (_, code) = invite(s, admin).await;
    let user = user(name);
    s.registry.register(&user);
    let device = device();
    let (status, v) = enroll_invited(s, &user, &device, &code).await;
    assert_eq!(status, 200, "{v}");
    Member {
        session: open_session(s, &device).await,
        user,
        device,
    }
}

/// A closed server, its administrator and one member; with `keeps`, the
/// administrator has turned the keeping of chats on.
async fn archive_server(tag: &str, keeps: bool) -> (Server, Member, Member) {
    let s = closed_server(&user(&format!("admin_{tag}"))).await;
    let admin = member(&s, &format!("admin_{tag}")).await;
    let guest = invited(&s, &admin, &format!("guest_{tag}")).await;
    if keeps {
        let (status, v) = archive_admin(&s, &admin, json!({"mode": "chats"})).await;
        assert_eq!(status, 200, "{v}");
    }
    (s, admin, guest)
}

/// The administrator's request; a change is sent for the version of the
/// settings the server tells now, unless `body` names one.
async fn archive_admin(s: &Server, admin: &Member, mut body: Value) -> (u16, Value) {
    let changes = body.as_object().is_some_and(|fields| !fields.is_empty());
    if changes && body.get("version").is_none() {
        let (_, told) = as_member(s, admin, "/v3/admin/archive", json!({})).await;
        if let Some(version) = told.get("version") {
            body["version"] = version.clone();
        }
    }
    as_member(s, admin, "/v3/admin/archive", body).await
}

/// The member's turn as the server tells it now.
async fn archive_turn(s: &Server, m: &Member) -> Value {
    let (status, v) = archive(s, m, json!({"op": "state"})).await;
    assert_eq!(status, 200, "{v}");
    v["turn"].clone()
}

async fn archive(s: &Server, m: &Member, body: Value) -> (u16, Value) {
    as_member(s, m, "/v3/archive", body).await
}

/// The bytes of a record of `size` that no other `seed` gives.
fn record_bytes(seed: u8, size: usize) -> Vec<u8> {
    (0..size).map(|at| seed ^ (at % 251) as u8).collect()
}

/// The name the server gave the archive of each nickname a test opened.
static ARCHIVES: std::sync::Mutex<Vec<(String, String)>> = std::sync::Mutex::new(Vec::new());

/// The name of the archive of `name` as it was last told; zeros before.
fn archive_name(name: &str) -> String {
    let told = ARCHIVES.lock().unwrap();
    let found = told.iter().rev().find(|(of, _)| of == name);
    found.map_or_else(|| "0".repeat(32), |(_, id)| id.clone())
}

/// Reads the name of the archive `m`, whose nickname is `name`, has now.
async fn archive_told(s: &Server, m: &Member, name: &str) -> String {
    let (status, v) = archive(s, m, json!({"op": "state"})).await;
    assert_eq!(status, 200, "{v}");
    let id = v["archive"]["id"].as_str().unwrap().to_owned();
    assert!(id.len() == 32 && id != "0".repeat(32), "{v}");
    ARCHIVES.lock().unwrap().push((name.to_owned(), id.clone()));
    id
}

/// The chain of the archive of `name` on the test server after `records`.
fn chain_after(name: &str, records: &[Vec<u8>]) -> String {
    use sha2::{Digest, Sha256};
    let start = paranoid_key_protocol::transcript(&[
        "paranoid-archive-chain-v1",
        REALM,
        &"a".repeat(64),
        &record_of(name),
        &archive_name(name),
    ]);
    let mut chain = Sha256::digest(start).to_vec();
    for record in records {
        let mut hash = Sha256::new();
        hash.update(&chain);
        hash.update(Sha256::digest(record));
        chain = hash.finalize().to_vec();
    }
    chain.iter().map(|b| format!("{b:02x}")).collect()
}

/// An `append` of plain records at `position` of the archive of `name`
/// that holds `before`.
fn append_of(name: &str, before: &[Vec<u8>], records: &[Vec<u8>]) -> Value {
    let records: Vec<Value> = records
        .iter()
        .map(|bytes| json!({"record": base64(bytes)}))
        .collect();
    json!({"op": "append", "position": before.len(), "chain": chain_after(name, before), "records": records})
}

/// The request that opens the archive of `m` in the turn the server tells.
async fn opening(s: &Server, m: &Member) -> Value {
    let (status, v) = archive(s, m, json!({"op": "state"})).await;
    assert_eq!(status, 200, "{v}");
    json!({"op": "keys", "keys": [{"id": "1".repeat(64), "wrapped": base64(&[9; 72])}], "turn": v["turn"]})
}

async fn open_archive(s: &Server, m: &Member, name: &str) -> String {
    let key = opening(s, m).await;
    let (status, v) = archive(s, m, key).await;
    assert_eq!(status, 200, "{v}");
    archive_told(s, m, name).await
}

async fn archive_rows(s: &Server) -> (i64, i64, i64, i64) {
    sqlx::query_as("SELECT (SELECT count(*) FROM id_archives),(SELECT count(*) FROM id_archive_keys),(SELECT count(*) FROM id_archive_records),(SELECT count(*) FROM id_archive_gone)")
        .fetch_one(&s.db)
        .await
        .unwrap()
}

/// What all archives count, as the server keeps it and as their rows add up.
async fn archive_bytes(s: &Server) -> (i64, i64) {
    sqlx::query_as("SELECT (SELECT bytes FROM id_archive_state),(SELECT coalesce(sum(bytes),0)::bigint FROM id_archives)")
        .fetch_one(&s.db)
        .await
        .unwrap()
}

#[tokio::test]
async fn a_server_keeps_no_chats_until_its_administrator_turns_that_on() {
    let (s, admin, guest) = archive_server("off", false).await;
    let health = || async {
        let health = s.http.get(format!("{}/health", s.url)).send().await;
        health.unwrap().json::<Value>().await.unwrap()
    };
    let told = health().await;
    assert_eq!(told["archive"], "archive-v3");
    assert_eq!(told["archive_mode"], "nothing");

    let nothing =
        json!({"mode": "nothing", "member_mb": 64, "ends": null, "turn": 0, "archive": null});
    assert_eq!(
        archive(&s, &guest, json!({"op": "state"})).await,
        (200, nothing)
    );
    let key = opening(&s, &guest).await;
    assert_eq!(
        error(&archive(&s, &guest, key.clone()).await),
        (409, "archive_off")
    );
    for op in ["read", "delete"] {
        let body = match op {
            "delete" => json!({"op": op, "turn": 0}),
            _ => json!({"op": op}),
        };
        let answer = archive(&s, &guest, body).await;
        match op {
            "delete" => assert_eq!(answer, (200, json!({"deleted": true}))),
            _ => assert_eq!(error(&answer), (404, "archive_unknown")),
        }
    }
    assert_eq!(archive_rows(&s).await, (0, 0, 0, 0));

    // Only the administrator reads and changes what the server keeps.
    assert_eq!(
        error(&archive_admin(&s, &guest, json!({})).await),
        (403, "not_administrator")
    );
    let unchanged = json!({"version": 0, "mode": "nothing", "member_mb": 64, "server_mb": 2048, "ends": null,
        "archives": 0, "bytes": 0, "full": null});
    assert_eq!(archive_admin(&s, &admin, json!({})).await, (200, unchanged));
    assert_eq!(
        error(&archive_admin(&s, &admin, json!({"mode": "chats_and_files"})).await),
        (409, "archive_mode_unsupported")
    );
    for bad in [
        json!({"mode": "all"}),
        json!({"mode": null}),
        json!({"member_mb": 0}),
        json!({"member_mb": 65537}),
        json!({"server_mb": 0}),
        json!({"server_mb": 16777217}),
        json!({"mode": "chats", "x": 1}),
        json!({"version": 0}),
        json!({"mode": "chats", "version": null}),
        json!([]),
    ] {
        let answer = archive_admin(&s, &admin, bad.clone()).await;
        assert_eq!(error(&answer), (400, "invalid_envelope"), "{bad}");
    }
    assert_eq!(health().await["archive_mode"], "nothing");

    let (status, v) = archive_admin(
        &s,
        &admin,
        json!({"mode": "chats", "member_mb": 2, "server_mb": 8}),
    )
    .await;
    assert_eq!(status, 200, "{v}");
    assert_eq!(
        (&v["mode"], &v["member_mb"], &v["server_mb"], &v["full"]),
        (&json!("chats"), &json!(2), &json!(8), &Value::Null)
    );
    assert_eq!(health().await["archive_mode"], "chats");
    let (status, v) = archive(&s, &guest, json!({"op": "state"})).await;
    assert_eq!(status, 200);
    assert_eq!(
        v,
        json!({"mode": "chats", "member_mb": 2, "ends": null, "turn": 1, "archive": null})
    );
    // A change names the version of the settings it was made for: one made
    // for an earlier version, a repeated one too, changes nothing.
    let (_, told) = archive_admin(&s, &admin, json!({})).await;
    assert_eq!(told["version"], 1);
    for late in [
        json!({"mode": "nothing", "version": 0}),
        json!({"member_mb": 9, "version": 2}),
    ] {
        assert_eq!(
            error(&archive_admin(&s, &admin, late).await),
            (409, "archive_stale")
        );
    }
    let raw = as_member(&s, &admin, "/v3/admin/archive", json!({"mode": "nothing"})).await;
    assert_eq!(error(&raw), (400, "invalid_envelope"));
    assert_eq!(archive_admin(&s, &admin, json!({})).await.1, told);
    // A limit named alone leaves the rest.
    let (_, v) = archive_admin(&s, &admin, json!({"server_mb": 16})).await;
    assert_eq!(
        (&v["mode"], &v["member_mb"], &v["server_mb"]),
        (&json!("chats"), &json!(2), &json!(16))
    );
    // A restart keeps what the administrator chose.
    let s = restarted(s, Some(record_of("admin_off"))).await;
    let told = s.http.get(format!("{}/health", s.url)).send().await;
    let told: Value = told.unwrap().json().await.unwrap();
    assert_eq!(told["archive_mode"], "chats");

    // Started without its administrator, the server does not watch its disk
    // and takes no record: nobody could turn keeping off.
    let s = restarted(s, None).await;
    let guest = Member {
        session: open_session(&s, &guest.device).await,
        ..guest
    };
    open_archive(&s, &guest, "guest_off").await;
    let (status, v) = archive(
        &s,
        &guest,
        append_of("guest_off", &[], &[record_bytes(1, 256)]),
    )
    .await;
    assert_eq!(
        (status, &v["stored"], &v["full"]),
        (200, &json!(0), &json!("disk")),
        "{v}"
    );

    // An open server has no administrator: nobody turns anything on.
    let open = server().await;
    let anyone = member(&open, "anyone_off").await;
    assert_eq!(
        error(&archive_admin(&open, &anyone, json!({"mode": "chats"})).await),
        (403, "not_administrator")
    );
}

#[tokio::test]
async fn a_member_keeps_sealed_records_in_a_chain_and_reads_them_back() {
    let (s, admin, guest) = archive_server("chain", true).await;
    let name = "guest_chain";
    for op in ["read", "append"] {
        let body = match op {
            "append" => append_of(name, &[], &[record_bytes(1, 256)]),
            _ => json!({"op": op}),
        };
        assert_eq!(
            error(&archive(&s, &guest, body).await),
            (404, "archive_unknown"),
            "{op}"
        );
    }

    // The first copies of the key open the archive, in the member's turn.
    let (first, second) = ("1".repeat(64), "2".repeat(64));
    let copy = |id: &str, byte: u8| json!({"id": id, "wrapped": base64(&[byte; 72])});
    let keys = |copies: &[Value], turn: &Value| json!({"op": "keys", "keys": copies, "turn": turn});
    let before = archive_turn(&s, &guest).await;
    assert_eq!(before, 0);
    let (status, v) = archive(&s, &guest, keys(&[copy(&first, 9)], &before)).await;
    assert_eq!(status, 200, "{v}");
    let id = archive_told(&s, &guest, name).await;
    let empty = json!({"id": id, "head": 0, "chain": chain_after(name, &[]), "bytes": 0,
        "keys": [copy(&first, 9)]});
    assert_eq!((&v["turn"], &v["archive"]), (&json!(1), &empty));
    // The turn has moved: the same request once more is late, and so is
    // any other made for the turn before.
    for late in [&first, &second] {
        assert_eq!(
            error(&archive(&s, &guest, keys(&[copy(late, 9)], &before)).await),
            (409, "archive_stale")
        );
    }
    // The same copies in the present turn change nothing but the turn.
    let turn = archive_turn(&s, &guest).await;
    let (_, v) = archive(&s, &guest, keys(&[copy(&first, 9)], &turn)).await;
    assert_eq!((&v["turn"], &v["archive"]), (&json!(2), &empty));
    let turn = &v["turn"];
    let five: Vec<Value> = ["1", "2", "3", "4", "5"]
        .iter()
        .map(|id| copy(&id.repeat(64), 1))
        .collect();
    for bad in [
        keys(&[], turn),
        keys(&five, turn),
        keys(&[copy(&first, 9), copy(&first, 9)], turn),
        keys(&[copy(&"1".repeat(63), 9)], turn),
        keys(&[copy(&"A".repeat(64), 9)], turn),
        keys(&[json!({"id": first, "wrapped": ""})], turn),
        keys(&[json!({"id": first, "wrapped": base64(&[9; 129])})], turn),
        keys(&[json!({"id": first, "wrapped": "not base64"})], turn),
        keys(&[copy(&second, 9), json!({"id": first})], turn),
        keys(&[copy(&first, 9)], &Value::Null),
        keys(&[copy(&first, 9)], &json!("2")),
        json!({"op": "keys", "keys": [copy(&first, 9)]}),
        json!({"op": "keys", "keys": [copy(&first, 9)], "turn": turn, "archive": id}),
        json!({"op": "delete"}),
        json!({"op": "delete", "turn": turn, "archive": id}),
        json!({"op": "open"}),
        json!({}),
    ] {
        let answer = archive(&s, &guest, bad.clone()).await;
        assert_eq!(error(&answer), (400, "invalid_envelope"), "{bad}");
    }
    let (_, v) = archive(&s, &guest, json!({"op": "state"})).await;
    assert_eq!((&v["turn"], &v["archive"]), (turn, &empty));

    // Four copies give way to others at once, whatever they were: under an
    // ID that stays, its bytes are the new ones.
    let (status, v) = archive(&s, &guest, keys(&five[..4], turn)).await;
    assert_eq!(status, 200, "{v}");
    assert_eq!(v["archive"]["keys"], json!(five[..4]));
    let brought = [copy(&second, 0), copy(&"6".repeat(64), 6)];
    let request = keys(&brought, &v["turn"]);
    let (status, v) = archive(&s, &guest, request.clone()).await;
    assert_eq!((status, &v["turn"]), (200, &json!(4)));
    assert_eq!(v["archive"]["keys"], json!(brought));
    // What was replaced since does not come back with the request that
    // arrives last.
    let left = [copy(&second, 0)];
    let (_, v) = archive(&s, &guest, keys(&left, &v["turn"])).await;
    assert_eq!(v["archive"]["keys"], json!(left));
    assert_eq!(
        error(&archive(&s, &guest, request).await),
        (409, "archive_stale")
    );
    let (_, v) = archive(&s, &guest, json!({"op": "state"})).await;
    assert_eq!(v["archive"]["keys"], json!(left));

    // Records are appended where the chain stands.
    let records: Vec<Vec<u8>> = (0..5)
        .map(|seed| record_bytes(seed, 256 + 64 * seed as usize))
        .collect();
    let (status, v) = archive(&s, &guest, append_of(name, &[], &records[..2])).await;
    assert_eq!(status, 200, "{v}");
    let counted = |records: &[Vec<u8>]| records.iter().map(|r| r.len() as i64 + 128).sum::<i64>();
    assert_eq!(
        v,
        json!({"head": 2, "chain": chain_after(name, &records[..2]), "bytes": counted(&records[..2]),
            "stored": 2, "full": null})
    );
    // The same request again changes nothing.
    assert_eq!(
        archive(&s, &guest, append_of(name, &[], &records[..2])).await,
        (200, v.clone())
    );
    // Elsewhere than at the head, or on another chain, nothing is taken.
    let mut ahead = append_of(name, &records[..3], &records[3..4]);
    assert_eq!(
        error(&archive(&s, &guest, ahead.clone()).await),
        (409, "archive_stale")
    );
    ahead["position"] = json!(2);
    assert_eq!(
        error(&archive(&s, &guest, ahead).await),
        (409, "archive_stale")
    );
    let other = append_of(name, &[], &[records[0].clone(), records[2].clone()]);
    assert_eq!(
        error(&archive(&s, &guest, other).await),
        (409, "archive_stale")
    );
    let (_, state) = archive(&s, &guest, json!({"op": "state"})).await;
    assert_eq!(state["archive"]["head"], 2);
    // A request that begins below the head with what is stored there adds
    // the rest.
    let (status, v) = archive(&s, &guest, append_of(name, &records[..1], &records[1..])).await;
    assert_eq!(status, 200, "{v}");
    assert_eq!(
        v,
        json!({"head": 5, "chain": chain_after(name, &records), "bytes": counted(&records),
            "stored": 4, "full": null})
    );
    assert_eq!(
        archive_bytes(&s).await,
        (counted(&records), counted(&records))
    );

    for bad in [
        json!({"op": "append", "position": 5, "chain": chain_after(name, &records), "records": []}),
        json!({"op": "append", "position": -1, "chain": chain_after(name, &records), "records": [{"record": base64(&records[0])}]}),
        json!({"op": "append", "position": 5, "chain": "", "records": [{"record": base64(&records[0])}]}),
        json!({"op": "append", "position": 5, "chain": chain_after(name, &records), "records": [{"record": base64(&[1; 255])}]}),
        json!({"op": "append", "position": 5, "chain": chain_after(name, &records), "records": [{"record": base64(&[1; 24577])}]}),
        json!({"op": "append", "position": 5, "chain": chain_after(name, &records), "records": [{"record": base64(&records[0]), "empties": []}]}),
        json!({"op": "append", "position": 5, "chain": chain_after(name, &records), "records": [{"record": base64(&records[0]), "empties": [5]}]}),
        json!({"op": "append", "position": 5, "chain": chain_after(name, &records), "records": [{"record": base64(&records[0]), "empties": [1, 1]}]}),
        json!({"op": "append", "position": 5, "chain": chain_after(name, &records), "records": [{"record": base64(&records[0]), "x": 1}]}),
        json!({"op": "append", "position": 5, "chain": chain_after(name, &records), "records": [[base64(&records[0])]]}),
        json!({"op": "append", "position": 5, "chain": chain_after(name, &records), "records": [[base64(&records[0]), [0]]]}),
        json!({"op": "append", "position": 5, "chain": chain_after(name, &records), "records": [{"record": base64(&records[0]), "empties": null}]}),
        json!({"op": "read", "from": 6}),
        json!({"op": "read", "from": -1}),
        json!({"op": "read", "limit": 0}),
        json!({"op": "read", "limit": 101}),
        json!({"op": "delete", "turn": 0, "all": true}),
    ] {
        let answer = archive(&s, &guest, bad.clone()).await;
        assert_eq!(error(&answer), (400, "invalid_envelope"), "{bad}");
    }

    // Pages, in order, to the head.
    let listed = |from: usize, to: usize| -> Vec<Value> {
        (from..to)
            .map(|at| json!({"position": at, "record": base64(&records[at])}))
            .collect()
    };
    let (status, v) = archive(&s, &guest, json!({"op": "read", "limit": 2})).await;
    assert_eq!(status, 200, "{v}");
    assert_eq!(
        v,
        json!({"head": 5, "chain": chain_after(name, &records), "records": listed(0, 2), "next": 2})
    );
    let (_, v) = archive(&s, &guest, json!({"op": "read", "from": 2})).await;
    assert_eq!(
        (&v["records"], &v["next"]),
        (&json!(listed(2, 5)), &Value::Null)
    );
    let (_, v) = archive(&s, &guest, json!({"op": "read", "from": 5})).await;
    assert_eq!((&v["records"], &v["next"]), (&json!([]), &Value::Null));

    // A page holds 256 KiB of records at most, and always one.
    let big: Vec<Vec<u8>> = (0..12).map(|at| record_bytes(200 + at, 24576)).collect();
    let mut all = records.clone();
    let (status, v) = archive(&s, &guest, append_of(name, &all, &big[..5])).await;
    assert_eq!((status, &v["stored"]), (200, &json!(5)), "{v}");
    all.extend_from_slice(&big[..5]);
    for part in [&big[5..10], &big[10..]] {
        let (status, v) = archive(&s, &guest, append_of(name, &all, part)).await;
        assert_eq!((status, &v["stored"]), (200, &json!(part.len())), "{v}");
        all.extend_from_slice(part);
    }
    let (_, v) = archive(&s, &guest, json!({"op": "read", "from": 5})).await;
    assert_eq!(
        (v["records"].as_array().unwrap().len(), &v["next"]),
        (10, &json!(15))
    );
    let (_, v) = archive(&s, &guest, json!({"op": "read", "from": 4})).await;
    assert_eq!(
        (v["records"].as_array().unwrap().len(), &v["next"]),
        (11, &json!(15)),
        "a small record and ten large ones"
    );
    let (_, v) = archive(&s, &guest, json!({"op": "read", "from": 15})).await;
    assert_eq!(
        (v["records"].as_array().unwrap().len(), &v["next"]),
        (2, &Value::Null)
    );
    let records = all;
    let listed = |from: usize, to: usize| -> Vec<Value> {
        (from..to)
            .map(|at| json!({"position": at, "record": base64(&records[at])}))
            .collect()
    };

    // Nobody reads another member's archive: the administrator has none.
    assert_eq!(
        error(&archive(&s, &admin, json!({"op": "read"})).await),
        (404, "archive_unknown")
    );

    // A linked device has no key of the archive and no way to it.
    let tablet = linked();
    with_devices(&s, &admin, &[&tablet]).await;
    let session = open_session(&s, &tablet.device).await;
    let (status, v) = session_json(
        &s,
        &tablet.device,
        &session,
        "/v3/archive",
        &json!({"op": "state"}),
    )
    .await;
    assert_eq!(error(&(status, v)), (403, "archive_main_only"));
    // Nor is the administrator's linked device the administrator.
    let (status, v) = session_json(
        &s,
        &tablet.device,
        &session,
        "/v3/admin/archive",
        &json!({}),
    )
    .await;
    assert_eq!(error(&(status, v)), (401, "unauthorized"));

    // The person's next phone finds the archive and goes on with it; the
    // replaced one is out.
    let (status, v) = call(&s, &guest.user, &device(), Purpose::Replace, "1", &op()).await;
    assert_eq!(status, 200, "{v}");
    assert_eq!(archive(&s, &guest, json!({"op": "state"})).await.0, 401);
    let moved = recovered(&guest.user);
    s.registry.record(&moved, 2);
    let phone = device();
    let (status, v) = call_at(&s, &moved, &phone, Purpose::Enroll, "0", 2).await;
    assert_eq!(status, 200, "{v}");
    let next = Member {
        session: open_session(&s, &phone).await,
        user: moved,
        device: phone,
    };
    let (status, v) = archive(&s, &next, json!({"op": "state"})).await;
    assert_eq!(status, 200, "{v}");
    assert_eq!(
        v["archive"],
        json!({"id": id, "head": 17, "chain": chain_after(name, &records), "bytes": counted(&records),
            "keys": [{"id": second, "wrapped": base64(&[0; 72])}]})
    );
    let (_, v) = archive(&s, &next, json!({"op": "read", "limit": 5})).await;
    assert_eq!(v["records"], json!(listed(0, 5)));
    let more = [record_bytes(7, 512)];
    let (status, v) = archive(&s, &next, append_of(name, &records, &more)).await;
    assert_eq!((status, &v["head"]), (200, &json!(18)), "{v}");
}

#[tokio::test]
async fn limits_refuse_records_and_never_the_deletion_of_what_an_archive_holds() {
    let (s, admin, guest) = archive_server("full", true).await;
    let name = "guest_full";
    let (_, v) = archive_admin(&s, &admin, json!({"member_mb": 1})).await;
    assert_eq!(v["member_mb"], 1);
    open_archive(&s, &guest, name).await;

    // 1 MiB takes 42 records of 24576 bytes, each counted with 128 more.
    let mut held: Vec<Vec<u8>> = Vec::new();
    let mut full = Value::Null;
    while full.is_null() {
        let batch: Vec<Vec<u8>> = (0..5)
            .map(|at| record_bytes((held.len() + at) as u8, 24576))
            .collect();
        let (status, v) = archive(&s, &guest, append_of(name, &held, &batch)).await;
        assert_eq!(status, 200, "{v}");
        let stored = v["stored"].as_u64().unwrap() as usize;
        held.extend_from_slice(&batch[..stored]);
        assert_eq!(v["head"], held.len());
        assert_eq!(v["chain"], chain_after(name, &held));
        full = v["full"].clone();
        assert!(held.len() <= 42, "{v}");
    }
    assert_eq!((held.len(), &full), (42, &json!("member")));
    // Smaller ones still fit, until the room is less than one of them.
    let small: Vec<Vec<u8>> = (0..29).map(|at| record_bytes(50 + at, 256)).collect();
    let (status, v) = archive(&s, &guest, append_of(name, &held, &small)).await;
    held.extend_from_slice(&small[..28]);
    let counted = 42 * (24576 + 128) + 28 * (256 + 128);
    let filled = json!({"head": 70, "chain": chain_after(name, &held), "bytes": counted, "stored": 28, "full": "member"});
    assert_eq!((status, v), (200, filled));
    assert_eq!(archive_bytes(&s).await, (counted, counted));
    // The answer to a record that finds no room is no failure.
    let (status, v) = archive(&s, &guest, append_of(name, &held, &small[28..])).await;
    assert_eq!(
        (status, v),
        (
            200,
            json!({"head": 70, "chain": chain_after(name, &held), "bytes": counted, "stored": 0, "full": "member"})
        )
    );

    // A deletion of what the archive holds is taken all the same: 128 bytes
    // for each record it empties.
    let emptying = |before: &[Vec<u8>], bytes: &[u8], empties: Value| {
        json!({"op": "append", "position": before.len(), "chain": chain_after(name, before),
            "records": [{"record": base64(bytes), "empties": empties}]})
    };
    let too_long = record_bytes(90, 257);
    let (_, v) = archive(&s, &guest, emptying(&held, &too_long, json!([0, 1]))).await;
    assert_eq!((&v["stored"], &v["full"]), (&json!(0), &json!("member")));
    let deletion = record_bytes(91, 256);
    let (status, v) = archive(&s, &guest, emptying(&held, &deletion, json!([0, 1]))).await;
    assert_eq!(status, 200, "{v}");
    let deleted_at = held.len();
    held.push(deletion.clone());
    let counted = counted - 2 * 24576 + 256 + 128;
    assert_eq!(
        v,
        json!({"head": 71, "chain": chain_after(name, &held), "bytes": counted, "stored": 1, "full": null})
    );
    assert_eq!(archive_bytes(&s).await, (counted, counted));
    // Its retry is the same answer; the same bytes naming other records are
    // not what the archive holds, and empty nothing.
    let mut again = emptying(&held[..deleted_at], &deletion, json!([0, 1]));
    assert_eq!(archive(&s, &guest, again.clone()).await, (200, v));
    for other in [json!([0, 1, 2]), json!([1, 0]), Value::Null] {
        again = emptying(&held[..deleted_at], &deletion, other);
        if again["records"][0]["empties"].is_null() {
            again["records"][0]
                .as_object_mut()
                .unwrap()
                .remove("empties");
        }
        assert_eq!(
            error(&archive(&s, &guest, again).await),
            (409, "archive_stale")
        );
    }
    assert_eq!(archive_bytes(&s).await, (counted, counted));
    // Filled again, a record that names only what is emptied already frees
    // nothing and finds no room; one that empties a record does.
    let mut fill = vec![record_bytes(95, 24576)];
    fill.extend((0..64).map(|at| record_bytes(120 + at, 256)));
    let (_, v) = archive(&s, &guest, append_of(name, &held, &fill[..1])).await;
    assert_eq!((&v["stored"], &v["full"]), (&json!(1), &Value::Null));
    held.extend_from_slice(&fill[..1]);
    let (_, v) = archive(&s, &guest, append_of(name, &held, &fill[1..])).await;
    assert_eq!((&v["stored"], &v["full"]), (&json!(63), &json!("member")));
    held.extend_from_slice(&fill[1..64]);
    again = emptying(&held, &record_bytes(92, 128), json!([0]));
    let (_, v) = archive(&s, &guest, again).await;
    assert_eq!((&v["stored"], &v["full"]), (&json!(0), &json!("member")));
    again = emptying(&held, &record_bytes(92, 128), json!([0, 2]));
    let (_, v) = archive(&s, &guest, again).await;
    assert_eq!((&v["stored"], &v["full"]), (&json!(1), &Value::Null));
    held.push(record_bytes(92, 128));

    // An emptied record keeps its place in the chain and gives its digest.
    let (_, v) = archive(&s, &guest, json!({"op": "read", "limit": 3})).await;
    let digest = |bytes: &[u8]| paranoid_key_protocol::digest(bytes);
    assert_eq!(
        v["records"],
        json!([{"position": 0, "digest": digest(&held[0])}, {"position": 1, "digest": digest(&held[1])},
            {"position": 2, "digest": digest(&held[2])}])
    );
    // A record that empties is never emptied, and a request that asks for
    // it stores nothing, not even what stands before it.
    let before = archive(&s, &guest, json!({"op": "state"})).await.1;
    let both = json!({"op": "append", "position": held.len(), "chain": chain_after(name, &held),
        "records": [{"record": base64(&record_bytes(93, 64)), "empties": [3]},
            {"record": base64(&record_bytes(94, 64)), "empties": [deleted_at]}]});
    assert_eq!(
        error(&archive(&s, &guest, both).await),
        (400, "invalid_envelope")
    );
    assert_eq!(archive(&s, &guest, json!({"op": "state"})).await.1, before);
    // Nor where a record before the wrong one finds no room: the request is
    // checked whole before any of it is stored.
    let (_, v) = archive(
        &s,
        &guest,
        append_of(name, &held, &[record_bytes(96, 24576)]),
    )
    .await;
    assert_eq!((&v["stored"], &v["full"]), (&json!(0), &json!("member")));
    let mixed = json!({"op": "append", "position": held.len(), "chain": chain_after(name, &held),
        "records": [{"record": base64(&record_bytes(93, 64)), "empties": [3]},
            {"record": base64(&record_bytes(96, 24576))},
            {"record": base64(&record_bytes(94, 64)), "empties": [held.len()]}]});
    assert_eq!(
        error(&archive(&s, &guest, mixed).await),
        (400, "invalid_envelope")
    );
    assert_eq!(archive(&s, &guest, json!({"op": "state"})).await.1, before);

    // The whole server has a limit too, and a full disk stops keeping.
    let (_, v) = archive_admin(&s, &admin, json!({"member_mb": 64, "server_mb": 1})).await;
    assert_eq!(v["full"], Value::Null);
    let fill: Vec<Vec<u8>> = (0..5).map(|at| record_bytes(100 + at, 24576)).collect();
    let (_, v) = archive(&s, &guest, append_of(name, &held, &fill)).await;
    let stored = v["stored"].as_u64().unwrap() as usize;
    assert_eq!((stored < 5, &v["full"]), (true, &json!("server")), "{v}");
    held.extend_from_slice(&fill[..stored]);
    // The administrator's own archive finds no room either.
    open_archive(&s, &admin, "admin_full").await;
    let (_, v) = archive(
        &s,
        &admin,
        append_of("admin_full", &[], &[record_bytes(1, 24576)]),
    )
    .await;
    assert_eq!((&v["stored"], &v["full"]), (&json!(0), &json!("server")));
    let (_, v) = archive_admin(&s, &admin, json!({})).await;
    assert_eq!(
        (&v["archives"], &v["full"]),
        (&json!(2), &Value::Null),
        "a small record still fits"
    );
    // Lowering a limit below what is kept deletes nothing.
    let (rows, bytes) = (archive_rows(&s).await, archive_bytes(&s).await);
    let (_, v) = archive_admin(&s, &admin, json!({"member_mb": 1})).await;
    assert_eq!(v["bytes"], bytes.0);
    assert_eq!(
        (archive_rows(&s).await, archive_bytes(&s).await),
        (rows, bytes)
    );
    assert_eq!(bytes.0, bytes.1);

    // A server whose disk is too full keeps nothing new and says so.
    let (db, registry) = (s.db.clone(), s.registry.clone());
    drop(s);
    let timing = paranoid_server::identity_v3::Timing {
        registry_period: std::time::Duration::from_millis(200),
        archive_disk: 0.0,
        ..Default::default()
    };
    let s = serve_timed(db, Some(record_of("admin_full")), registry, timing).await;
    let admin = Member {
        session: open_session(&s, &admin.device).await,
        ..admin
    };
    let (_, v) = archive_admin(&s, &admin, json!({"member_mb": 64, "server_mb": 64})).await;
    assert_eq!(v["full"], "disk");
    let (_, v) = archive(
        &s,
        &admin,
        append_of("admin_full", &[], &[record_bytes(1, 256)]),
    )
    .await;
    assert_eq!((&v["stored"], &v["full"]), (&json!(0), &json!("disk")));
}

#[tokio::test]
async fn an_archive_goes_with_its_member_by_the_members_word_and_after_the_mode() {
    let (s, admin, guest) = archive_server("gone", true).await;
    let other = invited(&s, &admin, "other_gone").await;
    let third = invited(&s, &admin, "third_gone").await;
    let filled =
        |name: &'static str| append_of(name, &[], &[record_bytes(1, 256), record_bytes(2, 300)]);
    for (m, name) in [
        (&guest, "guest_gone"),
        (&other, "other_gone"),
        (&third, "third_gone"),
        (&admin, "admin_gone"),
    ] {
        open_archive(&s, m, name).await;
        let (status, v) = archive(&s, m, filled(name)).await;
        assert_eq!((status, &v["stored"]), (200, &json!(2)), "{v}");
    }
    assert_eq!(archive_rows(&s).await, (4, 4, 8, 0));
    let each = 256 + 300 + 2 * 128;
    assert_eq!(archive_bytes(&s).await, (4 * each, 4 * each));

    // The member's word: gone for every request at once, its records right
    // after.
    let (first, late) = (archive_name("guest_gone"), filled("guest_gone"));
    let mut opened = opening(&s, &guest).await;
    assert_eq!(opened["turn"], 1);
    let delete = json!({"op": "delete", "turn": 1});
    assert_eq!(
        archive(&s, &guest, delete.clone()).await,
        (200, json!({"deleted": true}))
    );
    assert_eq!(
        archive(&s, &guest, json!({"op": "state"})).await.1["archive"],
        Value::Null
    );
    assert_eq!(
        error(&archive(&s, &guest, json!({"op": "read"})).await),
        (404, "archive_unknown")
    );
    assert_eq!(archive_bytes(&s).await, (3 * each, 3 * each));
    for _ in 0..50 {
        if archive_rows(&s).await == (3, 3, 6, 0) {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    assert_eq!(
        archive_rows(&s).await,
        (3, 3, 6, 0),
        "the server sweeps by itself"
    );
    // A new archive of the same member begins anew.
    // The request that opened the deleted archive, arriving once more after
    // the deletion, opens none: the member's turn has moved.
    assert_eq!(
        error(&archive(&s, &guest, opened.clone()).await),
        (409, "archive_stale")
    );
    let (_, v) = archive(&s, &guest, json!({"op": "state"})).await;
    assert_eq!((&v["turn"], &v["archive"]), (&json!(2), &Value::Null));
    opened["turn"] = json!(3);
    assert_eq!(
        error(&archive(&s, &guest, opened).await),
        (409, "archive_stale")
    );
    // A person who changes their mind before the opening got through: the
    // deletion ends the turn also without an archive, and the opening
    // that arrives after it opens none.
    let pending = opening(&s, &guest).await;
    assert_eq!(
        archive(&s, &guest, json!({"op": "delete", "turn": 2})).await,
        (200, json!({"deleted": true}))
    );
    assert_eq!(
        error(&archive(&s, &guest, pending).await),
        (409, "archive_stale")
    );
    assert_eq!(
        archive(&s, &guest, json!({"op": "state"})).await.1["archive"],
        Value::Null
    );
    let second = open_archive(&s, &guest, "guest_gone").await;
    assert_ne!(first, second);
    // What was sent to the earlier one and comes late does not touch it.
    assert_eq!(
        error(&archive(&s, &guest, late).await),
        (409, "archive_stale")
    );
    assert_eq!(
        error(&archive(&s, &guest, delete).await),
        (409, "archive_stale")
    );
    let (status, v) = archive(&s, &guest, filled("guest_gone")).await;
    assert_eq!((status, &v["head"]), (200, &json!(2)), "{v}");

    // The account deleted: the archive goes with it.
    let (status, v) = as_member(
        &s,
        &other,
        "/v3/account/delete",
        json!({"name": "other_gone"}),
    )
    .await;
    assert_eq!((status, v), (200, json!({"deleted": true})));
    paranoid_server::sweep_archives(&s.db).await.unwrap();
    assert_eq!(archive_rows(&s).await, (3, 3, 6, 0));
    assert_eq!(archive_bytes(&s).await, (3 * each, 3 * each));

    // A member the administrator removed: at the next sweep.
    assert_eq!(member_remove(&s, &admin, "third_gone").await.0, 200);
    paranoid_server::sweep_archives(&s.db).await.unwrap();
    assert_eq!(archive_rows(&s).await, (2, 2, 4, 0));
    assert_eq!(archive_bytes(&s).await, (2 * each, 2 * each));

    // Keeping turned off: nothing new is kept, members are told when their
    // archives go, and a deletion is still taken.
    let (status, v) = archive_admin(&s, &admin, json!({"mode": "nothing"})).await;
    assert_eq!(status, 200, "{v}");
    let ends = v["ends"].as_i64().unwrap();
    let now = db_clock(&s).await;
    assert!(
        (now + 7 * 86400 - 5..=now + 7 * 86400).contains(&ends),
        "{v}"
    );
    assert_eq!((&v["mode"], &v["archives"]), (&json!("nothing"), &json!(2)));
    let (_, v) = archive(&s, &guest, json!({"op": "state"})).await;
    assert_eq!(
        (&v["mode"], &v["ends"], &v["archive"]["head"]),
        (&json!("nothing"), &json!(ends), &json!(2))
    );
    let held = [record_bytes(1, 256), record_bytes(2, 300)];
    let (_, v) = archive(
        &s,
        &guest,
        append_of("guest_gone", &held, &[record_bytes(3, 256)]),
    )
    .await;
    assert_eq!((&v["stored"], &v["full"]), (&json!(0), &json!("off")));
    let deletion = json!({"op": "append", "position": 2, "chain": chain_after("guest_gone", &held),
        "records": [{"record": base64(&record_bytes(4, 100)), "empties": [0]}]});
    let (_, v) = archive(&s, &guest, deletion).await;
    assert_eq!((&v["stored"], &v["full"]), (&json!(1), &Value::Null));
    assert_eq!(archive(&s, &guest, json!({"op": "read"})).await.0, 200);
    // A member without an archive is told no end and opens none.
    let late = invited(&s, &admin, "late_gone").await;
    let (_, v) = archive(&s, &late, json!({"op": "state"})).await;
    assert_eq!(
        v,
        json!({"mode": "nothing", "member_mb": 64, "ends": null, "turn": 0, "archive": null})
    );
    let key = opening(&s, &late).await;
    assert_eq!(error(&archive(&s, &late, key).await), (409, "archive_off"));
    // Saying it again does not move the end.
    sqlx::query("UPDATE id_archive_state SET off_since=off_since-3600")
        .execute(&s.db)
        .await
        .unwrap();
    let (_, v) = archive_admin(&s, &admin, json!({"mode": "nothing"})).await;
    assert_eq!(v["ends"], ends - 3600);

    // Turned on again within the 7 days: nothing is deleted.
    let (_, v) = archive_admin(&s, &admin, json!({"mode": "chats"})).await;
    assert_eq!((&v["mode"], &v["ends"]), (&json!("chats"), &Value::Null));
    paranoid_server::sweep_archives(&s.db).await.unwrap();
    assert_eq!(archive_rows(&s).await.0, 2);
    let (_, v) = archive(&s, &guest, json!({"op": "state"})).await;
    assert_eq!(
        (&v["ends"], &v["archive"]["head"]),
        (&Value::Null, &json!(3))
    );

    // Off for 7 days: every archive goes.
    archive_admin(&s, &admin, json!({"mode": "nothing"})).await;
    sqlx::query("UPDATE id_archive_state SET off_since=off_since-7*86400+60")
        .execute(&s.db)
        .await
        .unwrap();
    paranoid_server::sweep_archives(&s.db).await.unwrap();
    assert_eq!(archive_rows(&s).await.0, 2, "a minute is left");
    sqlx::query("UPDATE id_archive_state SET off_since=off_since-60")
        .execute(&s.db)
        .await
        .unwrap();
    assert_eq!(paranoid_server::sweep_archives(&s.db).await.unwrap(), 5);
    assert_eq!(archive_rows(&s).await, (0, 0, 0, 0));
    assert_eq!(archive_bytes(&s).await, (0, 0));
    let (_, v) = archive_admin(&s, &admin, json!({})).await;
    assert_eq!(
        v,
        json!({"version": v["version"], "mode": "nothing", "member_mb": 64, "server_mb": 2048, "ends": null, "archives": 0, "bytes": 0, "full": null})
    );
    // Turned off with no archive there, nothing waits for an end.
    archive_admin(&s, &admin, json!({"mode": "chats"})).await;
    let (_, v) = archive_admin(&s, &admin, json!({"mode": "nothing"})).await;
    assert_eq!(v["ends"], Value::Null);

    // Nor once the last archive that waited is deleted by its member.
    archive_admin(&s, &admin, json!({"mode": "chats"})).await;
    open_archive(&s, &guest, "guest_gone").await;
    let (_, v) = archive_admin(&s, &admin, json!({"mode": "nothing"})).await;
    assert!(v["ends"].is_i64(), "{v}");
    let delete = json!({"op": "delete", "turn": archive_turn(&s, &guest).await});
    assert_eq!(archive(&s, &guest, delete).await.0, 200);
    let (_, v) = archive_admin(&s, &admin, json!({})).await;
    assert_eq!((&v["archives"], &v["ends"]), (&json!(0), &Value::Null));

    // The 7 days over, turning keeping on again saves nothing, also before
    // any sweep; the member's own request finds its archive gone as well.
    // On a server that sweeps nothing by itself: the request does it.
    let (db, registry) = (s.db.clone(), s.registry.clone());
    drop(s);
    let timing = paranoid_server::identity_v3::Timing {
        registry_period: std::time::Duration::from_millis(200),
        archive_disk: 2.0,
        archive_sweeps: false,
        ..Default::default()
    };
    let s = serve_timed(db, Some(record_of("admin_gone")), registry, timing).await;
    let admin = Member {
        session: open_session(&s, &admin.device).await,
        ..admin
    };
    let guest = Member {
        session: open_session(&s, &guest.device).await,
        ..guest
    };
    archive_admin(&s, &admin, json!({"mode": "chats"})).await;
    for late in [false, true] {
        open_archive(&s, &guest, "guest_gone").await;
        let (status, v) = archive(&s, &guest, filled("guest_gone")).await;
        assert_eq!((status, &v["stored"]), (200, &json!(2)), "{v}");
        let stale = opening(&s, &guest).await;
        let (_, off) = archive_admin(&s, &admin, json!({"mode": "nothing"})).await;
        sqlx::query("UPDATE id_archive_state SET off_since=off_since-7*86400")
            .execute(&s.db)
            .await
            .unwrap();
        // What the server holds of the end, read past every request.
        let ended = || async {
            sqlx::query_as::<_, (i64, Option<i64>, i64)>(
                "SELECT epoch,off_since,bytes FROM id_archive_state",
            )
            .fetch_one(&s.db)
            .await
            .unwrap()
        };
        let (epoch, since, _) = ended().await;
        assert!(since.is_some());
        if late {
            // Also when the request that finds it gone is refused.
            assert_eq!(
                error(&archive(&s, &guest, json!({"op": "read"})).await),
                (404, "archive_unknown")
            );
            assert_eq!(ended().await, (epoch + 1, None, 0));
            let (_, v) = archive(&s, &guest, json!({"op": "state"})).await;
            assert_eq!((&v["ends"], &v["archive"]), (&Value::Null, &Value::Null));
            // What was sent to open an archive before that end opens none.
            archive_admin(&s, &admin, json!({"mode": "chats"})).await;
            assert_eq!(
                error(&archive(&s, &guest, stale).await),
                (409, "archive_stale")
            );
        } else {
            // The version is the one read before: no request stands
            // between the end of the time and the refusal.
            let wrong = json!({"mode": "all", "version": off["version"]});
            let refused = archive_admin(&s, &admin, wrong).await;
            assert_eq!(error(&refused), (400, "invalid_envelope"));
            assert_eq!(ended().await, (epoch + 1, None, 0));
            let (_, v) = archive_admin(&s, &admin, json!({})).await;
            assert_eq!((&v["archives"], &v["bytes"]), (&json!(0), &json!(0)));
        }
        let (_, v) = archive_admin(&s, &admin, json!({"mode": "chats"})).await;
        assert_eq!(
            (&v["mode"], &v["archives"], &v["bytes"], &v["ends"]),
            (&json!("chats"), &json!(0), &json!(0), &Value::Null)
        );
        // Its rows are left to the sweep and stand in nobody's way.
        assert_eq!(archive_rows(&s).await.0, 1);
        assert_eq!(archive_bytes(&s).await.0, 0);
    }
    assert_eq!(paranoid_server::sweep_archives(&s.db).await.unwrap(), 4);
    assert_eq!(archive_rows(&s).await, (0, 0, 0, 0));
}

/// The field `archive` of a request that sends a message: `records` at the
/// head of the archive of `name`, which holds `before`; with `sent`, the last
/// one is the record of the message.
fn riding(name: &str, before: &[Vec<u8>], records: &[Vec<u8>], sent: bool) -> Value {
    let mut fields = append_of(name, before, records);
    fields.as_object_mut().unwrap().remove("op");
    fields["sent"] = json!(sent);
    fields
}

/// The answers to `body`, which has no records, with spaces after it up to
/// `most` bytes and up to one more.
async fn at_the_limit(s: &Server, m: &Member, path: &str, body: &Value, most: usize) -> [u16; 2] {
    let mut answers = [0; 2];
    for (over, answer) in answers.iter_mut().enumerate() {
        let mut text = body.to_string();
        text.push_str(&" ".repeat(most + over - text.len()));
        *answer = session_text(s, &m.device, &m.session, path, text).await.0;
    }
    answers
}

/// The messages that wait in the inbox of `m`, by their sequences.
async fn waiting(s: &Server, m: &Member) -> Vec<i64> {
    let page = inbox(s, m, 0).await;
    let messages = page["messages"].as_array().unwrap();
    messages
        .iter()
        .map(|message| message["sequence"].as_i64().unwrap())
        .collect()
}

#[tokio::test]
async fn a_record_is_stored_with_the_message_it_is_of_or_neither_is() {
    let (s, admin, guest) = archive_server("rides", true).await;
    let name = "guest_rides";
    let message = |archive: Value| json!({"id": op(), "recipient": account(&admin), "ciphertext": "AQID", "archive": archive});
    let send = |body: Value| as_member(&s, &guest, "/v2/messages", body);
    let record = |seed: u8| record_bytes(seed, 256);

    // A message without records is as long as it was at most.
    let mut short = message(Value::Null);
    short.as_object_mut().unwrap().remove("archive");
    short["recipient"] = json!(account(&guest));
    let answers = at_the_limit(&s, &admin, "/v2/messages", &short, 24576).await;
    assert_eq!(answers, [200, 400]);

    // Without an archive nothing is stored, the message neither; without the
    // field it goes as ever.
    let first = message(riding(name, &[], &[record(1)], true));
    assert_eq!(error(&send(first.clone()).await), (404, "archive_unknown"));
    assert!(waiting(&s, &admin).await.is_empty());
    let mut plain = message(Value::Null);
    assert_eq!(error(&send(plain.clone()).await), (400, "invalid_envelope"));
    plain.as_object_mut().unwrap().remove("archive");
    let (status, v) = send(plain.clone()).await;
    assert_eq!((status, v.get("archive")), (200, None), "{v}");
    let before = v["sequence"].as_i64().unwrap();

    // The message and its record: the sequence stands beside the record.
    open_archive(&s, &guest, name).await;
    let first = message(riding(name, &[], &[record(1), record(2)], true));
    let (status, v) = send(first.clone()).await;
    assert_eq!(status, 200, "{v}");
    let mut held = vec![record(1), record(2)];
    let sequence = v["sequence"].as_i64().unwrap();
    assert_eq!(
        v,
        json!({"id": first["id"], "sequence": sequence, "archive":
            {"head": 2, "chain": chain_after(name, &held), "bytes": 768, "stored": 2, "full": null}})
    );
    assert_eq!(waiting(&s, &admin).await, [before, sequence]);
    let page = archive(&s, &guest, json!({"op": "read"})).await.1;
    assert_eq!(
        page["records"],
        json!([{"position": 0, "record": base64(&held[0])},
            {"position": 1, "record": base64(&held[1]), "sequence": sequence}])
    );
    // An exact retry is the same answer and stores nothing.
    assert_eq!(send(first.clone()).await, (200, v));
    assert_eq!(waiting(&s, &admin).await, [before, sequence]);
    // Sealed anew at the head after a lost answer, it is no second record.
    let mut anew = first.clone();
    anew["archive"] = riding(name, &held, &[record(9)], true);
    assert_eq!(error(&send(anew).await), (409, "archive_stale"));
    let mut anew = first.clone();
    anew["archive"] = riding(name, &held[..1], &[record(2), record(9)], true);
    assert_eq!(error(&send(anew).await), (409, "archive_stale"));
    assert_eq!(archive_rows(&s).await.2, 2);
    // Also by itself, as a phone that gave the message up would send it.
    let (status, v) = archive(&s, &guest, append_of(name, &[], &held)).await;
    assert_eq!(
        (status, &v["head"], &v["stored"]),
        (200, &json!(2), &json!(2))
    );

    // A list of the fields' values is no message with a record.
    let list = json!([
        op(),
        account(&admin),
        "AQID",
        "call",
        base64(&[1; 80]),
        riding(name, &held, &[record(3)], true)
    ]);
    assert_eq!(error(&send(list).await), (400, "invalid_envelope"));

    // What does not fit the archive refuses the message too: another chain,
    // the record of another message, a request that is not well formed.
    let mut wrong = riding(name, &held, &[record(3)], true);
    wrong["chain"] = json!("0".repeat(64));
    for (archive, refusal) in [
        (wrong, (409, "archive_stale")),
        (
            riding(name, &[], &[record(1), record(2)], true),
            (409, "archive_stale"),
        ),
        (riding(name, &held, &[], true), (400, "invalid_envelope")),
        (
            riding(name, &held, &[record_bytes(3, 255)], true),
            (400, "invalid_envelope"),
        ),
    ] {
        let answer = send(message(archive.clone())).await;
        assert_eq!(error(&answer), refusal, "{archive}");
    }
    assert_eq!(waiting(&s, &admin).await, [before, sequence]);
    // And a refused message stores no record.
    let mut nobody = message(riding(name, &held, &[record(3)], true));
    nobody["recipient"] = json!("ab".repeat(32));
    assert_eq!(error(&send(nobody).await), (400, "invalid_envelope"));
    let mut taken = first.clone();
    taken["ciphertext"] = json!("AQIE");
    taken["archive"] = riding(name, &held, &[record(3)], true);
    assert_eq!(error(&send(taken).await), (409, "idempotency_conflict"));
    assert_eq!(archive_rows(&s).await.2, 2);

    // A message that leaves no record takes others along; one taken before
    // without its record gets it by a retry, under its own sequence.
    let (status, v) = send(message(riding(name, &held, &[record(3)], false))).await;
    assert_eq!((status, &v["archive"]["head"]), (200, &json!(3)), "{v}");
    held.push(record(3));
    plain["archive"] = riding(name, &held, &[record(4)], true);
    let (status, v) = send(plain).await;
    assert_eq!((status, &v["sequence"]), (200, &json!(before)), "{v}");
    held.push(record(4));
    // The message of a deletion: its record empties others and has its
    // sequence, and an emptied record keeps its own.
    let mut deletion = riding(name, &held, &[record_bytes(5, 40)], true);
    deletion["records"][0]["empties"] = json!([1]);
    let (status, v) = send(message(deletion)).await;
    assert_eq!((status, &v["archive"]["stored"]), (200, &json!(1)), "{v}");
    let deleted = v["sequence"].as_i64().unwrap();
    held.push(record_bytes(5, 40));
    let page = archive(&s, &guest, json!({"op": "read"})).await.1;
    let sequences: Vec<&Value> = (0..5).map(|at| &page["records"][at]["sequence"]).collect();
    assert_eq!(
        sequences,
        [
            &Value::Null,
            &json!(sequence),
            &Value::Null,
            &json!(before),
            &json!(deleted)
        ]
    );
    assert!(page["records"][1]["digest"].is_string(), "{page}");

    // A full archive: the message goes, its record does not, and the answer
    // says so. With room again the retry brings the record.
    sqlx::query("UPDATE id_archive_state SET member_bytes=1000")
        .execute(&s.db)
        .await
        .unwrap();
    let late = message(riding(name, &held, &[record(6)], true));
    let count = waiting(&s, &admin).await.len();
    let (status, v) = send(late.clone()).await;
    assert_eq!(
        (status, &v["archive"]["stored"], &v["archive"]["full"]),
        (200, &json!(0), &json!("member")),
        "{v}"
    );
    assert_eq!(waiting(&s, &admin).await.len(), count + 1);
    archive_admin(&s, &admin, json!({"member_mb": 1})).await;
    let (_, again) = send(late).await;
    assert_eq!(again["sequence"], v["sequence"]);
    assert_eq!(
        (&again["archive"]["stored"], &again["archive"]["full"]),
        (&json!(1), &Value::Null)
    );
    held.push(record(6));

    // Room for what an `append` takes, beside the longest message.
    let many: Vec<Vec<u8>> = (0..5).map(|at| record_bytes(20 + at, 24576)).collect();
    let mut big = message(riding(name, &held, &many, true));
    big["ciphertext"] = json!(base64(&[7; 16384]));
    let (status, v) = send(big).await;
    assert_eq!((status, &v["archive"]["stored"]), (200, &json!(5)), "{v}");
    held.extend(many);

    // Keeping turned off: messages go on, records do not. Once the 7 days
    // are over there is no archive, also before anything swept it.
    archive_admin(&s, &admin, json!({"mode": "nothing"})).await;
    let off = message(riding(name, &held, &[record(7)], true));
    let (status, v) = send(off).await;
    assert_eq!((status, &v["archive"]["full"]), (200, &json!("off")), "{v}");
    sqlx::query("UPDATE id_archive_state SET off_since=off_since-7*86400")
        .execute(&s.db)
        .await
        .unwrap();
    let over = message(riding(name, &held, &[record(7)], true));
    assert_eq!(error(&send(over).await), (404, "archive_unknown"));
}

/// The server forgets a message 30 days after its delivery and takes a repeat
/// as a new one: its record in the archive is still the one it has.
#[tokio::test]
async fn a_message_the_server_forgot_gets_no_second_record() {
    let (s, admin, guest) = archive_server("forgot", true).await;
    let name = "guest_forgot";
    open_archive(&s, &guest, name).await;
    let held = [record_bytes(1, 256)];
    let mut message = json!({"id": op(), "recipient": account(&admin), "ciphertext": "AQID",
        "archive": riding(name, &[], &held, true)});
    let send = |body: Value| as_member(&s, &guest, "/v2/messages", body);
    let (status, first) = send(message.clone()).await;
    assert_eq!(status, 200, "{first}");
    let path = format!("/v2/messages?after={}&repeats=1", first["sequence"]);
    let read = session_read(&s, &admin.device, &admin.session, &path).await;
    assert_eq!(read.0, 200);
    sqlx::query("UPDATE ss_messages SET delivered=delivered-31*86400")
        .execute(&s.db)
        .await
        .unwrap();
    let swept = paranoid_server::sweep_message_records(&s.db).await;
    assert_eq!(swept.unwrap(), 1);

    // The exact repeat is taken, and its record is the one that is there.
    let (status, again) = send(message.clone()).await;
    assert_eq!(status, 200, "{again}");
    assert_ne!(again["sequence"], first["sequence"]);
    assert_eq!(again["archive"], first["archive"]);
    // Sealed anew at the head it is no second one.
    message["archive"] = riding(name, &held, &[record_bytes(2, 256)], true);
    assert_eq!(error(&send(message).await), (409, "archive_stale"));
    let page = archive(&s, &guest, json!({"op": "read"})).await.1;
    assert_eq!(
        page["records"],
        json!([{"position": 0, "record": base64(&held[0]), "sequence": first["sequence"]}])
    );
}

#[tokio::test]
async fn records_come_with_a_session_of_the_main_phone_only() {
    let (s, admin, guest) = archive_server("whose", true).await;
    let name = "guest_whose";
    open_archive(&s, &guest, name).await;
    reads_lists(&s, &admin).await;
    let tablet = linked();
    with_devices(&s, &guest, &[&tablet]).await;
    let list = device_list(&guest, 1, &[&tablet], vec![]);
    let to = json!({"account": account(&admin), "list": null});

    // One message for several devices, with one record.
    let tablet_account = tablet.account();
    let mut body = copies(Some(&list), to.clone(), &[account(&admin), &tablet_account]);
    body["archive"] = riding(name, &[], &[record_bytes(1, 256)], true);
    let (status, v) = send_copies(&s, &guest.device, &guest.session, &body).await;
    assert_eq!((status, &v["archive"]["head"]), (200, &json!(1)), "{v}");
    let page = archive(&s, &guest, json!({"op": "read"})).await.1;
    assert_eq!(page["records"][0]["sequence"], v["sequence"]);
    // The message again with other copies is the same message.
    for copy in body["copies"].as_array_mut().unwrap() {
        copy["ciphertext"] = json!("AQID");
    }
    let again = send_copies(&s, &guest.device, &guest.session, &body).await;
    assert_eq!(again, (200, v));
    // For other devices than the newest nothing is stored.
    let held = [record_bytes(1, 256)];
    let mut old = copies(None, to.clone(), &[account(&admin)]);
    old["archive"] = riding(name, &held, &[record_bytes(2, 256)], true);
    let answer = send_copies(&s, &guest.device, &guest.session, &old).await;
    assert_eq!(error(&answer), (409, "devices_changed"));
    old["archive"] = json!([0, "", [], true]);
    let answer = send_copies(&s, &guest.device, &guest.session, &old).await;
    assert_eq!(error(&answer), (400, "invalid_envelope"));
    assert_eq!(archive_rows(&s).await.2, 1);

    // A linked device has no archive to write to: its message with records
    // is refused, and goes without.
    let session = open_session(&s, &tablet.device).await;
    let mut linked = copies(Some(&list), to, &[account(&admin), account(&guest)]);
    linked["archive"] = riding(name, &held, &[record_bytes(2, 256)], true);
    let answer = send_copies(&s, &tablet.device, &session, &linked).await;
    assert_eq!(error(&answer), (403, "archive_main_only"));
    linked.as_object_mut().unwrap().remove("archive");
    let answer = send_copies(&s, &tablet.device, &session, &linked).await;
    assert_eq!(answer.0, 200, "{}", answer.1);
    // Without records a message is as long as it was at most.
    body.as_object_mut().unwrap().remove("archive");
    let answers = at_the_limit(&s, &guest, "/v3/devices/message", &body, 221_184).await;
    assert_eq!(answers, [200, 400]);
}

#[tokio::test]
async fn what_the_phone_received_is_acknowledged_with_its_records() {
    let (s, admin, guest) = archive_server("acks", true).await;
    let name = "guest_acks";
    open_archive(&s, &guest, name).await;
    capable(&s, &[&admin, &guest]).await;
    let create = group_create(
        &admin,
        group_state(&[&admin, &guest], &admin, History::Hidden),
    );
    let group = create.hash().unwrap();
    let (status, v) = groups(&s, &admin, json!({"op": "create", "change": create})).await;
    assert_eq!(status, 200, "{v}");
    // One message is held for the guest, whose phone is not in the group
    // yet, and one of the group and a direct one come to the inbox.
    let (status, v) = group_send(&s, &group, &group, &admin, b"held").await;
    assert_eq!(status, 200, "{v}");
    let held_at = v["sequence"].as_i64().unwrap();
    // A phone that has not acknowledged its welcome cannot have what is held
    // for it, whatever it says.
    archive_admin(&s, &admin, json!({"mode": "nothing"})).await;
    let mut early = append_of(name, &[], &[record_bytes(1, 256)]);
    early["held"] = json!({"group": group, "after": held_at});
    let (status, v) = archive(&s, &guest, early).await;
    assert_eq!((status, &v["full"]), (200, &json!("off")), "{v}");
    archive_admin(&s, &admin, json!({"mode": "chats"})).await;
    groups(&s, &guest, json!({"op": "ack", "group": group})).await;
    let (_, v) = group_send(&s, &group, &group, &admin, b"open").await;
    let open_at = v["sequence"].as_i64().unwrap();
    let body = json!({"id": op(), "recipient": account(&guest), "ciphertext": "AQID"});
    let (_, v) = as_member(&s, &admin, "/v2/messages", body).await;
    let direct_at = v["sequence"].as_i64().unwrap();
    assert_eq!(waiting(&s, &guest).await, [open_at, direct_at]);
    let still_held = || async {
        let answer = groups(&s, &guest, json!({"op": "held", "group": group})).await;
        assert_eq!(answer.0, 200, "{}", answer.1);
        answer.1["messages"].as_array().unwrap().len()
    };
    assert_eq!(still_held().await, 1);

    // Records that do not fit the chain acknowledge nothing.
    let records = [record_bytes(1, 256), record_bytes(2, 256)];
    let mut body = append_of(name, &[], &records);
    body["after"] = json!(direct_at);
    body["held"] = json!({"group": group, "after": held_at});
    let mut wrong = body.clone();
    wrong["chain"] = json!("0".repeat(64));
    assert_eq!(
        error(&archive(&s, &guest, wrong).await),
        (409, "archive_stale")
    );
    for (field, value) in [
        ("after", json!(-1)),
        ("held", json!({"group": group, "after": -1})),
        ("held", json!({"group": "x", "after": 1})),
        ("held", json!([group, 1])),
        ("sent", json!(true)),
    ] {
        let mut wrong = body.clone();
        wrong[field] = value;
        assert_eq!(
            error(&archive(&s, &guest, wrong.clone()).await),
            (400, "invalid_envelope"),
            "{wrong}"
        );
    }
    assert_eq!(waiting(&s, &guest).await, [open_at, direct_at]);
    assert_eq!(still_held().await, 1);

    // The records and the acknowledgement in one request; its retry too.
    for _ in 0..2 {
        let (status, v) = archive(&s, &guest, body.clone()).await;
        assert_eq!((status, &v["stored"]), (200, &json!(2)), "{v}");
        assert!(waiting(&s, &guest).await.is_empty());
        assert_eq!(still_held().await, 0);
    }
    let kept: i64 = sqlx::query_scalar("SELECT (SELECT count(*) FROM gr_messages WHERE ciphertext IS NOT NULL)+(SELECT count(*) FROM ss_messages WHERE ciphertext IS NOT NULL)")
        .fetch_one(&s.db)
        .await
        .unwrap();
    assert_eq!(kept, 0, "nobody else waits for them");

    // A group message with its record; without a fitting one, neither.
    let head = group.clone();
    let roster = roster_now(&s, &guest, &group).await;
    let (id, ciphertext) = group_frame(&group, &head, &roster, &guest, b"mine");
    let mut body = json!({"op": "send", "group": group, "id": id, "ciphertext": ciphertext,
        "archive": riding(name, &[], &[record_bytes(3, 256)], true)});
    assert_eq!(
        error(&groups(&s, &guest, body.clone()).await),
        (409, "archive_stale")
    );
    assert!(waiting(&s, &admin).await.is_empty());
    body["archive"] = riding(name, &records, &[record_bytes(3, 256)], true);
    let sent = groups(&s, &guest, body.clone()).await;
    assert_eq!(
        (sent.0, &sent.1["archive"]["head"]),
        (200, &json!(3)),
        "{}",
        sent.1
    );
    assert_eq!(groups(&s, &guest, body).await, sent);
    let page = archive(&s, &guest, json!({"op": "read", "from": 2}))
        .await
        .1;
    assert_eq!(page["records"][0]["sequence"], sent.1["sequence"]);
    assert_eq!(waiting(&s, &admin).await.len(), 1);
    // Any other request to the groups is as long as it was at most.
    let ack = json!({"op": "ack", "group": group});
    let answers = at_the_limit(&s, &guest, "/v2/groups", &ack, 65536).await;
    assert_eq!(answers, [200, 400]);

    // A full archive holds no acknowledgement back.
    archive_admin(&s, &admin, json!({"mode": "nothing"})).await;
    let body = json!({"id": op(), "recipient": account(&guest), "ciphertext": "AQID"});
    let (_, v) = as_member(&s, &admin, "/v2/messages", body).await;
    let mut held = records.to_vec();
    held.push(record_bytes(3, 256));
    let mut body = append_of(name, &held, &[record_bytes(4, 256)]);
    body["after"] = v["sequence"].clone();
    let (status, v) = archive(&s, &guest, body).await;
    assert_eq!(
        (status, &v["stored"], &v["full"]),
        (200, &json!(0), &json!("off")),
        "{v}"
    );
    assert!(waiting(&s, &guest).await.is_empty());
}

/// The operator's command deletes the records of the archive it deleted, and
/// leaves those of others that wait to the server.
#[tokio::test]
async fn account_delete_sees_to_the_archive_of_its_account_alone() {
    let (s, admin, guest) = archive_server("cli", true).await;
    for (m, name) in [(&admin, "admin_cli"), (&guest, "guest_cli")] {
        open_archive(&s, m, name).await;
        let filled = append_of(name, &[], &[record_bytes(1, 256)]);
        assert_eq!(archive(&s, m, filled).await.0, 200);
    }
    let database: String = sqlx::query_scalar("SELECT current_database()")
        .fetch_one(&s.db)
        .await
        .unwrap();
    let url = std::env::var("PARANOID_TEST_DATABASE_URL")
        .unwrap()
        .replace("/postgres?", &format!("/{database}?"));
    // Records of an archive that went before and were not swept yet.
    sqlx::raw_sql("INSERT INTO id_archive_gone VALUES(999999); INSERT INTO id_archive_records(archive,position,digest,record) VALUES(999999,0,sha256('x'),'x')")
        .execute(&s.db)
        .await
        .unwrap();
    let run = |name: &'static str| {
        let output = std::process::Command::new(env!("CARGO_BIN_EXE_paranoid-server"))
            .args(["account-delete", name])
            .env_clear()
            .env("PARANOID_DATABASE_URL", &url)
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        assert!(output.stderr.is_empty(), "{output:?}");
        serde_json::from_slice::<Value>(&output.stdout).unwrap()
    };
    assert_eq!(
        run("nobody_cli"),
        json!({"name": "nobody_cli", "deleted": false})
    );
    assert_eq!(archive_rows(&s).await, (2, 2, 3, 1));
    assert_eq!(
        run("guest_cli"),
        json!({"name": "guest_cli", "deleted": true})
    );
    assert_eq!(archive_rows(&s).await, (1, 1, 2, 1));
    paranoid_server::sweep_archives(&s.db).await.unwrap();
    assert_eq!(archive_rows(&s).await, (1, 1, 1, 0));
}
