//! Shared setup for integration tests of the transport in `identity-v3` mode.
//!
//! Accounts are normally created by the dual-proof identity commit, which is
//! tested in `identity_v3.rs`. Transport tests only need existing accounts, so
//! `seed` writes an active account and device binding directly; every request
//! still goes through the real challenge, device proof and binding checks.
#![allow(dead_code)]
use paranoid_key_protocol::Identity;
use sqlx::{postgres::PgPoolOptions, PgPool};
use std::{
    collections::HashMap,
    sync::{Arc, Mutex, OnceLock},
};

pub const PIN: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

/// A fresh database with the identity-v3 schema for `realm`, and its URL.
pub async fn database(prefix: &str, realm: &str) -> (PgPool, String) {
    let base = std::env::var("PARANOID_TEST_DATABASE_URL").unwrap();
    let admin = PgPoolOptions::new()
        .max_connections(1)
        .connect(&base)
        .await
        .unwrap();
    let name = format!("{prefix}_{}", uuid::Uuid::new_v4().simple());
    sqlx::QueryBuilder::<sqlx::Postgres>::new("CREATE DATABASE ")
        .push(&name)
        .build()
        .execute(&admin)
        .await
        .unwrap();
    admin.close().await;
    let url = base.replace("/postgres?", &format!("/{name}?"));
    let pool = PgPoolOptions::new()
        .max_connections(4)
        .connect(&url)
        .await
        .unwrap();
    paranoid_server::identity_v3::initialize(
        &pool,
        realm,
        PIN,
        &paranoid_key_protocol::network::DEVNET,
    )
    .await
    .unwrap();
    (pool, url)
}

/// A registry that knows no names: transport tests never commit identities.
pub struct NoRegistry;
impl paranoid_server::identity_v3::RegistryVerifier for NoRegistry {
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
}

/// The identity-v3 router over `db`, with optional TURN and push.
pub async fn app(
    db: &PgPool,
    turn: Option<paranoid_server::self_service::TurnConfig>,
    push: Option<paranoid_server::self_service::PushConfig>,
) -> axum::Router {
    paranoid_server::identity_v3::app(db.clone(), turn, push, Arc::new(NoRegistry))
        .await
        .unwrap()
}

/// The identity-v3 router with shortened transport timing.
pub async fn app_with_timing(
    db: &PgPool,
    timing: paranoid_server::identity_v3::Timing,
) -> axum::Router {
    paranoid_server::identity_v3::app_with_timing(
        db.clone(),
        None,
        None,
        Arc::new(NoRegistry),
        timing,
    )
    .await
    .unwrap()
}

fn pools() -> &'static Mutex<HashMap<String, PgPool>> {
    static POOLS: OnceLock<Mutex<HashMap<String, PgPool>>> = OnceLock::new();
    POOLS.get_or_init(Default::default)
}

/// Serve `router` on a loopback port; remembers `db` for `register(url)`.
pub async fn serve(db: &PgPool, router: axum::Router) -> (String, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    pools().lock().unwrap().insert(url.clone(), db.clone());
    (
        url,
        tokio::spawn(async move { axum::serve(listener, router).await.unwrap() }),
    )
}

/// Write `i` as an active account with its device binding.
pub async fn seed(db: &PgPool, i: &Identity) {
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
}

/// Seed `i` into the database behind a server started with `serve`.
pub async fn seed_at(url: &str, i: &Identity) {
    let db = pools()
        .lock()
        .unwrap()
        .get(url)
        .cloned()
        .expect("served by common::serve");
    seed(&db, i).await;
}
