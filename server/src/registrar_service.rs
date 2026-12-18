//! `paranoid-registrar`: the nickname registrar as a program of its own
//! (ADR-0049). It serves the four registrar routes and nothing else, with
//! the rules, limits and key of the registrar a chat server can carry
//! (`registrar`), keeps its ledger in a database of its own, terminates TLS
//! itself on each of its entrances, and drains on `SIGUSR1`
//! (`registrar::drain_on_signal`).
use crate::entrance;
use std::{env, net::SocketAddr, time::Duration};

/// Requests a second the registrar takes in, all addresses together; one
/// address may bring half of them (`ingress`). A phone sends a few requests
/// for one registration, change or photo.
const REQUESTS_PER_SECOND: u32 = 20;
/// Sockets open at once, all addresses together, and from one address: a
/// phone needs one, and many phones may share an address.
const SOCKETS: usize = 256;
const SOCKETS_PER_ADDRESS: usize = 32;
/// The age at which a socket retires.
const SOCKET_SECONDS: u64 = 120;
/// How long a stop (`SIGTERM`) waits for the answers in progress: longer
/// than any request may take (`request_seconds`).
const STOP_SECONDS: u64 = 15;
/// The PostgreSQL advisory lock that one registrar holds in its database,
/// next to its lock file (`self_service::process_guard`).
const ADVISORY_LOCK: i64 = 0x7061_7261_6e72_6567;

/// Runs the registrar until it fails; the configuration is in the
/// environment (`docs/api/server.md`, `paranoid-registrar`).
pub async fn run() -> Result<(), Box<dyn std::error::Error>> {
    if env::args().len() > 1 {
        return Err("paranoid-registrar takes no arguments".into());
    }
    let local = match env::var("PARANOID_MODE").as_deref() {
        Ok("registrar") => false,
        Ok("registrar-local") => true,
        _ => return Err("PARANOID_MODE must be registrar or registrar-local".into()),
    };
    let tls = entrance::tls().await?;
    let address: SocketAddr = env::var("PARANOID_BIND")?.parse()?;
    let allowed = if local {
        entrance::local_bind_allowed(address)
    } else {
        entrance::public_bind_allowed(address, env::var("PARANOID_REVIEWED_IP").ok().as_deref())
    };
    if !allowed {
        return Err("bind address not allowed".into());
    }
    let standard = entrance::bind_standard(address, local)?;
    let keypair = env::var_os("PARANOID_REGISTRAR_KEYPAIR_FILE")
        .map(std::path::PathBuf::from)
        .ok_or("PARANOID_REGISTRAR_KEYPAIR_FILE required")?;
    let limit = |name: &str| crate::registrar::configured_limit(true, name, env::var(name));
    let per_hour = limit("PARANOID_REGISTRAR_PER_HOUR")?;
    let per_day = limit("PARANOID_REGISTRAR_PER_DAY")?;
    let network = crate::identity_v3::network_from_env()?;
    let rpc = env::var("PARANOID_REGISTRY_RPC").unwrap_or_else(|_| network.rpc.to_owned());
    let options: sqlx::postgres::PgConnectOptions = env::var("PARANOID_DATABASE_URL")?.parse()?;
    if options.get_socket().is_none() || !crate::development_database_allowed(&options, false) {
        return Err("private database required".into());
    }
    // Exactly one registrar signs from a ledger: a lock file next to the
    // database's socket, and a lock in the database itself.
    let _process_guard = crate::self_service::process_guard(&options, "paranoid-registrar.lock")?;
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(4)
        .acquire_timeout(Duration::from_secs(5))
        .connect_with(options)
        .await?;
    let _advisory_guard = {
        let mut connection = pool.acquire().await?;
        let locked: bool = sqlx::query_scalar("SELECT pg_try_advisory_lock($1)")
            .bind(ADVISORY_LOCK)
            .fetch_one(&mut *connection)
            .await?;
        if !locked {
            return Err("another registrar holds this ledger".into());
        }
        connection
    };
    // Its own database, never a chat server's: a chat server with a
    // registrar key would sign from the same ledger beside it. The ledger
    // is laid out under the lock a chat server's schema is laid out under,
    // so a database gets one or the other.
    {
        let mut tx = pool.begin().await?;
        // The check below must see what a transaction that held the lock
        // before has committed.
        sqlx::query("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
            .execute(&mut *tx)
            .await?;
        sqlx::query("SELECT pg_advisory_xact_lock($1)")
            .bind(crate::SCHEMA_LOCK)
            .execute(&mut *tx)
            .await?;
        let chat_server: bool =
            sqlx::query_scalar("SELECT to_regclass('public.id_meta') IS NOT NULL")
                .fetch_one(&mut *tx)
                .await?;
        if chat_server {
            return Err("a chat server's database is not a registrar's".into());
        }
        sqlx::raw_sql(crate::registrar::LEDGER_SCHEMA)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
    }
    let registrar = std::sync::Arc::new(
        crate::registrar::open(&keypair, network, &rpc, pool, per_hour, per_day, local).await?,
    );
    crate::registrar::drain_on_signal(registrar.clone())?;
    let app = entrance::admitted(
        crate::registrar::router(registrar),
        crate::ingress::Ingress::new(REQUESTS_PER_SECOND, REQUESTS_PER_SECOND),
    );
    let accept = crate::limited_accept::LimitedAccept::with_limits(
        axum_server::tls_rustls::RustlsAcceptor::new(tls),
        Duration::from_secs(SOCKET_SECONDS),
        SOCKETS,
        SOCKETS_PER_ADDRESS,
    );
    // A stop takes no new connection and lets the answers in progress,
    // signatures included, reach their phones first.
    let handle = axum_server::Handle::new();
    let mut stopped = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let stopping = handle.clone();
    tokio::spawn(async move {
        if stopped.recv().await.is_some() {
            eprintln!("registrar stopping: finishing the answers in progress");
            stopping.graceful_shutdown(Some(Duration::from_secs(STOP_SECONDS)));
        }
    });
    let first = std::net::TcpListener::bind(address)?;
    entrance::serve(app, accept, first, standard, Some(handle)).await
}
