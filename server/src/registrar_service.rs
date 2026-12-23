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
    let arguments: Vec<String> = env::args().skip(1).collect();
    match arguments.as_slice() {
        [] => {}
        [command] if command == "create-ledger" => return create_ledger().await,
        _ => return Err("paranoid-registrar takes no arguments, or create-ledger".into()),
    }
    let local = match env::var("PARANOID_MODE").as_deref() {
        Ok("registrar") => false,
        Ok("registrar-local") => true,
        _ => return Err("PARANOID_MODE must be registrar or registrar-local".into()),
    };
    // `SIGHUP` loads a renewed certificate from the same files without a
    // restart, so that no blockhash handed out is lost; a file that does not
    // load leaves the one in use. Taken first, so that the signal never ends
    // the process once it runs.
    let mut hangup = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())?;
    let tls = entrance::tls().await?;
    let reloading = tls.clone();
    tokio::spawn(async move {
        while hangup.recv().await.is_some() {
            match entrance::tls().await {
                Ok(fresh) => {
                    reloading.reload_from_config(fresh.get_inner());
                    eprintln!("registrar certificate reloaded");
                }
                Err(_) => eprintln!("registrar certificate not reloaded: keeping the one in use"),
            }
        }
    });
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
    // The ledger is made once, by `create-ledger`, never at a start: a
    // database restored without it would otherwise start an empty history
    // under the same key.
    {
        let mut tx = pool.begin().await?;
        match ledger(&mut tx).await? {
            Ledger::Whole => {}
            Ledger::ChatServer => {
                return Err("a chat server's database is not a registrar's".into())
            }
            Ledger::Missing | Ledger::Partial => return Err(
                "no whole ledger in this database: restore it, or run create-ledger on a new one"
                    .into(),
            ),
        }
        tx.commit().await?;
    }
    let registrar = std::sync::Arc::new(
        crate::registrar::open(
            &keypair, network, &rpc, pool, per_hour, per_day, local, false,
        )
        .await?,
    );
    crate::registrar::drain_on_signal(registrar.clone())?;
    let working = registrar.clone();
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
    let served = entrance::serve(app, accept, first, standard, Some(handle)).await;
    // What a request still does after its answer (a completion the
    // registrar sends itself) is given the same time to end.
    let until = std::time::Instant::now() + Duration::from_secs(STOP_SECONDS);
    while working.in_flight() > 0 && std::time::Instant::now() < until {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    served
}

/// What a registrar's database holds.
enum Ledger {
    /// A chat server's schema: never a registrar's ledger.
    ChatServer,
    /// Neither ledger table.
    Missing,
    /// One of the two ledger tables.
    Partial,
    /// Both ledger tables.
    Whole,
}

/// Reads what the database holds, under the lock a chat server's schema is
/// laid out under, so that a database gets one or the other.
async fn ledger(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
) -> Result<Ledger, Box<dyn std::error::Error>> {
    // The checks below must see what a transaction that held the lock before
    // has committed.
    sqlx::query("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
        .execute(&mut **tx)
        .await?;
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(crate::SCHEMA_LOCK)
        .execute(&mut **tx)
        .await?;
    let (chat_server, signed, profiles): (bool, bool, bool) = sqlx::query_as(
        "SELECT to_regclass('public.id_meta') IS NOT NULL, \
                to_regclass('public.registrar_signed') IS NOT NULL, \
                to_regclass('public.registrar_profile_signed') IS NOT NULL",
    )
    .fetch_one(&mut **tx)
    .await?;
    Ok(match (chat_server, signed, profiles) {
        (true, _, _) => Ledger::ChatServer,
        (false, true, true) => Ledger::Whole,
        (false, false, false) => Ledger::Missing,
        _ => Ledger::Partial,
    })
}

/// `paranoid-registrar create-ledger`: lays out both ledger tables in a new
/// database of its own (`PARANOID_DATABASE_URL`), once. A database that
/// already holds the whole ledger is left as it is; one with a part of it, or
/// a chat server's, is refused.
async fn create_ledger() -> Result<(), Box<dyn std::error::Error>> {
    let options: sqlx::postgres::PgConnectOptions = env::var("PARANOID_DATABASE_URL")?.parse()?;
    if options.get_socket().is_none() || !crate::development_database_allowed(&options, false) {
        return Err("private database required".into());
    }
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .connect_with(options)
        .await?;
    let mut tx = pool.begin().await?;
    match ledger(&mut tx).await? {
        Ledger::Whole => {}
        Ledger::Missing => {
            sqlx::raw_sql(crate::registrar::LEDGER_SCHEMA)
                .execute(&mut *tx)
                .await?;
        }
        Ledger::ChatServer => return Err("a chat server's database is not a registrar's".into()),
        Ledger::Partial => return Err("a part of a ledger is there: restore it".into()),
    }
    tx.commit().await?;
    Ok(())
}
