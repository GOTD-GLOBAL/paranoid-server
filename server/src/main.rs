use sqlx::postgres::PgPoolOptions;
use std::{env, net::SocketAddr, time::Duration};

use paranoid_server::entrance;

#[tokio::main]
async fn main() {
    if run().await.is_err() {
        // Never print connection strings, credentials, request payloads or raw DB errors.
        eprintln!("ParanoID server could not start or stopped with an error");
        std::process::exit(1);
    }
}

/// The server's database for an operator command, next to the running server.
async fn operator_pool() -> Result<sqlx::PgPool, Box<dyn std::error::Error>> {
    let options: sqlx::postgres::PgConnectOptions = env::var("PARANOID_DATABASE_URL")?.parse()?;
    if options.get_socket().is_none()
        || !paranoid_server::development_database_allowed(&options, false)
    {
        return Err("private local database required".into());
    }
    Ok(sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .connect_with(options)
        .await?)
}

/// What this host is taken for: measured, or named by the operator
/// (`PARANOID_PEOPLE`), within the files it may hold open.
fn capacity_of(
    hardware: paranoid_server::capacity::Hardware,
) -> Result<paranoid_server::capacity::Capacity, Box<dyn std::error::Error>> {
    Ok(match env::var("PARANOID_PEOPLE") {
        Err(_) => paranoid_server::capacity::Capacity::of(hardware),
        Ok(value) => match value.parse::<usize>() {
            Ok(people) if (1..=paranoid_server::capacity::MOST).contains(&people) => {
                paranoid_server::capacity::Capacity::named(people, hardware)
            }
            _ => return Err("invalid PARANOID_PEOPLE".into()),
        },
    })
}

async fn run() -> Result<(), Box<dyn std::error::Error>> {
    match env::args().nth(1).as_deref() {
        Some("voice-turn-capabilities") => {
            println!(
                "{}",
                serde_json::json!({"api":1,"issuer":"signed-session-turn-v1"})
            );
            return Ok(());
        }
        // The build number, for the root helper of the host (ADR-0028): it
        // asks the installed server before it lets an update replace it.
        // What this host is taken for (`capacity`): its measured hardware
        // and the people it serves.
        Some("capacity") if env::args().len() == 2 => {
            let capacity = capacity_of(paranoid_server::capacity::hardware())?;
            println!(
                "{}",
                serde_json::json!({
                    "people": capacity.people,
                    "online": capacity.online(),
                    "bound": capacity.bound.name(),
                    "cores": capacity.hardware.cores,
                    "speed": (capacity.hardware.speed * 100.0).round() / 100.0,
                    "verifications": capacity.hardware.verifications.round(),
                    "memory": capacity.hardware.memory,
                    "descriptors": capacity.hardware.descriptors,
                    "sockets": capacity.sockets(),
                })
            );
            return Ok(());
        }
        Some("release") if env::args().len() == 2 => {
            println!("{}", paranoid_server::RELEASE);
            return Ok(());
        }
        Some("identity-v3-init") => return paranoid_server::identity_v3::init_cli().await,
        Some("account-delete") => {
            let name = env::args()
                .nth(2)
                .ok_or("usage: account-delete <nickname>")?;
            if env::args().nth(3).is_some() {
                return Err("usage: account-delete <nickname>".into());
            }
            return paranoid_server::account_deletion::delete_cli(&name).await;
        }
        Some("reports") if env::args().len() == 2 => {
            paranoid_server::reports::each(&operator_pool().await?, 100, |report| {
                println!("{report}")
            })
            .await?;
            return Ok(());
        }
        Some("ban") if env::args().len() == 3 => {
            let name = env::args().nth(2).unwrap_or_default();
            if !paranoid_server::reports::ban(&operator_pool().await?, &name).await? {
                return Err(format!("no member {name}").into());
            }
            println!("banned {name}");
            return Ok(());
        }
        // For the installer: whether the server would accept this administrator.
        // ADR-0028: one signed command of the administrator, read from the
        // connection systemd hands over, run as root by the helper unit.
        Some("maintain") if env::args().len() == 2 => {
            use std::io::Write;
            // The whole request has ten seconds, by one monotonic clock that
            // starts here.
            let started = std::time::Instant::now();
            let elapsed = || started.elapsed();
            let read = paranoid_server::helper::read_request_and_rest(
                &mut paranoid_server::helper::Connection,
                &elapsed,
                paranoid_server::helper::REQUEST_TIME,
            );
            // The clock is read once the whole request is here: a command held
            // back on an open connection is as old as it is.
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)?
                .as_secs() as i64;
            let config = paranoid_server::helper::Config::from_env();
            // The answer goes before the action: a restart, a reboot or an
            // update ends the one who asked.
            let reply = |answer: String| -> std::io::Result<()> {
                let mut out = std::io::stdout().lock();
                writeln!(out, "{answer}")?;
                out.flush()?;
                drop(out);
                paranoid_server::helper::hang_up();
                Ok(())
            };
            // A request that did not arrive whole and in time, or a helper
            // without its key, is refused like any other: nothing is run.
            let (line, rest, config) = match (read, config) {
                (Ok((line, rest)), Ok(config)) => (line, rest, config),
                (Err(code), _) | (_, Err(code)) => {
                    reply(paranoid_server::helper::answer::<()>(&Err(code)))?;
                    return Ok(());
                }
            };
            if paranoid_server::helper::is_update(&line) {
                // The order, then its payload on the same connection: the
                // answer says that the helper holds exactly what was signed.
                // One update at a time: the lock is taken before the order
                // is looked at and held until the update is installed, so no
                // other connection touches the payload this one verified.
                let accepted = paranoid_server::helper::update_lock(&config).and_then(|lock| {
                    let update = paranoid_server::helper::accept_update(&line, &config, now)?;
                    let payload = paranoid_server::helper::receive_payload(
                        &mut paranoid_server::helper::Connection,
                        rest,
                        &update,
                        &config,
                        &elapsed,
                        paranoid_server::helper::REQUEST_TIME
                            + paranoid_server::helper::PAYLOAD_TIME,
                    )?;
                    Ok((update, payload, lock))
                });
                if accepted.is_err() {
                    // The sender may still be writing the payload: take it
                    // off the connection, or the refusal is lost with it.
                    paranoid_server::helper::discard_rest(
                        &mut paranoid_server::helper::Connection,
                        &elapsed,
                        paranoid_server::helper::REQUEST_TIME
                            + paranoid_server::helper::PAYLOAD_TIME,
                    );
                }
                reply(paranoid_server::helper::answer(&accepted))?;
                if let Ok((update, payload, lock)) = accepted {
                    paranoid_server::helper::perform_update(&update, &payload, &config, now);
                    drop(lock);
                }
                return Ok(());
            }
            // A restart, a reboot or a cleanup holds the update's lock until
            // it is done: none runs under an installation, and no update
            // begins under one of them.
            let accepted = paranoid_server::helper::accept_held(&line, &config, now);
            reply(paranoid_server::helper::answer(&accepted))?;
            if let Ok((command, held)) = accepted {
                paranoid_server::helper::perform(&command, &config, now);
                drop(held);
            }
            return Ok(());
        }
        // ADR-0028: what the administration key's SSH login runs when the
        // server does not answer. The same signed requests as `maintain`,
        // read from standard input, with the end of each told to the phone.
        Some("repair") if env::args().len() == 2 => {
            let started = std::time::Instant::now();
            let clock = || {
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_or(0, |since| since.as_secs() as i64)
            };
            paranoid_server::helper::repair(
                &mut paranoid_server::helper::Input,
                &mut std::io::stdout().lock(),
                &|| {
                    paranoid_server::helper::Config::from_file(std::path::Path::new(
                        paranoid_server::helper::CONFIGURATION,
                    ))
                },
                &|| started.elapsed(),
                &clock,
            )?;
            return Ok(());
        }
        // ADR-0028: make root's `authorized_keys` agree with the server's
        // administration key. Run by `paranoid-administrator-login.service`,
        // which the installer starts: the installer itself may be running
        // inside the helper's unit, where root's home is out of reach.
        Some("administrator-login") if env::args().len() == 2 => {
            let done = paranoid_server::helper::write_login(
                std::path::Path::new(paranoid_server::helper::CONFIGURATION),
                std::path::Path::new(paranoid_server::helper::ROOT_KEYS),
            )?;
            println!("{done}");
            return Ok(());
        }
        // For the installer: the line of root's `authorized_keys` for an
        // administration key.
        Some("authorized-key") if env::args().len() == 3 => {
            let key = env::args().nth(2).unwrap_or_default();
            let line = paranoid_server::helper::authorized_key(&key)
                .ok_or("an administration key is 64 lowercase hex digits")?;
            println!("{line}");
            return Ok(());
        }
        Some("check-administrator") => {
            let owner = env::args().nth(2).ok_or("owner address required")?;
            paranoid_server::identity_v3::administrator(&owner)?;
            return Ok(());
        }
        Some(_) => return Err("unknown command".into()),
        None => {}
    }
    let local = match env::var("PARANOID_MODE").as_deref() {
        Ok("identity-v3") => false,
        Ok("identity-v3-local") => true,
        _ => return Err("PARANOID_MODE must be identity-v3 or identity-v3-local".into()),
    };
    // Test-only shortening of timeouts, accepted only in the loopback mode.
    let seconds = |name: &str, default: u64| -> Result<Duration, Box<dyn std::error::Error>> {
        match env::var(name) {
            Err(_) => Ok(Duration::from_secs(default)),
            Ok(_) if !local => Err(format!("{name} is local-only").into()),
            Ok(value) => match value.parse::<u64>() {
                Ok(n) if (1..=default).contains(&n) => Ok(Duration::from_secs(n)),
                _ => Err(format!("invalid {name}").into()),
            },
        }
    };
    // The limits follow from what this host serves (`capacity`): measured
    // here, or named by the operator.
    let hardware = paranoid_server::capacity::hardware();
    let capacity = capacity_of(hardware)?;
    let defaults = paranoid_server::identity_v3::Timing::for_capacity(capacity);
    let timing = paranoid_server::identity_v3::Timing {
        session: seconds("PARANOID_LOCAL_SESSION_SECONDS", defaults.session.as_secs())?,
        wait: seconds("PARANOID_LOCAL_WAIT_SECONDS", defaults.wait.as_secs())?,
        ..defaults
    };
    let socket_lifetime = seconds("PARANOID_LOCAL_SOCKET_SECONDS", 120)?;
    let turn_secret = env::var_os("PARANOID_TURN_SECRET_FILE").map(std::path::PathBuf::from);
    let turn_relay = env::var_os("PARANOID_TURN_RELAY_IP");
    let turn_relay = turn_relay
        .as_ref()
        .map(|value| value.to_str().ok_or("invalid TURN configuration"))
        .transpose()?;
    // ADR-0057 point 3: on a machine whose address is not the realm's, the
    // relay runs on the machine's address and credentials still name the
    // realm's.
    let turn_machine = env::var_os("PARANOID_TURN_MACHINE_IP");
    let turn_machine = turn_machine
        .as_ref()
        .map(|value| value.to_str().ok_or("invalid TURN configuration"))
        .transpose()?;
    let turn = paranoid_server::self_service::TurnConfig::from_options(
        turn_secret.as_deref(),
        turn_relay,
        local,
    )?
    .map(|turn| turn.on_machine(turn_machine, local))
    .transpose()?;
    if turn.is_none() && turn_machine.is_some() {
        return Err("incomplete TURN configuration".into());
    }
    // Push gateway: the service-account JSON path only (systemd credential); the
    // endpoint override exists for local tests and is refused in public mode.
    let push_credential =
        env::var_os("PARANOID_PUSH_CREDENTIAL_FILE").map(std::path::PathBuf::from);
    let push_endpoint = env::var("PARANOID_PUSH_ENDPOINT").ok();
    if !local && push_endpoint.is_some() {
        return Err("push endpoint override is local-only".into());
    }
    let push = paranoid_server::self_service::PushConfig::from_options(
        push_credential.as_deref(),
        push_endpoint.as_deref(),
    )?;
    // ADR-0023: wakes through the push relay unless the operator sets `off`.
    let relay = paranoid_server::self_service::RelayConfig::from_option(
        env::var("PARANOID_PUSH_RELAY").ok().as_deref(),
        local,
    )?;
    let push = paranoid_server::self_service::PushConfig::with_relay(push, relay);
    let tls = entrance::tls().await?;
    let address: SocketAddr = env::var("PARANOID_BIND")?.parse()?;
    let allowed = if local {
        entrance::local_bind_allowed(address)
    } else {
        entrance::public_bind_allowed(
            address,
            env::var("PARANOID_REVIEWED_IDENTITY_V3_IP").ok().as_deref(),
        )
    };
    if !allowed {
        return Err("bind address not allowed".into());
    }
    // The standard port (ADR-0048) is served wherever the configuration
    // names it: a server that cannot take it does not start, and learns so
    // here, before it reads or changes anything in the database. The port
    // answers only when the server serves, below.
    let standard = entrance::bind_standard(address, local)?;
    let options: sqlx::postgres::PgConnectOptions = env::var("PARANOID_DATABASE_URL")?.parse()?;
    if options.get_socket().is_none()
        || !paranoid_server::development_database_allowed(&options, false)
    {
        return Err("private database required".into());
    }
    // Lifetime local lock survives PG backend termination/restart. The advisory
    // lock remains a second guard, but is not the source of process exclusivity.
    let _process_guard = paranoid_server::self_service::worker_guard(&options)?;
    let pool = PgPoolOptions::new()
        .max_connections(16)
        .acquire_timeout(Duration::from_secs(5))
        .connect_with(options)
        .await?;
    // A single process owns volatile replay state. A second worker must not run.
    let _worker_guard = {
        let mut connection = pool.acquire().await?;
        let locked: bool = sqlx::query_scalar("SELECT pg_try_advisory_lock(706172616e6::bigint)")
            .fetch_one(&mut *connection)
            .await?;
        if !locked {
            return Err("another worker exists".into());
        }
        connection
    };
    // The registry network is pinned in the database when it is initialized.
    let network = paranoid_server::identity_v3::network(&pool).await?;
    // The registrar's ledger of signed transactions lives in the same database.
    let ledger = pool.clone();
    if paranoid_server::identity_v3::network_from_env()? != network
        && env::var_os("PARANOID_NETWORK").is_some()
    {
        return Err(format!(
            "database is pinned to {}, not PARANOID_NETWORK",
            network.name
        )
        .into());
    }
    // An endpoint the operator names is read alone; the network's public
    // endpoint is read with its public mirrors, two agreeing (ADR-0045).
    // With them, a login and the feed's readings of records also ask the
    // project's registry service as one voice (ADR-0053, ADR-0094), unless
    // `PARANOID_REGISTRY_SERVICE` is `off`.
    let services = match env::var("PARANOID_REGISTRY_SERVICE").as_deref() {
        Err(env::VarError::NotPresent) => paranoid_key_protocol::network::services(network),
        Ok("off") => &[][..],
        _ => return Err("PARANOID_REGISTRY_SERVICE is off or unset".into()),
    };
    let (rpc, mirrors, services) = match env::var("PARANOID_REGISTRY_RPC") {
        Ok(rpc) => (rpc, &[][..], &[][..]),
        Err(_) => (
            network.rpc.to_owned(),
            paranoid_key_protocol::network::mirrors(network),
            services,
        ),
    };
    // Optional registrar of the registry v2 program (ADR-0026): approves and
    // pays for nickname registrations of any app, whatever server it uses.
    let registrar_key =
        env::var_os("PARANOID_REGISTRAR_KEYPAIR_FILE").map(std::path::PathBuf::from);
    let registry: std::sync::Arc<dyn paranoid_server::identity_v3::RegistryVerifier> =
        match env::var_os("PARANOID_REGISTRY_FIXTURE") {
            // Loopback test profile only; never the phone-facing mode.
            Some(path) if local => {
                std::sync::Arc::new(paranoid_server::identity_v3::FixtureRegistry::from_json(
                    &std::fs::read_to_string(path)?,
                )?)
            }
            Some(_) => return Err("registry fixture is local-only".into()),
            None => {
                let registry = paranoid_server::identity_v3::SolanaRegistry::new(network, &rpc)?
                    .with_mirrors(mirrors)?
                    .with_service(services)?
                    .paced(timing.verification_burst)
                    .beside_registrar(registrar_key.is_some());
                // The loopback test mode proves logins but does not follow the
                // registry: it must work without reaching a cluster.
                std::sync::Arc::new(if local {
                    registry.unfollowed()
                } else {
                    registry
                })
            }
        };
    // ADR-0018: with an administrator the server is closed.
    let administrator = match env::var("PARANOID_ADMIN_OWNER") {
        Ok(owner) => Some(paranoid_server::identity_v3::administrator(&owner)?),
        Err(env::VarError::NotPresent) => None,
        Err(_) => return Err("invalid administrator address".into()),
    };
    // ADR-0028: the root helper of this host, when the installer set it up:
    // the public administration key and the helper's socket.
    let helper = match (
        env::var("PARANOID_ADMIN_KEY").ok(),
        env::var_os("PARANOID_HELPER_SOCKET"),
    ) {
        // A key that is none leaves the server without the helper, not stopped:
        // messages matter more than the buttons.
        (Some(key), Some(socket)) if paranoid_key_protocol::admin_command::key_valid(&key) => {
            Some(paranoid_server::helper::Helper::new(
                key,
                socket.into(),
                env::var_os("PARANOID_HELPER_STATE")
                    .map_or_else(|| paranoid_server::helper::STATE.into(), Into::into),
            ))
        }
        _ => None,
    };
    // #439: a trial server names until when it admits new members; `off`
    // is the operator's word that the trial is over (0 for the server).
    let trial = match env::var("PARANOID_TRIAL_UNTIL") {
        Ok(until) if until == "off" => Some(0),
        Ok(until) => Some(
            until
                .parse::<i64>()
                .ok()
                .filter(|until| *until > 0)
                .ok_or("PARANOID_TRIAL_UNTIL must be Unix seconds or off")?,
        ),
        Err(env::VarError::NotPresent) => None,
        Err(_) => return Err("PARANOID_TRIAL_UNTIL must be Unix seconds".into()),
    };
    let app = paranoid_server::identity_v3::app_with_trial(
        pool,
        turn,
        push,
        registry,
        timing,
        administrator,
        helper,
        None,
        trial,
    )
    .await?;
    // The registrar's limits are read only for a server that is one: an
    // unused setting must not keep a messaging server from starting.
    let limit = |name: &str| {
        paranoid_server::registrar::configured_limit(registrar_key.is_some(), name, env::var(name))
    };
    let app = paranoid_server::registrar::enable(
        app,
        registrar_key.as_deref(),
        network,
        &rpc,
        ledger,
        limit("PARANOID_REGISTRAR_PER_HOUR")?,
        limit("PARANOID_REGISTRAR_PER_DAY")?,
    )
    .await?;
    // Global, bounded ingress state: no unbounded map of attacker-controlled IPs.
    // One address has a share of it (`ingress`).
    let app = entrance::admitted(
        app,
        paranoid_server::ingress::Ingress::new(
            timing.requests_per_second,
            timing.logins_per_second,
        ),
    );
    // A phone holds two or three sockets while its app is open; half of the
    // sockets may come from one address, so that a household or an office
    // behind one address fits and no address takes all. Both entrances
    // count against the same limits.
    let sockets = capacity.sockets();
    let accept = paranoid_server::limited_accept::LimitedAccept::with_limits(
        axum_server::tls_rustls::RustlsAcceptor::new(tls),
        socket_lifetime,
        sockets,
        sockets / 2,
    );
    let first = std::net::TcpListener::bind(address)?;
    // Said once everything else has been checked: a start that fails says
    // nothing but that it failed.
    eprintln!(
        "capacity: {} people ({}), {} connected at most, {} sockets; {} cores at {:.2} of the reference, {} MiB, {} open files",
        capacity.people,
        capacity.bound.name(),
        capacity.online(),
        capacity.sockets(),
        hardware.cores,
        hardware.speed,
        hardware.memory >> 20,
        hardware.descriptors
    );
    entrance::serve(app, accept, first, standard, None).await
}
