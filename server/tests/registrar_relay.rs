//! `paranoid-registrar-relay`, a second way to the one registrar
//! (ADR-0093): it passes connections byte for byte, holds one address to its
//! share of sockets, closes a connection at its age, and passes nowhere but
//! to the registrar outside its loopback test mode.
use paranoid_server::registrar_relay::{answers, serve, Limits, Target, LIMITS};
use std::process::{Child, Command, Stdio};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// A stand-in registrar: it answers every chunk with the same bytes in
/// capitals, so that both directions are seen to pass.
async fn registrar() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap().to_string();
    tokio::spawn(async move {
        loop {
            let (mut socket, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                let mut chunk = [0u8; 64];
                while let Ok(read) = socket.read(&mut chunk).await {
                    if read == 0
                        || socket
                            .write_all(&chunk[..read].to_ascii_uppercase())
                            .await
                            .is_err()
                    {
                        break;
                    }
                }
            });
        }
    });
    address
}

/// A relay to `target` with `limits`, and its address.
async fn relay(target: String, limits: Limits) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap().to_string();
    let (_, serving) = serve(listener, Target::address(target.parse().unwrap()), limits);
    tokio::spawn(serving);
    address
}

/// What the other side says to `said`, or nothing when it closed the
/// connection instead. A side that does neither in time fails the test.
async fn answer(socket: &mut TcpStream, said: &[u8]) -> Vec<u8> {
    if socket.write_all(said).await.is_err() {
        return Vec::new();
    }
    let mut heard = vec![0u8; said.len()];
    match tokio::time::timeout(Duration::from_secs(5), socket.read_exact(&mut heard))
        .await
        .expect("an answer or the end of the connection in time")
    {
        Ok(_) => heard,
        Err(_) => Vec::new(),
    }
}

#[tokio::test]
async fn bytes_pass_both_ways_and_the_end_passes_too() {
    let relay = relay(registrar().await, LIMITS).await;
    let mut phone = TcpStream::connect(&relay).await.unwrap();
    assert_eq!(answer(&mut phone, b"prepare").await, b"PREPARE");
    assert_eq!(answer(&mut phone, b"register").await, b"REGISTER");
    // The phone ends its side: the registrar's end comes back.
    phone.shutdown().await.unwrap();
    let mut rest = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), phone.read_to_end(&mut rest))
        .await
        .unwrap()
        .unwrap();
    assert!(rest.is_empty());
}

#[tokio::test]
async fn a_registrar_that_ends_frees_the_place_of_a_phone_that_does_not() {
    // A registrar that says one thing and ends its side.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = listener.local_addr().unwrap().to_string();
    tokio::spawn(async move {
        loop {
            let (mut socket, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                let _ = socket.write_all(b"BYE").await;
                let _ = socket.shutdown().await;
            });
        }
    });
    let limits = Limits {
        per_address: 1,
        ..LIMITS
    };
    let relay = relay(target, limits).await;
    // The phone hears it and keeps its own side open, as one that lost its
    // network would.
    let mut silent = TcpStream::connect(&relay).await.unwrap();
    let mut heard = [0u8; 3];
    silent.read_exact(&mut heard).await.unwrap();
    assert_eq!(&heard, b"BYE");
    // Its place is free without waiting for the connection's age.
    let mut again = Vec::new();
    for _ in 0..50 {
        let mut next = TcpStream::connect(&relay).await.unwrap();
        let mut heard = [0u8; 3];
        if let Ok(Ok(_)) =
            tokio::time::timeout(Duration::from_secs(5), next.read_exact(&mut heard)).await
        {
            again = heard.to_vec();
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(again, b"BYE");
    drop(silent);
}

#[tokio::test]
async fn a_phone_that_goes_before_the_registrar_is_reached_frees_its_place() {
    // A registrar that takes no connection: a listener with a full queue,
    // where a new connection waits without an answer.
    let silent = tokio::net::TcpSocket::new_v4().unwrap();
    silent.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let silent = silent.listen(1).unwrap();
    let target = silent.local_addr().unwrap();
    let mut filling = Vec::new();
    for _ in 0..8 {
        let one = tokio::time::timeout(Duration::from_millis(300), TcpStream::connect(target));
        match one.await {
            Ok(Ok(stream)) => filling.push(stream),
            _ => break,
        }
    }
    assert!(filling.len() < 8, "the queue fills and the next waits");
    let limits = Limits {
        connect: Duration::from_secs(60),
        ..LIMITS
    };
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let (relay, serving) = serve(listener, Target::address(target), limits);
    tokio::spawn(serving);
    let held = |wanted: usize| {
        let relay = relay.clone();
        async move {
            for _ in 0..50 {
                if relay.open() == wanted {
                    return true;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            false
        }
    };
    // One that said nothing and went: its place is free long before the
    // registrar's time is over.
    let gone = TcpStream::connect(address).await.unwrap();
    assert!(held(1).await);
    drop(gone);
    assert!(held(0).await);
    // One that said something and then broke the connection: free too.
    let mut broke = TcpStream::connect(address).await.unwrap();
    broke.write_all(b"prepare").await.unwrap();
    assert!(held(1).await);
    tokio::time::sleep(Duration::from_millis(200)).await;
    #[allow(deprecated)]
    broke.set_linger(Some(Duration::ZERO)).unwrap();
    drop(broke);
    assert!(held(0).await);
    // One that said something waits for the registrar, also after it ended
    // its side.
    let mut asked = TcpStream::connect(address).await.unwrap();
    asked.write_all(b"prepare").await.unwrap();
    asked.shutdown().await.unwrap();
    assert!(held(1).await);
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(relay.open(), 1);
    // Until it breaks the connection: then nothing waits for it any more.
    #[allow(deprecated)]
    asked.set_linger(Some(Duration::ZERO)).unwrap();
    drop(asked);
    assert!(held(0).await);
    drop((filling, silent));
}

#[tokio::test]
async fn one_address_gets_its_sockets_and_the_next_is_closed() {
    let limits = Limits {
        per_address: 2,
        ..LIMITS
    };
    let relay = relay(registrar().await, limits).await;
    let mut first = TcpStream::connect(&relay).await.unwrap();
    let mut second = TcpStream::connect(&relay).await.unwrap();
    assert_eq!(answer(&mut first, b"a").await, b"A");
    assert_eq!(answer(&mut second, b"b").await, b"B");
    let mut third = TcpStream::connect(&relay).await.unwrap();
    assert!(answer(&mut third, b"c").await.is_empty());
    // A socket given back makes room.
    drop(first);
    let mut again = Vec::new();
    for _ in 0..50 {
        let mut next = TcpStream::connect(&relay).await.unwrap();
        again = answer(&mut next, b"d").await;
        if !again.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(again, b"D");
    assert_eq!(answer(&mut second, b"e").await, b"E");
}

#[tokio::test]
async fn a_connection_is_closed_at_its_age() {
    let limits = Limits {
        lifetime: Duration::from_millis(300),
        ..LIMITS
    };
    let relay = relay(registrar().await, limits).await;
    let mut phone = TcpStream::connect(&relay).await.unwrap();
    assert_eq!(answer(&mut phone, b"a").await, b"A");
    let mut rest = Vec::new();
    let closed = tokio::time::timeout(Duration::from_secs(5), phone.read_to_end(&mut rest)).await;
    assert!(closed.is_ok(), "the relay closes the connection itself");
}

#[tokio::test]
async fn a_registrar_that_cannot_be_reached_closes_the_connection() {
    // A port held for the whole test by a socket that does not listen:
    // nothing answers there, and no neighbouring test can take it.
    let held = tokio::net::TcpSocket::new_v4().unwrap();
    held.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let target = held.local_addr().unwrap().to_string();
    let relay = relay(target, LIMITS).await;
    let mut phone = TcpStream::connect(&relay).await.unwrap();
    assert!(answer(&mut phone, b"a").await.is_empty());
    drop(held);
}

struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn binary(environment: &[(&str, &str)], arguments: &[&str]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_paranoid-registrar-relay"));
    command
        .args(arguments)
        .env_clear()
        .envs(environment.iter().copied())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    command
}

fn free_port() -> String {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().to_string()
}

#[tokio::test]
async fn the_binary_passes_connections_in_its_local_mode() {
    let target = registrar().await;
    let bind = free_port();
    let _running = Running(
        binary(
            &[
                ("PARANOID_MODE", "registrar-relay-local"),
                ("PARANOID_BIND", &bind),
                ("PARANOID_RELAY_TO", &target),
            ],
            &[],
        )
        .spawn()
        .unwrap(),
    );
    let mut heard = Vec::new();
    for _ in 0..100 {
        if let Ok(mut phone) = TcpStream::connect(&bind).await {
            heard = answer(&mut phone, b"prepare").await;
            if !heard.is_empty() {
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(heard, b"PREPARE");
}

/// The binary's exit code, or none when it still runs after fifteen seconds
/// (it is then ended).
fn ends(environment: &[(&str, &str)], arguments: &[&str]) -> Option<i32> {
    let mut child = Running(binary(environment, arguments).spawn().unwrap());
    for _ in 0..150 {
        if let Some(status) = child.0.try_wait().unwrap() {
            return status.code();
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    None
}

/// What the binary makes of its configuration is tested beside it
/// (`registrar_relay::tests`); here, that a configuration it must refuse
/// ends it, on an address it could have bound.
#[test]
fn the_binary_does_not_start_on_a_configuration_it_refuses() {
    let bind = free_port();
    let local = ("PARANOID_MODE", "registrar-relay-local");
    for (environment, arguments) in [
        (vec![local, ("PARANOID_BIND", bind.as_str())], vec![]),
        (
            vec![
                local,
                ("PARANOID_BIND", bind.as_str()),
                ("PARANOID_RELAY_TO", "192.0.2.1:38444"),
            ],
            vec![],
        ),
        (
            vec![
                local,
                ("PARANOID_BIND", bind.as_str()),
                ("PARANOID_RELAY_TO", "127.0.0.1:9"),
            ],
            vec!["anything"],
        ),
        (
            vec![
                ("PARANOID_MODE", "registrar"),
                ("PARANOID_BIND", bind.as_str()),
                ("PARANOID_RELAY_TO", "127.0.0.1:9"),
            ],
            vec![],
        ),
        // The public mode on an address that is not the reviewed one.
        (
            vec![
                ("PARANOID_MODE", "registrar-relay"),
                ("PARANOID_BIND", bind.as_str()),
                ("PARANOID_REVIEWED_IP", "127.0.0.2"),
            ],
            vec![],
        ),
    ] {
        assert_eq!(
            ends(&environment, &arguments),
            Some(1),
            "{environment:?} {arguments:?}"
        );
    }
}

#[tokio::test]
async fn a_name_is_looked_up_beside_the_connections() {
    let target = registrar().await;
    let port = target.rsplit(':').next().unwrap();
    let (target, following) = Target::name(format!("localhost:{port}"));
    tokio::spawn(following);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let relay = listener.local_addr().unwrap().to_string();
    let (_, serving) = serve(listener, target, LIMITS);
    tokio::spawn(serving);
    // Until the first lookup answers there is nowhere to pass to.
    let mut heard = Vec::new();
    for _ in 0..50 {
        let mut phone = TcpStream::connect(&relay).await.unwrap();
        heard = answer(&mut phone, b"prepare").await;
        if !heard.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(heard, b"PREPARE");
}

/// A stand-in registrar over TLS with a throwaway self-signed key whose
/// certificate names `name`: its address and its pin. A `GET` of a
/// registrar route answers `405`, as the registrar's does.
async fn tls_registrar(name: &str) -> (String, String) {
    use rcgen::{
        CertificateParams, ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose, PublicKeyData,
    };
    use sha2::{Digest, Sha256};
    let key = KeyPair::generate().unwrap();
    let mut params = CertificateParams::new(vec![name.to_owned()]).unwrap();
    params.is_ca = IsCa::ExplicitNoCa;
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let cert = params.self_signed(&key).unwrap();
    let pin: String = Sha256::digest(key.subject_public_key_info())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let mut tls = rustls::ServerConfig::builder_with_provider(std::sync::Arc::new(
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
    let router = axum::Router::new().route(
        "/v4/registrar/prepare",
        axum::routing::post(|| async { "prepared" }),
    );
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let address = listener.local_addr().unwrap().to_string();
    let config = axum_server::tls_rustls::RustlsConfig::from_config(std::sync::Arc::new(tls));
    tokio::spawn(async move {
        axum_server::from_tcp_rustls(listener, config)
            .unwrap()
            .serve(router.into_make_service())
            .await
            .unwrap()
    });
    (address, pin)
}

/// The check an installer makes before it enables a relay is the apps'
/// own (`pinned_tls`): the registrar's key, under a certificate that names
/// the registrar, answering a registrar route through the relay.
#[tokio::test]
async fn the_registrar_is_seen_through_a_relay_as_an_app_sees_it() {
    let (registrar, pin) = tls_registrar("registrar.paranoid.global").await;
    let through = relay(registrar, LIMITS).await.parse().unwrap();
    assert!(answers(&pin, Some(through)).await);
    // Another key, however well its certificate is made.
    assert!(!answers(&"ab".repeat(32), Some(through)).await);
    assert!(!answers("not a pin", Some(through)).await);
    // The key under a certificate for another name.
    let (other, other_pin) = tls_registrar("other.example.org").await;
    let other = relay(other, LIMITS).await.parse().unwrap();
    assert!(!answers(&other_pin, Some(other)).await);
    // Something that is not TLS at all, and nothing.
    let plain = relay(self::registrar().await, LIMITS)
        .await
        .parse()
        .unwrap();
    assert!(!answers(&pin, Some(plain)).await);
    let held = tokio::net::TcpSocket::new_v4().unwrap();
    held.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    assert!(!answers(&pin, Some(held.local_addr().unwrap())).await);
    // The binary says the same with its exit code.
    let through = through.to_string();
    let checked = |pin: String| {
        let through = through.clone();
        tokio::task::spawn_blocking(move || ends(&[], &["check", &pin, &through]))
    };
    assert_eq!(checked(pin.clone()).await.unwrap(), Some(0));
    assert_eq!(checked("ab".repeat(32)).await.unwrap(), Some(1));
    assert_eq!(
        tokio::task::spawn_blocking(|| ends(&[], &["check"]))
            .await
            .unwrap(),
        Some(1)
    );
}

#[tokio::test]
async fn a_phone_that_leaves_having_said_nothing_frees_its_place_at_once() {
    // A registrar that greets a connection with one byte, says nothing
    // more and never ends it.
    let silent = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = silent.local_addr().unwrap();
    tokio::spawn(async move {
        let mut held = Vec::new();
        loop {
            let mut socket = silent.accept().await.unwrap().0;
            socket.write_all(b"!").await.unwrap();
            held.push(socket);
        }
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let (relay, serving) = serve(listener, Target::address(target), LIMITS);
    tokio::spawn(serving);
    let mut phone = TcpStream::connect(address).await.unwrap();
    // The greeting came: the registrar is reached and the pass runs.
    let mut greeting = [0u8; 1];
    tokio::time::timeout(Duration::from_secs(5), phone.read_exact(&mut greeting))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(relay.open(), 1);
    phone.shutdown().await.unwrap();
    for _ in 0..100 {
        if relay.open() == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(relay.open(), 0, "no place waits for the connection's age");
}

#[tokio::test]
async fn a_relay_that_takes_no_more_connections_remembers_no_address() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let (relay, serving) = serve(
        listener,
        Target::address(registrar().await.parse().unwrap()),
        LIMITS,
    );
    let serving = tokio::spawn(serving);
    let mut phone = TcpStream::connect(address).await.unwrap();
    assert_eq!(answer(&mut phone, b"a").await, b"A");
    assert_eq!((relay.open(), relay.remembered()), (1, 1));
    // As on a stop: the connection in progress stays and still passes.
    serving.abort();
    let _ = serving.await;
    assert_eq!((relay.open(), relay.remembered()), (1, 0));
    assert_eq!(answer(&mut phone, b"b").await, b"B");
}
