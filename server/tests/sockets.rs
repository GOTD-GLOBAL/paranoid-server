//! The socket limiter (`limited_accept`) in front of a plain HTTP service:
//! how many sockets the server and one address may hold, and how a socket
//! retires. No database.
use paranoid_server::limited_accept::LimitedAccept;
use std::net::{Ipv4Addr, SocketAddr};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpSocket, TcpStream};

/// A server whose `/slow` answers after `slow`, behind the limiter.
async fn serve(
    lifetime: Duration,
    sockets: usize,
    per_address: usize,
    slow: Duration,
) -> SocketAddr {
    let router = axum::Router::new()
        .route("/quick", axum::routing::get(|| async { "quick" }))
        .route(
            "/slow",
            axum::routing::get(move || async move {
                tokio::time::sleep(slow).await;
                "slow"
            }),
        );
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum_server::from_tcp(listener)
            .unwrap()
            .map(|accept| LimitedAccept::with_limits(accept, lifetime, sockets, per_address))
            .serve(router.into_make_service())
            .await
            .unwrap()
    });
    address
}

/// A connection from the loopback address `from`.
async fn connect(server: SocketAddr, from: Ipv4Addr) -> TcpStream {
    let socket = TcpSocket::new_v4().unwrap();
    socket.bind(SocketAddr::from((from, 0))).unwrap();
    socket.connect(server).await.unwrap()
}

/// One request on `stream`; the answer's head and body, or `None` when the
/// server closed the connection instead of answering.
async fn get(stream: &mut TcpStream, path: &str) -> Option<String> {
    let request = format!("GET {path} HTTP/1.1\r\nHost: test\r\n\r\n");
    stream.write_all(request.as_bytes()).await.ok()?;
    let mut answer = Vec::new();
    let mut buffer = [0u8; 1024];
    loop {
        let read = stream.read(&mut buffer).await.ok()?;
        if read == 0 {
            return None;
        }
        answer.extend_from_slice(&buffer[..read]);
        let text = String::from_utf8_lossy(&answer);
        if text.ends_with("quick") || text.ends_with("slow") {
            return Some(text.to_lowercase());
        }
    }
}

/// Whether the server has closed `stream` (within `within`).
async fn closed(stream: &mut TcpStream, within: Duration) -> bool {
    let mut byte = [0u8; 1];
    matches!(
        tokio::time::timeout(within, stream.read(&mut byte)).await,
        Ok(Ok(0)) | Ok(Err(_))
    )
}

const HOME: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 1);
const SECOND: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 2);
const THIRD: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 3);

#[tokio::test]
async fn one_address_cannot_hold_every_socket_and_a_closed_socket_gives_its_place_back() {
    let server = serve(Duration::from_secs(60), 3, 2, Duration::ZERO).await;
    let mut first = connect(server, HOME).await;
    let mut second = connect(server, HOME).await;
    assert!(get(&mut first, "/quick").await.is_some());
    assert!(get(&mut second, "/quick").await.is_some());
    // The address holds its two sockets: a third is closed unanswered.
    let mut third = connect(server, HOME).await;
    assert!(get(&mut third, "/quick").await.is_none());
    // Another address still gets the server's last socket, and then the
    // server holds its three.
    let mut other = connect(server, SECOND).await;
    assert!(get(&mut other, "/quick").await.is_some());
    let mut beyond = connect(server, THIRD).await;
    assert!(get(&mut beyond, "/quick").await.is_none());
    // The sockets that were held still serve.
    assert!(get(&mut first, "/quick").await.is_some());
    // A socket that goes gives back the address's place and the server's.
    drop(second);
    let mut again = None;
    for _ in 0..50 {
        let mut stream = connect(server, HOME).await;
        if get(&mut stream, "/quick").await.is_some() {
            again = Some(stream);
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(again.is_some(), "the freed place is taken again");
}

#[tokio::test]
async fn a_retired_socket_answers_the_request_it_serves_and_closes_after_it() {
    let server = serve(Duration::from_secs(1), 8, 8, Duration::from_secs(2)).await;
    let mut stream = connect(server, HOME).await;
    // Before it retires the socket is kept for the next request.
    let quick = get(&mut stream, "/quick").await.unwrap();
    assert!(!quick.contains("connection: close"), "{quick}");
    // A request that is being served when the socket retires is answered
    // in full, and its answer closes the connection.
    let slow = get(&mut stream, "/slow").await.unwrap();
    assert!(slow.starts_with("http/1.1 200"), "{slow}");
    assert!(slow.contains("connection: close"), "{slow}");
    assert!(closed(&mut stream, Duration::from_secs(2)).await);
}

#[tokio::test]
async fn an_idle_socket_is_closed_when_it_retires_and_not_before() {
    let server = serve(Duration::from_secs(2), 8, 8, Duration::ZERO).await;
    let mut stream = connect(server, HOME).await;
    assert!(get(&mut stream, "/quick").await.is_some());
    assert!(
        !closed(&mut stream, Duration::from_millis(1200)).await,
        "an idle socket stays open until it retires"
    );
    assert!(closed(&mut stream, Duration::from_secs(2)).await);
    // Its place is free again.
    let mut next = connect(server, HOME).await;
    assert!(get(&mut next, "/quick").await.is_some());
}

#[tokio::test]
async fn two_entrances_count_against_the_same_limits() {
    let router = axum::Router::new().route("/quick", axum::routing::get(|| async { "quick" }));
    let accept = LimitedAccept::with_limits(
        axum_server::accept::DefaultAcceptor::new(),
        Duration::from_secs(60),
        3,
        2,
    );
    let mut entrances = Vec::new();
    for _ in 0..2 {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        entrances.push(listener.local_addr().unwrap());
        let (accept, router) = (accept.clone(), router.clone());
        tokio::spawn(async move {
            axum_server::from_tcp(listener)
                .unwrap()
                .acceptor(accept)
                .serve(router.into_make_service())
                .await
                .unwrap()
        });
    }
    let (own, standard) = (entrances[0], entrances[1]);
    // One address holds its two sockets, one through each entrance: a
    // third is closed unanswered whichever entrance it comes through.
    let mut first = connect(own, HOME).await;
    let mut second = connect(standard, HOME).await;
    assert!(get(&mut first, "/quick").await.is_some());
    assert!(get(&mut second, "/quick").await.is_some());
    let mut third = connect(standard, HOME).await;
    assert!(get(&mut third, "/quick").await.is_none());
    let mut third = connect(own, HOME).await;
    assert!(get(&mut third, "/quick").await.is_none());
    // The server's last socket goes to another address, and then it holds
    // its three through both entrances together.
    let mut other = connect(standard, SECOND).await;
    assert!(get(&mut other, "/quick").await.is_some());
    let mut beyond = connect(own, THIRD).await;
    assert!(get(&mut beyond, "/quick").await.is_none());
}
