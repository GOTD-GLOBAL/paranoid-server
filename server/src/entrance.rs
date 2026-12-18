//! How a process of this crate meets the network: which addresses it may
//! bind, its TLS, and its entrances (ADR-0048). Shared by `paranoid-server`
//! and `paranoid-registrar` (ADR-0049), which terminate TLS themselves and
//! count the sockets of both entrances together.
use std::{net::SocketAddr, time::Duration};

/// A public process: its own port 38444 on exactly the operator-reviewed
/// public IPv4.
pub fn public_bind_allowed(address: SocketAddr, reviewed_ip: Option<&str>) -> bool {
    address.is_ipv4()
        && address.port() == 38444
        && !address.ip().is_unspecified()
        && !address.ip().is_multicast()
        && reviewed_ip == Some(address.ip().to_string().as_str())
}

/// The second entrance (ADR-0048): the same address on the standard HTTPS
/// port, when the operator's configuration names it. A public process takes
/// 443 and nothing else; the loopback mode takes any other port, for tests.
pub fn standard_entrance(
    address: SocketAddr,
    port: Option<&str>,
    local: bool,
) -> Result<Option<SocketAddr>, &'static str> {
    let Some(port) = port else { return Ok(None) };
    match port.parse::<u16>() {
        Ok(port) if port != 0 && port != address.port() && (local || port == 443) => {
            Ok(Some(SocketAddr::new(address.ip(), port)))
        }
        _ => Err("invalid PARANOID_STANDARD_PORT"),
    }
}

/// The local test mode: loopback only.
pub fn local_bind_allowed(address: SocketAddr) -> bool {
    address.ip().is_loopback()
}

/// The second entrance the environment names (`PARANOID_STANDARD_PORT`),
/// already bound: a process that cannot take it does not start, and learns
/// so before it reads or changes anything in its database.
pub fn bind_standard(
    address: SocketAddr,
    local: bool,
) -> Result<Option<std::net::TcpListener>, Box<dyn std::error::Error>> {
    let standard = match std::env::var("PARANOID_STANDARD_PORT") {
        Ok(port) => standard_entrance(address, Some(&port), local)?,
        Err(std::env::VarError::NotPresent) => None,
        Err(_) => return Err("invalid PARANOID_STANDARD_PORT".into()),
    };
    Ok(match standard {
        None => None,
        Some(standard) => Some(std::net::TcpListener::bind(standard)?),
    })
}

/// The TLS of the certificate and key the environment names
/// (`PARANOID_TLS_CERT`, `PARANOID_TLS_KEY`): HTTP/1 only, never h2.
pub async fn tls() -> Result<axum_server::tls_rustls::RustlsConfig, Box<dyn std::error::Error>> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let result = async {
        let cert = std::env::var("PARANOID_TLS_CERT")?;
        let key = std::env::var("PARANOID_TLS_KEY")?;
        Ok::<_, Box<dyn std::error::Error>>(
            axum_server::tls_rustls::RustlsConfig::from_pem_file(cert, key).await?,
        )
    }
    .await;
    match result {
        Ok(config) => {
            // Keep the exact certificate, key resolver and TLS policy.
            let mut inner = (*config.get_inner()).clone();
            inner.alpn_protocols = vec![b"http/1.1".to_vec()];
            Ok(axum_server::tls_rustls::RustlsConfig::from_config(
                std::sync::Arc::new(inner),
            ))
        }
        Err(_) => {
            eprintln!("invalid TLS configuration");
            Err("TLS required".into())
        }
    }
}

/// `app` behind the ingress `budget` (`ingress`): a request beyond it is
/// answered `429 ingress_limit`, and every request has the time its route
/// gets (`request_seconds`), or `408 request_timeout`. The budget decides for
/// the routers inside as well: a request it has taken in is not counted
/// there again.
pub fn admitted(app: axum::Router, budget: crate::ingress::Ingress) -> axum::Router {
    let budget = std::sync::Arc::new(budget);
    app.layer(axum::middleware::from_fn(
        move |request: axum::extract::Request, next: axum::middleware::Next| {
            let budget = budget.clone();
            async move {
                use axum::response::IntoResponse;
                let mut request = request;
                if !budget.admit_request(&mut request) {
                    return (
                        axum::http::StatusCode::TOO_MANY_REQUESTS,
                        axum::Json(serde_json::json!({"error":"ingress_limit"})),
                    )
                        .into_response();
                }
                // The rule of the router inside: a request it gives more
                // time is not cut short here.
                let seconds = crate::request_seconds(request.method(), request.uri().path());
                match tokio::time::timeout(Duration::from_secs(seconds), next.run(request)).await {
                    Ok(response) => response,
                    Err(_) => (
                        axum::http::StatusCode::REQUEST_TIMEOUT,
                        axum::Json(serde_json::json!({"error":"request_timeout"})),
                    )
                        .into_response(),
                }
            }
        },
    ))
}

/// Serves `app` on `first` and, when there is one, on `second`, through one
/// `accept`: both entrances count against the same limits of sockets. With
/// `handle`, a graceful shutdown through it ends both.
pub async fn serve(
    app: axum::Router,
    accept: crate::limited_accept::LimitedAccept<axum_server::tls_rustls::RustlsAcceptor>,
    first: std::net::TcpListener,
    second: Option<std::net::TcpListener>,
    handle: Option<axum_server::Handle<std::net::SocketAddr>>,
) -> Result<(), Box<dyn std::error::Error>> {
    let entrance = |listener: std::net::TcpListener| {
        listener.set_nonblocking(true)?;
        let mut server = axum_server::from_tcp(listener)?
            .acceptor(accept.clone())
            .http1_only();
        if let Some(handle) = &handle {
            server = server.handle(handle.clone());
        }
        server.http_builder().http1().keep_alive(true);
        server
            .http_builder()
            .http1()
            .timer(hyper_util::rt::TokioTimer::new())
            .header_read_timeout(Duration::from_secs(8));
        Ok::<_, std::io::Error>(server)
    };
    let first = entrance(first)?;
    match second {
        None => first.serve(app.into_make_service()).await?,
        Some(second) => {
            let second = entrance(second)?;
            tokio::try_join!(
                first.serve(app.clone().into_make_service()),
                second.serve(app.into_make_service())
            )?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_public_bind_is_the_exact_reviewed_ipv4_on_its_own_port() {
        use super::public_bind_allowed as allowed;
        assert!(allowed(
            "127.0.0.1:38444".parse().unwrap(),
            Some("127.0.0.1")
        ));
        assert!(allowed(
            "198.51.100.7:38444".parse().unwrap(),
            Some("198.51.100.7")
        ));
        assert!(allowed(
            "192.0.2.10:38444".parse().unwrap(),
            Some("192.0.2.10")
        ));
        for (address, reviewed) in [
            ("198.51.100.7:38444", None),
            ("198.51.100.7:38444", Some("198.51.100.8")),
            ("198.51.100.7:38443", Some("198.51.100.7")),
            ("0.0.0.0:38444", Some("0.0.0.0")),
            ("224.0.0.1:38444", Some("224.0.0.1")),
            ("[::]:38444", Some("::")),
            ("[::1]:38444", Some("::1")),
        ] {
            assert!(!allowed(address.parse().unwrap(), reviewed), "{address}");
        }
    }

    #[test]
    fn the_standard_entrance_is_the_same_address_on_443_and_nothing_else() {
        use super::standard_entrance as standard;
        let public: std::net::SocketAddr = "198.51.100.7:38444".parse().unwrap();
        assert_eq!(standard(public, None, false), Ok(None));
        assert_eq!(
            standard(public, Some("443"), false),
            Ok(Some("198.51.100.7:443".parse().unwrap()))
        );
        for port in ["80", "8443", "38444", "0", "", "443 ", "https", "65536"] {
            assert!(standard(public, Some(port), false).is_err(), "{port}");
        }
        // The loopback mode takes any other port.
        let local: std::net::SocketAddr = "127.0.0.1:38444".parse().unwrap();
        assert_eq!(
            standard(local, Some("38445"), true),
            Ok(Some("127.0.0.1:38445".parse().unwrap()))
        );
        assert!(standard(local, Some("38444"), true).is_err());
        assert!(standard(local, Some("0"), true).is_err());
    }

    #[test]
    fn a_local_bind_is_loopback_only() {
        use super::local_bind_allowed as allowed;
        assert!(allowed("127.0.0.1:38444".parse().unwrap()));
        assert!(allowed("127.0.0.2:38443".parse().unwrap()));
        assert!(allowed("[::1]:38444".parse().unwrap()));
        assert!(!allowed("192.0.2.10:38444".parse().unwrap()));
        assert!(!allowed("0.0.0.0:38444".parse().unwrap()));
    }
}
