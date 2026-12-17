//! The ingress budget: how many requests the server takes in a second, and
//! how many of them one address may bring.
//!
//! The budget of the whole server alone would let one address use it up and
//! leave every other phone with `429`. So an address that has brought its
//! share of the second is turned away before its request is counted against
//! the server: what it sends beyond its share costs nobody else a place.
//!
//! The addresses of a second are kept only for that second, and only those
//! of requests the server's budget still had room for: the map never holds
//! more entries than the server takes requests in a second.
use std::{
    collections::HashMap,
    net::IpAddr,
    sync::Mutex,
    time::{Duration, Instant},
};

/// The address a request came from, put on it by the socket it arrived on
/// (`limited_accept`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Client(pub IpAddr);

/// The address of the request, unless the socket layer is not there (a
/// router driven directly by a test).
pub fn client<B>(request: &axum::http::Request<B>) -> Option<IpAddr> {
    request.extensions().get::<Client>().map(|client| client.0)
}

/// The share of a budget one address may take: half, as with the sockets,
/// so that a household or an office behind one address fits and no address
/// takes all. The host itself (loopback: the operator, the local test mode)
/// is not held to a share.
pub fn share(of: u32) -> u32 {
    (of / 2).max(1)
}

struct Window {
    started: Instant,
    requests: u32,
    logins: u32,
    /// Requests and logins of each address in this window.
    addresses: HashMap<IpAddr, (u32, u32)>,
}

/// Put on a request the budget has taken in, so that a router inside the
/// one that asked does not count it a second time.
#[derive(Clone, Copy)]
struct Admitted;

pub struct Ingress {
    requests: u32,
    logins: u32,
    window: Mutex<Window>,
}

impl Ingress {
    /// `requests` in a second for everybody together, `logins` of them
    /// login requests.
    pub fn new(requests: u32, logins: u32) -> Self {
        Self {
            requests,
            logins,
            window: Mutex::new(Window {
                started: Instant::now(),
                requests: 0,
                logins: 0,
                addresses: HashMap::new(),
            }),
        }
    }

    /// Whether a request from `address` is taken in now; `login` says that
    /// it also counts as a login request.
    pub fn admit(&self, address: Option<IpAddr>, login: bool) -> bool {
        self.admit_at(address, login, Instant::now())
    }

    /// Whether `request` is taken in: by its address and by whether its
    /// path is one of the login requests. A request another budget has
    /// taken in already is not counted again, so the server decides once
    /// for each request, with both budgets.
    pub fn admit_request<B>(&self, request: &mut axum::http::Request<B>) -> bool {
        if request.extensions().get::<Admitted>().is_some() {
            return true;
        }
        let login = crate::self_service_http::uses_login_bucket(request.uri().path());
        let admitted = self.admit(client(request), login);
        if admitted {
            request.extensions_mut().insert(Admitted);
        }
        admitted
    }

    fn admit_at(&self, address: Option<IpAddr>, login: bool, now: Instant) -> bool {
        let mut window = self
            .window
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if now.saturating_duration_since(window.started) >= Duration::from_secs(1) {
            window.started = now;
            window.requests = 0;
            window.logins = 0;
            window.addresses.clear();
        }
        // A request the server has no room for is not counted, and neither
        // is its address: a refused login must not close the second to
        // requests that are no logins.
        if window.requests >= self.requests || (login && window.logins >= self.logins) {
            return false;
        }
        if let Some(address) = address.filter(|address| !address.is_loopback()) {
            let (requests, logins) = window.addresses.get(&address).copied().unwrap_or((0, 0));
            // The login share is asked only of a login: an address that has
            // used it up still sends and receives messages.
            if requests >= share(self.requests) || (login && logins >= share(self.logins)) {
                return false;
            }
            window
                .addresses
                .insert(address, (requests + 1, logins + u32::from(login)));
        }
        window.requests += 1;
        window.logins += u32::from(login);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn address(last: u8) -> Option<IpAddr> {
        Some(IpAddr::from([203, 0, 113, last]))
    }

    #[test]
    fn one_address_cannot_use_up_the_server() {
        let ingress = Ingress::new(100, 40);
        let now = Instant::now();
        // A flood from one address: its share is taken in, the rest is not.
        let taken = (0..10_000)
            .filter(|_| ingress.admit_at(address(1), false, now))
            .count();
        assert_eq!(taken, 50);
        // Everybody else still has the other half of the same second.
        for other in 2..52 {
            assert!(ingress.admit_at(address(other), false, now), "{other}");
        }
        // The server's own budget still holds.
        assert!(!ingress.admit_at(address(60), false, now));
    }

    #[test]
    fn one_address_cannot_use_up_the_logins() {
        let ingress = Ingress::new(100, 40);
        let now = Instant::now();
        let taken = (0..1000)
            .filter(|_| ingress.admit_at(address(1), true, now))
            .count();
        assert_eq!(taken, 20);
        for other in 2..22 {
            assert!(ingress.admit_at(address(other), true, now), "{other}");
        }
        assert!(!ingress.admit_at(address(30), true, now));
        // Requests that are no logins are still taken in.
        assert!(ingress.admit_at(address(30), false, now));
    }

    #[test]
    fn a_new_second_starts_anew_and_forgets_the_addresses() {
        let ingress = Ingress::new(10, 10);
        let now = Instant::now();
        for _ in 0..20 {
            ingress.admit_at(address(1), false, now);
        }
        assert!(!ingress.admit_at(address(1), false, now));
        let later = now + Duration::from_secs(1);
        assert!(ingress.admit_at(address(1), false, later));
        assert_eq!(ingress.window.lock().unwrap().addresses.len(), 1);
    }

    #[test]
    fn the_addresses_kept_never_pass_the_requests_of_a_second() {
        let ingress = Ingress::new(10, 10);
        let now = Instant::now();
        for last in 0..=255 {
            ingress.admit_at(address(last), false, now);
        }
        assert!(ingress.window.lock().unwrap().addresses.len() <= 10);
        // Also when the logins run out before the requests do.
        let ingress = Ingress::new(10, 2);
        for last in 0..=255 {
            ingress.admit_at(address(last), true, now);
        }
        assert_eq!(ingress.window.lock().unwrap().addresses.len(), 2);
    }

    #[test]
    fn an_address_out_of_logins_still_has_its_other_requests() {
        let ingress = Ingress::new(100, 40);
        let now = Instant::now();
        for _ in 0..30 {
            ingress.admit_at(address(1), true, now);
        }
        assert!(!ingress.admit_at(address(1), true, now));
        // 20 logins were taken in; 30 more requests make its share of 50.
        let taken = (0..100)
            .filter(|_| ingress.admit_at(address(1), false, now))
            .count();
        assert_eq!(taken, 30);
        // What was refused cost nobody a place: 50 requests and 20 logins
        // are left for the others.
        let window = ingress.window.lock().unwrap();
        assert_eq!((window.requests, window.logins), (50, 20));
    }

    #[test]
    fn a_request_is_counted_once_by_the_budgets_it_passes() {
        let (outer, inner) = (Ingress::new(10, 10), Ingress::new(10, 10));
        let mut request = axum::http::Request::new(());
        request.extensions_mut().insert(Client(address(1).unwrap()));
        assert!(outer.admit_request(&mut request));
        assert!(inner.admit_request(&mut request));
        assert_eq!(outer.window.lock().unwrap().requests, 1);
        assert_eq!(inner.window.lock().unwrap().requests, 0);
    }

    #[test]
    fn the_host_itself_and_a_request_without_an_address_have_the_whole_budget() {
        for from in [None, Some(IpAddr::from([127, 0, 0, 1]))] {
            let ingress = Ingress::new(10, 10);
            let now = Instant::now();
            let taken = (0..100)
                .filter(|_| ingress.admit_at(from, false, now))
                .count();
            assert_eq!(taken, 10, "{from:?}");
        }
    }
}
