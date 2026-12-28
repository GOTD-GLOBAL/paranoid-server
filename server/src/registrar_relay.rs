//! `paranoid-registrar-relay`: a second way to the one registrar (ADR-0093).
//! It takes TCP connections and passes each, byte for byte, to the
//! registrar's port. It holds no key and no data, reads nothing it passes
//! (TLS is between the phone and the registrar) and writes nothing down
//! about a connection. What the registrar cannot limit behind a relay, the
//! sockets of one address, it limits itself.
use std::{
    collections::HashMap,
    env,
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::net::{TcpListener, TcpStream};

/// Where a relay passes its connections: the registrar, by its name.
pub const REGISTRAR: &str = "registrar.paranoid.global:38444";
/// The registrar's name alone, as its certificate has it.
const REGISTRAR_NAME: &str = "registrar.paranoid.global";
/// A registrar route, which answers a `GET` with `405`.
const REGISTRAR_ROUTE: &str = "/v4/registrar/prepare";

/// The limits of a relay (ADR-0093, decision 4).
#[derive(Clone, Copy)]
pub struct Limits {
    /// Connections open at once, all addresses together: the sockets the
    /// registrar gives one address, which a relay is to it.
    pub sockets: usize,
    /// Connections open at once from one address.
    pub per_address: usize,
    /// Connections one address may bring in a minute, the refused included.
    pub new_per_minute: u32,
    /// The age at which a connection is closed, counted from its taking:
    /// past the 8 seconds the registrar gives the TLS greeting, the 120
    /// after which it retires a socket and the 75 it then gives a request
    /// in progress, so that the relay cuts nothing the registrar would
    /// still serve.
    pub lifetime: Duration,
    /// How long the connection to the registrar may take to open.
    pub connect: Duration,
}

pub const LIMITS: Limits = Limits {
    sockets: 32,
    per_address: 4,
    new_per_minute: 30,
    lifetime: Duration::from_secs(240),
    connect: Duration::from_secs(8),
};

const MINUTE: Duration = Duration::from_secs(60);
/// The pause between lookups of the registrar's name while no address of it
/// is known.
const FIRST_LOOKUP: Duration = Duration::from_secs(1);
/// Addresses whose minute is remembered at once. With so many remembered an
/// address that is not among them is refused, so the count neither grows
/// without end nor is searched whole for every connection.
const REMEMBERED: usize = 4096;
/// How often the ended minutes are swept, at most.
const SWEEP: Duration = Duration::from_secs(1);
/// How long a stop (`SIGTERM`) waits for the connections in progress.
const STOP_SECONDS: u64 = 15;

#[derive(Default)]
struct Counts {
    open: HashMap<IpAddr, usize>,
    total: usize,
    /// The start of an address's minute and what it brought in it.
    recent: HashMap<IpAddr, (Instant, u32)>,
    /// When the ended minutes were last swept.
    swept: Option<Instant>,
    /// No remembered minute began before this, as of the last sweep: the
    /// earliest moment at which a sweep can free something.
    oldest: Option<Instant>,
}

impl Counts {
    /// Forgets the minutes that have ended at `now`.
    fn sweep(&mut self, now: Instant) {
        self.swept = Some(now);
        self.recent
            .retain(|_, (start, _)| now.duration_since(*start) < MINUTE);
        self.oldest = self.recent.values().map(|(start, _)| *start).min();
    }
}

/// The clock's turn: the minutes that have ended at `now` are forgotten,
/// whether or not a connection comes.
fn forget(counts: &Mutex<Counts>, now: Instant) {
    let mut counts = counts.lock().unwrap_or_else(|e| e.into_inner());
    if !counts.recent.is_empty() {
        counts.sweep(now);
    }
}

/// Held while connections are taken: when that ends (`serve`'s future is
/// dropped), every remembered minute is forgotten at once. The places of
/// the connections in progress stay.
struct Taking(Arc<Mutex<Counts>>);

impl Drop for Taking {
    fn drop(&mut self) {
        let mut counts = self.0.lock().unwrap_or_else(|e| e.into_inner());
        counts.recent.clear();
        counts.oldest = None;
    }
}

/// One connection's place among the sockets, given back when it ends.
struct Place {
    counts: Arc<Mutex<Counts>>,
    address: IpAddr,
}

impl Drop for Place {
    fn drop(&mut self) {
        let mut counts = self.counts.lock().unwrap_or_else(|e| e.into_inner());
        counts.total -= 1;
        if let Some(open) = counts.open.get_mut(&self.address) {
            *open -= 1;
            if *open == 0 {
                counts.open.remove(&self.address);
            }
        }
    }
}

/// A place for a new connection from `address` at `now`, or none: the
/// address brought too many this minute or holds too many, the relay is
/// full, or it remembers as many addresses as it may.
fn place(
    counts: &Arc<Mutex<Counts>>,
    address: IpAddr,
    now: Instant,
    limits: &Limits,
) -> Option<Place> {
    let mut guard = counts.lock().unwrap_or_else(|e| e.into_inner());
    let c = &mut *guard;
    if c.swept
        .is_none_or(|swept| now.duration_since(swept) >= SWEEP)
    {
        c.sweep(now);
    }
    if c.recent.len() >= REMEMBERED && !c.recent.contains_key(&address) {
        // Full: swept once more only if a remembered minute has ended
        // since, so that a full table of running minutes costs no search.
        if c.oldest
            .is_some_and(|oldest| now.duration_since(oldest) >= MINUTE)
        {
            c.sweep(now);
        }
        if c.recent.len() >= REMEMBERED {
            return None;
        }
    }
    c.oldest.get_or_insert(now);
    let minute = c.recent.entry(address).or_insert((now, 0));
    if now.duration_since(minute.0) >= MINUTE {
        *minute = (now, 0);
    }
    if minute.1 >= limits.new_per_minute {
        return None;
    }
    minute.1 += 1;
    if c.total >= limits.sockets || c.open.get(&address).copied().unwrap_or(0) >= limits.per_address
    {
        return None;
    }
    c.total += 1;
    *c.open.entry(address).or_insert(0) += 1;
    Some(Place {
        counts: counts.clone(),
        address,
    })
}

/// Where a relay passes to.
#[derive(Clone)]
pub struct Target(Arc<Mutex<Vec<SocketAddr>>>);

impl Target {
    /// One address, as it is.
    pub fn address(address: SocketAddr) -> Self {
        Self(Arc::new(Mutex::new(vec![address])))
    }

    /// The addresses of `name` (`host:port`), looked up by the returned task
    /// every second until one is known and every minute from then on, one
    /// lookup at a time: a connection
    /// never waits for a lookup, and a resolver that does not answer leaves
    /// one lookup waiting and the addresses known so far in use. Until the
    /// first lookup answers there is nowhere to pass to.
    pub fn name(name: String) -> (Self, impl std::future::Future<Output = ()>) {
        let target = Self(Arc::new(Mutex::new(Vec::new())));
        let known = target.clone();
        let following = async move {
            loop {
                if let Ok(found) = tokio::net::lookup_host(name.as_str()).await {
                    let found: Vec<SocketAddr> = found.filter(SocketAddr::is_ipv4).collect();
                    if !found.is_empty() {
                        *known.0.lock().unwrap_or_else(|e| e.into_inner()) = found;
                    }
                }
                // Until an address is known the name is asked again soon:
                // a resolver's bad moment at the start is not a minute
                // without the registrar.
                let pause = if known.addresses().is_empty() {
                    FIRST_LOOKUP
                } else {
                    MINUTE
                };
                tokio::time::sleep(pause).await;
            }
        };
        (target, following)
    }

    fn addresses(&self) -> Vec<SocketAddr> {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }
}

/// Passes `phone` to `target` and back until the registrar's side ends or
/// the connection reaches its age. A phone that ends its side still gets
/// what the registrar has to say; once the registrar has ended, nothing is
/// left to wait for, whatever the phone does.
async fn pass(phone: TcpStream, target: &Target, limits: Limits) {
    use tokio::io::AsyncWriteExt;
    // A second handle of the phone's socket, only to learn that the
    // connection broke, at any moment and whatever else is waited for.
    let Some((mut phone, broken)) = watched(phone) else {
        return;
    };
    let passing = async {
        let addresses = target.addresses();
        let connecting =
            tokio::time::timeout(limits.connect, TcpStream::connect(addresses.as_slice()));
        tokio::pin!(connecting);
        // A phone that ends its side before the registrar is reached,
        // having said nothing, has nothing to pass. One that said
        // something and ended its side in order still waits for the
        // registrar's answer.
        let mut watching = true;
        let mut first = [0u8; 1];
        let mut registrar = loop {
            tokio::select! {
                connected = &mut connecting => break connected.ok()?.ok()?,
                said = phone.peek(&mut first), if watching => match said {
                    Ok(read) if read > 0 => watching = false,
                    _ => return None,
                },
            }
        };
        let _ = phone.set_nodelay(true);
        let _ = registrar.set_nodelay(true);
        let (mut from_phone, mut to_phone) = phone.split();
        let (mut from_registrar, mut to_registrar) = registrar.split();
        let up = async {
            let ended = tokio::io::copy(&mut from_phone, &mut to_registrar).await;
            if matches!(ended, Ok(said) if said > 0) && to_registrar.shutdown().await.is_ok() {
                // The phone said something and ended its side in order:
                // the registrar's answer and its end are still to come.
                std::future::pending::<()>().await
            }
            // A broken connection has nothing to wait for, nor has a
            // phone that ended its side having said nothing.
        };
        let down = async {
            let _ = tokio::io::copy(&mut from_registrar, &mut to_phone).await;
            let _ = to_phone.shutdown().await;
        };
        tokio::select! {
            () = up => {}
            () = down => {}
        }
        Some(())
    };
    let ended = async {
        tokio::select! {
            _ = broken.ready(tokio::io::Interest::ERROR) => {}
            _ = passing => {}
        }
    };
    let _ = tokio::time::timeout(limits.lifetime, ended).await;
}

/// `phone` and a second handle of the same socket.
fn watched(phone: TcpStream) -> Option<(TcpStream, TcpStream)> {
    let phone = phone.into_std().ok()?;
    let second = phone.try_clone().ok()?;
    Some((
        TcpStream::from_std(phone).ok()?,
        TcpStream::from_std(second).ok()?,
    ))
}

/// A relay in progress: how many connections it holds.
#[derive(Clone)]
pub struct Relay(Arc<Mutex<Counts>>);

impl Relay {
    pub fn open(&self) -> usize {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).total
    }

    /// How many addresses' minutes it remembers.
    pub fn remembered(&self) -> usize {
        self.0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .recent
            .len()
    }
}

/// Takes connections on `listener` and passes them to `target` within
/// `limits`, for as long as the returned future is polled. A connection
/// over a limit is closed at once, with nothing sent.
pub fn serve(
    listener: TcpListener,
    target: Target,
    limits: Limits,
) -> (Relay, impl std::future::Future<Output = ()>) {
    let counts = Arc::new(Mutex::new(Counts::default()));
    let relay = Relay(counts.clone());
    let serving = async move {
        // Once no connection is taken any more, no minute is needed.
        let _taking = Taking(counts.clone());
        // The ended minutes are forgotten by the clock, not only when a
        // connection comes: a relay nobody uses remembers no address.
        let mut sweeping = tokio::time::interval(SWEEP);
        sweeping.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            let taken = tokio::select! {
                taken = listener.accept() => taken,
                _ = sweeping.tick() => {
                    forget(&counts, Instant::now());
                    continue;
                }
            };
            // A connection that ended before it was taken, or no descriptor
            // free for a moment: the relay goes on.
            let Ok((phone, from)) = taken else {
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            };
            let Some(place) = place(&counts, from.ip(), Instant::now(), &limits) else {
                continue;
            };
            let target = target.clone();
            tokio::spawn(async move {
                pass(phone, &target, limits).await;
                drop(place);
            });
        }
    };
    (relay, serving)
}

/// Where the relay listens and where it passes to, from its configuration:
/// the public mode takes only the reviewed address and passes only to the
/// registrar (no address of its own choosing); the loopback test mode
/// passes to the loopback address it is given.
fn configured(
    local: bool,
    bind: Option<&str>,
    reviewed_ip: Option<&str>,
    relay_to: Option<&str>,
) -> Result<(SocketAddr, Option<SocketAddr>), &'static str> {
    let address: SocketAddr = bind
        .and_then(|bind| bind.parse().ok())
        .ok_or("PARANOID_BIND required")?;
    let allowed = if local {
        crate::entrance::local_bind_allowed(address)
    } else {
        crate::entrance::public_bind_allowed(address, reviewed_ip)
    };
    if !allowed {
        return Err("bind address not allowed");
    }
    match (local, relay_to.map(str::parse::<SocketAddr>)) {
        (true, Some(Ok(to))) if to.ip().is_loopback() => Ok((address, Some(to))),
        (false, None) => Ok((address, None)),
        _ => Err("PARANOID_RELAY_TO is for registrar-relay-local, a loopback address"),
    }
}

/// Whether the registrar with the key of `pin` answers, checked as the apps
/// check it (`pinned_tls`): directly, or at `through`, a relay's address.
pub async fn answers(pin: &str, through: Option<SocketAddr>) -> bool {
    let limit = Duration::from_secs(10);
    let port = through.map_or(38444, |address| address.port());
    let client = match through {
        Some(address) => crate::pinned_tls::client_at(pin, limit, REGISTRAR_NAME, address),
        None => crate::pinned_tls::client(pin, limit),
    };
    let Ok(client) = client else { return false };
    let url = format!("https://{REGISTRAR_NAME}:{port}{REGISTRAR_ROUTE}");
    client
        .get(url)
        .send()
        .await
        .is_ok_and(|answer| answer.status() == reqwest::StatusCode::METHOD_NOT_ALLOWED)
}

/// Runs the relay until it is stopped; the configuration is in the
/// environment (`docs/api/server.md`, `paranoid-registrar-relay`). With
/// `check <pin> [<ipv4:port>]` it only says whether the registrar answers
/// (`answers`).
pub async fn run() -> Result<(), Box<dyn std::error::Error>> {
    let arguments: Vec<String> = env::args().skip(1).collect();
    match arguments.as_slice() {
        [] => {}
        [command, pin, through @ ..] if command == "check" && through.len() <= 1 => {
            let through = match through.first() {
                Some(address) => Some(address.parse::<SocketAddr>()?),
                None => None,
            };
            return if answers(pin, through).await {
                Ok(())
            } else {
                Err("the registrar does not answer with this key".into())
            };
        }
        _ => return Err("paranoid-registrar-relay takes no arguments, or check".into()),
    }
    let local = match env::var("PARANOID_MODE").as_deref() {
        Ok("registrar-relay") => false,
        Ok("registrar-relay-local") => true,
        _ => return Err("PARANOID_MODE must be registrar-relay or registrar-relay-local".into()),
    };
    let (address, target) = configured(
        local,
        env::var("PARANOID_BIND").ok().as_deref(),
        env::var("PARANOID_REVIEWED_IP").ok().as_deref(),
        env::var_os("PARANOID_RELAY_TO")
            .as_ref()
            .map(|to| to.to_str().unwrap_or("")),
    )?;
    let target = match target {
        Some(address) => Target::address(address),
        None => {
            let (target, following) = Target::name(REGISTRAR.to_owned());
            tokio::spawn(following);
            target
        }
    };
    let listener = TcpListener::bind(address).await?;
    let (relay, serving) = serve(listener, target, LIMITS);
    let mut stopped = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    eprintln!("registrar relay passing connections");
    tokio::select! {
        () = serving => {}
        _ = stopped.recv() => {
            // The listener is dropped with `serving`: no new connection,
            // and those in progress get time to end.
            eprintln!("registrar relay stopping: finishing the connections in progress");
            let until = Instant::now() + Duration::from_secs(STOP_SECONDS);
            while relay.open() > 0 && Instant::now() < until {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn limits() -> Limits {
        Limits {
            sockets: 3,
            per_address: 2,
            new_per_minute: 5,
            ..LIMITS
        }
    }

    fn ip(last: u8) -> IpAddr {
        IpAddr::from([192, 0, 2, last])
    }

    #[test]
    fn the_clock_forgets_an_ended_minute_without_another_connection() {
        let counts = Arc::new(Mutex::new(Counts::default()));
        let now = Instant::now();
        drop(place(&counts, ip(1), now, &limits()));
        forget(&counts, now + MINUTE - Duration::from_secs(1));
        assert_eq!(counts.lock().unwrap().recent.len(), 1);
        forget(&counts, now + MINUTE);
        assert!(counts.lock().unwrap().recent.is_empty());
    }

    #[test]
    fn one_address_holds_its_share_and_no_more() {
        let counts = Arc::new(Mutex::new(Counts::default()));
        let now = Instant::now();
        let first = place(&counts, ip(1), now, &limits());
        let second = place(&counts, ip(1), now, &limits());
        assert!(first.is_some() && second.is_some());
        assert!(place(&counts, ip(1), now, &limits()).is_none());
        // Another address still gets in, up to the relay's own number.
        let other = place(&counts, ip(2), now, &limits());
        assert!(other.is_some());
        assert!(place(&counts, ip(3), now, &limits()).is_none());
        // A place given back is free again.
        drop(first);
        assert!(place(&counts, ip(3), now, &limits()).is_some());
    }

    #[test]
    fn one_address_brings_so_many_a_minute() {
        let counts = Arc::new(Mutex::new(Counts::default()));
        let now = Instant::now();
        for _ in 0..5 {
            // Each is given back at once: only the minute's count grows.
            assert!(place(&counts, ip(1), now, &limits()).is_some());
        }
        assert!(place(&counts, ip(1), now, &limits()).is_none());
        assert!(place(&counts, ip(1), now + Duration::from_secs(59), &limits()).is_none());
        assert!(place(&counts, ip(2), now, &limits()).is_some());
        assert!(place(&counts, ip(1), now + MINUTE, &limits()).is_some());
    }

    #[test]
    fn a_refused_connection_counts_in_the_minute() {
        let counts = Arc::new(Mutex::new(Counts::default()));
        let now = Instant::now();
        let held: Vec<_> = (0..2)
            .map(|_| place(&counts, ip(1), now, &limits()))
            .collect();
        assert!(held.iter().all(Option::is_some));
        for _ in 0..3 {
            assert!(place(&counts, ip(1), now, &limits()).is_none());
        }
        drop(held);
        assert!(place(&counts, ip(1), now, &limits()).is_none());
    }

    #[test]
    fn so_many_addresses_are_remembered_and_ended_minutes_are_swept() {
        let counts = Arc::new(Mutex::new(Counts::default()));
        let now = Instant::now();
        for n in 0..REMEMBERED {
            let address = IpAddr::from([10, 1, (n >> 8) as u8, n as u8]);
            assert!(place(&counts, address, now, &limits()).is_some());
        }
        // One more address is refused and not remembered; a remembered one
        // still comes in.
        let soon = now + Duration::from_secs(30);
        assert!(place(&counts, ip(1), soon, &limits()).is_none());
        assert_eq!(counts.lock().unwrap().recent.len(), REMEMBERED);
        assert!(place(&counts, IpAddr::from([10, 1, 0, 0]), soon, &limits()).is_some());
        // Once their minute has ended they are forgotten, also when the
        // table was swept a moment before that.
        let before = now + MINUTE - Duration::from_millis(100);
        assert!(place(&counts, ip(1), before, &limits()).is_none());
        assert!(place(&counts, ip(1), now + MINUTE, &limits()).is_some());
        assert_eq!(counts.lock().unwrap().recent.len(), 1);
    }

    #[test]
    fn the_public_mode_passes_only_to_the_registrar_from_the_reviewed_address() {
        let public = "203.0.113.7:38444";
        assert_eq!(
            configured(false, Some(public), Some("203.0.113.7"), None),
            Ok((public.parse().unwrap(), None))
        );
        for (bind, reviewed, to) in [
            (Some(public), Some("203.0.113.7"), Some("127.0.0.1:9")),
            (Some(public), Some("203.0.113.7"), Some("")),
            (Some(public), Some("203.0.113.8"), None),
            (Some(public), None, None),
            (Some("203.0.113.7:443"), Some("203.0.113.7"), None),
            (Some("0.0.0.0:38444"), Some("0.0.0.0"), None),
            (None, Some("203.0.113.7"), None),
        ] {
            assert!(configured(false, bind, reviewed, to).is_err());
        }
    }

    #[test]
    fn the_local_mode_passes_only_to_a_loopback_address() {
        let bind = "127.0.0.1:4000";
        assert_eq!(
            configured(true, Some(bind), None, Some("127.0.0.1:9")),
            Ok((bind.parse().unwrap(), Some("127.0.0.1:9".parse().unwrap())))
        );
        for (bind, to) in [
            (Some(bind), None),
            (Some(bind), Some("192.0.2.1:38444")),
            (Some(bind), Some("registrar.paranoid.global:38444")),
            (Some("192.0.2.1:4000"), Some("127.0.0.1:9")),
            (None, Some("127.0.0.1:9")),
        ] {
            assert!(configured(true, bind, None, to).is_err());
        }
    }
}
