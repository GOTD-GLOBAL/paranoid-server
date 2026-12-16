//! How many group calls a host carries: the media forwarder (ADR-0038)
//! behind the voice relay as the installer configures it, and simulated
//! phones. Each phone is a `str0m` peer that reaches the forwarder the way
//! the apps do, through an allocation of its own on the relay, and the
//! first `PARANOID_CALL_LOAD_TALKERS` of every call send a frame of sound
//! every 20 ms. The test prints one JSON line: the share of frames that
//! arrived, how long they took, the share of the load asked for that the
//! phones made, and the processor time of the forwarder and of the relay.
//!
//! Ignored in the suites: it measures. It asserts only that sound arrived,
//! that the phones made the load, read what came to them, and kept their
//! allocations.
//! Run it through `scripts/check-call-load.py`.
use base64::{engine::general_purpose::STANDARD, Engine};
use md5::{Digest, Md5};
use paranoid_server::call_media::RECEIVE_LINES;
use ring::hmac;
use serde_json::{json, Value};
use std::{
    io::{BufRead, BufReader, Write},
    net::{IpAddr, SocketAddr},
    process::{Command, Stdio},
    sync::{
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
        Arc,
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use str0m::{
    change::SdpAnswer,
    media::{Direction, Frequency, MediaKind, MediaTime, Mid},
    net::{Protocol, Receive},
    Candidate, Event, IceConnectionState, Input, Output, Rtc,
};
use tokio::net::UdpSocket;

fn setting(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| panic!("{name} is not set"))
}

fn number(name: &str, default: u64) -> u64 {
    match std::env::var(name) {
        Ok(value) => value
            .parse()
            .unwrap_or_else(|_| panic!("{name} is not a number: {value}")),
        Err(_) => default,
    }
}

// TURN (RFC 8656), as much of it as a phone uses for one call.
const COOKIE: u32 = 0x2112_A442;
const ALLOCATE: u16 = 0x003;
const REFRESH: u16 = 0x004;
const CREATE_PERMISSION: u16 = 0x008;
const CHANNEL_BIND: u16 = 0x009;
const USERNAME: u16 = 0x0006;
const MESSAGE_INTEGRITY: u16 = 0x0008;
const ERROR_CODE: u16 = 0x0009;
const CHANNEL_NUMBER: u16 = 0x000C;
const LIFETIME: u16 = 0x000D;
const XOR_PEER_ADDRESS: u16 = 0x0012;
const REALM: u16 = 0x0014;
const NONCE: u16 = 0x0015;
const XOR_RELAYED_ADDRESS: u16 = 0x0016;
const REQUESTED_TRANSPORT: u16 = 0x0019;
/// The channel every phone binds to the forwarder.
const CHANNEL: u16 = 0x4000;
/// An allocation lives a minute at the most (the installer's
/// `max-allocate-lifetime`); a phone renews it this often.
const RENEWAL: Duration = Duration::from_secs(25);
const LIFETIME_KEPT: Duration = Duration::from_secs(60);
/// A frame of sound: 20 ms of Opus at 32 kbit/s.
const FRAME: usize = 80;
const FRAME_TIME: Duration = Duration::from_millis(20);

fn attribute(message: &mut Vec<u8>, kind: u16, value: &[u8]) {
    message.extend(kind.to_be_bytes());
    message.extend((value.len() as u16).to_be_bytes());
    message.extend(value);
    message.resize(message.len().next_multiple_of(4), 0);
}

fn attributes(message: &[u8]) -> Vec<(u16, &[u8])> {
    let mut found = Vec::new();
    let mut rest = message.get(20..).unwrap_or_default();
    while rest.len() >= 4 {
        let kind = u16::from_be_bytes([rest[0], rest[1]]);
        let length = usize::from(u16::from_be_bytes([rest[2], rest[3]]));
        let Some(value) = rest.get(4..4 + length) else {
            break;
        };
        found.push((kind, value));
        rest = rest
            .get(4 + length.next_multiple_of(4)..)
            .unwrap_or_default();
    }
    found
}

fn xor_address(address: SocketAddr) -> Vec<u8> {
    let IpAddr::V4(ip) = address.ip() else {
        panic!("the load test speaks IPv4 to the relay");
    };
    let mut value = vec![0, 1];
    value.extend((address.port() ^ 0x2112).to_be_bytes());
    value.extend((u32::from(ip) ^ COOKIE).to_be_bytes());
    value
}

fn plain_address(value: &[u8]) -> SocketAddr {
    let port = u16::from_be_bytes([value[2], value[3]]) ^ 0x2112;
    let ip = u32::from_be_bytes([value[4], value[5], value[6], value[7]]) ^ COOKIE;
    SocketAddr::new(IpAddr::V4(ip.into()), port)
}

/// A phone's allocation on the relay.
struct Allocation {
    socket: UdpSocket,
    username: String,
    password: String,
    realm: Vec<u8>,
    nonce: Vec<u8>,
    /// No relay: the phone's socket speaks to the forwarder itself
    /// (`PARANOID_CALL_LOAD_DIRECT`), to tell the forwarder's share of a
    /// result from the relay's.
    direct: bool,
    /// Datagrams the phone's own socket did not take.
    unsent: AtomicU64,
}

impl Allocation {
    fn request(&self, kind: u16, body: &[(u16, Vec<u8>)]) -> Vec<u8> {
        let mut message = Vec::new();
        message.extend(kind.to_be_bytes());
        message.extend([0, 0]);
        message.extend(COOKIE.to_be_bytes());
        message.extend(rand::random::<[u8; 12]>());
        for (kind, value) in body {
            attribute(&mut message, *kind, value);
        }
        if !self.nonce.is_empty() {
            attribute(&mut message, USERNAME, self.username.as_bytes());
            attribute(&mut message, REALM, &self.realm);
            attribute(&mut message, NONCE, &self.nonce);
            // The length the integrity is computed over counts it in.
            let length = (message.len() - 20 + 24) as u16;
            message[2..4].copy_from_slice(&length.to_be_bytes());
            let mut input = self.username.clone().into_bytes();
            input.push(b':');
            input.extend(&self.realm);
            input.push(b':');
            input.extend(self.password.as_bytes());
            let key = hmac::Key::new(
                hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY,
                Md5::digest(&input).as_slice(),
            );
            let tag = hmac::sign(&key, &message);
            attribute(&mut message, MESSAGE_INTEGRITY, tag.as_ref());
        }
        let length = (message.len() - 20) as u16;
        message[2..4].copy_from_slice(&length.to_be_bytes());
        message
    }

    /// What the relay asks a phone to sign with from now on, if `message`
    /// is such a refusal (401, or 438 for a nonce that has grown old).
    fn challenged(&mut self, message: &[u8]) -> bool {
        let fields = attributes(message);
        let code = fields
            .iter()
            .find(|(kind, _)| *kind == ERROR_CODE)
            .map(|(_, value)| u16::from(value[2]) * 100 + u16::from(value[3]));
        if !matches!(code, Some(401 | 438)) {
            return false;
        }
        for (kind, value) in fields {
            match kind {
                REALM => self.realm = value.to_vec(),
                NONCE => self.nonce = value.to_vec(),
                _ => {}
            }
        }
        true
    }

    /// One request and its answer, before any sound goes through.
    async fn ask(&mut self, kind: u16, body: &[(u16, Vec<u8>)]) -> Vec<u8> {
        self.try_ask(kind, body)
            .await
            .unwrap_or_else(|refusal| panic!("the relay refused {}: {refusal}", self.username))
    }

    async fn try_ask(&mut self, kind: u16, body: &[(u16, Vec<u8>)]) -> Result<Vec<u8>, String> {
        let mut buffer = [0u8; 2048];
        // A request that got no answer is sent again as it is, so that the
        // relay takes the two for one; after a challenge it is a new one.
        let mut request = self.request(kind, body);
        for _ in 0..8 {
            self.socket.send(&request).await.unwrap();
            // Its answer, among whatever else comes meanwhile.
            let end = tokio::time::Instant::now() + Duration::from_secs(1);
            let length = loop {
                let got = tokio::time::timeout_at(end, self.socket.recv(&mut buffer));
                match got.await {
                    Ok(Ok(length)) if buffer[..length].get(8..20) == request.get(8..20) => {
                        break Some(length)
                    }
                    Ok(_) => {}
                    Err(_) => break None,
                }
            };
            let Some(length) = length else {
                continue;
            };
            let message = &buffer[..length];
            let answer = u16::from_be_bytes([message[0], message[1]]);
            if answer == kind | 0x100 {
                return Ok(message.to_vec());
            }
            if self.challenged(message) {
                request = self.request(kind, body);
            } else {
                let fields = attributes(message);
                let error = fields.iter().find(|(kind, _)| *kind == ERROR_CODE);
                let text = error.map(|(_, value)| {
                    let reason = String::from_utf8_lossy(&value[4..]);
                    format!("{}{:02} {reason}", value[2], value[3])
                });
                return Err(format!("request {kind:#x}: {}", text.unwrap_or_default()));
            }
        }
        Err(format!("no answer to request {kind:#x}"))
    }

    /// An allocation of `name` with a channel to `forwarder`, and the
    /// address the relay sends from for it.
    async fn open(
        relay: SocketAddr,
        secret: &str,
        name: &str,
        forwarder: SocketAddr,
    ) -> (Self, SocketAddr) {
        let expires = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
            + 3600;
        let username = format!("{expires}:{name}");
        let key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, secret.as_bytes());
        let password = STANDARD.encode(hmac::sign(&key, username.as_bytes()));
        if std::env::var_os("PARANOID_CALL_LOAD_DIRECT").is_some() {
            let socket = UdpSocket::bind((relay.ip(), 0)).await.unwrap();
            socket.connect(forwarder).await.unwrap();
            let own = socket.local_addr().unwrap();
            let (realm, nonce) = (Vec::new(), Vec::new());
            let direct = true;
            return (
                Self {
                    socket,
                    username,
                    password,
                    realm,
                    nonce,
                    direct,
                    unsent: AtomicU64::new(0),
                },
                own,
            );
        }
        let udp = (REQUESTED_TRANSPORT, vec![17, 0, 0, 0]);
        let mut tries = 0;
        let (mut allocation, answer) = loop {
            let socket = UdpSocket::bind((relay.ip(), 0)).await.unwrap();
            socket.connect(relay).await.unwrap();
            let mut allocation = Self {
                socket,
                username: username.clone(),
                password: password.clone(),
                realm: Vec::new(),
                nonce: Vec::new(),
                direct: false,
                unsent: AtomicU64::new(0),
            };
            match allocation
                .try_ask(ALLOCATE, std::slice::from_ref(&udp))
                .await
            {
                Ok(answer) => break (allocation, answer),
                // The port this socket got was a phone's of an earlier run,
                // whose allocation the relay still holds.
                Err(refusal) if refusal.contains(": 437 ") && tries < 50 => tries += 1,
                Err(refusal) => panic!("the relay refused {username}: {refusal}"),
            }
        };
        let relayed = attributes(&answer)
            .into_iter()
            .find(|(kind, _)| *kind == XOR_RELAYED_ADDRESS)
            .map(|(_, value)| plain_address(value))
            .unwrap();
        let peer = (XOR_PEER_ADDRESS, xor_address(forwarder));
        allocation
            .ask(CREATE_PERMISSION, std::slice::from_ref(&peer))
            .await;
        allocation
            .ask(CHANNEL_BIND, &allocation.channel(peer))
            .await;
        (allocation, relayed)
    }

    fn channel(&self, peer: (u16, Vec<u8>)) -> [(u16, Vec<u8>); 2] {
        let [high, low] = CHANNEL.to_be_bytes();
        [(CHANNEL_NUMBER, vec![high, low, 0, 0]), peer]
    }

    /// Keep the allocation and its channel for the next while.
    async fn renew(&self, forwarder: SocketAddr) {
        if self.direct {
            return;
        }
        let peer = (XOR_PEER_ADDRESS, xor_address(forwarder));
        for request in [
            self.request(REFRESH, &[]),
            self.request(CHANNEL_BIND, &self.channel(peer)),
        ] {
            self.socket.send(&request).await.unwrap();
        }
    }

    async fn send(&self, scratch: &mut Vec<u8>, contents: &[u8]) {
        scratch.clear();
        if !self.direct {
            scratch.extend(CHANNEL.to_be_bytes());
            scratch.extend((contents.len() as u16).to_be_bytes());
        }
        scratch.extend(contents);
        // What the phone itself did not send is not the server's loss.
        if self.socket.send(scratch).await.is_err() {
            self.unsent.fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// The times of the measurement, in nanoseconds since `epoch`.
struct Shared {
    epoch: Instant,
    from: AtomicU64,
    until: AtomicU64,
    connected: AtomicUsize,
    /// Phones whose connection was lost after it was made.
    dropped: AtomicUsize,
    stop: AtomicBool,
}

impl Shared {
    fn now(&self) -> u64 {
        self.epoch.elapsed().as_nanos() as u64
    }

    fn measured(&self, stamp: u64) -> bool {
        stamp >= self.from.load(Ordering::Relaxed) && stamp < self.until.load(Ordering::Relaxed)
    }
}

#[derive(Default)]
struct Tally {
    sent: u64,
    heard: u64,
    /// How long each frame heard was on its way, in microseconds.
    took: Vec<u32>,
    /// The longest a frame was written after its time, in microseconds:
    /// large, the phones of this test are what is short of processor.
    late: u64,
    /// The relay has not renewed the phone's allocation for its lifetime:
    /// what the phone then missed is not sound that was lost.
    expired: bool,
    /// Nor did the relay say at the end whether it still holds it.
    unanswered: bool,
    unsent: u64,
}

struct Phone {
    allocation: Allocation,
    /// The address the relay sends from for this phone.
    relayed: SocketAddr,
    forwarder: SocketAddr,
    rtc: Rtc,
    microphone: Mid,
    talks: bool,
    /// The relay asked for a renewal signed anew.
    challenged: bool,
    /// When the relay last said that the allocation goes on.
    renewed: Instant,
}

impl Phone {
    async fn run(mut self, shared: Arc<Shared>) -> Tally {
        let mut tally = Tally::default();
        let mut buffer = [0u8; 2048];
        let mut scratch = Vec::with_capacity(2048);
        let mut connected = false;
        let mut gone = false;
        let mut frames = 0u64;
        let mut speak = Instant::now();
        let mut renew = Instant::now() + RENEWAL;
        loop {
            let timeout = loop {
                match self.rtc.poll_output().unwrap() {
                    Output::Transmit(packet) => {
                        self.allocation.send(&mut scratch, &packet.contents).await
                    }
                    Output::Event(Event::Connected) => {
                        connected = true;
                        speak = Instant::now();
                        shared.connected.fetch_add(1, Ordering::Relaxed);
                    }
                    Output::Event(Event::IceConnectionStateChange(
                        IceConnectionState::Disconnected,
                    )) if connected && !gone => {
                        gone = true;
                        shared.dropped.fetch_add(1, Ordering::Relaxed);
                    }
                    Output::Event(Event::MediaData(data)) => {
                        let stamp = data.data.get(..8).map(|s| s.try_into().unwrap());
                        let stamp = u64::from_be_bytes(stamp.unwrap_or_default());
                        if shared.measured(stamp) {
                            tally.heard += 1;
                            let took = shared.now().saturating_sub(stamp) / 1000;
                            tally.took.push(took.min(u64::from(u32::MAX)) as u32);
                        }
                    }
                    Output::Event(_) => {}
                    Output::Timeout(at) => break at,
                }
            };
            if shared.stop.load(Ordering::Relaxed) {
                // Give the allocation back: the next run needs the quota.
                tally.unsent = self.allocation.unsent.load(Ordering::Relaxed);
                // No renewal was answered for the allocation's lifetime:
                // the relay is asked whether it still holds it.
                if !self.allocation.direct && self.renewed.elapsed() > LIFETIME_KEPT {
                    match self.allocation.try_ask(REFRESH, &[]).await {
                        Ok(_) => {}
                        Err(refusal) if refusal.contains(": 437 ") => tally.expired = true,
                        Err(_) => tally.unanswered = true,
                    }
                }
                if !self.allocation.direct {
                    let over = self.allocation.request(REFRESH, &[(LIFETIME, vec![0; 4])]);
                    let _ = self.allocation.socket.send(&over).await;
                }
                return tally;
            }
            let mut wake = timeout
                .min(renew)
                .min(Instant::now() + Duration::from_millis(100));
            if connected && self.talks {
                wake = wake.min(speak);
            }
            tokio::select! {
                got = self.allocation.socket.recv(&mut buffer) => {
                    self.receive(&buffer[..got.unwrap_or(0)]);
                }
                _ = tokio::time::sleep_until(wake.into()) => {}
            }
            let now = Instant::now();
            let stamp = shared.now();
            // No sound is made after the window: what is on its way is
            // heard out, and nothing new fills the sockets meanwhile.
            if stamp > shared.until.load(Ordering::Relaxed) {
                self.talks = false;
            }
            if connected && self.talks && now >= speak {
                let mut payload = stamp.to_be_bytes().to_vec();
                payload.resize(FRAME, 0);
                let writer = self.rtc.writer(self.microphone).unwrap();
                let pt = writer.payload_params().next().unwrap().pt();
                let time = MediaTime::new(frames * 960, Frequency::FORTY_EIGHT_KHZ);
                writer.write(pt, now, time, payload).unwrap();
                if shared.measured(stamp) {
                    tally.sent += 1;
                    let late = now.saturating_duration_since(speak).as_micros() as u64;
                    tally.late = tally.late.max(late);
                }
                // The next frame is at the next turn of the clock that is
                // still ahead. A phone that is late does not send what it
                // missed at once: a burst is not the load asked for. The
                // turns it skips pass in the time of its sound too, and
                // show as load that was not made.
                while speak <= now {
                    speak += FRAME_TIME;
                    frames += 1;
                }
            }
            if now >= renew || self.challenged {
                self.challenged = false;
                self.allocation.renew(self.forwarder).await;
                renew = now + RENEWAL;
            }
            self.rtc.handle_input(Input::Timeout(now)).unwrap();
        }
    }

    /// A datagram from the relay: what the forwarder sent on the channel,
    /// or the relay's own answer to a renewal.
    fn receive(&mut self, datagram: &[u8]) {
        let Some(first) = datagram.first() else {
            return;
        };
        let datagram = if self.allocation.direct {
            datagram
        } else if first & 0xC0 != 0x40 {
            // The relay's answer to a renewal: the allocation goes on, or
            // the nonce has grown old and the renewal is signed anew now.
            if datagram.starts_with(&(REFRESH | 0x100).to_be_bytes()) {
                self.renewed = Instant::now();
            }
            self.challenged |= self.allocation.challenged(datagram);
            return;
        } else {
            let length = usize::from(u16::from_be_bytes([datagram[2], datagram[3]]));
            let Some(sent) = datagram.get(4..4 + length) else {
                return;
            };
            sent
        };
        let Ok(contents) = datagram.try_into() else {
            return;
        };
        let receive = Receive {
            proto: Protocol::Udp,
            source: self.forwarder,
            destination: self.relayed,
            contents,
        };
        let input = Input::Receive(Instant::now(), receive);
        if self.rtc.accepts(&input) {
            self.rtc.handle_input(input).unwrap();
        }
    }
}

/// Processor seconds a process has used, all its threads together.
fn processor(pid: u32) -> f64 {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap();
    let fields: Vec<&str> = stat
        .rsplit(')')
        .next()
        .unwrap()
        .split_whitespace()
        .collect();
    let ticks: u64 = fields[11].parse::<u64>().unwrap() + fields[12].parse::<u64>().unwrap();
    // SAFETY: `sysconf` reads a constant of the system.
    ticks as f64 / unsafe { libc::sysconf(libc::_SC_CLK_TCK) } as f64
}

/// Datagrams that reached the phones' sockets and were dropped there
/// because the phones of this test did not read fast enough: loss that is
/// not the server's. A phone's socket is the one connected to the relay's
/// port, or to the forwarder's without a relay.
fn missed_by_phones() -> u64 {
    let sockets = std::fs::read_to_string("/proc/net/udp").unwrap();
    let dropped = |line: &str| {
        let fields: Vec<&str> = line.split_whitespace().collect();
        let port = fields.get(2)?.rsplit(':').next()?;
        let port = u16::from_str_radix(port, 16).ok()?;
        matches!(port, 34781 | 34782).then(|| fields.last()?.parse::<u64>().ok())?
    };
    sockets.lines().skip(1).filter_map(dropped).sum()
}

fn memory_mb(pid: u32) -> u64 {
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap();
    let line = status.lines().find(|line| line.starts_with("VmRSS:"));
    let kb = line.and_then(|line| line.split_whitespace().nth(1)?.parse::<u64>().ok());
    kb.unwrap_or(0) / 1024
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "a measurement: run it through scripts/check-call-load.py"]
async fn group_calls_under_load() {
    let relay: SocketAddr = setting("PARANOID_CALL_LOAD_RELAY").parse().unwrap();
    // No relay runs when the phones speak to the forwarder themselves.
    let direct = std::env::var_os("PARANOID_CALL_LOAD_DIRECT").is_some();
    let relay_pid = (!direct).then(|| {
        setting("PARANOID_CALL_LOAD_RELAY_PID")
            .parse::<u32>()
            .unwrap()
    });
    let secret = std::env::var("PARANOID_CALL_LOAD_SECRET").unwrap_or_default();
    let calls = number("PARANOID_CALL_LOAD_CALLS", 1);
    let people = number("PARANOID_CALL_LOAD_PEOPLE", 16);
    let talkers = number("PARANOID_CALL_LOAD_TALKERS", 2).min(people);
    let seconds = number("PARANOID_CALL_LOAD_SECONDS", 30);

    // The forwarder listens on the relay's address, as on a server.
    let address = SocketAddr::new(relay.ip(), 34782);
    let binary = setting("PARANOID_CALL_LOAD_FORWARDER");
    let arguments = [address.to_string(), relay.ip().to_string()];
    let mut command = match std::env::var("PARANOID_CALL_LOAD_SERVER_CPUS") {
        Ok(cpus) => {
            let mut command = Command::new("taskset");
            command.args(["-c", &cpus, &binary]);
            command
        }
        Err(_) => Command::new(&binary),
    };
    let mut forwarder = command
        .args(arguments)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut requests = forwarder.stdin.take().unwrap();
    let mut answers = BufReader::new(forwarder.stdout.take().unwrap());

    let shared = Arc::new(Shared {
        epoch: Instant::now(),
        from: AtomicU64::new(u64::MAX),
        until: AtomicU64::new(u64::MAX),
        connected: AtomicUsize::new(0),
        dropped: AtomicUsize::new(0),
        stop: AtomicBool::new(false),
    });
    let mut phones = Vec::new();
    let wait = |joined: usize, behind: usize| {
        let shared = shared.clone();
        async move {
            let end = Instant::now() + Duration::from_secs(60);
            while shared.connected.load(Ordering::Relaxed) + behind < joined {
                assert!(Instant::now() < end, "phones did not connect");
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        }
    };
    for call in 0..calls {
        for person in 0..people {
            let name = format!("c{call}p{person}");
            let (allocation, relayed) = Allocation::open(relay, &secret, &name, address).await;
            let mut rtc = Rtc::builder()
                .set_crypto_provider(Arc::new(str0m::crypto::from_feature_flags()))
                .clear_codecs()
                .enable_opus(true, false)
                .build(Instant::now());
            rtc.add_local_candidate(Candidate::host(relayed, "udp").unwrap());
            let mut change = rtc.sdp_api();
            let microphone =
                change.add_media(MediaKind::Audio, Direction::SendOnly, None, None, None);
            for _ in 0..RECEIVE_LINES {
                change.add_media(MediaKind::Audio, Direction::RecvOnly, None, None, None);
            }
            let (offer, pending) = change.apply().unwrap();
            let request = json!({
                "call": format!("call-{call}"), "name": name, "offer": offer.to_sdp_string(),
            });
            writeln!(requests, "{request}").unwrap();
            let mut line = String::new();
            answers.read_line(&mut line).unwrap();
            let answer: Value = serde_json::from_str(&line).unwrap();
            let sdp = answer["answer"]
                .as_str()
                .unwrap_or_else(|| panic!("the forwarder refused {name}: {answer}"));
            let answer = SdpAnswer::from_sdp_string(sdp).unwrap();
            rtc.sdp_api().accept_answer(pending, answer).unwrap();
            let phone = Phone {
                allocation,
                relayed,
                forwarder: address,
                rtc,
                microphone,
                talks: person < talkers,
                challenged: false,
                renewed: Instant::now(),
            };
            phones.push(tokio::spawn(phone.run(shared.clone())));
            // The forwarder takes a limited number of phones on their way in.
            wait(phones.len(), 24).await;
        }
    }
    wait(phones.len(), 0).await;
    tokio::time::sleep(Duration::from_secs(2)).await;

    let pid = forwarder.id();
    // With `taskset` in front the forwarder is the same process: it execs.
    // Everybody is still in the calls when the measurement starts.
    assert_eq!(
        shared.dropped.load(Ordering::Relaxed),
        0,
        "phones lost their connections before the measurement"
    );
    // Both ends of the window are known to every phone before it opens,
    // so that the sender and the listeners of a frame count it alike.
    let missed_before = missed_by_phones();
    let from = shared.now() + 200_000_000;
    let until = from + seconds * 1_000_000_000;
    shared.until.store(until, Ordering::Relaxed);
    shared.from.store(from, Ordering::Relaxed);
    let wait_for = |at: u64| tokio::time::sleep(Duration::from_nanos(at - shared.now().min(at)));
    wait_for(from).await;
    let started = Instant::now();
    let before = (processor(pid), relay_pid.map(processor));
    wait_for(until).await;
    let after = (processor(pid), relay_pid.map(processor));
    // The time between the two readings, for the processor time; the
    // window of the frames is `seconds` long.
    let between = started.elapsed().as_secs_f64();
    let measured = seconds as f64;
    let memory = (memory_mb(pid), relay_pid.map(memory_mb));
    tokio::time::sleep(Duration::from_secs(1)).await;
    let missed = missed_by_phones() - missed_before;
    shared.stop.store(true, Ordering::Relaxed);

    let (mut expected, mut heard, mut took, mut late) = (0u64, 0u64, Vec::new(), 0u64);
    let (mut sent, mut expired, mut unanswered, mut unsent) = (0u64, 0u64, 0u64, 0u64);
    for phone in phones {
        let tally = phone.await.unwrap();
        sent += tally.sent;
        expired += u64::from(tally.expired);
        unanswered += u64::from(tally.unanswered);
        unsent += tally.unsent;
        expected += tally.sent * (people - 1);
        heard += tally.heard;
        late = late.max(tally.late);
        took.extend(tally.took);
    }
    drop(requests);
    let _ = forwarder.kill();
    let _ = forwarder.wait();
    took.sort_unstable();
    let at = |share: f64| {
        let index = ((took.len() as f64 * share) as usize).min(took.len().saturating_sub(1));
        f64::from(took.get(index).copied().unwrap_or(0)) / 1000.0
    };
    let cores = |used: f64| (used / between * 100.0).round() / 100.0;
    // A frame every 20 ms from every talker: what the run was to load the
    // forwarder with. Phones that sent less did not make that load.
    let planned = (calls * talkers) as f64 * measured / FRAME_TIME.as_secs_f64();
    let made = sent as f64 * 100.0 / planned.max(1.0);
    let relay = relay_pid.map(|_| {
        let used = after.1.unwrap_or(0.0) - before.1.unwrap_or(0.0);
        json!({"cores": cores(used), "memory_mb": memory.1})
    });
    let lost = 100.0 - heard as f64 * 100.0 / expected.max(1) as f64;
    println!(
        "{}",
        json!({
            "calls": calls, "people": people, "talkers": talkers, "seconds": seconds,
            "phones": calls * people,
            "frames_planned": planned.round(), "frames_sent": sent,
            "load_made_percent": (made * 10.0).round() / 10.0,
            "allocations_expired": expired, "allocations_unanswered": unanswered,
            "datagrams_unsent": unsent, "datagrams_missed_by_phones": missed,
            "phones_dropped": shared.dropped.load(Ordering::Relaxed),
            "frames_expected": expected, "frames_heard": heard,
            "lost_percent": (lost * 100.0).round() / 100.0,
            "took_ms": {"median": at(0.5), "p99": at(0.99), "max": at(1.0)},
            "phones_late_ms": late as f64 / 1000.0,
            "forwarder": {"cores": cores(after.0 - before.0), "memory_mb": memory.0},
            "relay": relay,
        })
    );
    assert!(heard > 0, "no sound arrived");
    assert!(
        made > 98.0,
        "the phones made {made:.1} % of the load asked for"
    );
    assert_eq!(
        expired, 0,
        "allocations expired: the relay was not measured"
    );
    assert_eq!(
        unanswered, 0,
        "the relay did not say whether it still held every allocation"
    );
    assert_eq!(unsent, 0, "the phones' own sockets did not take everything");
    assert_eq!(missed, 0, "the phones did not read everything that came");
    assert_eq!(
        shared.dropped.load(Ordering::Relaxed),
        0,
        "phones lost their connections during the measurement"
    );
}
