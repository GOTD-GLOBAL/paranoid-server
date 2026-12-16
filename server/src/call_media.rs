//! The media forwarder of group calls (ADR-0038).
//!
//! A phone in a group call holds one WebRTC connection to the forwarder. It
//! sends its audio on one line and offers a fixed number of receiving lines.
//! The forwarder passes each frame's payload on unchanged, to the line of
//! every other participant's connection that it gave to the sender. It does
//! not decode, mix or store the sound.
//!
//! The forwarder ends DTLS-SRTP, so it sees every payload as the phone made
//! it. That the server cannot hear a call is the phones' doing, which
//! encrypt each frame between themselves before it is sent (ADR-0038); the
//! forwarder neither checks nor adds to that.
//!
//! This module knows calls and participants only by the opaque names its
//! caller gives them; who may join a call is the caller's decision.
use ring::hmac;
use std::{
    collections::{BTreeSet, HashMap, VecDeque},
    io,
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::{Duration, Instant, SystemTime},
};
use str0m::{
    change::SdpOffer,
    crypto::CryptoProvider,
    format::Codec,
    media::{Direction, MediaData, MediaKind, MediaTime, Mid},
    net::{Protocol, Receive},
    rtp::Extension,
    Candidate, Event, IceConnectionState, Input, Output, Rtc,
};
use tokio::{
    net::UdpSocket,
    sync::{mpsc, oneshot},
};

/// Connections, of all calls, that have not completed ICE and DTLS yet:
/// each is made for an offer alone, before its phone has sent anything
/// through the relay, and is driven by the task that passes the sound on.
pub const MAX_CONNECTING: usize = 64;
/// Participants of one call, the limit of ADR-0038.
pub const MAX_PARTICIPANTS: usize = 16;
/// Receiving lines a phone offers: one for every other participant.
pub const RECEIVE_LINES: usize = MAX_PARTICIPANTS - 1;
/// An offer larger than this is not parsed.
const MAX_OFFER: usize = 32 * 1024;
/// The longest packet of sound a phone may send (Opus, 120 ms) as a part
/// of a second: a line that changes hands goes on at least this far past
/// its last frame, so the new voice never lands inside the old one.
const LONGEST_PACKET: u64 = 8;

/// How long the forwarder waits for a phone.
#[derive(Debug, Clone, Copy)]
pub struct Timing {
    /// A connection whose phone has not completed ICE and DTLS by then is
    /// dropped.
    pub connect: Duration,
    /// A connection nothing came from for this long counts as not
    /// connected. A phone that only listens still sends its connectivity
    /// checks, about every five seconds at the least.
    pub quiet: Duration,
    /// An established connection is dropped when its network path stayed
    /// lost for this long: the time of lost media that ends a 1:1 call.
    pub lost: Duration,
    /// An established connection is dropped when nothing came from it for
    /// this long, while its path is not counted lost. It is longer than two of the
    /// longest times between a phone's connectivity checks (six seconds),
    /// so that one check lost on its way does not take a phone that only
    /// listens out of the call.
    pub silent: Duration,
}

impl Default for Timing {
    fn default() -> Self {
        Self {
            connect: Duration::from_secs(30),
            quiet: Duration::from_secs(6),
            lost: Duration::from_secs(10),
            silent: Duration::from_secs(15),
        }
    }
}
/// The longest the loop sleeps without looking at its connections.
const IDLE: Duration = Duration::from_millis(100);
/// The largest UDP datagram: a shorter buffer would cut a long packet of
/// sound short without a word.
const DATAGRAM: usize = 65_535;
/// Network addresses remembered for one connection.
const PATHS: usize = 8;
/// Packets of ICE and DTLS kept while the socket cannot take them.
/// How many packets of sound back a connection knows where each came
/// from: more than come in the time for which sound holds an address, at
/// some eighty-five packets a second of a line that sends fifty.
const ARRIVALS: usize = 512;
const BACKLOG: usize = 1024;
/// How long a call that is over is remembered as over: longer than a call
/// rings, so that nobody who was rung joins a call everybody has left.
const OVER: Duration = Duration::from_secs(120);

/// Why a phone was not let into a call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JoinError {
    /// The offer is not the one this forwarder takes.
    BadOffer,
    /// The call has `MAX_PARTICIPANTS` already.
    Full,
    /// `MAX_CONNECTING` connections wait for their phones already.
    Busy,
    /// The forwarder has stopped.
    Stopped,
    /// The call is over: somebody was connected to it and nobody is in it
    /// any more, or it was ended.
    Over,
}

/// What a phone that joined needs: the answer, and its lines.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Joined {
    /// The SDP answer to the phone's offer.
    pub answer: String,
    /// The receiving lines (`a=mid`) in the order of the offer.
    pub lines: Vec<String>,
    /// Names this connection to `Forwarder::leave`.
    pub connection: u64,
}

/// One participant as the forwarder sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Participant {
    pub name: String,
    /// ICE and DTLS are up and the phone was heard from a moment ago: its
    /// sound can flow.
    pub connected: bool,
}

/// A call as one participant's connection carries it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct View {
    /// Everyone in the call, the asking participant included.
    pub participants: Vec<Participant>,
    /// The asking participant's receiving lines and whose sound each carries.
    pub lines: Vec<(String, Option<String>)>,
    /// Another number after every change of `participants` or of any line
    /// of the call, and a greater one: also when everybody had left a call
    /// nobody was connected to and somebody joined it again.
    pub version: u64,
    /// The connection whose lines these are, as `Joined` named it: after a
    /// new join it is the earlier one until the new one has taken its place.
    pub connection: u64,
}

/// A call as the forwarder holds it, whoever asks.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Roll {
    /// Everyone in the call, by name.
    pub participants: Vec<Participant>,
    /// `View::version` of the call.
    pub version: u64,
    /// Whether a phone has completed ICE and DTLS in this call, in the
    /// time the call gave for it (`Forwarder::join_by`).
    pub met: bool,
}

/// What the forwarder knows of a call by its name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Status {
    /// Nobody is in it, and the forwarder remembers no end of it.
    Unknown,
    /// Somebody is in it, connected or on the way.
    Live(Roll),
    /// It is over (`JoinError::Over`). The forwarder remembers that for
    /// two minutes; after that the call is `Unknown`.
    Over,
}

/// The answer to a join on its way to the caller. One that is dropped
/// before the caller took it tells the forwarder, which closes the
/// connection made for it: nobody has its answer.
struct Handed {
    result: Option<Result<Joined, JoinError>>,
    untaken: mpsc::UnboundedSender<u64>,
}

impl Drop for Handed {
    fn drop(&mut self) {
        if let Some(Ok(joined)) = &self.result {
            let _ = self.untaken.send(joined.connection);
        }
    }
}

/// When a call that is asked to end is left as it is.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Unless {
    Never,
    /// A phone is connected to the call, as the call's views say it.
    Connected,
    /// One did so in time, there still or not.
    Met,
}

enum Command {
    Join {
        call: String,
        name: String,
        offer: String,
        first: Option<SystemTime>,
        reply: oneshot::Sender<Handed>,
    },
    Leave {
        call: String,
        name: String,
        connection: u64,
        done: oneshot::Sender<()>,
    },
    /// Close every connection of `name`, or all of them, in `call`, or
    /// in whatever call.
    Drop {
        call: Option<String>,
        name: Option<String>,
        done: oneshot::Sender<()>,
    },
    /// Close every connection of `call`, which is over from then on;
    /// `unless` says when it is left as it is.
    End {
        call: String,
        unless: Unless,
        reply: oneshot::Sender<bool>,
    },
    Status {
        call: String,
        reply: oneshot::Sender<Status>,
    },
    Everyone {
        reply: oneshot::Sender<Vec<(String, Vec<String>)>>,
    },
    /// The numbers of the connections that any of `names` has in `call`.
    Held {
        call: String,
        names: Vec<String>,
        reply: oneshot::Sender<Vec<u64>>,
    },
    /// Close the connections with these numbers.
    Close {
        connections: Vec<u64>,
        done: oneshot::Sender<()>,
    },
    View {
        call: String,
        name: String,
        reply: oneshot::Sender<Option<View>>,
    },
}

/// The handle of a running forwarder. Cloning it is cheap.
#[derive(Clone)]
pub struct Forwarder {
    commands: mpsc::Sender<Command>,
    address: SocketAddr,
}

impl Forwarder {
    /// Bind `address` (UDP) and run the forwarder on the current runtime
    /// until every handle is dropped. Phones are told this address, so it
    /// names one interface, not all of them. Only datagrams from `relays`
    /// are taken: the addresses the server's TURN relay sends from, so no
    /// phone reaches the forwarder past the relay and its limits.
    pub async fn start(address: SocketAddr, relays: &[IpAddr]) -> io::Result<Self> {
        Self::start_with(address, relays, Timing::default()).await
    }

    /// `start` with other waiting times than the usual ones.
    pub async fn start_with(
        address: SocketAddr,
        relays: &[IpAddr],
        timing: Timing,
    ) -> io::Result<Self> {
        let one = match address.ip().to_canonical() {
            IpAddr::V4(ip) => !ip.is_unspecified() && !ip.is_broadcast() && !ip.is_multicast(),
            IpAddr::V6(ip) => !ip.is_unspecified() && !ip.is_multicast(),
        };
        if !one || relays.is_empty() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let relays = relays.iter().map(IpAddr::to_canonical).collect();
        let socket = UdpSocket::bind(address).await?;
        let address = socket.local_addr()?;
        let (commands, receiver) = mpsc::channel(64);
        let crypto = Arc::new(str0m::crypto::from_feature_flags());
        let relay = Relay {
            socket,
            address,
            relays,
        };
        tokio::spawn(run(relay, receiver, crypto, timing));
        Ok(Self { commands, address })
    }

    /// The UDP address phones reach the forwarder at.
    pub fn address(&self) -> SocketAddr {
        self.address
    }

    /// Let `name` into `call` with its SDP offer. A connection `name`
    /// already has in that call stays and goes on carrying the call until
    /// the new one has completed ICE and DTLS, and is closed then; a new
    /// one that never does is dropped after its time to connect and
    /// changes nothing. So a phone the answer never reaches loses nothing
    /// it had. A caller that goes away before this returns gets no
    /// connection: the one made for it is closed.
    pub async fn join(&self, call: &str, name: &str, offer: &str) -> Result<Joined, JoinError> {
        self.let_in(call, name, offer, None).await
    }

    /// `join` into a call whose first phone has to complete ICE and DTLS
    /// by `first`, by the clock of the day as it shows at that moment:
    /// when the first one to do so does it later, the call is over then,
    /// before any sound is passed on in it. A call that a phone connected
    /// to in time is not bound by it any more, whatever the clock does.
    pub async fn join_by(
        &self,
        call: &str,
        name: &str,
        offer: &str,
        first: SystemTime,
    ) -> Result<Joined, JoinError> {
        self.let_in(call, name, offer, Some(first)).await
    }

    async fn let_in(
        &self,
        call: &str,
        name: &str,
        offer: &str,
        first: Option<SystemTime>,
    ) -> Result<Joined, JoinError> {
        if offer.len() > MAX_OFFER {
            return Err(JoinError::BadOffer);
        }
        let (reply, answer) = oneshot::channel();
        let command = Command::Join {
            call: call.to_owned(),
            name: name.to_owned(),
            offer: offer.to_owned(),
            first,
            reply,
        };
        self.commands
            .send(command)
            .await
            .map_err(|_| JoinError::Stopped)?;
        // Nothing waits between taking the answer and returning it.
        let mut handed = answer.await.map_err(|_| JoinError::Stopped)?;
        handed.result.take().unwrap_or(Err(JoinError::Stopped))
    }

    /// Close `connection` of `name` in `call`, as `Joined` named it, and no
    /// other: a leave that comes after the phone joined anew does not end
    /// the new connection. Nothing is
    /// passed on to or from the connection once this returns.
    pub async fn leave(&self, call: &str, name: &str, connection: u64) {
        let (done, closed) = oneshot::channel();
        let command = Command::Leave {
            call: call.to_owned(),
            name: name.to_owned(),
            connection,
            done,
        };
        if self.commands.send(command).await.is_ok() {
            let _ = closed.await;
        }
    }

    /// Close every connection of `name`: the server stopped serving it.
    /// Nothing is passed on to or from them once this returns.
    pub async fn drop_everywhere(&self, name: &str) {
        self.close(None, Some(name)).await;
    }

    /// Close every connection of `name` in `call` and in no other: it is
    /// no longer let into that one.
    pub async fn expel(&self, call: &str, name: &str) {
        self.close(Some(call), Some(name)).await;
    }

    /// Close every connection of `call`: the call is over, and nobody
    /// joins it again. Nothing is passed on in it once this returns.
    pub async fn end(&self, call: &str) {
        self.finish(call, Unless::Never).await;
    }

    /// `end`, unless a phone is connected to the call, as
    /// `Participant::connected` says it: then nothing changes and the
    /// answer is `false`. One command decides and closes, so no phone
    /// connects in between.
    pub async fn cancel(&self, call: &str) -> bool {
        self.finish(call, Unless::Connected).await
    }

    /// `end`, unless a phone has completed ICE and DTLS in the call in
    /// time, one that has left since as well (`Roll::met`): then nothing
    /// changes and the answer is `false`. For a call whose time to
    /// connect has passed; one command decides and closes.
    pub async fn expire(&self, call: &str) -> bool {
        self.finish(call, Unless::Met).await
    }

    async fn finish(&self, call: &str, unless: Unless) -> bool {
        let (reply, answer) = oneshot::channel();
        let command = Command::End {
            call: call.to_owned(),
            unless,
            reply,
        };
        if self.commands.send(command).await.is_err() {
            return true;
        }
        answer.await.unwrap_or(true)
    }

    async fn close(&self, call: Option<&str>, name: Option<&str>) {
        let (done, closed) = oneshot::channel();
        let command = Command::Drop {
            call: call.map(str::to_owned),
            name: name.map(str::to_owned),
            done,
        };
        if self.commands.send(command).await.is_ok() {
            let _ = closed.await;
        }
    }

    /// What the forwarder knows of `call`. A forwarder that has stopped
    /// knows nothing.
    pub async fn status(&self, call: &str) -> Status {
        let (reply, answer) = oneshot::channel();
        let command = Command::Status {
            call: call.to_owned(),
            reply,
        };
        if self.commands.send(command).await.is_err() {
            return Status::Unknown;
        }
        answer.await.unwrap_or(Status::Unknown)
    }

    /// The numbers of the connections that any of `names` has in `call`,
    /// also of those that wait for a place: one look at the call.
    pub async fn held(&self, call: &str, names: Vec<String>) -> Vec<u64> {
        let (reply, answer) = oneshot::channel();
        let command = Command::Held {
            call: call.to_owned(),
            names,
            reply,
        };
        if self.commands.send(command).await.is_err() {
            return Vec::new();
        }
        answer.await.unwrap_or_default()
    }

    /// Close the connections with these numbers (`held`) and no other:
    /// one their phone has made since stays. Nothing is passed on to or
    /// from them once this returns.
    pub async fn close_held(&self, connections: Vec<u64>) {
        let (done, closed) = oneshot::channel();
        let command = Command::Close { connections, done };
        if self.commands.send(command).await.is_ok() {
            let _ = closed.await;
        }
    }

    /// Every call with the names of its connections, also of those that
    /// wait for a place; a name comes once for a call.
    pub async fn everyone(&self) -> Vec<(String, Vec<String>)> {
        let (reply, answer) = oneshot::channel();
        if self
            .commands
            .send(Command::Everyone { reply })
            .await
            .is_err()
        {
            return Vec::new();
        }
        answer.await.unwrap_or_default()
    }

    /// The call as the connection of `name` carries it; `None` when `name`
    /// is not in `call` (the call ended, or the connection was lost).
    pub async fn view(&self, call: &str, name: &str) -> Option<View> {
        let (reply, answer) = oneshot::channel();
        let command = Command::View {
            call: call.to_owned(),
            name: name.to_owned(),
            reply,
        };
        self.commands.send(command).await.ok()?;
        answer.await.ok()?
    }
}

/// One receiving line of a connection and the participant whose sound it
/// carries, by that participant's connection number.
struct Line {
    mid: Mid,
    source: Option<u64>,
    /// What is added to the source's RTP time on this line; `None` until
    /// the first frame of a source.
    shift: Option<u64>,
    /// The RTP time of the last frame written to the line, and when.
    last: Option<(u64, Instant)>,
}

impl Line {
    fn free(mid: Mid) -> Self {
        Self {
            mid,
            source: None,
            shift: None,
            last: None,
        }
    }

    fn carry(&mut self, source: Option<u64>) {
        self.source = source;
        self.shift = None;
    }

    /// The time of a frame on this line. Each phone counts RTP time from a
    /// start of its own, and the line is one RTP stream to its receiver
    /// whoever it carries: a new source goes on from where the line is, by
    /// the time that passed since its last frame.
    fn time(&mut self, time: MediaTime, now: Instant) -> MediaTime {
        let rate = u64::from(time.denom());
        let shift = match (self.shift, self.last) {
            (Some(shift), _) => shift,
            (None, None) => 0,
            (None, Some((last, at))) => {
                let gap = now.saturating_duration_since(at).as_micros() as u64 * rate / 1_000_000;
                last.wrapping_add(gap.max(rate / LONGEST_PACKET))
                    .wrapping_sub(time.numer())
            }
        };
        self.shift = Some(shift);
        let shifted = time.numer().wrapping_add(shift);
        self.last = Some((shifted, now));
        MediaTime::new(shifted, time.frequency())
    }
}

struct Connection {
    id: u64,
    call: String,
    name: String,
    rtc: Rtc,
    /// The line the phone sends its own sound on.
    microphone: Mid,
    lines: Vec<Line>,
    /// ICE and DTLS completed.
    established: bool,
    /// When they did, by the clock of the day.
    up: Option<SystemTime>,
    /// When a packet last came from the phone.
    heard: Instant,
    /// Since when the ICE agent counts the network path lost, if it does.
    pathless: Option<Instant>,
    /// What the call's views last said of this connection.
    shown: bool,
    since: Instant,
    /// When the connection next has something to do by itself.
    due: Instant,
    /// It was given input or a frame since it was last driven.
    stirred: bool,
    /// It waits to take the place of the connection its participant has
    /// in the call: until then it is no part of the call.
    standby: bool,
    /// The name its phone's connectivity checks are addressed to.
    ufrag: String,
    /// What its phone's connectivity checks are signed with.
    key: hmac::Key,
    paths: Paths,
    /// The address of the network path its ICE agent selected: where what
    /// is not a connectivity check was last sent.
    selected: Option<SocketAddr>,
    /// The address the phone last named as the path it uses, in a check
    /// that nominates it. The ICE agent follows it, at once or in a while,
    /// and does not say when: `selected` shows it with the next packet.
    nominated: Option<SocketAddr>,
    /// When and where from the last packets of sound it was given came,
    /// in the order of their coming. Whether a packet is the connection's
    /// only its opening shows, which may come later: the sound opened
    /// names its packet by the time it came, which no two datagrams share.
    arrived: VecDeque<(Instant, SocketAddr)>,
}

/// The network addresses a connection's connectivity checks came from, the
/// one checked last at the end, each with the time sound of the connection
/// last came from it. Only so many are remembered, and the one unchecked
/// longest gives way. Only a check counts: it is the one packet proved to
/// be the connection's before it is taken.
#[derive(Default)]
struct Paths(VecDeque<(SocketAddr, Option<Instant>)>);

impl Paths {
    /// A check came from `source`. The address forgotten for it, if any:
    /// never one of `keep`, the addresses of the path in use.
    fn used(&mut self, source: SocketAddr, keep: [Option<SocketAddr>; 2]) -> Option<SocketAddr> {
        if self.0.back().is_some_and(|(path, _)| *path == source) {
            return None;
        }
        let known = self.0.iter().position(|(path, _)| *path == source);
        let sound = known
            .and_then(|at| self.0.remove(at))
            .and_then(|path| path.1);
        self.0.push_back((source, sound));
        if self.0.len() > PATHS {
            let spare = |(path, _): &(SocketAddr, _)| !keep.contains(&Some(*path));
            let oldest = self.0.iter().position(spare)?;
            return self.0.remove(oldest).map(|(path, _)| path);
        }
        None
    }

    fn has(&self, source: SocketAddr) -> bool {
        self.0.iter().any(|(path, _)| *path == source)
    }

    /// Sound of the connection came from `source` at `now`.
    fn sounded(&mut self, source: SocketAddr, now: Instant) {
        if let Some(path) = self.0.iter_mut().find(|(path, _)| *path == source) {
            path.1 = path.1.max(Some(now));
        }
    }

    /// When sound of the connection last came from `source`.
    fn sound(&self, source: SocketAddr) -> Option<Instant> {
        self.0.iter().find(|(path, _)| *path == source)?.1
    }
}

/// The connection a datagram is for, of the one its connectivity check
/// names and the one its address is bound to, which is `held` while that
/// connection holds the address (`Connection::holds`). What is not a check names
/// nobody and goes by the address. A check goes to the connection it
/// names, except from an address held by another: two connections on one
/// address could not be told apart by anything but their checks.
fn owner(named: Option<u64>, bound: Option<u64>, held: bool) -> Option<u64> {
    match (named, bound) {
        (Some(named), Some(bound)) if named != bound && held => None,
        (Some(named), _) => Some(named),
        (None, bound) => bound,
    }
}

impl Connection {
    /// Whether `source` is this connection's against the checks of others,
    /// at `now`. It is while it is the address of the path in use: the one
    /// the ICE agent selected, and the one the phone last nominated, which
    /// the agent selects next. Other addresses the phone checks meanwhile
    /// change nothing: a check of a spare path moves no sound. Before
    /// there is a path, the addresses checked last, as many as are
    /// remembered, are held. A connection whose ICE agent counts its path
    /// lost holds only an address its sound still comes from, no longer
    /// ago than `quiet`: otherwise its phone is somewhere else, and so may
    /// be the phone its address went to. Only sound the connection could
    /// open counts, since what comes from a lost address may be another's.
    fn holds(&self, source: SocketAddr, now: Instant, quiet: Duration) -> bool {
        let sounds = |at: Instant| now.saturating_duration_since(at) <= quiet;
        if self.pathless.is_some() && !self.paths.sound(source).is_some_and(sounds) {
            return false;
        }
        if self.selected.is_none() && self.nominated.is_none() {
            return self.paths.has(source);
        }
        [self.selected, self.nominated].contains(&Some(source))
    }

    fn connected(&self, now: Instant, timing: &Timing) -> bool {
        self.established
            && self.pathless.is_none()
            && now.saturating_duration_since(self.heard) <= timing.quiet
    }

    /// The forwarder has waited for the phone as long as it does.
    fn overdue(&self, now: Instant, timing: &Timing) -> bool {
        if !self.established {
            return now.saturating_duration_since(self.since) > timing.connect;
        }
        let longer = |since: Instant, than: Duration| now.saturating_duration_since(since) > than;
        // A lost path has its own time, from when it was lost, however
        // long the phone was silent before.
        match self.pathless {
            Some(since) => longer(since, timing.lost),
            None => longer(self.heard, timing.silent),
        }
    }
}

#[derive(Default)]
struct Call {
    /// Counts the changes of the call's participants and lines.
    version: u64,
    /// The call's connections, in the order they joined.
    members: Vec<u64>,
    /// The connections that wait to take a member's place.
    standby: Vec<u64>,
    /// A connection of the call completed ICE and DTLS, in time.
    met: bool,
    /// By when the first connection has to complete ICE and DTLS.
    first: Option<SystemTime>,
}

/// Every connection, found without looking through them all: by its
/// number, by its call, by where its packets come from, by its next time.
#[derive(Default)]
struct State {
    connections: HashMap<u64, Connection>,
    calls: HashMap<String, Call>,
    /// The connection a network address last proved to belong to.
    paths: HashMap<SocketAddr, u64>,
    ufrags: HashMap<String, u64>,
    /// `due` of every connection.
    timers: BTreeSet<(Instant, u64)>,
    /// The connections to drive before anything waits.
    stirred: Vec<u64>,
    /// The version of every call that is gone from here and not over: a
    /// call's version is never one it had, and says nothing of another
    /// call.
    versions: HashMap<String, u64>,
    /// The calls that are over, and since when (`Status::Over`).
    over: HashMap<String, Instant>,
}

impl State {
    fn changed(&mut self, call: &str) {
        if let Some(call) = self.calls.get_mut(call) {
            call.version += 1;
        }
    }

    fn stir(&mut self, id: u64) {
        if let Some(connection) = self.connections.get_mut(&id) {
            if !connection.stirred {
                connection.stirred = true;
                self.stirred.push(id);
            }
        }
    }

    /// The connection of `name` that is part of `call`.
    fn find(&self, call: &str, name: &str) -> Option<&Connection> {
        let members = &self.calls.get(call)?.members;
        let mut members = members.iter().filter_map(|id| self.connections.get(id));
        members.find(|c| c.name == name)
    }

    /// The connection that waits to take the place of `name` in `call`.
    fn successor(&self, call: &str, name: &str) -> Option<u64> {
        let waiting = &self.calls.get(call)?.standby;
        let mut waiting = waiting.iter().filter_map(|id| self.connections.get(id));
        waiting.find(|c| c.name == name).map(|c| c.id)
    }

    /// Remove connection `id` and free the lines that carried it. The call
    /// is gone with its last connection, unless another `replaces` it. A
    /// connection that waited for the place of the removed one has it now.
    fn remove(&mut self, id: u64, replaces: bool) {
        let Some(mut gone) = self.connections.remove(&id) else {
            return;
        };
        gone.rtc.disconnect();
        self.timers.remove(&(gone.due, id));
        self.ufrags.remove(&gone.ufrag);
        for (path, _) in &gone.paths.0 {
            if self.paths.get(path) == Some(&id) {
                self.paths.remove(path);
            }
        }
        let Some(call) = self.calls.get_mut(&gone.call) else {
            return;
        };
        if gone.standby {
            call.standby.retain(|waiting| *waiting != id);
            return;
        }
        call.members.retain(|member| *member != id);
        for member in &call.members {
            let Some(other) = self.connections.get_mut(member) else {
                continue;
            };
            for line in other.lines.iter_mut().filter(|l| l.source == Some(id)) {
                line.carry(None);
            }
        }
        call.version += 1;
        if replaces {
            return;
        }
        if let Some(successor) = self.successor(&gone.call, &gone.name) {
            self.enter(successor);
        } else if self
            .calls
            .get(&gone.call)
            .is_some_and(|c| c.members.is_empty())
        {
            // Nobody waits for a place either: each waits for a member's.
            // A call somebody was connected to is over with its last
            // connection; one nobody reached yet can still be joined.
            match self.calls.remove(&gone.call) {
                Some(left) if !left.met => {
                    self.versions.insert(gone.call, left.version);
                }
                _ => self.finished(gone.call),
            }
        }
    }

    /// Close every connection of `name` (of everyone without one) in
    /// `call` (in whatever call without one), those that wait for a place
    /// first: none of them takes the place of one closed here.
    fn drop_all(&mut self, call: Option<&str>, name: Option<&str>) {
        let mut ids: Vec<_> = self
            .connections
            .values()
            .filter(|c| call.is_none_or(|call| c.call == call))
            .filter(|c| name.is_none_or(|name| c.name == name))
            .collect();
        ids.sort_by_key(|c| !c.standby);
        for id in ids.into_iter().map(|c| c.id).collect::<Vec<_>>() {
            self.remove(id, false);
        }
    }

    /// Make the waiting connection `id` part of its call, in the place of
    /// the connection its participant has there, if it still has one.
    fn promote(&mut self, id: u64) {
        let Some(connection) = self.connections.get(&id).filter(|c| c.standby) else {
            return;
        };
        let (call, name) = (connection.call.clone(), connection.name.clone());
        if let Some(entry) = self.calls.get_mut(&call) {
            entry.standby.retain(|waiting| *waiting != id);
        }
        if let Some(earlier) = self.find(&call, &name).map(|c| c.id) {
            self.remove(earlier, true);
        }
        self.enter(id);
    }

    /// Give connection `id` its lines and its place among the members.
    fn enter(&mut self, id: u64) {
        let Some(mut connection) = self.connections.remove(&id) else {
            return;
        };
        let version = self.versions.remove(&connection.call).unwrap_or(0);
        let entry = self.calls.entry(connection.call.clone());
        let entry = entry.or_insert_with(|| Call {
            version,
            ..Call::default()
        });
        entry.standby.retain(|waiting| *waiting != id);
        // Everyone already in the call gets a line of the newcomer, and the
        // newcomer a line of everyone: both have one free, by the limit.
        for (member, own) in entry.members.iter().zip(connection.lines.iter_mut()) {
            let Some(other) = self.connections.get_mut(member) else {
                continue;
            };
            if let Some(line) = other.lines.iter_mut().find(|l| l.source.is_none()) {
                line.carry(Some(id));
            }
            own.carry(Some(other.id));
        }
        entry.members.push(id);
        entry.version += 1;
        connection.standby = false;
        self.connections.insert(id, connection);
        self.stir(id);
    }

    /// Answer an offer and keep the connection made for it: part of the
    /// call at once for a participant new to it, waiting for the place of
    /// the connection a participant already has there otherwise.
    fn join(
        &mut self,
        call: String,
        name: String,
        offer: &str,
        address: SocketAddr,
        crypto: &Arc<CryptoProvider>,
        (now, first): (Instant, Option<SystemTime>),
    ) -> Result<Joined, JoinError> {
        if self.over(&call) {
            return Err(JoinError::Over);
        }
        let (microphone, lines) = offered_lines(offer).ok_or(JoinError::BadOffer)?;
        let offer = SdpOffer::from_sdp_string(offer).map_err(|_| JoinError::BadOffer)?;
        let standby = self.find(&call, &name).is_some();
        let members = self.calls.get(&call).map_or(0, |c| c.members.len());
        if !standby && members >= MAX_PARTICIPANTS {
            return Err(JoinError::Full);
        }
        // The connection that waits for this participant's place is not
        // counted: the new one takes its place below.
        let replaced = self.successor(&call, &name);
        let connecting = self.connections.values().filter(|c| !c.established);
        if connecting.filter(|c| Some(c.id) != replaced).count() >= MAX_CONNECTING {
            return Err(JoinError::Busy);
        }
        let mut rtc = Rtc::builder()
            .set_crypto_provider(crypto.clone())
            .set_ice_lite(true)
            .clear_codecs()
            .enable_opus(true, false)
            // Of the header extensions only what sound needs. Without the
            // transport-wide sequence number no phone reports on every
            // packet it gets (some twenty reports a second from each),
            // which nothing here would use: the forwarder does not
            // estimate bandwidth, and at a few hundred phones the reports
            // outnumber the sound and fill the socket.
            .clear_extension_map()
            .set_extension(1, Extension::AudioLevel)
            .set_extension(4, Extension::RtpMid)
            // Sound is passed on as it comes. By default a lost packet
            // holds what follows it for fifteen more (300 ms), which then
            // leaves at once; a phone's own buffer covers a gap better,
            // and a packet that comes after a later one is dropped.
            .set_reordering_size_audio(1)
            .build(now);
        let candidate = Candidate::host(address, "udp").map_err(|_| JoinError::BadOffer)?;
        rtc.add_local_candidate(candidate);
        let answer = rtc
            .sdp_api()
            .accept_offer(offer)
            .map_err(|_| JoinError::BadOffer)?;
        // Every line was agreed on as sound in Opus, in its direction: a
        // line without a codec would be given to a participant and carry
        // nothing.
        let mut agreed = |mid: Mid, direction: Direction| {
            let usable = |media: &str0m::media::Media| {
                media.kind() == MediaKind::Audio && media.direction() == direction
            };
            rtc.media(mid).is_some_and(usable)
                && rtc.writer(mid).is_some_and(|writer| {
                    let mut codecs = writer.payload_params().map(|p| p.spec().codec);
                    codecs.any(|codec| codec == Codec::Opus)
                })
        };
        if !agreed(microphone, Direction::RecvOnly)
            || !lines.iter().all(|l| agreed(l.mid, Direction::SendOnly))
        {
            return Err(JoinError::BadOffer);
        }
        let credentials = rtc.direct_api().local_ice_credentials();
        let (ufrag, pass) = (credentials.ufrag, credentials.pass);
        // One connection waits for a participant's place, the newest.
        if let Some(older) = self.successor(&call, &name) {
            self.remove(older, false);
        }
        // A number that says nothing of the other connections: the phone
        // is told it. It fits the whole numbers of JSON.
        let id = loop {
            let id = rand::random::<u64>() >> 11;
            if id != 0 && !self.connections.contains_key(&id) {
                break id;
            }
        };
        let joined = Joined {
            answer: answer.to_sdp_string(),
            lines: lines.iter().map(|l| l.mid.to_string()).collect(),
            connection: id,
        };
        self.ufrags.insert(ufrag.clone(), id);
        self.timers.insert((now, id));
        let of = call.clone();
        if standby {
            self.calls.entry(call.clone()).or_default().standby.push(id);
        }
        self.connections.insert(
            id,
            Connection {
                id,
                call,
                name,
                rtc,
                microphone,
                lines,
                established: false,
                up: None,
                heard: now,
                pathless: None,
                shown: false,
                since: now,
                due: now,
                stirred: false,
                standby: true,
                ufrag,
                key: hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, pass.as_bytes()),
                paths: Paths::default(),
                selected: None,
                nominated: None,
                arrived: VecDeque::new(),
            },
        );
        if standby {
            self.stir(id);
        } else {
            self.enter(id);
        }
        if let Some(entry) = self.calls.get_mut(&of).filter(|_| first.is_some()) {
            entry.first = first;
        }
        Ok(joined)
    }

    /// `call` is over from now on.
    fn finished(&mut self, call: String) {
        let now = Instant::now();
        self.over
            .retain(|_, since| now.duration_since(*since) < OVER);
        self.versions.remove(&call);
        self.over.insert(call, now);
    }

    /// A connection of `call` has completed ICE and DTLS, one that is
    /// part of the call or one that waits for a place in it. The first
    /// to do so decides, once and by the clock of the day `at` the moment
    /// it did: in time, and the call is bound by no time any more; later
    /// than the call gave it, and the call is over, with nothing passed
    /// on in it.
    fn risen(&mut self, call: &str, at: SystemTime) {
        let Some(entry) = self.calls.get_mut(call).filter(|c| !c.met) else {
            return;
        };
        if entry.first.is_some_and(|first| at > first) {
            self.end(call, Unless::Never);
        } else {
            entry.met = true;
        }
    }

    fn over(&self, call: &str) -> bool {
        let since = self.over.get(call);
        since.is_some_and(|since| since.elapsed() < OVER)
    }

    /// Close every connection of `call` and count it over, `unless`.
    fn end(&mut self, call: &str, unless: Unless) -> bool {
        let entry = self.calls.get(call);
        // Connected as the call's views say it, or about to take the
        // place of a connection: the call's own connections are asked,
        // however many others there are.
        let connected = |id: &u64| {
            let up = |c: &Connection| c.established && c.pathless.is_none();
            let found = self.connections.get(id);
            found.is_some_and(|c| c.shown || (c.standby && up(c)))
        };
        let kept = match unless {
            Unless::Never => false,
            Unless::Connected => entry.is_some_and(|entry| {
                let mut all = entry.members.iter().chain(&entry.standby);
                all.any(connected)
            }),
            Unless::Met => entry.is_some_and(|c| c.met),
        };
        if kept {
            return false;
        }
        self.drop_all(Some(call), None);
        self.finished(call.to_owned());
        true
    }

    fn status(&self, call: &str) -> Status {
        // A call everybody has left without connecting is there still,
        // with nobody in it and the version it came to.
        let empty = |version: &u64| Roll {
            version: *version,
            ..Roll::default()
        };
        match self.roll(call) {
            Some(roll) => Status::Live(roll),
            None if self.over(call) => Status::Over,
            None => match self.versions.get(call) {
                Some(version) => Status::Live(empty(version)),
                None => Status::Unknown,
            },
        }
    }

    fn roll(&self, call: &str) -> Option<Roll> {
        let members = self.calls.get(call)?;
        let mut participants: Vec<_> = members
            .members
            .iter()
            .filter_map(|id| self.connections.get(id))
            .map(|c| Participant {
                name: c.name.clone(),
                connected: c.shown,
            })
            .collect();
        participants.sort_by(|a, b| a.name.cmp(&b.name));
        Some(Roll {
            participants,
            version: members.version,
            met: members.met,
        })
    }

    fn everyone(&self) -> Vec<(String, Vec<String>)> {
        let mut calls: HashMap<&str, Vec<String>> = HashMap::new();
        for connection in self.connections.values() {
            let names = calls.entry(&connection.call).or_default();
            if !names.contains(&connection.name) {
                names.push(connection.name.clone());
            }
        }
        calls
            .into_iter()
            .map(|(call, names)| (call.to_owned(), names))
            .collect()
    }

    fn view(&self, call: &str, name: &str) -> Option<View> {
        let own = self.find(call, name)?;
        let members = &self.calls.get(call)?;
        let who = |id: u64| self.connections.get(&id).map(|c| c.name.clone());
        Some(View {
            participants: self.roll(call)?.participants,
            lines: own
                .lines
                .iter()
                .map(|l| (l.mid.to_string(), l.source.and_then(who)))
                .collect(),
            version: members.version,
            connection: own.id,
        })
    }

    /// Pass one frame of connection `from` on to the others of its call.
    fn forward(&mut self, from: u64, data: &MediaData) {
        let Some(source) = self.connections.get(&from) else {
            return;
        };
        if data.mid != source.microphone || source.standby {
            return;
        }
        let Some(call) = self.calls.get(&source.call) else {
            return;
        };
        for member in call.members.iter().filter(|member| **member != from) {
            let Some(other) = self.connections.get_mut(member) else {
                continue;
            };
            // A phone that is not through yet can take no sound.
            if !other.established {
                continue;
            }
            let Some(line) = other.lines.iter_mut().find(|l| l.source == Some(from)) else {
                continue;
            };
            let Some(writer) = other.rtc.writer(line.mid) else {
                continue;
            };
            let Some(pt) = writer.match_params(data.params) else {
                continue;
            };
            let time = line.time(data.time, data.network_time);
            // A connection that cannot take the frame is found out when it
            // is driven.
            let _ = writer.write(pt, data.network_time, time, data.data.clone());
            if !other.stirred {
                other.stirred = true;
                self.stirred.push(*member);
            }
        }
    }

    /// The connection a datagram from `source` is for at `now`, by
    /// `owner`. No other connection is asked. An address is held by the
    /// connection it is bound to while that connection's path in use is
    /// there (`Connection::holds`), however long: until the connection's
    /// path is at another address, or is lost with no sound coming for
    /// `quiet`, or the connection is gone, no check from there takes the
    /// address for another connection. So a phone that joins anew comes
    /// from a new address, a call is not disturbed by a connection that
    /// tries the address it is at, and an address its phone has moved away
    /// from, or lost, can be given to another.
    fn route(
        &mut self,
        source: SocketAddr,
        input: &Input,
        packet: &[u8],
        (now, timing): (Instant, &Timing),
    ) -> Option<u64> {
        // A STUN message is taken only as a connectivity check signed for
        // the connection it names: it is what moves addresses, and the
        // connection's own acceptance looks less closely at a message from
        // the address it sends to.
        let named = match packet.first() {
            Some(0..=3) => {
                let id = stun_attribute(packet, STUN_USERNAME)
                    .and_then(|name| std::str::from_utf8(name).ok())
                    .and_then(|name| name.split(':').next())
                    .and_then(|ufrag| self.ufrags.get(ufrag).copied())?;
                signed_check(packet, &self.connections.get(&id)?.key).then_some(id)?;
                Some(id)
            }
            _ => None,
        };
        let bound = self.paths.get(&source).copied();
        let bound = bound.filter(|id| self.connections.contains_key(id));
        let holds = |id: u64| {
            let connection = self.connections.get(&id);
            connection.is_some_and(|c| c.holds(source, now, timing.quiet))
        };
        let id = owner(named, bound, bound.is_some_and(holds))?;
        let connection = self.connections.get_mut(&id)?;
        // What comes for a phone after its time to get through does not
        // let it through; what came in time is taken to its end.
        if !connection.established && connection.overdue(now, timing) {
            return None;
        }
        if !connection.rtc.accepts(input) {
            return None;
        }
        if named == Some(id) {
            // Only what is proved the phone's says that the phone is there:
            // a check here, and sound when it is opened.
            connection.heard = now;
            if stun_attribute(packet, STUN_USE_CANDIDATE).is_some() {
                connection.nominated = Some(source);
            }
            let keep = [connection.selected, connection.nominated];
            if let Some(old) = connection.paths.used(source, keep) {
                if self.paths.get(&old) == Some(&id) {
                    self.paths.remove(&old);
                }
            }
            self.paths.insert(source, id);
        }
        // Whose a packet of sound is, only its opening shows.
        if rtp(packet) {
            if connection.arrived.len() == ARRIVALS {
                connection.arrived.pop_front();
            }
            connection.arrived.push_back((now, source));
        }
        Some(id)
    }
}

/// Send a packet of connection `id`, if the address is bound to it:
/// nothing of a connection goes to an address that has become another's,
/// nor to one that other has left since, until the connection's own check
/// comes from there again. Every address a connection sends to is one its
/// check came from, which bound it.
fn put(
    socket: &UdpSocket,
    paths: &HashMap<SocketAddr, u64>,
    (id, packet, to): (u64, &[u8], SocketAddr),
) -> io::Result<usize> {
    if paths.get(&to) != Some(&id) {
        return Ok(0);
    }
    socket.try_send_to(packet, to)
}

/// Send a packet that waited for the socket, by `put`, unless its
/// connection is gone meanwhile: nothing of a connection is sent once it
/// is removed, so nothing after a leave or a drop is answered.
fn put_late(
    socket: &UdpSocket,
    state: &State,
    packet: (u64, &[u8], SocketAddr),
) -> io::Result<usize> {
    if !state.connections.contains_key(&packet.0) {
        return Ok(0);
    }
    put(socket, &state.paths, packet)
}

/// The time a datagram that came at `now` is given, `last` being that of
/// the one before it: no two datagrams come at one time, so that the time
/// names one, whatever the clock shows.
fn stamped(now: Instant, last: &mut Instant) -> Instant {
    *last = now.max(*last + Duration::from_nanos(1));
    *last
}

/// Whether `packet` is one of sound: RTP, and not a report on it (RTCP,
/// whose packet types take the place of the marker and the payload type).
fn rtp(packet: &[u8]) -> bool {
    matches!(*packet, [128..=191, kind, ..] if !(192..=223).contains(&kind))
}

/// Whether `packet` is a STUN binding request, which a connectivity check
/// is, with a MESSAGE-INTEGRITY made with `key`.
fn signed_check(packet: &[u8], key: &hmac::Key) -> bool {
    let Some((at, signature)) = stun_find(packet, STUN_MESSAGE_INTEGRITY) else {
        return false;
    };
    if packet[..2] != [0, 1] || packet[4..8] != [0x21, 0x12, 0xa4, 0x42] {
        return false;
    }
    // Signed is what precedes the attribute, with the length of the
    // message as if it ended with it.
    let Ok(length) = u16::try_from(at + 4 + signature.len() - 20) else {
        return false;
    };
    let mut signed = packet[..at].to_vec();
    signed[2..4].copy_from_slice(&length.to_be_bytes());
    hmac::verify(key, &signed, signature).is_ok()
}

const STUN_USERNAME: u16 = 0x0006;
/// The attribute of a connectivity check that nominates its path.
const STUN_USE_CANDIDATE: u16 = 0x0025;
const STUN_MESSAGE_INTEGRITY: u16 = 0x0008;

/// The value of attribute `wanted` of a STUN message, if `packet` is one
/// and carries it among the attributes its integrity check covers: the
/// ones before that check, and the check itself.
fn stun_attribute(packet: &[u8], wanted: u16) -> Option<&[u8]> {
    Some(stun_find(packet, wanted)?.1)
}

/// Where in `packet` attribute `wanted` starts, and its value, by the
/// rule of `stun_attribute`.
fn stun_find(packet: &[u8], wanted: u16) -> Option<(usize, &[u8])> {
    if *packet.first()? >= 4 {
        return None;
    }
    let mut at = 20;
    while let [kind, kind_low, high, low, ..] = *packet.get(at..)? {
        let length = usize::from(u16::from_be_bytes([high, low]));
        let value = packet.get(at + 4..at + 4 + length)?;
        let kind = u16::from_be_bytes([kind, kind_low]);
        if kind == wanted {
            return Some((at, value));
        }
        if kind == STUN_MESSAGE_INTEGRITY {
            return None;
        }
        at += 4 + length.div_ceil(4) * 4;
    }
    None
}

/// What the socket could not take at once. A packet of ICE or DTLS waits
/// for the socket, since a connection is not set up without it; a packet
/// of sound that cannot leave now is dropped, late sound being of no use.
#[derive(Default)]
struct Outbox {
    /// The connection, the packet and where it goes.
    waiting: VecDeque<(u64, Vec<u8>, SocketAddr)>,
}

impl Outbox {
    fn send(
        &mut self,
        (id, packet, to): (u64, &[u8], SocketAddr),
        mut put: impl FnMut((u64, &[u8], SocketAddr)) -> io::Result<usize>,
    ) {
        // STUN starts with a byte below 4 and DTLS with one below 64.
        let control = packet.first().is_some_and(|byte| *byte < 64);
        if self.waiting.is_empty() {
            match put((id, packet, to)) {
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                _ => return,
            }
        }
        if control && self.waiting.len() < BACKLOG {
            self.waiting.push_back((id, packet.to_vec(), to));
        }
    }

    /// Send what waits, in its order, as far as the socket takes it.
    fn flush(&mut self, mut put: impl FnMut((u64, &[u8], SocketAddr)) -> io::Result<usize>) {
        while let Some((id, packet, to)) = self.waiting.front() {
            match put((*id, packet, *to)) {
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => return,
                _ => self.waiting.pop_front(),
            };
        }
    }
}

/// The lines of an offer, if it has the one shape the apps send: audio
/// alone, first the line the phone sends on, then `RECEIVE_LINES` lines it
/// receives on.
fn offered_lines(offer: &str) -> Option<(Mid, Vec<Line>)> {
    let mut microphone = None;
    let mut lines = Vec::new();
    for section in offer.split("\nm=").skip(1) {
        if !section.starts_with("audio ") {
            return None;
        }
        let attribute = |name: &str| section.lines().map(str::trim_end).any(|l| l == name);
        let mid = section
            .lines()
            .find_map(|l| l.trim_end().strip_prefix("a=mid:"))?;
        if mid.is_empty() || mid.len() > 16 {
            return None;
        }
        let mid = Mid::from(mid);
        match (attribute("a=sendonly"), attribute("a=recvonly"), microphone) {
            (true, false, None) if lines.is_empty() => microphone = Some(mid),
            (false, true, Some(_)) => lines.push(Line::free(mid)),
            _ => return None,
        }
    }
    (lines.len() == RECEIVE_LINES).then_some(())?;
    Some((microphone?, lines))
}

/// The forwarder's socket, its address and who may send to it.
struct Relay {
    socket: UdpSocket,
    address: SocketAddr,
    relays: Vec<IpAddr>,
}

async fn run(
    relay: Relay,
    mut commands: mpsc::Receiver<Command>,
    crypto: Arc<CryptoProvider>,
    timing: Timing,
) {
    let Relay {
        socket,
        address,
        relays,
    } = relay;
    let (untaken, mut abandoned) = mpsc::unbounded_channel();
    let mut state = State::default();
    let mut outbox = Outbox::default();
    let mut buffer = vec![0u8; DATAGRAM];
    let mut sweep = Instant::now();
    let mut stamp = sweep;
    // The frames heard and not yet passed on.
    let mut heard: VecDeque<(u64, MediaData)> = VecDeque::new();
    loop {
        // Drive the connections that were given something or whose own
        // time has come, until each has nothing more to say. The waiting
        // times of all the others are looked at once in a while.
        let now = Instant::now();
        outbox.flush(|packet| put_late(&socket, &state, packet));
        let mut ids = std::mem::take(&mut state.stirred);
        while let Some((_, id)) = state.timers.first().copied().filter(|(at, _)| *at <= now) {
            state.timers.pop_first();
            ids.push(id);
        }
        if sweep <= now {
            sweep = now + IDLE;
            ids = state.connections.keys().copied().collect();
        }
        let mut frames: Vec<(u64, MediaData)> = Vec::new();
        let mut gone = Vec::new();
        let mut changed = Vec::new();
        let mut up = Vec::new();
        let mut risen = Vec::new();
        for id in ids {
            let Some(connection) = state.connections.get_mut(&id) else {
                continue;
            };
            let due = connection.due;
            let mut send = |packet: (u64, &[u8], SocketAddr)| {
                outbox.send(packet, |packet| put(&socket, &state.paths, packet));
            };
            let was = connection.established;
            let came = turn(connection, &mut send, (now, &timing), &mut frames);
            if let Some(at) = connection.up.filter(|_| !was) {
                risen.push((connection.call.clone(), at));
            }
            match came {
                Turn::Gone => {
                    state.timers.remove(&(due, id));
                    gone.push(id);
                    continue;
                }
                Turn::Up => up.push(id),
                Turn::Changed => changed.push(connection.call.clone()),
                Turn::Same => {}
            }
            // Its place among the times changes only with its time.
            if connection.due != due || !state.timers.contains(&(due, id)) {
                state.timers.remove(&(due, id));
                state.timers.insert((connection.due, id));
            }
        }
        // Before a connection is removed or anything is passed on: what
        // came with a first connection that is late goes nowhere.
        for (call, at) in risen {
            state.risen(&call, at);
        }
        for call in changed {
            state.changed(&call);
        }
        for id in gone {
            state.remove(id, false);
        }
        for id in up {
            state.promote(id);
        }
        // One frame at a time: a connection takes one frame and has to
        // be driven before it takes the next, and before anything waits.
        heard.extend(frames);
        if let Some((from, data)) = heard.pop_front() {
            state.forward(from, &data);
            continue;
        }
        if !state.stirred.is_empty() {
            continue;
        }

        let wake = state.timers.first().map_or(sweep, |(at, _)| sweep.min(*at));
        let sleep = wake
            .saturating_duration_since(Instant::now())
            .clamp(Duration::from_millis(1), IDLE);
        tokio::select! {
            command = commands.recv() => match command {
                None => return,
                Some(Command::Join { call, name, offer, first, reply }) => {
                    // A caller that stopped waiting is not answered, and an
                    // answer that is dropped untaken, here or on its way,
                    // says so below.
                    if !reply.is_closed() {
                        let result = state.join(call, name, &offer, address, &crypto, (Instant::now(), first));
                        let _ = reply.send(Handed { result: Some(result), untaken: untaken.clone() });
                    }
                }
                Some(Command::Leave { call, name, connection, done }) => {
                    let named = state.connections.get(&connection);
                    if named.is_some_and(|c| c.call == call && c.name == name) {
                        state.remove(connection, false);
                    }
                    let _ = done.send(());
                }
                Some(Command::Drop { call, name, done }) => {
                    state.drop_all(call.as_deref(), name.as_deref());
                    let _ = done.send(());
                }
                Some(Command::End { call, unless, reply }) => {
                    let _ = reply.send(state.end(&call, unless));
                }
                Some(Command::Status { call, reply }) => {
                    let _ = reply.send(state.status(&call));
                }
                Some(Command::Everyone { reply }) => {
                    let _ = reply.send(state.everyone());
                }
                Some(Command::Held { call, names, reply }) => {
                    // The call's own connections, however many others
                    // there are.
                    let entry = state.calls.get(&call);
                    let all = entry.into_iter().flat_map(|c| c.members.iter().chain(&c.standby));
                    let named = |id: &&u64| {
                        let found = state.connections.get(id);
                        found.is_some_and(|c| names.contains(&c.name))
                    };
                    let _ = reply.send(all.filter(named).copied().collect());
                }
                Some(Command::Close { mut connections, done }) => {
                    // Those that wait for a place first: none of them
                    // takes the place of one closed here.
                    let waits = |id: &u64| state.connections.get(id).is_some_and(|c| c.standby);
                    connections.sort_by_key(|id| !waits(id));
                    for id in connections {
                        state.remove(id, false);
                    }
                    let _ = done.send(());
                }
                Some(Command::View { call, name, reply }) => {
                    let _ = reply.send(state.view(&call, &name));
                }
            },
            received = socket.recv_from(&mut buffer) => {
                let Ok((length, source)) = received else { continue };
                if !relays.contains(&source.ip().to_canonical()) {
                    continue;
                }
                let packet = &buffer[..length];
                let Ok(contents) = packet.try_into() else { continue };
                let at = stamped(Instant::now(), &mut stamp);
                let input = Input::Receive(
                    at,
                    Receive { proto: Protocol::Udp, source, destination: address, contents },
                );
                let Some(id) = state.route(source, &input, packet, (at, &timing)) else { continue };
                let Some(connection) = state.connections.get_mut(&id) else { continue };
                if connection.rtc.handle_input(input).is_err() {
                    state.remove(id, false);
                } else {
                    state.stir(id);
                }
            }
            Some(connection) = abandoned.recv() => state.remove(connection, false),
            _ = socket.writable(), if !outbox.waiting.is_empty() => {}
            () = tokio::time::sleep(sleep) => {}
        }
    }
}

/// What a turn of a connection came to.
#[derive(Debug, PartialEq)]
enum Turn {
    /// It failed, was closed by its phone or was waited for long enough.
    Gone,
    /// It waited for its participant's place and got through.
    Up,
    /// What the call's views say of it has changed.
    Changed,
    Same,
}

/// One turn of a connection at `now`: it is driven if it was given
/// something or its time has come, and looked at.
fn turn(
    connection: &mut Connection,
    send: &mut impl FnMut((u64, &[u8], SocketAddr)),
    (now, timing): (Instant, &Timing),
    frames: &mut Vec<(u64, MediaData)>,
) -> Turn {
    if connection.stirred || connection.due <= now {
        connection.stirred = false;
        if !drive(connection, send, now, frames) {
            return Turn::Gone;
        }
    }
    if connection.overdue(now, timing) {
        Turn::Gone
    } else if connection.standby {
        // Its phone has the answer and got through, and is still there:
        // the place is its.
        if connection.established && connection.pathless.is_none() {
            Turn::Up
        } else {
            Turn::Same
        }
    } else if connection.connected(now, timing) != connection.shown {
        connection.shown = !connection.shown;
        Turn::Changed
    } else {
        Turn::Same
    }
}

/// Let one connection do everything it has to do at `now`: its packets to
/// the socket, its events, its timers. `false` when the connection failed
/// or was closed by its phone. What the connection was given is taken out
/// of it before it is told the time, as it asks for.
fn drive(
    connection: &mut Connection,
    send: &mut impl FnMut((u64, &[u8], SocketAddr)),
    now: Instant,
    frames: &mut Vec<(u64, MediaData)>,
) -> bool {
    if !pump(connection, send, now, frames) {
        return false;
    }
    if connection.due > now {
        return true;
    }
    let told = connection.rtc.handle_input(Input::Timeout(now));
    told.is_ok() && pump(connection, send, now, frames)
}

/// Take out of a connection all it has to give: until it names its next
/// time. `false` when the connection failed or was closed by its phone.
fn pump(
    connection: &mut Connection,
    send: &mut impl FnMut((u64, &[u8], SocketAddr)),
    now: Instant,
    frames: &mut Vec<(u64, MediaData)>,
) -> bool {
    let mut closed = false;
    loop {
        match connection.rtc.poll_output() {
            Ok(Output::Transmit(packet)) => {
                // Only connectivity checks are answered where they came
                // from: everything else goes to the path selected.
                if packet.contents.first().is_some_and(|kind| *kind >= 4) {
                    connection.selected = Some(packet.destination);
                }
                send((connection.id, &packet.contents, packet.destination));
            }
            Ok(Output::Timeout(at)) => {
                connection.due = at;
                // A phone that closed is answered, and then is gone.
                return !closed;
            }
            Ok(Output::Event(Event::Connected)) => {
                connection.established = true;
                connection.up = Some(SystemTime::now());
                // The time of silence counts from here, not from the join.
                connection.heard = now;
            }
            Ok(Output::Event(Event::Closed)) => closed = true,
            // A report on the phone's own line, opened with its keys.
            Ok(Output::Event(Event::SenderFeedback(report))) => {
                connection.heard = connection.heard.max(report.received_at);
            }
            Ok(Output::Event(Event::IceConnectionStateChange(ice))) => match ice {
                IceConnectionState::Disconnected => {
                    connection.pathless.get_or_insert(now);
                }
                IceConnectionState::Connected | IceConnectionState::Completed => {
                    connection.pathless = None;
                }
                _ => {}
            },
            Ok(Output::Event(Event::MediaData(data))) => {
                // Sound that opened with the connection's keys is its own,
                // and came when and from where its packet did, however
                // long it was kept for an earlier one to come.
                let came = data.network_time;
                connection.heard = connection.heard.max(came);
                let packet = connection
                    .arrived
                    .binary_search_by_key(&came, |(at, _)| *at);
                if let Ok(packet) = packet {
                    let (_, from) = connection.arrived[packet];
                    connection.paths.sounded(from, came);
                }
                frames.push((connection.id, data));
            }
            Ok(Output::Event(_)) => {}
            Err(_) => return false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn blocked() -> io::Result<usize> {
        Err(io::ErrorKind::WouldBlock.into())
    }

    #[test]
    fn what_sets_a_connection_up_waits_for_the_socket_and_sound_does_not() {
        let to: SocketAddr = "127.0.0.1:9".parse().unwrap();
        let (stun, dtls, sound) = ([1u8, 1], [22u8, 2], [128u8, 3]);
        let mut outbox = Outbox::default();
        let mut sent = Vec::new();
        outbox.send((7, &sound, to), |(id, packet, _)| {
            sent.push((id, packet.to_vec()));
            Ok(packet.len())
        });
        assert_eq!(sent, [(7, sound.to_vec())], "an open socket takes all");

        outbox.send((7, &sound, to), |_| blocked());
        assert!(outbox.waiting.is_empty(), "late sound is dropped");
        outbox.send((7, &stun, to), |_| blocked());
        // While something waits nothing overtakes it.
        outbox.send((8, &dtls, to), |_| panic!("sent past the waiting packet"));
        outbox.send((8, &sound, to), |_| panic!("sent past the waiting packet"));
        assert_eq!(outbox.waiting.len(), 2);

        let mut tries = 0;
        outbox.flush(|_| {
            tries += 1;
            blocked()
        });
        assert_eq!((tries, outbox.waiting.len()), (1, 2));
        // What waited leaves with the name of its connection, so that it is
        // not sent to an address that has become another's meanwhile.
        let mut sent = Vec::new();
        outbox.flush(|(id, packet, _)| {
            sent.push((id, packet.to_vec()));
            Ok(packet.len())
        });
        assert_eq!(sent, [(7, stun.to_vec()), (8, dtls.to_vec())]);
        assert!(outbox.waiting.is_empty());

        for _ in 0..BACKLOG + 5 {
            outbox.send((7, &stun, to), |_| blocked());
        }
        assert_eq!(outbox.waiting.len(), BACKLOG, "the backlog is bounded");
    }

    #[test]
    fn the_address_of_the_path_selected_is_not_the_one_forgotten() {
        let address = |port: u16| SocketAddr::from(([127, 0, 0, 1], port));
        let mut paths = Paths::default();
        // The path selected is checked first and then not for a long time.
        let keep = [Some(address(1)), None];
        for port in 1..=PATHS as u16 {
            assert_eq!(paths.used(address(port), keep), None);
        }
        assert_eq!(paths.used(address(100), keep), Some(address(2)));
        assert_eq!(paths.used(address(101), keep), Some(address(3)));
        assert_eq!(paths.0.len(), PATHS);
        assert!(paths.has(address(1)));
        // The time of its sound stays with an address checked again, and
        // each address has its own.
        let now = Instant::now();
        paths.sounded(address(4), now);
        paths.sounded(address(5), now + Duration::from_secs(1));
        paths.sounded(address(99), now);
        assert_eq!(paths.used(address(4), keep), None);
        assert_eq!(paths.sound(address(4)), Some(now));
        assert_eq!(paths.sound(address(5)), Some(now + Duration::from_secs(1)));
        assert_eq!(paths.sound(address(6)), None);
        assert_eq!(paths.sound(address(99)), None);
        // With no path selected the one unchecked longest gives way.
        assert_eq!(paths.used(address(102), [None; 2]), Some(address(1)));
        assert_eq!(paths.used(address(102), [None; 2]), None);
    }

    #[test]
    fn an_address_goes_to_another_connection_only_when_it_is_left() {
        // What is not a check goes by the address, whoever holds it.
        assert_eq!(owner(None, Some(1), true), Some(1));
        assert_eq!(owner(None, Some(1), false), Some(1));
        assert_eq!(owner(None, None, false), None);
        // A check goes to the connection it names: from a new address, from
        // its own, and from one another connection has left.
        assert_eq!(owner(Some(2), None, false), Some(2));
        assert_eq!(owner(Some(1), Some(1), true), Some(1));
        assert_eq!(owner(Some(1), Some(1), false), Some(1));
        assert_eq!(owner(Some(2), Some(1), false), Some(2));
        // Not from one another connection uses.
        assert_eq!(owner(Some(2), Some(1), true), None);
    }

    /// The offer the apps send, from a real peer.
    fn offer() -> String {
        use str0m::media::{Direction, MediaKind};
        let mut rtc = Rtc::builder()
            .set_crypto_provider(Arc::new(str0m::crypto::from_feature_flags()))
            .clear_codecs()
            .enable_opus(true, false)
            .build(Instant::now());
        let mut change = rtc.sdp_api();
        change.add_media(MediaKind::Audio, Direction::SendOnly, None, None, None);
        for _ in 0..RECEIVE_LINES {
            change.add_media(MediaKind::Audio, Direction::RecvOnly, None, None, None);
        }
        change.apply().unwrap().0.to_sdp_string()
    }

    #[test]
    fn a_new_connection_waits_for_the_place_of_the_one_its_participant_has() {
        let address: SocketAddr = "127.0.0.1:9".parse().unwrap();
        let crypto = Arc::new(str0m::crypto::from_feature_flags());
        let mut state = State::default();
        let now = Instant::now();
        let join = |state: &mut State, call: &str, name: &str| {
            let joined = state.join(
                call.to_owned(),
                name.to_owned(),
                &offer(),
                address,
                &crypto,
                (now, None),
            );
            joined.map(|joined| joined.connection)
        };
        let member = |state: &State, name: &str| state.find("family", name).map(|c| c.id);
        let anna = join(&mut state, "family", "anna").unwrap();
        let boris = join(&mut state, "family", "boris").unwrap();
        let before = state.view("family", "boris").unwrap();

        // Joining again changes nothing of the call, however often, and one
        // connection waits: the newest.
        let first = join(&mut state, "family", "anna").unwrap();
        let second = join(&mut state, "family", "anna").unwrap();
        assert!(!state.connections.contains_key(&first));
        assert_eq!(state.successor("family", "anna"), Some(second));
        assert_eq!(member(&state, "anna"), Some(anna));
        assert_eq!(state.view("family", "boris").unwrap(), before);

        // The one that waits and is given up leaves no trace.
        state.remove(second, false);
        assert_eq!(state.view("family", "boris").unwrap(), before);
        assert_eq!(state.calls["family"].standby, [0u64; 0]);

        // The one that gets through takes the place, on a line of its own.
        let third = join(&mut state, "family", "anna").unwrap();
        state.promote(third);
        state.promote(third);
        assert_eq!(member(&state, "anna"), Some(third));
        assert!(!state.connections.contains_key(&anna));
        let after = state.view("family", "boris").unwrap();
        assert!(after.version > before.version);
        assert_eq!(after.participants.len(), 2);
        let carried = after.lines.iter().filter(|(_, who)| who.is_some()).count();
        assert_eq!(carried, 1);
        assert_eq!(state.connections[&third].lines[0].source, Some(boris));

        // A participant dropped everywhere is dropped with what waits for
        // its place, in every call.
        join(&mut state, "family", "anna").unwrap();
        join(&mut state, "work", "anna").unwrap();
        join(&mut state, "work", "anna").unwrap();
        state.drop_all(None, Some("anna"));
        assert!(state.connections.values().all(|c| c.name != "anna"));
        assert_eq!(state.view("family", "anna"), None);
        assert!(!state.calls.contains_key("work"));
        assert_eq!(state.calls["family"].members, [boris]);
        assert!(state.calls["family"].standby.is_empty());

        // A call is cancelled while nobody is connected to it, as its
        // views say it: not while a phone is, and again when the phone's
        // path is lost, before its connection is given up.
        let gleb = join(&mut state, "late", "gleb").unwrap();
        let phone = state.connections.get_mut(&gleb).unwrap();
        (phone.established, phone.shown) = (true, true);
        assert!(!state.end("late", Unless::Connected));
        state.connections.get_mut(&gleb).unwrap().shown = false;
        assert!(state.end("late", Unless::Connected));
        assert!(state.over("late") && !state.connections.contains_key(&gleb));

        // Only so many connections wait for their phones at a time,
        // whatever calls they are of.
        let waiting = |state: &State| {
            state
                .connections
                .values()
                .filter(|c| !c.established)
                .count()
        };
        let free = MAX_CONNECTING - waiting(&state);
        for at in 1..free {
            join(&mut state, &format!("call {at}"), "ivan").unwrap();
        }
        join(&mut state, "call 1", "ivan").unwrap();
        assert_eq!(waiting(&state), MAX_CONNECTING);
        assert_eq!(join(&mut state, "one more", "ivan"), Err(JoinError::Busy));
        // A phone still joins anew in the place of what waits for its own
        // place: that takes no more.
        join(&mut state, "call 1", "ivan").unwrap();
        assert_eq!(waiting(&state), MAX_CONNECTING);
        state.drop_all(None, Some("ivan"));

        // The member gone by itself, the one that waited has its place.
        let again = join(&mut state, "family", "boris").unwrap();
        state.remove(boris, false);
        assert_eq!(member(&state, "boris"), Some(again));
        assert!(state.calls["family"].standby.is_empty());

        // A full call takes no one new, and anyone who is in again.
        for n in 1..MAX_PARTICIPANTS {
            join(&mut state, "family", &format!("member-{n}")).unwrap();
        }
        assert_eq!(join(&mut state, "family", "last"), Err(JoinError::Full));
        assert!(join(&mut state, "family", "boris").is_ok());
        assert_eq!(state.calls["family"].members.len(), MAX_PARTICIPANTS);
    }

    /// A phone that joined `state` as `name`, and the connection it was
    /// given.
    fn phone(state: &mut State, name: &str, now: Instant) -> (u64, Rtc) {
        use str0m::{change::SdpAnswer, media::MediaKind};
        let forwarder: SocketAddr = "127.0.0.1:9".parse().unwrap();
        let crypto = Arc::new(str0m::crypto::from_feature_flags());
        let mut rtc = Rtc::builder()
            .set_crypto_provider(crypto.clone())
            .clear_codecs()
            .enable_opus(true, false)
            .build(now);
        let own = Candidate::host("127.0.0.1:7".parse().unwrap(), "udp").unwrap();
        rtc.add_local_candidate(own);
        let mut change = rtc.sdp_api();
        change.add_media(MediaKind::Audio, Direction::SendOnly, None, None, None);
        for _ in 0..RECEIVE_LINES {
            change.add_media(MediaKind::Audio, Direction::RecvOnly, None, None, None);
        }
        let (offer, pending) = change.apply().unwrap();
        let (call, text) = ("family".to_owned(), offer.to_sdp_string());
        let joined = state.join(
            call,
            name.to_owned(),
            &text,
            forwarder,
            &crypto,
            (now, None),
        );
        let joined = joined.unwrap();
        let answer = SdpAnswer::from_sdp_string(&joined.answer).unwrap();
        rtc.sdp_api().accept_answer(pending, answer).unwrap();
        (joined.connection, rtc)
    }

    /// A phone that joined `state` as `name`, and a connectivity check of
    /// its own making for the connection it was given.
    fn checking(state: &mut State, name: &str, now: Instant) -> (u64, Vec<u8>) {
        let (connection, mut rtc) = phone(state, name, now);
        rtc.handle_input(Input::Timeout(now)).unwrap();
        loop {
            match rtc.poll_output().unwrap() {
                Output::Transmit(packet) => return (connection, packet.contents.to_vec()),
                Output::Timeout(at) => rtc.handle_input(Input::Timeout(at)).unwrap(),
                Output::Event(_) => {}
            }
        }
    }

    #[test]
    fn an_address_is_its_connections_while_the_path_selected_is_there() {
        let now = Instant::now();
        let timing = Timing::default();
        let quiet = timing.quiet;
        let clock = std::cell::Cell::new(now);
        let mut state = State::default();
        let (anna, annas) = checking(&mut state, "anna", now);
        let (vera, veras) = checking(&mut state, "vera", now);
        let first: SocketAddr = "127.0.0.1:5000".parse().unwrap();
        let second: SocketAddr = "127.0.0.1:5001".parse().unwrap();
        let sound = [128u8, 111, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1, 9, 9, 9, 9];
        // Route a packet and, as the forwarder does, hand it on.
        let route = |state: &mut State, from: SocketAddr, packet: &[u8]| {
            let now = clock.get();
            let receive = Receive {
                proto: Protocol::Udp,
                source: from,
                destination: "127.0.0.1:9".parse().unwrap(),
                contents: packet.try_into().unwrap(),
            };
            let input = Input::Receive(now, receive);
            let id = state.route(from, &input, packet, (now, &timing))?;
            let connection = state.connections.get_mut(&id).unwrap();
            connection.rtc.handle_input(input).unwrap();
            // Driven as the forwarder does it, but with no time passing.
            connection.due = now + quiet;
            assert!(drive(connection, &mut |_| {}, now, &mut Vec::new()));
            Some(id)
        };
        let select = |state: &mut State, id: u64, at: SocketAddr| {
            state.connections.get_mut(&id).unwrap().selected = Some(at);
        };
        assert_eq!(route(&mut state, first, &sound), None, "nobody's yet");
        // A check that is not signed as the connection's phone signs moves
        // nothing: one changed on its way, one signed for another, and
        // what is no request.
        let mut changed = annas.clone();
        changed[10] ^= 1;
        assert_eq!(route(&mut state, first, &changed), None);
        assert!(!signed_check(&annas, &state.connections[&vera].key));
        assert!(signed_check(&annas, &state.connections[&anna].key));
        let mut answer = annas.clone();
        answer[..2].copy_from_slice(&[1, 1]);
        assert!(!signed_check(&answer, &state.connections[&anna].key));
        assert_eq!(state.paths.get(&first), None);
        assert_eq!(route(&mut state, first, &annas), Some(anna));
        assert_eq!(state.paths.get(&first), Some(&anna));
        assert_eq!(route(&mut state, first, &sound), Some(anna));

        // Before Anna has a path every address she checked is hers.
        assert_eq!(route(&mut state, second, &annas), Some(anna));
        assert_eq!(route(&mut state, first, &veras), None);
        assert_eq!(route(&mut state, second, &veras), None);

        // Her path selected at the first address, a check of a spare one
        // frees nothing of it: Vera's checks from it are dropped, and what
        // is not a check goes on to Anna.
        select(&mut state, anna, first);
        assert_eq!(route(&mut state, second, &annas), Some(anna));
        assert_eq!(route(&mut state, first, &veras), None);
        assert_eq!(route(&mut state, first, &sound), Some(anna));
        assert_eq!(state.paths.get(&first), Some(&anna));
        // A spare one is not held, and is then the other's.
        let spare: SocketAddr = "127.0.0.1:5002".parse().unwrap();
        assert_eq!(route(&mut state, spare, &annas), Some(anna));
        assert_eq!(route(&mut state, spare, &veras), Some(vera));
        assert_eq!(route(&mut state, spare, &annas), None);

        // Anna's sound goes to the second address: the first one is free
        // for Vera at once, and from then on it is hers, also against Anna.
        select(&mut state, anna, second);
        assert_eq!(route(&mut state, first, &sound), Some(anna), "still bound");
        assert_eq!(route(&mut state, first, &veras), Some(vera));
        assert_eq!(state.paths.get(&first), Some(&vera));
        assert_eq!(state.paths.get(&second), Some(&anna));
        assert_ne!(route(&mut state, first, &sound), Some(anna));
        select(&mut state, vera, first);
        assert_eq!(route(&mut state, first, &annas), None);
        assert_eq!(route(&mut state, second, &veras), None);

        // The path the phone nominates is held as the one selected is,
        // before any sound goes there.
        let third: SocketAddr = "127.0.0.1:5003".parse().unwrap();
        assert_eq!(route(&mut state, third, &annas), Some(anna));
        state.connections.get_mut(&anna).unwrap().nominated = Some(third);
        assert_eq!(route(&mut state, third, &veras), None);
        assert_eq!(route(&mut state, second, &veras), None);
        state.connections.get_mut(&anna).unwrap().nominated = Some(second);

        // Each given the address the other has, neither gets through while
        // the other's path is not counted lost, nor while the other's sound
        // still comes from there: after that both do.
        let sounded = |state: &mut State, id: u64, from: SocketAddr| {
            let connection = state.connections.get_mut(&id).unwrap();
            connection.paths.sounded(from, clock.get());
        };
        sounded(&mut state, vera, first);
        sounded(&mut state, anna, second);
        // A late packet from where Anna was takes nothing from where she is.
        sounded(&mut state, anna, first);
        state.connections.get_mut(&anna).unwrap().pathless = Some(now);
        state.connections.get_mut(&vera).unwrap().pathless = Some(now);
        clock.set(now + quiet);
        assert_eq!(route(&mut state, second, &veras), None);
        assert_eq!(route(&mut state, first, &annas), None);
        // Anna's sound goes on, Vera's has stopped: packets that come from
        // her address and do not open with her keys are not her sound.
        sounded(&mut state, anna, second);
        assert_eq!(route(&mut state, first, &sound), Some(vera));
        assert_eq!(state.connections[&vera].heard, now, "nor is she heard");
        assert_eq!(
            state.connections[&vera].arrived.back(),
            Some(&(now + quiet, first))
        );
        assert_eq!(state.connections[&vera].paths.sound(first), Some(now));
        clock.set(now + quiet + Duration::from_millis(1));
        assert_eq!(route(&mut state, second, &veras), None);
        assert_eq!(route(&mut state, first, &annas), Some(anna));
        assert_eq!(state.paths.get(&first), Some(&anna));
        clock.set(now + quiet * 2 + Duration::from_millis(1));
        assert_eq!(route(&mut state, second, &veras), Some(vera));
        assert_eq!(state.paths.get(&second), Some(&vera));

        // Anna gone, nobody holds it.
        state.remove(anna, false);
        assert_eq!(state.paths.get(&first), None);
        assert_eq!(route(&mut state, first, &veras), Some(vera));
    }

    const FORWARDER: &str = "127.0.0.1:9";

    /// What a phone has to send at `now`.
    fn emitted(rtc: &mut Rtc, now: Instant) -> Vec<Vec<u8>> {
        let mut packets = Vec::new();
        rtc.handle_input(Input::Timeout(now)).unwrap();
        loop {
            match rtc.poll_output().unwrap() {
                Output::Transmit(packet) => packets.push(packet.contents.to_vec()),
                Output::Timeout(_) => return packets,
                Output::Event(_) => {}
            }
        }
    }

    /// Give connection `id` a datagram of its phone that comes from `from`,
    /// as the forwarder does, and the phone what the connection answers.
    fn deliver(
        state: &mut State,
        (id, rtc): (u64, &mut Rtc),
        (from, packet): (SocketAddr, &[u8]),
        now: Instant,
    ) {
        let receive = Receive {
            proto: Protocol::Udp,
            source: from,
            destination: FORWARDER.parse().unwrap(),
            contents: packet.try_into().unwrap(),
        };
        let input = Input::Receive(now, receive);
        assert_eq!(
            state.route(from, &input, packet, (now, &Timing::default())),
            Some(id)
        );
        let connection = state.connections.get_mut(&id).unwrap();
        connection.rtc.handle_input(input).unwrap();
        let mut answers = Vec::new();
        let mut send = |(_, answer, to): (u64, &[u8], SocketAddr)| {
            // A check is answered where it came from.
            assert!(answer[0] >= 4 || packet[0] >= 4 || to == from);
            answers.push(answer.to_vec());
        };
        connection.due = now;
        assert!(drive(connection, &mut send, now, &mut Vec::new()));
        for packet in answers {
            let receive = Receive {
                proto: Protocol::Udp,
                source: FORWARDER.parse().unwrap(),
                destination: "127.0.0.1:7".parse().unwrap(),
                contents: packet.as_slice().try_into().unwrap(),
            };
            rtc.handle_input(Input::Receive(now, receive)).unwrap();
        }
    }

    #[test]
    fn the_path_a_phone_nominates_is_the_one_held_and_then_the_one_selected() {
        use str0m::media::{Frequency, MediaTime};
        let start = Instant::now();
        let mut state = State::default();
        let (anna, mut rtc) = phone(&mut state, "anna", start);
        let microphone = state.connections[&anna].microphone;
        let speak = |rtc: &mut Rtc, step: u32, now: Instant| {
            let writer = rtc.writer(microphone).unwrap();
            let pt = writer.payload_params().next().unwrap().pt();
            let time = MediaTime::new(u64::from(step) * 960, Frequency::FORTY_EIGHT_KHZ);
            writer.write(pt, now, time, b"sound".to_vec()).unwrap();
        };
        let check = |packet: &[u8]| packet[0] < 4;
        let sound = |packet: &[u8]| rtp(packet);
        // Where the relay shows the phone to the forwarder.
        let seen: SocketAddr = "127.0.0.1:5000".parse().unwrap();
        let (mut held_first, mut spoken) = (false, false);
        let mut step = 0u32;
        let mut tick = || {
            step += 1;
            (step, start + Duration::from_millis(20) * step)
        };
        while state.connections[&anna].paths.sound(seen).is_none() {
            let (step, now) = tick();
            assert!(step < 500, "the phone was not heard");
            for packet in emitted(&mut rtc, now) {
                deliver(&mut state, (anna, &mut rtc), (seen, &packet), now);
                // The nomination is seen with the check that carries it.
                let connection = &state.connections[&anna];
                held_first |= connection.nominated.is_some() && connection.selected.is_none();
            }
            // Once connected the phone speaks.
            let connection = &state.connections[&anna];
            if connection.established && rtc.is_connected() {
                speak(&mut rtc, step, now);
                spoken = true;
            } else {
                assert_eq!(connection.paths.sound(seen), None);
            }
        }
        let connection = &state.connections[&anna];
        assert!(held_first, "the nominated path was not held first");
        assert_eq!(connection.nominated, Some(seen));
        assert_eq!(connection.selected, Some(seen), "what is sent shows it");
        assert!(spoken);

        // The phone moves to another address. Its sound from there comes
        // before the last of it from the first address: each address has
        // the time its own packet came, in whatever order they are opened.
        let moved: SocketAddr = "127.0.0.1:5001".parse().unwrap();
        let mut bound = false;
        let mut late = Vec::new();
        while !bound || late.len() < 3 {
            let (step, now) = tick();
            assert!(step < 1500, "the phone did not check or speak");
            speak(&mut rtc, step, now);
            for packet in emitted(&mut rtc, now) {
                if check(&packet) && !bound {
                    deliver(&mut state, (anna, &mut rtc), (moved, &packet), now);
                    bound = true;
                } else if sound(&packet) && bound {
                    late.push(packet);
                } else {
                    deliver(&mut state, (anna, &mut rtc), (seen, &packet), now);
                }
            }
        }
        assert_eq!(state.connections[&anna].nominated, Some(moved));
        assert_eq!(state.connections[&anna].paths.sound(moved), None);
        let before = state.connections[&anna].paths.sound(seen).unwrap();
        let (_, first) = tick();
        deliver(&mut state, (anna, &mut rtc), (seen, &late[0]), first);
        let (_, second) = tick();
        deliver(&mut state, (anna, &mut rtc), (moved, &late[2]), second);
        // It does not wait for the one before it.
        assert_eq!(state.connections[&anna].paths.sound(moved), Some(second));
        assert_eq!(state.connections[&anna].paths.sound(seen), Some(first));
        assert!(before < first);
        // The one before it comes after all: too late to be passed on,
        // and it holds no address.
        let (_, third) = tick();
        deliver(&mut state, (anna, &mut rtc), (seen, &late[1]), third);
        let paths = &state.connections[&anna].paths;
        assert_eq!(paths.sound(moved), Some(second));
        assert_eq!(paths.sound(seen), Some(first));
    }

    /// A phone joins and gets through, its packets coming every 20 ms,
    /// with `connect` as its time to get through. The connection is looked
    /// at when each packet has come, but the packet that comes at the very
    /// end of the time only after it. The number of the packet it got
    /// through with, or nothing if a packet came after the time: that one
    /// is not taken, and the connection is gone when next looked at.
    fn handshake(connect: Duration) -> Option<u32> {
        let start = Instant::now();
        let timing = Timing {
            connect,
            ..Timing::default()
        };
        let mut state = State::default();
        let (anna, mut rtc) = phone(&mut state, "anna", start);
        let seen: SocketAddr = "127.0.0.1:5000".parse().unwrap();
        for step in 1..500u32 {
            let now = start + Duration::from_millis(20) * step;
            let last = now == start + connect;
            let looked = if last {
                now + Duration::from_millis(1)
            } else {
                now
            };
            let packets = emitted(&mut rtc, now);
            let connection = state.connections.get_mut(&anna).unwrap();
            connection.stirred = !packets.is_empty();
            for packet in &packets {
                let receive = Receive {
                    proto: Protocol::Udp,
                    source: seen,
                    destination: FORWARDER.parse().unwrap(),
                    contents: packet.as_slice().try_into().unwrap(),
                };
                let input = Input::Receive(now, receive);
                let taken = state.route(seen, &input, packet, (now, &timing));
                let connection = state.connections.get_mut(&anna).unwrap();
                if now > start + connect {
                    assert_eq!(taken, None);
                    assert!(!connection.established);
                    let mut unsent = |_: (u64, &[u8], SocketAddr)| {};
                    let came_to = turn(connection, &mut unsent, (now, &timing), &mut Vec::new());
                    assert_eq!(came_to, Turn::Gone);
                    return None;
                }
                assert_eq!(taken, Some(anna));
                connection.rtc.handle_input(input).unwrap();
            }
            let connection = state.connections.get_mut(&anna).unwrap();
            let mut answers = Vec::new();
            let mut send = |(_, answer, _): (u64, &[u8], SocketAddr)| answers.push(answer.to_vec());
            let came_to = turn(connection, &mut send, (looked, &timing), &mut Vec::new());
            for packet in answers {
                let receive = Receive {
                    proto: Protocol::Udp,
                    source: FORWARDER.parse().unwrap(),
                    destination: "127.0.0.1:7".parse().unwrap(),
                    contents: packet.as_slice().try_into().unwrap(),
                };
                rtc.handle_input(Input::Receive(looked, receive)).unwrap();
            }
            if connection.established {
                assert_eq!(came_to, Turn::Changed, "through, and shown so");
                return Some(step);
            }
            // Its one time is not over yet: it stays.
            assert!(!last, "the last packet did not let it through");
            assert_eq!(came_to, Turn::Same);
        }
        panic!("the phone did not get through");
    }

    #[test]
    fn what_came_in_time_lets_a_phone_through_after_its_time() {
        // How many packets a phone gets through with, given all the time.
        let packets = handshake(Duration::from_secs(3600)).unwrap();
        // With a time that ends as the last of them comes, it gets through
        // as well, though the connection is looked at after the time; and
        // not with a time that ends before the last.
        let connect = Duration::from_millis(20) * packets;
        assert_eq!(handshake(connect), Some(packets));
        assert_eq!(handshake(connect - Duration::from_millis(1)), None);
    }

    #[tokio::test]
    async fn nothing_that_waited_is_sent_for_a_connection_that_is_gone() {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let phone = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let to = phone.local_addr().unwrap();
        let now = Instant::now();
        let mut state = State::default();
        let (anna, check) = checking(&mut state, "anna", now);
        // The address is hers: her check came from it.
        let receive = Receive {
            proto: Protocol::Udp,
            source: to,
            destination: FORWARDER.parse().unwrap(),
            contents: check.as_slice().try_into().unwrap(),
        };
        let input = Input::Receive(now, receive);
        assert_eq!(
            state.route(to, &input, &check, (now, &Timing::default())),
            Some(anna)
        );
        socket.writable().await.unwrap();
        let mut outbox = Outbox::default();
        let mut buffer = [0u8; 8];
        // What waits is sent while she is there.
        outbox.send((anna, &[1u8, 1], to), |_| blocked());
        outbox.flush(|packet| put_late(&socket, &state, packet));
        assert!(outbox.waiting.is_empty());
        let arrives = tokio::time::timeout(Duration::from_secs(5), phone.recv_from(&mut buffer));
        let (length, _) = arrives.await.expect("not sent").unwrap();
        assert_eq!(buffer[..length], [1, 1]);
        // And not once she is gone.
        outbox.send((anna, &[1u8, 2], to), |_| blocked());
        outbox.send((anna, &[1u8, 3], to), |_| blocked());
        state.remove(anna, false);
        let mut sent = 0;
        outbox.flush(|packet| {
            let put = put_late(&socket, &state, packet);
            sent += put.as_ref().map_or(0, |length| *length);
            put
        });
        assert!(outbox.waiting.is_empty());
        assert_eq!(sent, 0, "sent after the connection was removed");
        assert!(phone.try_recv_from(&mut buffer).is_err());
    }

    #[test]
    fn a_phone_is_waited_for_just_so_long() {
        let start = Instant::now();
        let timing = Timing::default();
        let mut state = State::default();
        let (anna, check) = checking(&mut state, "anna", start);
        let from: SocketAddr = "127.0.0.1:5000".parse().unwrap();
        let route = |state: &mut State, now: Instant| {
            let receive = Receive {
                proto: Protocol::Udp,
                source: from,
                destination: FORWARDER.parse().unwrap(),
                contents: check.as_slice().try_into().unwrap(),
            };
            state.route(from, &Input::Receive(now, receive), &check, (now, &timing))
        };
        // What comes for a phone in its time to get through is taken, and
        // taken to its end whenever the connection is next looked at. What
        // comes after the time, the last of its handshake perhaps, is not.
        let late = start + timing.connect + Duration::from_millis(1);
        assert_eq!(route(&mut state, start + timing.connect), Some(anna));
        assert_eq!(route(&mut state, late), None);
        let connection = state.connections.get_mut(&anna).unwrap();
        let mut unsent = |_: (u64, &[u8], SocketAddr)| {};
        let mut turn_at = |connection: &mut Connection, now: Instant| {
            turn(connection, &mut unsent, (now, &timing), &mut Vec::new())
        };
        // Nothing is given to the connection here: it is only looked at.
        connection.stirred = false;
        connection.due = late + timing.silent * 4;
        assert_eq!(turn_at(connection, late), Turn::Gone);

        // A phone that is through and only listens is heard by its checks.
        // One of them lost, at the longest time between two, it stays.
        connection.established = true;
        connection.standby = false;
        connection.shown = false;
        connection.heard = late;
        assert_eq!(turn_at(connection, late), Turn::Changed);
        let two_checks = Duration::from_secs(12);
        assert_eq!(turn_at(connection, late + two_checks), Turn::Changed);
        assert!(!connection.shown, "it is shown as not connected meanwhile");
        connection.heard = late + two_checks;
        assert_eq!(turn_at(connection, late + two_checks), Turn::Changed);
        let silent = late + two_checks + timing.silent;
        assert_eq!(turn_at(connection, silent), Turn::Changed);
        let gone = silent + Duration::from_millis(1);
        assert_eq!(turn_at(connection, gone), Turn::Gone);
        // A path counted lost has its own time from when it was lost,
        // whatever comes and however long the phone was silent before.
        connection.heard = gone - timing.silent;
        connection.pathless = Some(gone);
        connection.shown = false;
        assert_eq!(turn_at(connection, gone + timing.lost), Turn::Same);
        connection.heard = gone + timing.lost;
        let lost = gone + timing.lost + Duration::from_millis(1);
        assert_eq!(turn_at(connection, lost), Turn::Gone);

        // One that waits for a place takes it only with its path up.
        connection.standby = true;
        connection.heard = gone;
        connection.pathless = Some(gone);
        assert_eq!(turn_at(connection, gone), Turn::Same);
        connection.pathless = None;
        assert_eq!(turn_at(connection, gone), Turn::Up);
    }

    #[tokio::test]
    async fn nothing_of_a_connection_is_sent_to_an_address_bound_to_another() {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let phone = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let to = phone.local_addr().unwrap();
        let mut paths = HashMap::new();
        socket.writable().await.unwrap();
        paths.insert(to, 2);
        assert_eq!(put(&socket, &paths, (1, b"another's", to)).unwrap(), 0);
        assert_eq!(put(&socket, &paths, (2, b"its own", to)).unwrap(), 7);
        let mut buffer = [0u8; 32];
        let (length, _) = phone.recv_from(&mut buffer).await.unwrap();
        assert_eq!(&buffer[..length], b"its own", "and nothing before it");
        // Nor to an address the other has left: until a check of its own
        // binds it again.
        paths.clear();
        assert_eq!(put(&socket, &paths, (1, b"unbound", to)).unwrap(), 0);
        paths.insert(to, 1);
        assert_eq!(put(&socket, &paths, (1, b"bound", to)).unwrap(), 5);
    }

    #[test]
    fn the_name_of_a_connectivity_check_is_read() {
        let mut check = vec![0u8, 1, 0, 0];
        check.extend([0u8; 16]);
        // An attribute before it, of a length that needs padding.
        check.extend([0x80, 0x22, 0, 5, 1, 2, 3, 4, 5, 0, 0, 0]);
        check.extend([0, 6, 0, 9]);
        check.extend(b"abcd:wxyz");
        check.extend([0, 0, 0]);
        fn name(packet: &[u8]) -> Option<&[u8]> {
            stun_attribute(packet, STUN_USERNAME)
        }
        assert_eq!(name(&check), Some(&b"abcd:wxyz"[..]));
        assert_eq!(name(&check[..check.len() - 5]), None);
        assert_eq!(name(&check[..20]), None);
        assert_eq!(stun_attribute(&check, STUN_USE_CANDIDATE), None);
        check.extend([0, 0x25, 0, 0]);
        assert_eq!(stun_attribute(&check, STUN_USE_CANDIDATE), Some(&[][..]));
        // What follows the integrity check is not covered by it.
        let covered = check.len();
        check.extend([0, 8, 0, 20]);
        check.extend([7u8; 20]);
        check.extend([0x80, 0x29, 0, 4, 1, 2, 3, 4]);
        assert_eq!(stun_attribute(&check, 0x8029), None);
        check.truncate(covered - 4);
        assert_eq!(stun_attribute(&check, STUN_USE_CANDIDATE), None);
        check[0] = 128;
        assert_eq!(name(&check), None, "sound is not a check");
        assert_eq!(name(&[]), None);
        // Datagrams that come at one showing of the clock, or of a clock
        // that went back, have each a later time than the one before.
        let now = Instant::now();
        let mut last = now;
        let first = stamped(now, &mut last);
        let second = stamped(now, &mut last);
        let third = stamped(now - Duration::from_secs(1), &mut last);
        assert!(now < first && first < second && second < third);
        let later = now + Duration::from_secs(1);
        assert_eq!(stamped(later, &mut last), later);
        // Sound, a report on it, a handshake, a check.
        assert!(rtp(&[128, 111, 0]) && rtp(&[144, 239]));
        assert!(!rtp(&[128, 200, 0]) && !rtp(&[129, 201]) && !rtp(&[128]));
        assert!(!rtp(&[22, 111]) && !rtp(&[0, 1]) && !rtp(&[]));
    }
}
