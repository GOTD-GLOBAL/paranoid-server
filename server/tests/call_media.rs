//! The media forwarder of group calls (ADR-0038) against real WebRTC
//! connections: every phone here is a `str0m` peer with its own UDP socket
//! that completes ICE and DTLS with the forwarder and sends frames.
use paranoid_server::call_media::{
    Forwarder, JoinError, Roll, Status, Timing, View, MAX_PARTICIPANTS, RECEIVE_LINES,
};
use std::{
    net::{IpAddr, Ipv4Addr, UdpSocket},
    sync::Arc,
    time::{Duration, Instant, SystemTime},
};
use str0m::{
    change::SdpAnswer,
    media::{Direction, Frequency, MediaKind, MediaTime, Mid},
    net::{Protocol, Receive},
    Candidate, Event, Input, Output, Rtc,
};

struct Phone {
    name: &'static str,
    rtc: Rtc,
    socket: UdpSocket,
    microphone: Mid,
    lines: Vec<String>,
    connected: bool,
    /// The forwarder's name of this connection.
    connection: u64,
    /// Every frame received: the line it came on and its payload.
    heard: Vec<(String, Vec<u8>)>,
    /// The RTP time of every frame received, in the order of `heard`.
    times: Vec<u64>,
    sent: u64,
    /// The RTP time this phone starts counting from.
    start: u64,
    /// The phone's connectivity checks are lost on the way; the rest of
    /// what it sends arrives.
    checks_lost: bool,
    /// The phone sends and reads nothing that arrives.
    deaf: bool,
    /// Its packets of sound are kept here, with where they go, and not
    /// sent, while this is something.
    kept: Option<Vec<(Vec<u8>, std::net::SocketAddr)>>,
    /// The address the phone itself knows as its own. What is between it
    /// and the forwarder may send from another (`socket`).
    own: std::net::SocketAddr,
}

fn new_rtc() -> Rtc {
    Rtc::builder()
        .set_crypto_provider(Arc::new(str0m::crypto::from_feature_flags()))
        .clear_codecs()
        .enable_opus(true, false)
        .build(Instant::now())
}

/// An offer of one sending audio line and `lines` receiving ones.
fn offer(
    rtc: &mut Rtc,
    lines: usize,
    video: bool,
) -> (String, Mid, str0m::change::SdpPendingOffer) {
    let mut change = rtc.sdp_api();
    let microphone = change.add_media(MediaKind::Audio, Direction::SendOnly, None, None, None);
    for _ in 0..lines {
        change.add_media(MediaKind::Audio, Direction::RecvOnly, None, None, None);
    }
    if video {
        change.add_media(MediaKind::Video, Direction::RecvOnly, None, None, None);
    }
    let (offer, pending) = change.apply().unwrap();
    (offer.to_sdp_string(), microphone, pending)
}

impl Phone {
    async fn join(forwarder: &Forwarder, call: &str, name: &'static str) -> Self {
        Self::join_from(forwarder, call, name, LOCAL).await
    }

    /// The network between the phone and the forwarder changes: what the
    /// phone sends comes from a new address from now on, and the phone
    /// does not know. The socket of the address it has left.
    fn move_away(&mut self) -> UdpSocket {
        let socket = UdpSocket::bind((LOCAL, 0)).unwrap();
        socket.set_nonblocking(true).unwrap();
        std::mem::replace(&mut self.socket, socket)
    }

    /// `join` from another address of this host.
    async fn join_from(
        forwarder: &Forwarder,
        call: &str,
        name: &'static str,
        from: IpAddr,
    ) -> Self {
        let socket = UdpSocket::bind((from, 0)).unwrap();
        Self::join_on(forwarder, call, name, socket).await
    }

    async fn join_on(
        forwarder: &Forwarder,
        call: &str,
        name: &'static str,
        socket: UdpSocket,
    ) -> Self {
        Self::join_within(forwarder, call, name, (socket, None)).await
    }

    /// Into a call whose first phone has to be connected by `first`.
    async fn join_by(
        forwarder: &Forwarder,
        call: &str,
        name: &'static str,
        first: SystemTime,
    ) -> Self {
        let socket = UdpSocket::bind((LOCAL, 0)).unwrap();
        Self::join_within(forwarder, call, name, (socket, Some(first))).await
    }

    async fn join_within(
        forwarder: &Forwarder,
        call: &str,
        name: &'static str,
        (socket, first): (UdpSocket, Option<SystemTime>),
    ) -> Self {
        socket.set_nonblocking(true).unwrap();
        let mut rtc = new_rtc();
        rtc.add_local_candidate(Candidate::host(socket.local_addr().unwrap(), "udp").unwrap());
        let own = socket.local_addr().unwrap();
        let (offer, microphone, pending) = offer(&mut rtc, RECEIVE_LINES, false);
        let joined = match first {
            Some(first) => forwarder.join_by(call, name, &offer, first).await,
            None => forwarder.join(call, name, &offer).await,
        }
        .unwrap();
        assert_eq!(joined.lines.len(), RECEIVE_LINES);
        let answer = SdpAnswer::from_sdp_string(&joined.answer).unwrap();
        rtc.sdp_api().accept_answer(pending, answer).unwrap();
        Self {
            name,
            rtc,
            socket,
            microphone,
            lines: joined.lines,
            connected: false,
            connection: joined.connection,
            heard: Vec::new(),
            times: Vec::new(),
            start: 0,
            checks_lost: false,
            deaf: false,
            kept: None,
            own,
            sent: 0,
        }
    }

    /// Everything the connection has to do right now.
    fn turn(&mut self) {
        let mut buffer = [0u8; 65_535];
        loop {
            match self.rtc.poll_output().unwrap() {
                Output::Transmit(packet) => {
                    // STUN starts with a byte below 4; DTLS and RTP do not.
                    let check = packet.contents.first().is_some_and(|byte| *byte < 4);
                    // RTP, and not RTCP, whose types are 192 to 223.
                    let sound = matches!(*packet.contents, [128..=191, kind, ..] if !(192..=223).contains(&kind));
                    if let (true, Some(kept)) = (sound, &mut self.kept) {
                        kept.push((packet.contents.to_vec(), packet.destination));
                    } else if !(check && self.checks_lost) {
                        self.socket
                            .send_to(&packet.contents, packet.destination)
                            .unwrap();
                    }
                }
                Output::Event(Event::Connected) => self.connected = true,
                Output::Event(Event::MediaData(data)) => {
                    self.heard.push((data.mid.to_string(), data.data.to_vec()));
                    self.times.push(data.time.numer());
                }
                Output::Event(_) => {}
                Output::Timeout(_) => break,
            }
        }
        while !self.deaf {
            let Ok((length, source)) = self.socket.recv_from(&mut buffer) else {
                break;
            };
            let Ok(contents) = buffer[..length].try_into() else {
                continue;
            };
            let destination = self.own;
            let receive = Receive {
                proto: Protocol::Udp,
                source,
                destination,
                contents,
            };
            let input = Input::Receive(Instant::now(), receive);
            if self.rtc.accepts(&input) {
                self.rtc.handle_input(input).unwrap();
            }
        }
        self.rtc
            .handle_input(Input::Timeout(Instant::now()))
            .unwrap();
    }

    /// Send one frame whose payload names the sender and counts up.
    fn speak(&mut self) {
        let writer = self.rtc.writer(self.microphone).unwrap();
        let pt = writer.payload_params().next().unwrap().pt();
        let time = MediaTime::new(self.start + self.sent * 960, Frequency::FORTY_EIGHT_KHZ);
        let payload = format!("{}:{}", self.name, self.sent).into_bytes();
        writer.write(pt, Instant::now(), time, payload).unwrap();
        self.sent += 1;
    }

    /// The payloads heard on the line that carries `name` by `view`.
    fn heard_from(&self, view: &View, name: &str) -> Vec<String> {
        let line = &view
            .lines
            .iter()
            .find(|(_, who)| who.as_deref() == Some(name))
            .unwrap()
            .0;
        assert!(self.lines.contains(line));
        self.heard
            .iter()
            .filter(|(mid, _)| mid == line)
            .map(|(_, payload)| String::from_utf8(payload.clone()).unwrap())
            .collect()
    }
}

/// Run the phones until `done`, or fail after ten seconds.
async fn until(phones: &mut [&mut Phone], what: &str, mut done: impl FnMut(&[&mut Phone]) -> bool) {
    let end = Instant::now() + Duration::from_secs(10);
    loop {
        for phone in phones.iter_mut() {
            phone.turn();
        }
        if done(phones) {
            return;
        }
        assert!(Instant::now() < end, "timed out: {what}");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// Run the phones until the forwarder too counts everyone of `call`
/// connected: it learns of a connection a moment after the phone does.
async fn connected(forwarder: &Forwarder, call: &str, phones: &mut [&mut Phone]) {
    let end = Instant::now() + Duration::from_secs(10);
    loop {
        for phone in phones.iter_mut() {
            phone.turn();
        }
        let ours = phones.iter().all(|p| p.connected);
        let view = forwarder.view(call, phones[0].name).await.unwrap();
        if ours && view.participants.iter().all(|p| p.connected) {
            return;
        }
        assert!(Instant::now() < end, "timed out: connections of {call}");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// Where the phones of these tests send from: the relay, to the forwarder.
const LOCAL: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

async fn forwarder() -> Forwarder {
    Forwarder::start("127.0.0.1:0".parse().unwrap(), &[LOCAL])
        .await
        .unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn each_participant_hears_the_others_on_the_named_lines() {
    let forwarder = forwarder().await;
    let mut anna = Phone::join(&forwarder, "family", "anna").await;
    let mut boris = Phone::join(&forwarder, "family", "boris").await;
    let mut vera = Phone::join(&forwarder, "family", "vera").await;
    // Another call on the same forwarder hears nothing of this one.
    let mut stranger = Phone::join(&forwarder, "work", "stranger").await;
    let mut other = Phone::join(&forwarder, "work", "other").await;

    connected(
        &forwarder,
        "family",
        &mut [&mut anna, &mut boris, &mut vera],
    )
    .await;
    connected(&forwarder, "work", &mut [&mut stranger, &mut other]).await;
    let view = forwarder.view("family", "boris").await.unwrap();
    let names: Vec<_> = view
        .participants
        .iter()
        .map(|p| (p.name.as_str(), p.connected))
        .collect();
    assert_eq!(names, [("anna", true), ("boris", true), ("vera", true)]);
    assert_eq!(view.lines.len(), RECEIVE_LINES);
    assert_eq!(
        view.lines.iter().filter(|(_, who)| who.is_some()).count(),
        2
    );

    // Anna and Vera talk at once; Boris only listens.
    for _ in 0..20 {
        anna.speak();
        vera.speak();
        stranger.speak();
        let mut all = [&mut anna, &mut boris, &mut vera, &mut stranger, &mut other];
        until(&mut all, "a turn", |_| true).await;
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let mut all = [&mut anna, &mut boris, &mut vera, &mut stranger, &mut other];
    until(&mut all, "delivery", |phones| {
        phones[1].heard.len() >= 40 && phones[0].heard.len() >= 20 && phones[4].heard.len() >= 20
    })
    .await;

    let expect = |name: &str| (0..20).map(|n| format!("{name}:{n}")).collect::<Vec<_>>();
    let view = forwarder.view("family", "boris").await.unwrap();
    assert_eq!(boris.heard_from(&view, "anna"), expect("anna"));
    assert_eq!(boris.heard_from(&view, "vera"), expect("vera"));
    assert_eq!(boris.heard.len(), 40);
    let view = forwarder.view("family", "anna").await.unwrap();
    assert_eq!(anna.heard_from(&view, "vera"), expect("vera"));
    assert_eq!(
        anna.heard.len(),
        20,
        "nobody hears itself, and Boris was silent"
    );
    let view = forwarder.view("work", "other").await.unwrap();
    assert_eq!(other.heard_from(&view, "stranger"), expect("stranger"));
    assert_eq!(other.heard.len(), 20);
    assert!(stranger.heard.is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_line_is_freed_and_given_again() {
    let forwarder = forwarder().await;
    let mut anna = Phone::join(&forwarder, "family", "anna").await;
    let mut boris = Phone::join(&forwarder, "family", "boris").await;
    connected(&forwarder, "family", &mut [&mut anna, &mut boris]).await;
    let before = forwarder.view("family", "anna").await.unwrap();

    forwarder.leave("family", "boris", boris.connection).await;
    let alone = forwarder.view("family", "anna").await.unwrap();
    assert!(alone.version > before.version);
    assert_eq!(alone.participants.len(), 1);
    assert!(alone.lines.iter().all(|(_, who)| who.is_none()));
    assert_eq!(forwarder.view("family", "boris").await, None);

    // A participant that comes back replaces its connection; the server
    // dropping a member closes it wherever it is.
    let mut vera = Phone::join(&forwarder, "family", "vera").await;
    let mut again = Phone::join(&forwarder, "family", "vera").await;
    connected(&forwarder, "family", &mut [&mut anna, &mut again]).await;
    vera.turn();
    let view = forwarder.view("family", "anna").await.unwrap();
    assert_eq!(view.participants.len(), 2);
    assert_eq!(
        view.lines
            .iter()
            .filter(|(_, who)| who.as_deref() == Some("vera"))
            .count(),
        1
    );
    for _ in 0..5 {
        again.speak();
        until(&mut [&mut anna, &mut again], "a turn", |_| true).await;
    }
    until(&mut [&mut anna, &mut again], "delivery", |p| {
        p[0].heard.len() >= 5
    })
    .await;
    assert_eq!(anna.heard_from(&view, "vera").len(), 5);

    forwarder.drop_everywhere("anna").await;
    assert_eq!(forwarder.view("family", "anna").await, None);
    assert_eq!(
        forwarder
            .view("family", "vera")
            .await
            .unwrap()
            .participants
            .len(),
        1
    );
    forwarder.leave("family", "vera", again.connection).await;
    assert_eq!(
        forwarder.view("family", "vera").await,
        None,
        "the call is gone with its last participant"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn only_the_expected_offer_and_sixteen_participants() {
    let forwarder = forwarder().await;
    let refused = |lines, video| {
        let forwarder = forwarder.clone();
        async move {
            let mut rtc = new_rtc();
            let (offer, ..) = offer(&mut rtc, lines, video);
            forwarder.join("family", "anna", &offer).await
        }
    };
    assert_eq!(
        refused(RECEIVE_LINES - 1, false).await,
        Err(JoinError::BadOffer)
    );
    assert_eq!(
        refused(RECEIVE_LINES + 1, false).await,
        Err(JoinError::BadOffer)
    );
    assert_eq!(refused(RECEIVE_LINES, true).await, Err(JoinError::BadOffer));
    // Opus on every line but the last, which offers another codec alone.
    let mut rtc = new_rtc();
    let (text, ..) = offer(&mut rtc, RECEIVE_LINES, false);
    let (rest, last) = text.rsplit_once("\nm=").unwrap();
    assert!(last.contains("opus/48000/2"));
    let other = format!("{rest}\nm={}", last.replace("opus/48000/2", "PCMU/8000"));
    assert_eq!(
        forwarder.join("family", "anna", &other).await,
        Err(JoinError::BadOffer),
        "a line that cannot carry the sound"
    );
    assert_eq!(
        forwarder.join("family", "anna", "v=0").await,
        Err(JoinError::BadOffer)
    );
    assert_eq!(
        forwarder.join("family", "anna", &"x".repeat(40_000)).await,
        Err(JoinError::BadOffer)
    );
    assert_eq!(
        forwarder.view("family", "anna").await,
        None,
        "a refused offer joins nobody"
    );

    let names: Vec<String> = (0..=MAX_PARTICIPANTS)
        .map(|n| format!("member-{n:02}"))
        .collect();
    for name in &names[..MAX_PARTICIPANTS] {
        let mut rtc = new_rtc();
        let (offer, ..) = offer(&mut rtc, RECEIVE_LINES, false);
        forwarder.join("family", name, &offer).await.unwrap();
    }
    let mut rtc = new_rtc();
    let (text, ..) = offer(&mut rtc, RECEIVE_LINES, false);
    assert_eq!(
        forwarder
            .join("family", &names[MAX_PARTICIPANTS], &text)
            .await,
        Err(JoinError::Full)
    );
    // One who is in may join again, and another call has room.
    forwarder.join("family", &names[0], &text).await.unwrap();
    let mut rtc = new_rtc();
    let (text, ..) = offer(&mut rtc, RECEIVE_LINES, false);
    forwarder
        .join("work", &names[MAX_PARTICIPANTS], &text)
        .await
        .unwrap();
    let view = forwarder.view("family", &names[3]).await.unwrap();
    assert_eq!(view.participants.len(), MAX_PARTICIPANTS);
    assert!(
        view.lines.iter().all(|(_, who)| who.is_some()),
        "every line carries someone"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn sound_after_a_lost_packet_is_passed_on_at_once() {
    let forwarder = forwarder().await;
    let mut anna = Phone::join(&forwarder, "family", "anna").await;
    let mut boris = Phone::join(&forwarder, "family", "boris").await;
    connected(&forwarder, "family", &mut [&mut anna, &mut boris]).await;
    boris.speak();
    until(&mut [&mut anna, &mut boris], "the first frame", |p| {
        !p[0].heard.is_empty()
    })
    .await;

    boris.kept = Some(Vec::new());
    for _ in 0..4 {
        boris.speak();
        until(&mut [&mut anna, &mut boris], "a turn", |_| true).await;
    }
    until(&mut [&mut anna, &mut boris], "four packets", |p| {
        p[1].kept.as_ref().is_some_and(|kept| kept.len() >= 4)
    })
    .await;
    let kept = boris.kept.take().unwrap();
    assert_eq!(kept.len(), 4);

    // The packet after a lost one does not wait for it: held back, it
    // would be late for everybody, and what was held would leave at once.
    let sent = Instant::now();
    boris.socket.send_to(&kept[1].0, kept[1].1).unwrap();
    until(
        &mut [&mut anna, &mut boris],
        "the frame after the gap",
        |p| p[0].heard.len() >= 2,
    )
    .await;
    assert!(sent.elapsed() < Duration::from_millis(500));

    // The lost packet comes after all: too late to be passed on. What
    // follows goes on as before.
    for at in [0, 2, 3] {
        boris.socket.send_to(&kept[at].0, kept[at].1).unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    until(
        &mut [&mut anna, &mut boris],
        "the frames that follow",
        |p| p[0].heard.len() >= 4,
    )
    .await;
    let view = forwarder.view("family", "anna").await.unwrap();
    assert_eq!(
        anna.heard_from(&view, "boris"),
        ["boris:0", "boris:2", "boris:3", "boris:4"]
    );
}

/// A phone that is asked to reports on every packet it gets, some twenty
/// times a second (the transport-wide feedback of bandwidth estimation).
/// The forwarder uses none of it, and a few hundred phones would send more
/// reports than sound.
#[tokio::test(flavor = "multi_thread")]
async fn the_answer_asks_for_no_report_on_every_packet() {
    let forwarder = forwarder().await;
    let mut rtc = new_rtc();
    let (offer, ..) = offer(&mut rtc, RECEIVE_LINES, false);
    assert!(offer.contains("transport-wide-cc"), "the phone offers it");
    let joined = forwarder.join("family", "anna", &offer).await.unwrap();
    // Without the sequence number on the packets there is nothing to
    // report on, whatever feedback the codec line names.
    assert!(!joined.answer.contains("transport-wide-cc"));
    // What sound needs stays: the name of the line on every packet.
    assert!(joined
        .answer
        .contains("urn:ietf:params:rtp-hdrext:sdes:mid"));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_phone_that_closes_its_connection_frees_its_place_at_once() {
    let forwarder = forwarder().await;
    let mut anna = Phone::join(&forwarder, "family", "anna").await;
    let mut boris = Phone::join(&forwarder, "family", "boris").await;
    connected(&forwarder, "family", &mut [&mut anna, &mut boris]).await;

    // No leave reaches the server: the phone only closes what it has.
    let closed = Instant::now();
    let _ = boris.rtc.close();
    let mut alone = false;
    while !alone {
        anna.turn();
        boris.turn();
        let view = forwarder.view("family", "anna").await.unwrap();
        alone = view.participants.len() == 1;
        // Long before the time a lost phone is waited for.
        assert!(closed.elapsed() < Duration::from_secs(3), "not freed");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(forwarder.view("family", "boris").await, None);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_line_keeps_one_clock_when_it_changes_hands() {
    let forwarder = forwarder().await;
    let mut anna = Phone::join(&forwarder, "family", "anna").await;
    let mut boris = Phone::join(&forwarder, "family", "boris").await;
    // Every phone counts RTP time from a start of its own.
    boris.start = 3_000_000_000;
    connected(&forwarder, "family", &mut [&mut anna, &mut boris]).await;
    for _ in 0..5 {
        boris.speak();
        until(&mut [&mut anna, &mut boris], "a turn", |_| true).await;
    }
    until(&mut [&mut anna, &mut boris], "delivery", |p| {
        p[0].heard.len() >= 5
    })
    .await;
    let line = anna.heard[0].0.clone();

    forwarder.leave("family", "boris", boris.connection).await;
    let mut vera = Phone::join(&forwarder, "family", "vera").await;
    vera.start = 7;
    connected(&forwarder, "family", &mut [&mut anna, &mut vera]).await;
    for _ in 0..5 {
        vera.speak();
        until(&mut [&mut anna, &mut vera], "a turn", |_| true).await;
    }
    until(&mut [&mut anna, &mut vera], "delivery", |p| {
        p[0].heard.len() >= 10
    })
    .await;

    assert!(
        anna.heard.iter().all(|(mid, _)| *mid == line),
        "Vera got the line Boris left"
    );
    assert!(
        anna.times.windows(2).all(|pair| pair[1] > pair[0]),
        "the line's time only grows: {:?}",
        anna.times
    );
    let jump = anna.times[5] - anna.times[4];
    // At least the longest packet a phone may send (120 ms) lies between.
    assert!(
        (6000..48_000 * 10).contains(&jump),
        "the new source goes on from where the line was: {jump}"
    );
    assert_eq!(
        anna.times[9] - anna.times[5],
        4 * 960,
        "and keeps its own pace"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn the_version_only_grows_while_the_call_lasts() {
    let forwarder = forwarder().await;
    let mut anna = Phone::join(&forwarder, "family", "anna").await;
    connected(&forwarder, "family", &mut [&mut anna]).await;
    let mut seen = vec![forwarder.view("family", "anna").await.unwrap().version];
    for _ in 0..3 {
        // The only participant joins again and again, each new connection
        // taking the place of the last: the call never ends in between.
        let mut next = Phone::join(&forwarder, "family", "anna").await;
        let end = Instant::now() + Duration::from_secs(10);
        loop {
            anna.turn();
            next.turn();
            tokio::time::sleep(Duration::from_millis(5)).await;
            let view = forwarder.view("family", "anna").await.unwrap();
            if view.version > seen[seen.len() - 1] && view.participants[0].connected {
                seen.push(view.version);
                break;
            }
            assert!(view.version >= seen[seen.len() - 1], "{seen:?}");
            assert!(Instant::now() < end, "timed out: the next connection");
        }
        anna = next;
    }
    assert_eq!(seen.len(), 4);
}

#[tokio::test]
async fn the_address_names_one_interface() {
    for address in [
        "0.0.0.0:0",
        "[::]:0",
        "255.255.255.255:0",
        "[::ffff:0.0.0.0]:0",
        "224.0.0.1:0",
    ] {
        let refused = Forwarder::start(address.parse().unwrap(), &[LOCAL]).await;
        assert_eq!(
            refused.err().map(|e| e.kind()),
            Some(std::io::ErrorKind::InvalidInput)
        );
    }
    let refused = Forwarder::start("127.0.0.1:0".parse().unwrap(), &[]).await;
    assert_eq!(
        refused.err().map(|e| e.kind()),
        Some(std::io::ErrorKind::InvalidInput),
        "a forwarder nobody may send to"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn only_the_relay_reaches_the_forwarder() {
    let relay = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2));
    let forwarder = Forwarder::start("127.0.0.1:0".parse().unwrap(), &[relay])
        .await
        .unwrap();
    // Anna's phone sends past the relay, Boris's through it.
    let mut anna = Phone::join(&forwarder, "family", "anna").await;
    let mut boris = Phone::join_from(&forwarder, "family", "boris", relay).await;
    until(&mut [&mut anna, &mut boris], "a connection", |p| {
        p[1].connected
    })
    .await;
    let end = Instant::now() + Duration::from_secs(2);
    while Instant::now() < end {
        anna.turn();
        boris.turn();
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(!anna.connected, "connected past the relay");
    let view = forwarder.view("family", "boris").await.unwrap();
    let state: Vec<_> = view
        .participants
        .iter()
        .map(|p| (p.name.as_str(), p.connected))
        .collect();
    assert_eq!(state, [("anna", false), ("boris", true)]);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_late_leave_does_not_end_the_connection_that_replaced_it() {
    let forwarder = forwarder().await;
    let old = Phone::join(&forwarder, "family", "anna").await;
    let mut boris = Phone::join(&forwarder, "family", "boris").await;
    let mut anna = Phone::join(&forwarder, "family", "anna").await;
    assert_ne!(old.connection, anna.connection);
    connected(&forwarder, "family", &mut [&mut anna, &mut boris]).await;
    let before = forwarder.view("family", "boris").await.unwrap();

    forwarder.leave("family", "anna", old.connection).await;
    assert_eq!(forwarder.view("family", "boris").await.unwrap(), before);
    anna.speak();
    until(&mut [&mut anna, &mut boris], "sound", |p| {
        !p[1].heard.is_empty()
    })
    .await;

    forwarder.leave("family", "anna", anna.connection).await;
    assert_eq!(forwarder.view("family", "anna").await, None);
}

#[tokio::test(flavor = "multi_thread")]
async fn realtime_a_new_connection_takes_the_place_only_when_it_is_up() {
    let timing = Timing {
        connect: Duration::from_millis(1500),
        ..Timing::default()
    };
    let forwarder = Forwarder::start_with("127.0.0.1:0".parse().unwrap(), &[LOCAL], timing)
        .await
        .unwrap();
    let mut anna = Phone::join(&forwarder, "family", "anna").await;
    let mut boris = Phone::join(&forwarder, "family", "boris").await;
    connected(&forwarder, "family", &mut [&mut anna, &mut boris]).await;
    let before = forwarder.view("family", "boris").await.unwrap();

    // Anna's phone joins again and the answer never reaches it: the call
    // goes on over the connection she has, past the time to connect.
    let lost = Phone::join(&forwarder, "family", "anna").await;
    let start = Instant::now();
    while start.elapsed() < Duration::from_millis(2500) {
        anna.speak();
        boris.speak();
        anna.turn();
        boris.turn();
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert_eq!(forwarder.view("family", "boris").await.unwrap(), before);
    }
    assert!(anna.heard.len() > 50 && boris.heard.len() > 50);
    // The answer arrives after all, too late: that connection is gone.
    let mut lost = lost;
    let start = Instant::now();
    while start.elapsed() < Duration::from_millis(1500) {
        anna.speak();
        anna.turn();
        boris.turn();
        lost.turn();
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert_eq!(forwarder.view("family", "boris").await.unwrap(), before);
    }
    assert!(!lost.connected);

    // It joins once more and gets through: from then on the new connection
    // is Anna's, the old one is closed, and Boris hears her on.
    let mut again = Phone::join(&forwarder, "family", "anna").await;
    assert_eq!(forwarder.view("family", "boris").await.unwrap(), before);
    let own = forwarder.view("family", "anna").await.unwrap();
    assert_eq!(own.connection, anna.connection, "the lines of the old one");
    assert_ne!(again.connection, anna.connection);
    let end = Instant::now() + Duration::from_secs(10);
    let after = loop {
        anna.speak();
        anna.turn();
        boris.turn();
        again.turn();
        tokio::time::sleep(Duration::from_millis(20)).await;
        let view = forwarder.view("family", "boris").await.unwrap();
        if view.version > before.version && view.participants.iter().all(|p| p.connected) {
            break view;
        }
        assert_eq!(view.participants, before.participants, "never without Anna");
        assert!(Instant::now() < end, "timed out: the new connection");
    };
    assert_eq!(after.participants, before.participants);
    assert_eq!(after.connection, boris.connection);
    let own = forwarder.view("family", "anna").await.unwrap();
    assert_eq!(own.connection, again.connection, "the lines of the new one");
    let (old, heard) = (anna.heard.len(), boris.heard.len());
    for _ in 0..5 {
        again.speak();
        boris.speak();
        until(&mut [&mut again, &mut boris, &mut anna], "a turn", |_| true).await;
    }
    until(&mut [&mut again, &mut boris, &mut anna], "sound", |p| {
        p[0].heard.len() >= 5 && p[1].heard.len() >= heard + 5
    })
    .await;
    assert_eq!(anna.heard.len(), old, "the old connection carries nothing");
    assert_eq!(boris.heard_from(&after, "anna").len(), boris.heard.len());
    forwarder.leave("family", "anna", anna.connection).await;
    assert_eq!(forwarder.view("family", "boris").await.unwrap(), after);
}

#[tokio::test(flavor = "multi_thread")]
async fn nothing_reaches_a_dropped_participant_once_the_drop_returns() {
    let forwarder = forwarder().await;
    let mut anna = Phone::join(&forwarder, "family", "anna").await;
    let mut boris = Phone::join(&forwarder, "family", "boris").await;
    let mut work = Phone::join(&forwarder, "work", "boris").await;
    connected(&forwarder, "family", &mut [&mut anna, &mut boris]).await;
    anna.speak();
    until(&mut [&mut anna, &mut boris, &mut work], "sound", |p| {
        !p[1].heard.is_empty()
    })
    .await;

    // No wait between the drop and what is asked or sent next.
    forwarder.drop_everywhere("boris").await;
    assert_eq!(forwarder.view("family", "boris").await, None);
    assert_eq!(forwarder.view("work", "boris").await, None);
    let alone = forwarder.view("family", "anna").await.unwrap();
    assert_eq!(alone.participants.len(), 1);
    assert!(alone.lines.iter().all(|(_, who)| who.is_none()));
    let heard = boris.heard.len();
    for _ in 0..10 {
        anna.speak();
        anna.turn();
        tokio::time::sleep(Duration::from_millis(20)).await;
        boris.turn();
        work.turn();
    }
    assert_eq!(boris.heard.len(), heard);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_new_connection_from_the_address_in_use_does_not_take_its_packets() {
    // No silence ends anything here; only what the test does.
    let timing = Timing {
        connect: Duration::from_secs(600),
        quiet: Duration::from_secs(600),
        lost: Duration::from_secs(600),
        silent: Duration::from_secs(600),
    };
    let forwarder = Forwarder::start_with("127.0.0.1:0".parse().unwrap(), &[LOCAL], timing)
        .await
        .unwrap();
    let mut anna = Phone::join(&forwarder, "family", "anna").await;
    let mut boris = Phone::join(&forwarder, "family", "boris").await;
    connected(&forwarder, "family", &mut [&mut anna, &mut boris]).await;
    let before = forwarder.view("family", "boris").await.unwrap();

    // A second connection of Anna from the very address of the first. The
    // two share what arrives there, so the first only sends meanwhile and
    // the second reads it all: an answer to its checks would reach it.
    let socket = anna.socket.try_clone().unwrap();
    let mut beside = Phone::join_on(&forwarder, "family", "anna", socket).await;
    anna.deaf = true;
    let start = Instant::now();
    let mut said = 0;
    while start.elapsed() < Duration::from_secs(2) {
        anna.speak();
        said += 1;
        anna.turn();
        beside.turn();
        boris.turn();
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(!beside.connected, "connected from an address in use");
    until(&mut [&mut anna, &mut boris], "the last frames", |p| {
        p[1].heard.len() >= said
    })
    .await;
    assert_eq!(forwarder.view("family", "boris").await.unwrap(), before);
    assert_eq!(boris.heard.len(), said, "every frame of the call arrived");
}

#[tokio::test(flavor = "multi_thread")]
async fn an_address_its_phone_has_left_can_be_given_to_another() {
    let forwarder = forwarder().await;
    let mut anna = Phone::join(&forwarder, "family", "anna").await;
    let mut boris = Phone::join(&forwarder, "family", "boris").await;
    connected(&forwarder, "family", &mut [&mut anna, &mut boris]).await;
    let before = forwarder.view("family", "boris").await.unwrap();

    // What Anna's phone sends starts coming from another address, and the
    // call goes on from it.
    let left = anna.move_away();
    let heard = boris.heard.len();
    let end = Instant::now() + Duration::from_secs(3);
    while boris.heard.len() == heard {
        anna.speak();
        anna.turn();
        boris.turn();
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(
            Instant::now() < end,
            "timed out: sound from the new address"
        );
    }

    // The relay gives the address she left to Boris's phone, which is in
    // the middle of speaking: its sound arrives from there before any
    // check. Both are heard from then on, on the connections they had.
    boris.socket = left;
    let (from_anna, from_boris) = (anna.sent, boris.sent);
    let after_move = |heard: &[(String, Vec<u8>)], name: &str, from: u64| {
        heard.iter().any(|(_, payload)| {
            let text = String::from_utf8_lossy(payload);
            let number = text
                .strip_prefix(name)
                .and_then(|rest| rest[1..].parse().ok());
            number.is_some_and(|number: u64| number >= from)
        })
    };
    let end = Instant::now() + Duration::from_secs(10);
    loop {
        anna.speak();
        boris.speak();
        anna.turn();
        boris.turn();
        tokio::time::sleep(Duration::from_millis(20)).await;
        if after_move(&anna.heard, "boris", from_boris)
            && after_move(&boris.heard, "anna", from_anna)
        {
            break;
        }
        assert!(Instant::now() < end, "timed out: sound after the move");
    }
    connected(&forwarder, "family", &mut [&mut anna, &mut boris]).await;
    let after = forwarder.view("family", "boris").await.unwrap();
    assert_eq!(after.connection, before.connection);
    assert_eq!(after.lines, before.lines);
}

#[tokio::test]
async fn a_join_whose_answer_nobody_takes_leaves_no_connection() {
    // One thread: the forwarder runs only where this test waits.
    let forwarder = forwarder().await;
    let mut boris = Phone::join(&forwarder, "family", "boris").await;
    connected(&forwarder, "family", &mut [&mut boris]).await;
    let before = forwarder.view("family", "boris").await.unwrap();

    let mut rtc = new_rtc();
    let (text, ..) = offer(&mut rtc, RECEIVE_LINES, false);
    {
        let join = forwarder.join("family", "anna", &text);
        tokio::pin!(join);
        tokio::select! {
            biased;
            _ = &mut join => panic!("answered before the forwarder ran"),
            () = std::future::ready(()) => {}
        }
        // The forwarder answers; the caller is not there to look.
        tokio::time::sleep(Duration::from_millis(100)).await;
        let during = forwarder.view("family", "boris").await.unwrap();
        assert_eq!(during.participants.len(), 2, "answered");
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(forwarder.view("family", "anna").await, None);
    let after = forwarder.view("family", "boris").await.unwrap();
    assert_eq!(after.participants, before.participants);
    assert!(after.lines.iter().all(|(_, who)| who.is_none()));
}

#[tokio::test]
async fn a_join_nobody_waits_for_replaces_nothing() {
    // One thread: the forwarder does not run between the two steps below.
    let forwarder = forwarder().await;
    let mut anna = Phone::join(&forwarder, "family", "anna").await;
    let mut boris = Phone::join(&forwarder, "family", "boris").await;
    connected(&forwarder, "family", &mut [&mut anna, &mut boris]).await;
    let before = forwarder.view("family", "boris").await.unwrap();

    let mut rtc = new_rtc();
    let (text, ..) = offer(&mut rtc, RECEIVE_LINES, false);
    {
        let again = forwarder.join("family", "anna", &text);
        tokio::pin!(again);
        // The request is handed over, and its caller goes away.
        tokio::select! {
            biased;
            _ = &mut again => panic!("answered before the forwarder ran"),
            () = std::future::ready(()) => {}
        }
    }
    assert_eq!(forwarder.view("family", "boris").await.unwrap(), before);
    anna.speak();
    until(&mut [&mut anna, &mut boris], "sound", |p| {
        !p[1].heard.is_empty()
    })
    .await;
    assert_eq!(forwarder.view("family", "boris").await.unwrap(), before);
}

#[tokio::test(flavor = "multi_thread")]
async fn realtime_a_silent_phone_is_waited_for_and_then_dropped() {
    let timing = Timing {
        connect: Duration::from_secs(30),
        quiet: Duration::from_millis(400),
        lost: Duration::from_millis(2500),
        silent: Duration::from_millis(2500),
    };
    let forwarder = Forwarder::start_with("127.0.0.1:0".parse().unwrap(), &[LOCAL], timing)
        .await
        .unwrap();
    let mut anna = Phone::join(&forwarder, "family", "anna").await;
    let mut boris = Phone::join(&forwarder, "family", "boris").await;
    connected(&forwarder, "family", &mut [&mut anna, &mut boris]).await;
    let before = forwarder.view("family", "anna").await.unwrap();
    let state = |view: &View| {
        view.participants
            .iter()
            .find(|p| p.name == "boris")
            .map(|p| p.connected)
    };
    let line = |view: &View| {
        let found = view
            .lines
            .iter()
            .find(|(_, who)| who.as_deref() == Some("boris"));
        found.map(|l| l.0.clone())
    };
    assert_eq!(state(&before), Some(true));

    // Boris's phone falls silent: no leave, no packet. Anna's goes on.
    let silence = Instant::now();
    let mut quiet = before.clone();
    while state(&quiet) == Some(true) {
        assert!(
            silence.elapsed() < Duration::from_secs(2),
            "a silent phone still counts as connected"
        );
        anna.speak();
        anna.turn();
        tokio::time::sleep(Duration::from_millis(20)).await;
        quiet = forwarder.view("family", "anna").await.unwrap();
    }
    assert_eq!(state(&quiet), Some(false), "it is not dropped at once");
    assert!(quiet.version > before.version);
    assert_eq!(line(&quiet), line(&before));

    // It comes back in time: the same connection, the same line.
    let heard = anna.heard.len();
    connected(&forwarder, "family", &mut [&mut anna, &mut boris]).await;
    // Boris's last packet leaves no earlier than this moment.
    let silence = Instant::now();
    boris.speak();
    until(&mut [&mut anna, &mut boris], "sound again", |p| {
        p[0].heard.len() > heard
    })
    .await;
    let back = forwarder.view("family", "anna").await.unwrap();
    assert_eq!(state(&back), Some(true));
    assert_eq!(line(&back), line(&before));
    assert!(back.version > quiet.version);

    // It falls silent for good: its place and its line are freed.
    let waiting = Instant::now();
    loop {
        anna.speak();
        anna.turn();
        tokio::time::sleep(Duration::from_millis(20)).await;
        let view = forwarder.view("family", "anna").await.unwrap();
        if state(&view).is_none() {
            assert!(
                silence.elapsed() >= Duration::from_millis(2400),
                "dropped before its time"
            );
            assert!(view.lines.iter().all(|(_, who)| who.is_none()));
            break;
        }
        assert!(
            waiting.elapsed() < Duration::from_secs(6),
            "a phone gone for good keeps its place"
        );
    }
    assert_eq!(forwarder.view("family", "boris").await, None);
}

#[tokio::test(flavor = "multi_thread")]
async fn realtime_a_phone_that_only_listens_stays_connected() {
    // The usual times: a listener sends no sound, only what keeps its
    // connection alive, and that must be enough.
    let forwarder = forwarder().await;
    let mut anna = Phone::join(&forwarder, "family", "anna").await;
    let mut boris = Phone::join(&forwarder, "family", "boris").await;
    connected(&forwarder, "family", &mut [&mut anna, &mut boris]).await;
    let before = forwarder.view("family", "anna").await.unwrap();
    let end = Instant::now() + Duration::from_secs(8);
    while Instant::now() < end {
        anna.turn();
        boris.turn();
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(forwarder.view("family", "anna").await.unwrap(), before);
}

/// Boris's place in Anna's view: whether he counts as connected, and his line.
fn place(view: &View) -> Option<(bool, String)> {
    let boris = view.participants.iter().find(|p| p.name == "boris")?;
    let line = view
        .lines
        .iter()
        .find(|(_, who)| who.as_deref() == Some("boris"))?;
    Some((boris.connected, line.0.clone()))
}

#[tokio::test(flavor = "multi_thread")]
async fn realtime_a_lost_path_is_waited_for_while_packets_still_come() {
    // Silence alone never ends anything here: only the path's own state.
    let timing = Timing {
        connect: Duration::from_secs(30),
        quiet: Duration::from_secs(600),
        lost: Duration::from_secs(6),
        silent: Duration::from_secs(6),
    };
    let forwarder = Forwarder::start_with("127.0.0.1:0".parse().unwrap(), &[LOCAL], timing)
        .await
        .unwrap();
    let mut anna = Phone::join(&forwarder, "family", "anna").await;
    let mut boris = Phone::join(&forwarder, "family", "boris").await;
    connected(&forwarder, "family", &mut [&mut anna, &mut boris]).await;
    let before = forwarder.view("family", "anna").await.unwrap();
    let (_, line) = place(&before).unwrap();

    // Boris's sound keeps arriving, his connectivity checks do not: the
    // ICE agent gives the path up, by its own time, well before `quiet`.
    async fn talk_until(
        forwarder: &Forwarder,
        anna: &mut Phone,
        boris: &mut Phone,
        what: &str,
        done: impl Fn(Option<(bool, String)>) -> bool,
    ) -> (View, Instant, Option<Instant>) {
        let end = Instant::now() + Duration::from_secs(40);
        // When the last view before the awaited one was asked for, and when
        // Anna last heard a frame of Boris.
        let mut asked = Instant::now();
        let mut sound = None;
        loop {
            let heard = anna.heard.len();
            boris.speak();
            anna.turn();
            boris.turn();
            tokio::time::sleep(Duration::from_millis(20)).await;
            anna.turn();
            if anna.heard.len() > heard {
                sound = Some(Instant::now());
            }
            let now = Instant::now();
            let view = forwarder.view("family", "anna").await.unwrap();
            if done(place(&view)) {
                return (view, asked, sound);
            }
            asked = now;
            assert!(Instant::now() < end, "timed out: {what}");
        }
    }
    boris.checks_lost = true;
    let (lost, ..) = talk_until(
        &forwarder,
        &mut anna,
        &mut boris,
        "the path is given up",
        |p| p.is_none_or(|(connected, _)| !connected),
    )
    .await;
    assert_eq!(
        place(&lost),
        Some((false, line.clone())),
        "not connected, not dropped yet"
    );
    assert!(lost.version > before.version);

    // The checks get through again in time: the same connection and line.
    boris.checks_lost = false;
    let (back, ..) = talk_until(&forwarder, &mut anna, &mut boris, "the path is back", |p| {
        p.is_none_or(|(connected, _)| connected)
    })
    .await;
    assert_eq!(place(&back), Some((true, line.clone())));

    // They are lost for good: the place is freed although sound still comes.
    boris.checks_lost = true;
    // The forwarder gave the path up after `connected` was last seen and
    // before it was first missed.
    let (lost, connected, _) = talk_until(
        &forwarder,
        &mut anna,
        &mut boris,
        "the path is given up again",
        |p| p.is_none_or(|(connected, _)| !connected),
    )
    .await;
    assert_eq!(place(&lost), Some((false, line)));
    let missed = Instant::now();
    let (gone, _, sound) = talk_until(
        &forwarder,
        &mut anna,
        &mut boris,
        "the place is freed",
        |p| p.is_none(),
    )
    .await;
    assert!(
        connected.elapsed() >= Duration::from_secs(6),
        "dropped before its time"
    );
    assert!(
        missed.elapsed() < Duration::from_secs(12),
        "kept past its time"
    );
    assert!(
        sound.is_some_and(|at| at.elapsed() < Duration::from_secs(1)),
        "its sound came until the end, so silence did not end it"
    );
    let names: Vec<_> = gone.participants.iter().map(|p| &p.name).collect();
    assert_eq!(
        names,
        ["anna"],
        "the participant is gone, not only its line"
    );
    assert!(gone.lines.iter().all(|(_, who)| who.is_none()));
}

#[tokio::test(flavor = "multi_thread")]
async fn realtime_a_phone_has_its_own_time_to_connect() {
    // The time to connect is longer here than the time of a lost one.
    let timing = Timing {
        connect: Duration::from_millis(3000),
        quiet: Duration::from_millis(300),
        lost: Duration::from_millis(600),
        silent: Duration::from_millis(600),
    };
    let forwarder = Forwarder::start_with("127.0.0.1:0".parse().unwrap(), &[LOCAL], timing)
        .await
        .unwrap();
    let mut anna = Phone::join(&forwarder, "family", "anna").await;
    let start = Instant::now();
    let mut boris = Phone::join(&forwarder, "family", "boris").await;
    let mut vera = Phone::join(&forwarder, "family", "vera").await;
    // Neither Boris nor Vera sends anything for longer than `lost`.
    while start.elapsed() < Duration::from_millis(1500) {
        anna.speak();
        anna.turn();
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let view = forwarder.view("family", "anna").await.unwrap();
    let names: Vec<_> = view
        .participants
        .iter()
        .map(|p| (p.name.as_str(), p.connected))
        .collect();
    assert_eq!(names, [("anna", true), ("boris", false), ("vera", false)]);

    // Boris connects after all; Vera never does and loses her place.
    // The view is asked for all the while, so a place lost early is seen.
    loop {
        anna.speak();
        if boris.connected {
            boris.speak();
        }
        anna.turn();
        boris.turn();
        tokio::time::sleep(Duration::from_millis(20)).await;
        let view = forwarder.view("family", "anna").await.unwrap();
        if view.participants.len() == 2 {
            assert!(
                start.elapsed() >= Duration::from_millis(3000),
                "dropped before its time to connect"
            );
            assert_eq!(place(&view).map(|(connected, _)| connected), Some(true));
            assert!(boris.connected, "the phone itself did not connect");
            break;
        }
        assert!(
            start.elapsed() < Duration::from_secs(8),
            "a phone that never connected keeps its place"
        );
    }
    vera.turn();
}

/// The call as the forwarder holds it, which somebody must be in.
async fn roll(forwarder: &Forwarder, call: &str) -> Roll {
    match forwarder.status(call).await {
        Status::Live(roll) => roll,
        other => panic!("{call} is {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_call_is_seen_and_closed_from_outside_it() {
    let forwarder = forwarder().await;
    assert_eq!(forwarder.status("family").await, Status::Unknown);
    assert!(forwarder.everyone().await.is_empty());
    let mut anna = Phone::join(&forwarder, "family", "anna").await;
    let mut boris = Phone::join(&forwarder, "family", "boris").await;
    let mut work = Phone::join(&forwarder, "work", "boris").await;
    // Somebody who is not in a call sees who is, connected or not yet.
    let seen = roll(&forwarder, "family").await;
    let names = |roll: &Roll| -> Vec<(String, bool)> {
        let all = roll.participants.iter();
        all.map(|p| (p.name.clone(), p.connected)).collect()
    };
    assert_eq!(
        names(&seen),
        [("anna".to_owned(), false), ("boris".to_owned(), false)]
    );
    assert!(!seen.met);
    connected(&forwarder, "family", &mut [&mut anna, &mut boris]).await;
    connected(&forwarder, "work", &mut [&mut work]).await;
    let seen = roll(&forwarder, "family").await;
    let view = forwarder.view("family", "anna").await.unwrap();
    assert_eq!(
        (&seen.participants, seen.version),
        (&view.participants, view.version)
    );
    assert!(seen.met && seen.participants.iter().all(|p| p.connected));
    // A connection that waits for its participant's place is the same
    // name in the same call.
    let _again = Phone::join(&forwarder, "work", "boris").await;
    let mut everyone = forwarder.everyone().await;
    everyone.sort();
    for (_, names) in &mut everyone {
        names.sort();
    }
    assert_eq!(
        everyone,
        [
            (
                "family".to_owned(),
                vec!["anna".to_owned(), "boris".to_owned()]
            ),
            ("work".to_owned(), vec!["boris".to_owned()]),
        ]
    );

    // Out of one call, with what waited there for its place, and of no other.
    let _waiting = Phone::join(&forwarder, "family", "boris").await;
    forwarder.expel("family", "boris").await;
    assert_eq!(forwarder.view("family", "boris").await, None);
    assert_eq!(
        names(&roll(&forwarder, "family").await),
        [("anna".to_owned(), true)]
    );
    assert!(forwarder.view("work", "boris").await.is_some());
    // Nothing that waited took the place of what was closed.
    for _ in 0..20 {
        anna.turn();
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(roll(&forwarder, "family").await.participants.len(), 1);

    // Nobody cancels a call that a phone is connected to.
    assert!(!forwarder.cancel("family").await);
    assert_eq!(roll(&forwarder, "family").await.participants.len(), 1);
    // The call is over for everyone in it, and nobody joins it again; the
    // other call goes on.
    let _late = Phone::join(&forwarder, "family", "vera").await;
    forwarder.end("family").await;
    assert_eq!(forwarder.status("family").await, Status::Over);
    assert_eq!(forwarder.view("family", "anna").await, None);
    assert_eq!(forwarder.view("family", "vera").await, None);
    let mut rtc = new_rtc();
    let (sdp, _, _) = offer(&mut rtc, RECEIVE_LINES, false);
    assert_eq!(
        forwarder.join("family", "anna", &sdp).await.err(),
        Some(JoinError::Over)
    );
    let everyone = forwarder.everyone().await;
    assert_eq!(everyone, [("work".to_owned(), vec!["boris".to_owned()])]);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_call_is_over_with_its_last_phone_only_if_one_was_connected() {
    let forwarder = forwarder().await;
    // A phone that never connected leaves a call that can still be joined
    // and cancelled.
    let anna = Phone::join(&forwarder, "family", "anna").await;
    let first = roll(&forwarder, "family").await.version;
    forwarder.leave("family", "anna", anna.connection).await;
    // Nobody is in it, and that is another state of it than any before.
    let left = roll(&forwarder, "family").await;
    assert_eq!((left.participants.len(), left.version), (0, first + 1));
    assert_eq!(forwarder.status("never").await, Status::Unknown);
    // What happens in another call meanwhile is not counted in this one.
    for _ in 0..3 {
        let other = Phone::join(&forwarder, "other", "vera").await;
        forwarder.leave("other", "vera", other.connection).await;
    }
    let _waits = Phone::join(&forwarder, "family", "anna").await;
    let again = roll(&forwarder, "family").await;
    assert!(!again.met);
    // What the call shows now never has the number of what it showed:
    // the phone left, and came.
    assert_eq!(again.version, first + 2);
    assert!(forwarder.cancel("family").await);
    assert_eq!(forwarder.status("family").await, Status::Over);
    // A call nobody is in is cancelled all the same: who joins later is
    // refused.
    assert!(forwarder.cancel("early").await);
    let mut rtc = new_rtc();
    let (sdp, _, _) = offer(&mut rtc, RECEIVE_LINES, false);
    assert_eq!(
        forwarder.join("early", "anna", &sdp).await.err(),
        Some(JoinError::Over)
    );

    // One that a phone was connected to is over when the last phone has
    // left, also when another came and went without connecting.
    let mut boris = Phone::join(&forwarder, "work", "boris").await;
    connected(&forwarder, "work", &mut [&mut boris]).await;
    let vera = Phone::join(&forwarder, "work", "vera").await;
    forwarder.leave("work", "boris", boris.connection).await;
    // The call was connected to since the first phone was, whoever is
    // in it now.
    assert!(roll(&forwarder, "work").await.met);
    forwarder.leave("work", "vera", vera.connection).await;
    assert_eq!(forwarder.status("work").await, Status::Over);
    assert_eq!(
        forwarder.join("work", "boris", &sdp).await.err(),
        Some(JoinError::Over)
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_call_is_over_when_its_first_phone_connects_too_late() {
    let forwarder = forwarder().await;
    // Connected in time, the call is bound by that time no longer: who
    // comes later connects whenever.
    let wait = Duration::from_millis(1500);
    let (soon, began) = (SystemTime::now() + wait, Instant::now());
    let mut anna = Phone::join_by(&forwarder, "family", "anna", soon).await;
    connected(&forwarder, "family", &mut [&mut anna]).await;
    assert!(began.elapsed() < wait, "the phone took too long to connect");
    let mut boris = Phone::join_by(&forwarder, "family", "boris", soon).await;
    tokio::time::sleep(wait.saturating_sub(began.elapsed())).await;
    connected(&forwarder, "family", &mut [&mut anna, &mut boris]).await;
    assert_eq!(roll(&forwarder, "family").await.participants.len(), 2);
    // Nor does such a call end with its time when the phone that
    // connected has left and another is still on its way; its starter
    // can end it then, since nobody is connected.
    let mut vera = Phone::join(&forwarder, "past", "vera").await;
    connected(&forwarder, "past", &mut [&mut vera]).await;
    assert!(!forwarder.cancel("past").await);
    let _gleb = Phone::join(&forwarder, "past", "gleb").await;
    forwarder.leave("past", "vera", vera.connection).await;
    assert!(roll(&forwarder, "past").await.met);
    assert!(!forwarder.expire("past").await);
    assert_eq!(roll(&forwarder, "past").await.participants.len(), 1);
    assert!(forwarder.cancel("past").await);
    assert_eq!(forwarder.status("past").await, Status::Over);

    // The first to connect does so after the time: the call is over for
    // everyone in it at that moment, and nobody joins it again. What the
    // phones say as soon as they are connected reaches nobody.
    let late = SystemTime::now() + Duration::from_millis(100);
    let mut vera = Phone::join_by(&forwarder, "work", "vera", late).await;
    let mut gleb = Phone::join_by(&forwarder, "work", "gleb", late).await;
    assert!(!roll(&forwarder, "work").await.met);
    tokio::time::sleep(Duration::from_millis(150)).await;
    let end = Instant::now() + Duration::from_secs(10);
    let mut after = 0;
    while after < 40 {
        assert!(Instant::now() < end, "the late call was not ended");
        for phone in [&mut vera, &mut gleb] {
            phone.turn();
            if phone.connected {
                phone.speak();
            }
        }
        if forwarder.status("work").await == Status::Over {
            after += 1;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert!(vera.sent + gleb.sent > 0, "nothing was said");
    assert_eq!(forwarder.view("work", "vera").await, None);
    assert_eq!(forwarder.view("work", "gleb").await, None);
    assert!(vera.heard.is_empty() && gleb.heard.is_empty());
    let mut rtc = new_rtc();
    let (sdp, _, _) = offer(&mut rtc, RECEIVE_LINES, false);
    assert_eq!(
        forwarder.join("work", "vera", &sdp).await.err(),
        Some(JoinError::Over)
    );
}
