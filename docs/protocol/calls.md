# Calls protocol

1:1 audio and video calls. Control messages travel end-to-end encrypted as
`kind: "call"` messages (see [messaging](messaging.md)). Media is WebRTC.
Code: `crates/core/src/voice_v1.rs`, `server/src/voice_turn.rs`,
`crates/engine/src/calls.rs` and `voice.rs` (client engine; the Android and
iOS apps place their calls through it,
`android/src/org/paranoid/text/Calls.kt` and
`ios/App/ParanoID/Voice/EngineCalls.swift`).

## Control message (call v2)

The `body` has exactly these 15 fields, and a `move`, `joined` or `stay` those of [moving a call](call-groups.md#moving-a-call) too:

| Field | Meaning |
| --- | --- |
| `v` | `2`. Version 1 bodies are rejected; there is no mixed-version call. |
| `kind` | `knock`, `ready`, `offer`, `answer`, `media`, `heartbeat`, `end`, `reoffer`, `reanswer`, or after the offer `move`, `joined` or `stay` (`video` false) |
| `call_id` | UUIDv4 chosen by the caller |
| `caller_nonce`, `callee_nonce` | 32 random bytes in hex from each side; `callee_nonce` is empty until `ready` |
| `seq` | per-sender counter: 0 for `knock`/`ready`, 1 for `offer`/`answer`, 2+ afterwards (`reoffer`/`reanswer` included) |
| `sent_ms`, `expires_ms` | UTC milliseconds; a control expires at most 45 s after it was sent |
| `sdp` | full SDP for `offer`/`answer`/`reoffer`/`reanswer`, empty otherwise |
| `fingerprint`, `ice_ufrag`, `ice_pwd` | DTLS SHA-256 fingerprint and ICE credentials copied from the SDP |
| `offer_digest` | SHA-256 of the offer SDP, carried by every control after the offer; a `reanswer` carries the SHA-256 of the `reoffer` it answers |
| `video` | of the caller's `knock` and `offer`: the person placed a video call (ADR-0056 point 7; a caller of an earlier build says `true` of every call); camera support (`ready`, `answer`, `reoffer`, `reanswer`) or current camera state (`media`) |
| `reason` | for `end`: `hangup`, `reject`, `cancel`, `busy`, `timeout`, `failed`, `unavailable`, after the offer also `moved` |

## Call flow

```mermaid
sequenceDiagram
  participant A as Caller
  participant B as Callee
  A->>B: knock
  B->>A: ready (callee_nonce)
  A->>B: offer (SDP)
  B->>A: answer (SDP)
  Note over A,B: WebRTC media, DTLS-SRTP
  A-->>B: heartbeat / media (camera on/off)
  A->>B: end (reason)
```

The phone rings only after a valid `knock`, also one from an account it had no channel with, which becomes a conversation when the phone answers the knock (one past its time by the clock below is answered nothing, and its channel stays hidden unless the call is told as [missed](push-wake.md#missed-calls)) (ADR-0060); the microphone and camera start only after an explicit user action. The engine's view says whether a call was placed as a video call (`video_call`, from the caller's offer); answering one never turns the callee's camera on. A `media` message only reports the peer's camera state; it never grants media access.

## Call rules

Every client keeps the same rules; the client engine keeps them in one state
machine without I/O (`crates/engine/src/calls.rs`).

- A phone answers a `knock` with `ready` without ringing. It rings only for
  an `offer` that carries the nonce of that `ready` and arrives within the
  knock's lifetime. No call authority is stored (a caller keeps only its last
  [hint](push-wake.md#call-hints) number per contact, a callee whose app tells of [missed calls](push-wake.md#missed-calls) which call came): after a restart an old offer cannot ring.
- Every control after `knock` must match the call ID, both nonces and, after
  the offer, the offer digest, and carry a higher `seq` than the last one
  accepted. A control past its `expires_ms`, or sent more than 5 s in the
  future by the receiver's clock, is dropped. A phone times its 1:1 calls (`sent_ms`, `expires_ms`, the expiry of the relay credentials) by its wall clock corrected to the clock of the call's server, so that a phone set by hand a few seconds or minutes off can still place and take them. Every answer of a server carries its clock in the HTTP `Date` header; the engine keeps, for each server on its own, how far the phone's clock is from it (measured only from answers back within 1 s; zero when within 1 s; changed only when two answers in a row agree on a value more than 2 s away; not taken beyond 7 days; a new one for each server address and pin). A change of that correction is not a jump of the phone's clock (below); an answered knock still lapses at its own `expires_ms`. Calls in a call group still use the phone's own clock (`crates/engine/src/server_clock.rs`).
- Blocking a contact ends a call with it at once, without a word to it:
  the media layer is told to close before anything is stored. The block
  itself, in one stored update with its flag, drops the controls still
  queued for the contact (a `knock`, a `ready`, an `offer`, an `end`),
  also controls of a call that ended earlier or was queued before the
  application was restarted: the core records which queued messages are
  call controls. Lifting the block later sends none of them, so the
  contact's phone cannot ring for a call that ended here. A control
  queued by a build that did not record it yet is not known as one and is
  not dropped. If that update cannot be saved, the contact is not
  blocked, nothing is dropped and the failure is reported. A call to the
  contact placed while the block was on its way ends when the block is
  stored.
- A phone in a call answers another `knock` or `offer` with `end` and reason
  `busy`. Two phones that knock at each other at once both end `busy`. A
  call whose time ran out while the phone got no tick (an iPhone suspended
  between two call pushes) ends before any control is applied, so it does
  not make the phone answer `busy` and a late control does not revive it.
  The one call of the app is held only until the holder's call would lapse
  without news; the holder renews it with every view and heartbeat.
- Where the engine's list of servers is used
  (ADR-0016), the one
  call belongs to the whole app: a call on one server makes the phone
  answer `busy` on every other, and a dial there ends at once with the
  reason `busy`. The call is claimed before the phone rings or dials, so
  two offers at the same moment give one ringing call and one `busy`.
  A call that moves shares it with its group call
  ([call groups](call-groups.md#moving-a-call)).
- Before the microphone starts, the phone asks its server for TURN
  credentials inside the signed session. Only an answer (credentials, or
  `404 turn_disabled`) lets media start; a failure ends the call as `failed`.
  The request is abandoned when its call ends, and also when the phone's
  connection to the server is stopped or replaced (a network change): an
  answer given to a connection that is gone starts no media.
- Media must be connected within 45 s of the knock (`timeout`). In a call
  each side sends a `heartbeat` every 10 s, one at a time; 30 s without a
  control from the peer end the call (`timeout`), 10 s of lost media end it
  (`failed`; 30 s where the engine sends ICE restarts, below). A call has no time limit. A relayed call keeps its path past the
  relay credentials' 1200 s only by an ICE restart (below), which both phones must
  support; without it the path ends and so does the call (`failed`). The engine's view of
  an ended call says whether a connected call ended because its connection
  was lost (`lost`: its peer's controls stopped, or the peer ended it with
  `timeout`, or with `failed` while this phone waited
  for its media; its media did not come back, or the connection failed), which the same reasons do not tell apart from a clock that jumped or, on Android, a failure of the phone's own
  sound (reported as a media failure, not as a failed connection; the iPhone
  reports an interruption of a 1:1 call's sound the same way).
- The view also says what the phone knows beyond the state and the reason, for the caption (`detail`; it is never sent to the peer). Of a placed call whose knock is not answered after 10 s: `offline` when this phone cannot reach its server, `silent` when it is online and its server took the knock. Why the other phone is silent is not known (it may be off, without a network, or have blocked the caller), so no caption names a cause. Of a call that ended with `timeout` before media: the same two (`silent` also when this phone is online, the server took the offer and nothing says that its person answered), `unconnected` otherwise (a control that never left, a relay that did not answer, any other control of the other phone, which it sends only once answered, and no media in time); nothing on a phone that rang and was not answered, nor of a `timeout` the other phone sent before it said that its person answered, since that does not tell the two apart. Of a start or an answer refused because the server cannot be reached: `offline`. A phone offline for another reason (its storage, a refusal of the server), or one whose connection was just replaced and has not failed yet, says none of this. The app asks the same of the engine (`call_server_unreachable`) for a call it could not hand over in time. In every other case it is empty.
- Limits on incoming knocks: 6 per minute from one account, 24 per minute in total, 8 answered knocks waiting for their offer.
- If the wall clock and the monotonic clock drift apart by more than 5 s
  between two events, the call ends (`failed`): its deadlines can no longer
  be trusted. With no call in progress, a start that meets such a jump is
  refused (`unavailable`); the next one goes through.
- A failed save of the phone's state ends the call at once, without a word
  to the peer: nothing more can be stored or sent.
- When the server refuses the phone's signature twice in a row (`401` after
  the one retry), the call ends at once and silently, whatever the cause
  turns out to be and whichever request met the refusal; the phone goes on
  asking the server, places no new call meanwhile, and may place one again
  once the server has accepted a signed request that was sent after the
  refusal. The answer to a request sent earlier (a long poll, a session
  renewal) does not count, whenever it arrives: the server may have given
  it before it refused. A refusal counts
  only for the connection its request left on. The answer to a request
  sent before the loop was stopped, started or moved to another network is
  dropped whole, also when the new connection uses the same signed
  session: it ends no call, keeps the session and leaves dialing as it is;
  if the session is really gone, the first request of the new connection
  finds that out. A refusal of a session after which a newer one was
  installed ends nothing either, whether or not the newer one still
  stands; the request is repeated at once in the session that stands, and
  no loss of authorization is reported (the early relay request of a
  ringing call, below, is not repeated). A request keeps the connection
  pool it was given together with the connection that pool belongs to,
  from before any wait until its answer is weighed: a refusal that comes
  back over the pool of an earlier network belongs to that network.
- The server counts as reachable, and a call may be placed or answered,
  only once it has answered a signed request that left on the present
  connection after the last loss the loop reported. What was known about
  an earlier connection is void the moment the loop starts, stops or
  moves to another network, also when the old network was working: until
  the new connection has answered, a call is neither placed nor answered
  (`unavailable`), and an established call waits as through any short
  loss. A signed session kept from before, or one whose opening was
  answered late, is not an answer: a round of the loop that needed no
  request reports nothing, and a call control delivered by a long poll
  that was already out is applied without putting the phone back online.
- Releasing the engine (a logout, an account switch) ends a call in
  progress first: the platform is told to close its media before the
  engine stops. Nothing is sent to the peer, which ends the call by the
  heartbeat rule. Only the messaging server's `401` is a refusal; one from
  another service the phone talks to, such as the registry's RPC endpoint,
  ends nothing either, also while an earlier refusal by the messaging
  server is still on record: such an error is returned to the application
  as it is.
- A control received over a connection that has since been stopped or replaced is not applied in that connection's name. The server delivers a stored message once, so the engine keeps it (the last eight, for 45 seconds at most; none of a contact blocked meanwhile, until the block is lifted, and none while the server refuses the phone) and applies it once the connection that replaced it has heard from the server: a control it received, or a page of its inbox read. Until then it counts as a call that awaits its offer. The knock of an announced call taken that way is its knock all the same.
  What a control or a user action sets off (the TURN request and its one repeat) belongs to the connection that accepted it, also when the connection changes while the screen is being told.
- A short loss of the connection to the server does not end a call. While
  the connection is down a phone places no call, answers none and sends no
  heartbeat; every other control, the final `end` included, waits in the
  stored outbox and leaves when the connection is back.
- The camera runs only while the application is on the screen. Leaving the
  screen stops it and tells the peer, and the sound keeps its route (a
  video call on the speaker stays on the speaker); coming back restores it
  only in the call it was taken from. Only the user turning the camera off,
  or a camera that cannot come back, brings back the route from before the
  video. A camera asked for off the screen starts on
  return; one asked for in an accepted call before its media is ready (while
  the relay is being asked, or while the platform is still building its
  media layer after the relay answered) starts when the platform reports
  media ready, unless it was
  switched off again meanwhile. A camera asked for while the call only
  rings is not kept. Screen reports are numbered where they are observed, and one that
  arrives after a newer one is ignored.
- A user action (answer, decline, hang up, mute, speaker, camera) names the
  call by its ID and by the phone's own call counter; it is dropped unless
  both name the call in progress.
- A phone sends an SDP of at most 9000 bytes, so that the control fits one message
  envelope; a larger local description ends the call as `failed` (of a restart: gives the restart up).
- ICE restart (ADR-0043): the caller sends `reoffer`, the callee `reanswer`, after a relay request (one serves the callee 15 s; `Restart`, `RestartAnswer`, `call_restart_description`). Answered where the app said so (`set_call_restarts`: Android and iOS do), and sent there too (`SEND_RESTARTS`, on): a caller whose app restarts sends `reoffer` to any callee, and an older core that does not answer restarts counts each as a refused message. A `reoffer` waits 20 s for its `reanswer` from when the server took it. The engine takes `call_restart_failed` for a restart the platform could not carry out (Android and iOS report a step of `Restart` or `RestartAnswer` that failed, and a `RemoteAnswer` given while a restart is theirs that the connection refused, with the number of their last `Restart`): the restart is given up, and the ICE credentials and relay renewal in force before it come back. A description or `reoffer` made under an earlier run of the message loop is given up: the caller restarts anew, the callee leaves it to the caller. Restarts stay within the relay's quota of four requests a minute for the phone (`voice_turn.rs`): the device records every relay request it sends to a server, for 1:1 and group calls alike: it counts while on its way, and for a minute from when it ended, unless the server turned it away before the relay's handler (`401`, `429 ingress_limit`); the caller then begins a restart, and the callee asks for new credentials, only while there is room, checked again as each attempt leaves; past its 15 s the callee does not reuse the last credentials, its `reoffer` waits for room; a request that found no room was never made, so it neither gives up the callee's `reoffer` nor counts as the relay's refusal. A `reoffer` queued and not answered when the network changes (also one a later restart replaced) may still reach the callee, so the caller restarts, even with media back, until a `reanswer` is applied; so it does after a `reanswer` its platform could not apply. Of overlapping restarts the platform could not apply, what was in force before the first comes back. A remote description that libwebrtc refuses while applying it (Android and iOS, libwebrtc 150) leaves the connection in a session error that fails every later description, so the restarts after it fail as well and are reported, until the call ends; the engine's checks of a `reanswer` against the call (same fingerprint, setup and media sections, `calls.rs`) keep such an answer out in practice. A refused control leaves the agreed ICE credentials in force. Media back after the 30 s finds the call over.
- A ringing call's media is prepared before the answer (ADR-0056 point 8) where the app said that its media layer does it (`set_call_prepare`: the iPhone app does, iOS client; Android does not yet): when an offer rings, the engine asks the server for early relay credentials (`GET /v2/voice/turn?early=1`) and hands them to the platform with `Prepare`, which builds the peer connection and gathers its candidates into a pool without setting a description, applying the offer, or opening the microphone or the camera. Only a server that announced `"turn_early":2` in `GET /health` in the present run of the message loop is asked, and only while, after the ring's own request, two of the phone's four relay requests of the minute are still free: the device counts the requests of the present start of the app, on their way or ended within the minute, and the server, which counts every grant of the phone, also those from before the app was started, refuses an early request that would leave fewer (ADR-0059, [TURN credentials](#turn-credentials)). A final refusal of the early request (`401`) ends the call as any refused relay request does; a `401` that is no refusal of the phone (a session since replaced) leaves the ring unprepared, and the early request is not made again. A platform that cannot prepare, or whose prepared connection fails, lets it go and reports no failure of the call: the ring stays to be answered, and its `Answer` builds the connection anew with the credentials it carries. The answer takes the credentials of the ring: `Answer` then says `prepared`, and the engine asks the relay nothing more; an answer given while the early request is on its way (one given before the offer) waits for it. A ring that got no credentials (refused, not asked, failed) is answered as before, with a request of its own; so is one prepared under a run of the message loop that has ended, whose `Answer` does not say `prepared`, and whose answer, if it waited for that request, waits out the call's deadline, as with any relay request of an ended run. `Close` ends the preparation with the call (a decline, a ring that runs out, a cancel). `Unprepare` gives up a preparation the answer has not taken when the run of the message loop it was made in ends (a new network), or when another listener takes the calls: the platform closes the prepared connection and keeps the ringing call, whose answer then asks the relay as before.

## SDP rules

- At most 12288 bytes and 512 lines. No trickle ICE; only ICE is renegotiated: a restart keeps the offer's media sections (`m=` kind and `a=mid`, in order); its codecs pass the rules below.
- Exactly one `m=audio` (Opus) and one `m=video` section, both
  `UDP/TLS/RTP/SAVPF`, `sendrecv`, bundled on one DTLS fingerprint and one
  ICE context, RTCP mux.
- Video codecs: H.264 (offered first) and VP8; also `rtx`, `red`, `ulpfec`,
  `flexfec-03`. Everything else is rejected.
- Camera on and off is a track flag plus a `media` message, never a new offer.

## Group call SDP

A phone in a group call holds one WebRTC connection to the server's media
forwarder (ADR-0038). A server
with a voice relay runs the forwarder on the relay's own address, UDP
port 34782, which is closed to the internet: a phone reaches it only as a
peer of its relay allocation, and the forwarder takes datagrams only from
the relay's address. Every participant holds one relay allocation for as
long as it is in the call, from the same ports and quota as 1:1 calls;
how many group calls a host carries is in [transport](transport.md#capacity). A server that
cannot bind the port (another program has it, or the relay's address is
not an address of the host) writes `group calls are off` with the reason
to its log, announces `"group_calls":"off"` and works as before in
everything else. The phone hands its offer to `call_join`
([transport](transport.md#group-calls)); this is the one offer the
forwarder takes, and anything else it refuses. Both apps send it.

- At most 32768 bytes. One offer and one answer; no trickle ICE, no
  renegotiation.
- Sixteen `m=audio` sections and nothing else, each with an `a=mid` of 1 to
  16 bytes. The first is `a=sendonly`: the phone's own sound. The fifteen
  after it are `a=recvonly`: one for every other participant a call can
  have.
- Opus is the only codec the forwarder answers with, and every one of the
  sixteen sections has to offer it: an offer with a section that does not
  is refused whole.
- Of the RTP header extensions the answer keeps the line's name (`sdes:mid`) and the audio level. It leaves out the transport-wide sequence number, so no phone reports to the forwarder on every packet it gets: the forwarder estimates no bandwidth, and those reports would outnumber the sound.
- Sound is passed on as it comes. A packet that follows a lost one is not held back for it, and a packet that comes after a later one of its line is dropped: the phones' own buffers cover a gap.
- The answer has the forwarder's one address as its only candidate; the
  forwarder is ICE-lite, so the phone makes the connectivity checks.
- With the answer the phone is given the `a=mid` of its fifteen receiving
  lines in the order of the offer and a number that names its connection.
  Which participant's sound a line carries is told apart from the SDP and
  changes while the call lasts; a line that changes hands goes on as one
  RTP stream with one clock.
- A phone that is in a call and sends a new offer keeps the connection it
  has, which goes on carrying the call, until the new one has completed ICE
  and DTLS; then the new one takes its place and the old one is closed. A
  new connection that does not complete them in time is dropped and
  nothing changes. The new connection has to come from another relayed
  address than the one in use: the address of the network path a
  connection uses (the one its phone last nominated, and the one the
  forwarder sends its sound to) is that connection's, and checks for
  another from it are dropped, whatever spare addresses the phone checks
  meanwhile, until the connection's path is at another address or the
  connection is gone. A connection whose path is counted lost keeps the
  address only while its own sound, which opens with its keys, still
  comes from it: 6 seconds after the last.
  Before a path is nominated, the eight addresses the connection checked
  from last are held that way. Only a connectivity check signed with
  the connection's ICE password moves an address or counts as a nomination.
  An address left can go to another connection, and nothing more is sent
  there for the earlier one until a check of its own comes from there
  again, nor anything at all for a connection that is closed. What
  the phone is told of its lines names the connection they are of.
- A phone that closes its DTLS connection is out of the call at once,
  with no other word to the server. One that only falls silent is waited
  for 15 seconds, more than two of the longest times between a phone's
  connectivity checks: it counts as heard from when a signed check, sound
  of its own or its report on its own line comes. One whose network path
  is counted lost is waited for 10 seconds, as in a 1:1 call. A phone
  that has not completed ICE and DTLS with what came within 30 seconds
  of its offer is dropped.

## Group calls on the phone

What a phone keeps and decides of a group call
(ADR-0038) is in the client core
(`crates/core/src/group_v1.rs`,
`crates/core/src/clean_service/groups/calls.rs`); the caller talks to the
server ([transport](transport.md#group-calls)) and holds the media: the
engine ([below](#the-call-in-the-engine)), which both apps use.

**The start.** A group plaintext ([groups](groups.md#plaintext)) of kind
`call` with the body `{call, sent_ms, ring_end_ms}`: the call's ID (a
version 4 UUID in its canonical form), the sender's clock when it was sent
and when its ring ends, in UTC milliseconds; the ring's end is after
`sent_ms` and at most 45 s after it. `group_call_start_v1` queues it ahead
of the texts that wait, behind a frame already sealed, with a ring of
45 s; one start waits at a time (`group_call_pending`). Its upload carries
`"wake":"call"` and `"call":{"id","ring_end_ms"}` beside the frame.
`group_call_cancel_v1` takes a start back that still waits in the queue
and was never sealed, with its line, and answers `{"cancelled":true}`; a
sealed one may have left the phone and stays (`false`). The server leaves
the starts out of the history it gives an app that has not said that it
takes calls: when the caller says that the server was told
(`group_calls_declared_v1`), the history of every group the phone has by
then is read again from its start, once. The
group's view holds a line for every start, its own from the moment it is
queued (`accepted` once the server took it; a refused one leaves none) and
at most 64 in a group beside one of its own that waits in the queue:
`{id, author, call, sent_ms, ring_end_ms, order, accepted, confirmed,
ring, after}`. The lines come in the order the chat shows them, and
`after` is the message of the same view a line stands after, `{author,
id}`, or `null` before every message. A start the server has placed
stands by its `order` among the `order` of the messages the server
placed. A start or a text of the phone's own that the server has not
taken has the cursor for its `order`, which is no place: such a text
moves no call, and such a start stands behind the last message the chat
showed when it was made, the texts it went ahead of in the queue not
counted, and follows that message wherever the server places it (behind
the nearest shown message before it once that one is deleted, before
every message when there was none). A second
message that names a call already started adds nothing, except that a
start delivered confirmed takes the place of every unconfirmed line the
history gave for that call or under that message. A message ID is one
message only together with its author; of a signed second start the phone
remembers the message (the last 64), so that an unconfirmed copy of it in
the history adds nothing either. A start of the phone's own that
the history gives back confirmed is `accepted`, at the server's place.
Edits, deletions and reactions do not name a start. A line also holds the note of a [missed call](push-wake.md#missed-calls-of-groups).

**The ring.** A line's `ring` says that the phone has still to ask whether it rings. It is set
for a start of a confirmed author that came through the phone's inbox or was held for it, when
the phone opens it (at once, or when the key it waited for comes), at a moment of the phone's
own clock no later than 5 s after the ring's end and no earlier than 50 s before it, for a call
it was not told is over
(ADR-0083). A start opened
by a forwarded key that does not confirm its author ([groups](groups.md#frame)) shows and does
not ring, also if the author's own key comes later; behind a held frame that stops the page it
is not taken yet, and is judged when the page is read again. A start that is read from the
history never sets it; one known only from the history sets it when it is delivered, and what
its author signed (the call's ID and both times) then stands in place of what an unconfirmed
copy from the history said. When the server has answered that the call is open, the caller asks
once with `group_call_ring_v1`, the `starter` and `ring_end_ms` of that answer and the phone's
clock of that moment: the answer is yes only if the starter is the start's author and the ring's
end the one it signed (the server cannot read which message opened the call), that clock is
within the same bounds, the phone is in the group, and the start came from a phone that is still
its author's, whose author is still a member, and that is not blocked. Whatever the answer,
nothing rings for that start afterwards. Only a start of the open call written under a change of
the group the phone has not read yet keeps its `ring` until that is read, or the ring is over:
the answer is no, and the caller asks again. The size of the group and a call the phone is
already in are the caller's to check.

**Sender keys.** A key is 32 random bytes. Keys travel only as controls
inside the 1:1 Olm channels of the group ([groups](groups.md#controls)),
never as a group message. Their envelopes are controls of the group like
its other keys: withdrawn with the phone they are for when it stops being
a member's, and passed to a blocked member's phone as those are. Nothing
else the group sends waits for them:

- `{"call_key":{group, call, owner, number, key}}`: the sender's key for the call,
  `owner` the sender's nickname identity,
  `key` in standard base64 and `number` at least 1;
- `{"call_need":{group, call}}`: the sender asks for the receiver's current
  key again.

Before it joins a call on the server a phone says so to the core
(`group_call_join_v1`), which draws a new key under the next number. The
phone counts its keys for the calls of a group in one sequence, so the
number only grows for it in a call: also when it leaves
(`group_call_leave_v1`) and joins again, tries another call in between,
restarts the app, or leaves the group and is added back.
`group_call_keys_v1` is given the transport accounts the server names in
the call and hands the key, once, to each of them that is the current
phone of another member of the group by the chain and the directory
entries this phone checked, and that this phone's own record of whose
each phone is still names that member's. If those phones changed since the key was
drawn (a member came or went, or a member's phone is another, also when a
member was removed and added back in between), it first draws a new key
under the next number, hands it out anew and forgets the keys of phones
that are gone. A key whose envelope was refused or withdrawn was not
handed over. It
answers `{call, number, key, keys, queued}`, `keys` holding `{number, key}` by
transport account for every other phone whose key it took, `queued`
whether this time a key went into the outbox, `strangers` the participants named whose phone it holds as no member's (the engine then reads the group again and asks each, once known, for its key).

A key is taken only from the current phone of a member of a group the
phone has joined, only for the call the phone said it joins and has not
left, and only under a number above the one it holds of that sender;
anything else is dropped and nothing of a call is kept for later. A key
is its member's: it is taken only from the phone of the member its
`owner` names, and goes the moment that phone is no longer that member's,
also from the calls kept and also if the same transport account is
another member's now. What a
phone holds of the others when it leaves the call it keeps for joining
again: they do not hand a key twice. A phone that cannot
decrypt a participant asks with `group_call_need_v1`, at most three times
until a key of that phone comes, also the key it already holds, sent
again. A request is answered with the next
`group_call_keys_v1` that names the asking phone a participant, at most
three times for one key, and not while that key still waits in the outbox
for the phone; an answer the server refuses does not undo the first
handing over. When the server says that the call is over the
caller tells the core (`group_call_over_v1`): its keys go, no key is taken
for it and nothing rings for it. A phone that leaves the group loses the
keys with it, and what was queued of them; it keeps the lines of the
calls and the count of its keys. A phone that goes to another call of the
group keeps what it holds of the others in the call before, for at most
16 such calls, until it is told that the call is over. A call the phone was told is over stays over for as long as
its line is kept, and for the 16 calls it was told of last. A start whose
upload may have reached the server keeps its line when the phone leaves
the group before the answer, however often it leaves afterwards; only one
still queued and never sent goes, and out of the group the lines are at
most 64.

### The call in the engine

The engine holds one phone's group call on a server as a state machine
without I/O (`crates/engine/src/group_call.rs`), beside the one of 1:1
calls, and carries out what the machine asks for
(`crates/engine/src/group_voice.rs`): the core's operations of a group
call, the signed requests to the server, the relay's credentials and the
commands to the platform's media layer. The message loop feeds it and
the apps reach it through the engine's API (below). Its
states are `starting` (the start is
on its way to the server), `incoming` (ringing), `joining` (the offer is
made, the server is asked), `connecting`, `connected` and `ended` with a
reason: `hangup`, `reject`, `cancel`, `timeout`, `ended`, `full`, `busy`,
`failed` or `unavailable`.

- **One call.** The machine shares the gate of the 1:1 calls
  ([call rules](#call-rules)): while any call holds it, a start or a join
  ends `busy`, and a ring is dropped without a word, so the call stays in
  the chat to join. A call that got no clock tick for so long that
  another call took the gate ends `failed` at its next input, also when
  that other call is over by then; a ringing call whose ring was over by
  that input ends `timeout`, as it would have in time. A call whose network path is lost
  holds the gate only for the 10 s it may come back in. No more than eight starts and joins
  together that were given up wait for their late answers; a further one ends
  `unavailable`.
- **Time.** Every input first ends what ran out by its own clock, so an
  answer that comes before the timer revives nothing.
- **Starting.** The start is queued and uploaded first; the microphone
  and the offer follow only when the server took it. The call's ID is
  known once the core queued the start. A start the user gives up, or
  that outlasts 45 s on its way, is ended with `call_end` as soon as its
  ID is known, also before its upload, and again if the server took it
  after all, and when its upload ended without the server's answer, which
  may be all that was lost (once more if it was given up before). A refusal ends `busy` for `call_open`, `unavailable` for a
  server without group calls or a spent rate, `failed` otherwise.
- **Ringing.** The machine rings only when it is told that the core
  allowed it ([the ring](#group-calls-on-the-phone)), in a group of at
  most 16 members, until the ring's end by the phone's clock, also when
  that clock is set forward while it rings, and never longer than 50 s. Rejecting, and a ring that runs out, say nothing to the
  server. While it rings the server is asked for the call as it is
  in the call (below): a call that is over stops the ring.
- **Joining.** Answering or joining from the chat needs the microphone
  permission and a connection. The relay's answer and the offer have
  30 s. An offer made while the phone is offline waits for the connection
  within that time. The core is told that the phone joins (its new sender
  key) before the first `call_join` and not again for a repeat;
  `429 call_busy` is tried again after 1 s, five times. A call that is
  over or unknown ends `ended`, a full one `full`. The media has 30 s to
  connect, counted from the offer the server was given. Media that fails
  or closes before the server answered ends the call `failed`.
- **In the call.** The server is asked for the call 2 s after its last
  answer, or after the exchange ended without one, and never while a
  question waits: a slow answer is not passed over. No answer of an earlier `version` than one applied counts. It names the participants (the phone itself is left
  out), and the lines only when it names this phone's own connection:
  otherwise no line is anybody's. After each answer the core hands the
  phone's key to the participants and the media layer is given the keys
  the core holds with the lines. When the machine is told that the phones the phone checked for
  the group changed, it asks for that at once, without the server. That
  the new key is in use before the next frame is asked of the media
  layer: the apps set the phone's own key before the engine goes
  on, as closely as their WebRTC build allows, and the keys of the
  receiving lines right after (Android,
  iOS)
  (threat model). A participant that is connected and on
  a line, and whose key has not come for 3 s or does not decrypt what
  comes (the media layer says so with the key's number; another number, or
  a frame that the same key decrypts after all, makes it work again), is
  asked for it through the core, no sooner again than after 5 s. No open
  call, or another one, means that the call is over: the core is told and
  the media closed. Three answers in a row, to questions asked after the
  media connected, that name no connection of this phone end the call as `failed`, and so does a network path lost
  for 10 s or a failed connection. A phone that lost the server's trust
  ends `failed`, one that is out of the group `ended`; neither says
  anything more to the server or for that group, also for what was asked
  before, and after lost trust nothing begins or rings until the loop is
  online again.
- **Leaving.** Hanging up closes the connection with `call_leave` and
  tells the core. A phone that started the call and gives it up before its
  own media connected also ends it with `call_end`. A `call_join` answered
  after the phone gave the call up is followed by a `call_leave` of the
  connection it made, for the group and call that were asked.
- **Carrying out.** The core signs `call_view` only for a group the phone
  has joined, and `call_join` only for the call the phone told it that it
  joins (it holds a sender key for it), with an offer of at most 32768
  bytes; `call_leave` and `call_end` are signed as asked, also after the
  phone left the group, and are said once: the server closes and ends by
  itself what it is not told. A `call_join` that waits out a pause the
  server imposed is not sent again once the attempt it belongs to is
  over or past its deadline, also when the phone has joined the same
  call anew meanwhile. The
  microphone starts only when the server
  answered with relay credentials, to the run of the message loop that
  asked and while the call still waits for it by the clock of that
  moment, muted or on the loudspeaker as the user set it meanwhile; a
  server without a relay ends the call `failed`: the
  forwarder is reached through the relay. A `call_view` answered with
  `group_calls_off` counts as no call; any other refusal, no answer and
  an answer that says neither count as nothing. A phone that the server
  (`group_unknown`) or its own stored state finds out of the group, when
  the server (`call_view`, by the call that asked, or `call_join`, also
  one withdrawn because the stored state gave the call up; asked before an invitation into the call that came since, `call_view` is asked once more, at once) or the
  core's keys are asked, ends `ended` as one that left
  the group: the call is not over for the core, and the phone may join it
  again when it is back. The media layer is given the keys the core
  holds (`group_call_keys_v1`), this phone's own and the others' by
  transport account with their numbers, and the lines, before a
  participant counts as heard, and only when they are other than the ones
  it has. When the core gives no keys (the new key cannot be stored),
  the call ends `failed`: the media layer does not go on with a key that
  a phone which is gone may know. The upload of a start has three ends:
  taken, refused, and given up without the server's answer, which ends
  the call on the server. The media is the listener's that was told to
  start it: its call ends when another listener is set, and when the
  calls themselves are released, as if the user hung up. When a call
  ends, the media is closed before anything is stored or said about the
  end. Under a run of the message loop that has not reported yet the
  server counts as out of reach: nothing begins and no offer is sent.
  `group_call_join` is sent by the calls alone, never as a plain session
  request. A
  final `401`, a nickname that moved and storage that fails
  under one of the core's operations or where a request is signed end
  the call at once, with nothing more said to the server. A `call_view`
  answer whose call has no proper ID, `connection` (1 to 2^53 − 1, as in
  the answer to `call_join`) or `lines` counts as no answer.
- **The message loop** (`crates/engine/src/realtime.rs`). A round of the groups that came
  through is followed by what calls need of the server. Only while an application listens to the
  group calls: without one a ring would hold the phone's one call unseen; the first listener
  wakes the loop. A final `401` met here ends the round as refused, before the trouble of one
  recipient or group. Trouble of one recipient or one group holds none of it back; a lost
  connection or session does. Once per login and process, a server whose `/health` names
  `group_calls` is told `call_capable`, and the core that it was ([the
  start](#group-calls-on-the-phone)). For each group with a start that may still ring the server
  is asked for its call, and the core, with that answer, whether the phone rings:
  `group_calls_off` and a call that is not the open one ring nothing, and what is no answer
  leaves the start to be asked about again. A call started under a change of the group the phone
  has not read yet waits, while its ring lasts, until it is read: the ring is decided once, by
  the members of then. What the server held is asked for right after the welcome is
  acknowledged, whatever its list said before. The pages of a history a round reads come before
  that look: while a phone reads a long history for the first time, a ring may come late or not
  at all. A phone woken for a call has not finished looking while a start may still ring, or
  while a message that came less than a ring ago waits for its key and no read of its group that
  came through began with it. The ring belongs to the run of the loop that asked, and the
  server's answer counts as its sign of life. A start refused with `429 call_rate` is not sent
  again. The upload of a start is reported to the call with the run of the loop that made it:
  under another run by then the start still counts, and the microphone waits for that run's
  report. A change of the loop's run withdraws a `call_join` not yet sent, whose offer goes out
  under the new run within the time it had, and a relay request, which is made again. When the
  stored state says that the phone is out of the group of its call, the call ends as one of a
  group it left; another change of the group asks the core for the keys anew. When the server's
  trust is lost, a start that still waits is taken back in the core; one that had left the queue
  is ended with `call_end` if its upload is answered as taken. `call_leave` and `call_end` are
  not sent, also not again after a pause, once the server refused the phone for good. A call the
  stored state still holds as joined when the engine opens is one of a process that was killed:
  the core is told that the phone left it before anything is delivered. A start that process
  left unsent is taken back, and one that may have left the phone is ended if its upload is
  answered as taken.
- **For the apps.** `Servers::set_group_call_listener` gives the
  listener to the engine of every server, with the server's ID in each
  report; an engine keeps the one it was given when it is attached
  again. `Engine::set_group_call_listener` names who hears the
  call's view, its summary when it ends and the commands of the media
  layer (`Offer` with the relay's credentials, `Answer` with the
  receiving lines, `Keys`, `Mute`, `Speaker`, `Close`).
  `group_call_start`, `group_call_join`, `group_call_answer`,
  `group_call_reject`, `group_call_hangup`, `group_call_mute` and
  `group_call_speaker` are the user's actions; the media layer answers
  with `group_call_local_description`, `group_call_media_state`,
  `group_call_media_failed`, `group_call_decrypted` and
  `group_call_undecryptable`. An action names the call by its ID and the
  generation of the view it was taken from, so that it never reaches
  another call; `group_call_mute` is taken while the call rings too, and its media starts with it. For the chat, `group_call_entries` gives the starts of a
  group's calls in the order the chat shows them, each with the message
  it stands after, as the core's view has them; `groups_shown` gives the
  groups and the starts of each from one reading of the state, so that a
  start names a message of the same list. `group_call_open`
  asks the server for the call that is open now and who is in it; a
  server without group calls is `409 group_calls_off`, also one from
  before them, and the apps offer no call there.

- **Frame encryption.** The media layer is the frame cryptor of the
  pinned WebRTC build (`io.github.webrtc-sdk` 150.7871.01), set up the
  same on every phone: AES-GCM; keys derived with HKDF and the salt
  `ParanoID group call v1`; a ring of 16 keys per sender, the key numbered
  `n` at place `n mod 16`, which the sender writes into each frame; no
  ratchet; a key that failed is tried again on every frame. The cryptor is
  given no magic bytes and no trailer that would let a frame through
  unencrypted. Every line has its cryptor, switched on, before the offer
  is made: without a key the sending line sends nothing and a receiving
  line plays nothing. A receiving line gets a new cryptor, under a name
  the key provider has not seen, whenever the phone it carries or that
  phone's key changes, so that only the one key named for the line opens
  it and its first frame says whether it does.

## TURN credentials

`GET /v2/voice/turn` inside a signed session (see [transport](transport.md))
returns, with `Cache-Control: no-store`:

```json
{
  "v": 1,
  "urls": ["turn:<server-ip>:34781?transport=udp", "turn:<server-ip>:34781?transport=tcp"],
  "username": "<expiry-unix-seconds>:<32 random hex>",
  "credential": "<base64 HMAC-SHA1(secret, username)>",
  "expires": 0,
  "ttl": 1200
}
```

This is the coturn REST scheme: the relay checks the HMAC with a shared
secret. Usernames carry no identity. Limits per minute: 4 requests per device, and
per server one for every 10 people who may connect, at least 32
([capacity](transport.md#capacity)): 32 on the smallest host, 480 where 4800
may connect. The server returns `404 turn_disabled` when it has no TURN
secret. The server gives early credentials to a phone that rings, on `GET /v2/voice/turn?early=1` (ADR-0056 point 8; the engine asks for them only where the app prepares a ringing call, above: the iPhone app does). Early credentials are the same credentials and count against the same limits; the server also gives them only while four times the early ones of the last minute, this one counted, are no more than its limit for all phones, and never more than 32 a minute: on the smallest host 8. A phone gets them only while, after the early ones, two of its own four of the minute are still free, so that its answer and an ICE restart have theirs (ADR-0059). Beyond either an early request is `429 turn_rate` and takes nothing from the minute's credentials. A server with a TURN secret announces `"turn_early":2` in `GET /health` (`1` was a server that did not keep a phone's two free).
