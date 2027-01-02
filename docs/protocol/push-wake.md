# Push wakes, version 1

How a phone is woken through the push relay
(ADR-0023). Code:
`crates/key-protocol/src/push_handle.rs`, `push-relay/`. The relay also
serves a [wake channel](#wake-channel) of its own for phones that neither
Apple nor Google reaches; the Android app opens it on a phone without
Google Play services (Android).

## Wake handle

The phone seals a JSON wake target to the relay's X25519 public key:

```json
{"platform":"apns","environment":"production","kind":"message",
 "token":"<platform token>","server":"203.0.113.7","tag":"0123456789abcdef"}
```

| Field | Values |
| --- | --- |
| `platform` | `apns`, `fcm`, `hms` (Huawei Push), `direct` (the relay's [wake channel](#wake-channel)) |
| `environment` | `production`, `sandbox` (APNs development builds only) |
| `kind` | `message`, `call` |
| `token` | APNs device or VoIP token (hex), FCM registration token or Huawei Push token; 1 to 4096 printable ASCII characters. For `direct`: the channel identifier, 64 lowercase hex characters |
| `server` | IPv4 address of the server the handle is for |
| `tag` | 16 lowercase hex characters: the first 8 bytes of SHA-256(`paranoid push tag v1` 0x00 account 0x00 realm); stable for one account on one server |
| `expires` | `direct` only, and required there: Unix time in seconds after which the handle is dead; at most 30 days ahead |

The handle is base64url without padding of:

```text
version (1 byte, 1) | key id (4 bytes, big endian) | ephemeral X25519 public key (32) | ciphertext
```

- `shared = X25519(ephemeral secret, relay public)`
- `key = HKDF-SHA256(salt = ephemeral public || relay public, ikm = shared,
  info = "paranoid push handle v1")`, 32 bytes
- `ciphertext = ChaCha20-Poly1305(key, nonce = 12 zero bytes,
  aad = version || key id, plaintext = target JSON)`

The key is used once, so the zero nonce is safe. A handle is at most 6000
characters. A low-order ephemeral or relay key is refused.

## Registration

A phone gives a server its handles with `POST /v2/push`
([transport](transport.md#session-operations)), and says one of three things
of each kind, `message` and `call`: a handle registers the kind and replaces
the handle before, an empty handle unregisters it, and a kind the request
does not name stays as the server has it. So a phone that knows only one of
its platform tokens registers that one and takes nothing off: an iPhone gets
its alert token from APNs and its VoIP token from PushKit, at different
moments of a start, or only one of them.

A server that takes such a request announces `"push_keep":"push-keep-v1"` in
`GET /health`; an older one refuses a request that does not name both kinds.
The engine takes each token from the app as given, empty or not known
(`Servers::set_push_relay`; a `direct` channel is given whole, and a call with neither token is refused). A kind the app does not know keeps the token the
app gave for it since it started, and what the engine holds so goes to every
joined server, now and in every later session. With no token for a kind, the
engine leaves it out for a server that announces `push-keep-v1`. Only a
"yes" is kept for the connection: a server that does not announce it is
asked again before every registration that leaves a kind. To one that does not it sends an empty handle for that
kind when a token goes with the request, and sends nothing when the request
only takes a kind off (it would take the other off too; it goes once the
other token is known). A request
that leaves a kind and is refused (`400`, a server taken back) makes the
engine ask `/health` again before the next try. A request that gives no
token and leaves a kind does not change the platform the engine says was
answered (`Engine::push_answered`): the handle that was left may still
wake the phone, and only a reply that nothing is registered (`registered`
false) is taken as an empty registration. Whether the reply names the
engine's relay is taken from it as for any other request
(`Engine::push_served`, for the platform answered before). Tokens of another platform or
environment than those given before since the engine started take the place
of all of them: a kind they leave is unregistered.

The engine of an app that tells of [missed calls](#missed-calls) adds
`missed_calls: true` to a registration that gives a handle, only to a server
that announces `"missed_calls":"missed-calls-v1"` in `GET /health` (as with
`push_keep`, only a "yes" is kept). One that refuses the request (`400`, a
server taken back) gets it again at once without the field.

## Until the message is fetched

A server remembers whom it still has to wake
(ADR-0067,
ADR-0102;
`server/src/wake_marks.rs`). A stored 1:1 message or copy, and a member's inbox
entry of a group message, carries a mark, `message` or `call`: the wake the
server chose for it. A message with `wake: none` gets none, nor does a group
message held for a phone that has not acknowledged its welcome. The mark goes
with the ciphertext when the phone has fetched the message or the message is
dropped, or when the relay took a message wake at least 15 minutes after the
message came. One that Google keeps for 60 seconds only (`brief` in
the relay's answer) takes no mark off.

What the marks of a phone with a `message` handle ask for:

- While the relay has taken no message wake since the newest marked message
  came (`limited`, `failed`, no answer), one is sent again after about 10, 20,
  40 and then every 80 seconds. After an hour, and when the relay answered
  `refused`, or `brief` to a wake that was due after the 15 minutes, one is
  sent about every 15 minutes, for as long as the message waits, also when the
  phone registers anew meanwhile.
- When it took one, and a marked message still waits 15 minutes after the
  newest came, the phone is woken once more. The next message starts this anew.
- A call wake is sent once, by the request that stores the call. When the call
  has not been fetched 60 seconds after the server took it, its ring is over,
  and the phone is owed a message wake for it, with the retries and the
  reminder of a message, but only if its app said `missed_calls: true` with
  its handles: that the app tells of a missed call it reads late
  ([missed calls](#missed-calls)); the iPhone app does, Android does not yet. While the call rings, a phone without a `call` handle is woken for
  it with a message wake, retried as for a message by the process that stored
  the call; after a restart only what follows the ring is sent.

At its start and every minute the server looks for marks that no task in its
memory sees to and takes them up (a phone that was given 3 seconds to fetch
over its [long poll](transport.md#session-operations) keeps them), so a restart
delays a wake and does not lose it; after one a phone may be woken once more
for a message of the last 15 minutes. While the server cannot follow the
registry, so that no phone can open a session, nothing is taken up, retries
wait and no mark goes. The memory holds at most 4096 accounts with something
new and 2048 taken up so, besides those tried in the last 15 minutes. One taken
up leaves the memory whenever it has nothing to do for a minute, also between
two failures, and is taken up again by a later look. The others wait for room
in the database, and the next look goes on from the account at which it ran
out. Retries, reminders and wakes taken up go one in 200 milliseconds, half of
what the relay takes from one address, so that the first wakes of new messages
and calls find room. An alert to the administrator has no stored message: its
wake is tried again for an hour, until the alert is read or the relay answers
`refused`, from memory only.

## Missed calls

A 1:1 call the person did not take is told of, however late its `knock` is
read (ADR-0102
points 7 to 10), and so is a [group's call](#missed-calls-of-groups). An app that does this says so before it opens its servers
(`set_missed_calls`). The iPhone app does
(iOS client), Android does not yet: in an app
that does not, no call is noted and no server hears of it.

- The state write that takes a `knock` notes its call in the conversation
  (`noted_calls`): the call ID, when it was made (the knock's `sent_ms`, not
  after the phone's own clock) and whether it is a video call
  (`crates/core/src/clean_service/noted_calls.rs`, `notes_calls` of
  `receive_v2`). A contact has at most 64; one more replaces the oldest.
- An answer or a decline on the phone, also one on the system call of an
  [announced call](#call-hints), takes the note away in a state write of its
  own before anything else follows from it (`call_settled_v1`); one that is
  not stored ends the call, and no microphone starts. An answer for which the
  phone could not take the microphone counts as one: the app reports
  `call_media_failed` while the call rings only then. The call ID and the
  digest of its knock (from the hint, while the knock has not come) are kept
  instead, up to 64 of a contact whose knock has not come and the last 8 whose
  knock has: that knock is not noted when it comes, or comes again. A block
  does not take them away. A missed call the app has told of is kept so too,
  among those 8.
- Any other noted call is missed as soon as nothing can ring it: the call
  machine holds neither its readiness nor the call, and no control stored by an
  earlier run of the message loop waits to be applied (`Calls::tell_missed` in
  `crates/engine/src/voice.rs`). So it is with a call given up or not answered
  in time, one refused `busy`, one read after its time, which is still answered
  nothing, and one whose app ended while it rang: what the state holds when the
  engine starts can ring no more. The state then says `missed`
  (`call_missed_v1`), and the caller becomes a conversation, as one whose call
  rang does. Neither this write nor the one of an answer fails for lack of
  room among the texts.
- The app hears of it with `conversations_changed` and reads
  `Servers::missed_calls`, also when it starts. Each call is given again until
  the app says that it has it in its list and dealt with its notice
  (`Servers::missed_call_told`); it knows one it has already by the server, the
  account (or the `group` of a group's call), the call ID and its
  `ring_end_ms`, which alone tells two invitations into one call apart. While a server's calls cannot be read, or written as
  missed, the answer is not `complete`, and the app asks again, after a longer
  pause each time. What the engine could not settle when a ring's time ended
  is such a case: it says `conversations_changed` all the same. A nickname that
  moved to another phone does not stop these writes.
- A block takes the contact's notes away and nothing is told of them, also
  while a conversation does not carry its person's block yet: such a block is
  lifted only once the notes are gone, except on a server whose state cannot
  be read then. A block that cannot be stored leaves them. A chat that gives
  way to newer unanswered ones loses its missed calls; one the person deletes
  stays while it has a missed call the app has not taken, as with a new message.
  The notes are in the phone's sealed state only.

A state that has notes is not opened by a build from before them.

### Missed calls of groups

A call started in an ordinary group is noted too, under the same switch and
told by the same functions; its `MissedCall` names the `group`.

- The note is part of the start's [line](calls.md#group-calls-on-the-phone)
  (`crates/core/src/clean_service/groups/calls.rs`): made by the state write in
  which a confirmed start is delivered to the phone, through the inbox, from
  what the server held for it (`group_held_v1`) or once its key came, also in
  `group_settle_v1` (both take `notes_calls`). A start read from the group's
  history makes none, nor does one of this phone's own nickname, of a blocked
  person, of a call the person took part in on this phone, or of one it was
  told is over. The last 64 calls taken part in are kept by group and call ID
  (`calls_taken`, written by `group_call_settled_v1` without a `ring_end_ms`, and
  by `group_call_join_v1` with `notes_calls`), also
  once the phone is out of the group or has forgotten it.
- Whoever answers, declines or joins the call on the phone takes the note away
  (`group_call_settled_v1`) before the microphone starts, as in a 1:1 call.
  Who answers or joins takes part from then on: a start or a welcome that comes
  later makes no note.
  An answer that ends in `group_call_media_failed` while the call rings took no
  part: it takes away the note of that ring only, like a decline.
- The call is missed once its ring here is over: read after its time, not let
  ring by the core (`group_call_ring_v1`), let ring with nothing to take it (the
  phone is in a call, the group has more than 16 members), ended or not
  answered while it rang (`group_call_missed_v1`), or cut off by the end of the
  app. One the phone never asked the server about is missed by the time of its
  ring. Once missed it does not ring. The call itself may still run: the person
  can join it later.
- A welcome that invites into a running call
  (ADR-0046) is noted in the
  conversation of the contact who sent it, within the same 64 and with the
  group and its ring's end. It is told as a missed call of that contact,
  without a `group`; the call group is neither read nor joined for it, and the
  note outlives the group. A later welcome for the same call takes its place,
  one for a call the person took part in makes none, and what became of an
  earlier ring, named by its `ring_end_ms`, leaves the later note as it is. It is missed by its time,
  by the core's answer, or as soon as the group is gone: dropped from the
  server's list before the phone asked (`group_gone_v1`), or left out of a list
  asked after the welcome came (`Device::settle_gone_welcomes` in
  `crates/engine/src/groups.rs`), which a push wake waits for. Where the
  server answers the question about the call with `group_unknown`, the next
  round asks for the list again. Missed, it brings
  back a chat the person had deleted, as a 1:1 call does.
- A block takes away the notes of the calls the person started, and of their
  invitations. A line that gives way to newer ones takes its note along.

## Call hints

A 1:1 call's knock may come with a call hint
(ADR-0056; an iPhone's
engine registers its wake key and weighs a hint, and the iPhone app reports
a hint that counts as its contact's call, iOS client;
Android does not use hints): `hint` in
`POST /v2/messages` ([transport](transport.md#session-operations)), 80 bytes
that only the callee's phone can open.

The caller's core seals it when the knock is queued for a server known to
announce `"call_hint":"call-hint-v1"` in `GET /health`
(`crates/key-protocol/src/call_hint_v1.rs`, `send_call_v1` in
`crates/core/src/clean_service.rs`) under the key HKDF-SHA256 (no salt, info
`paranoid call hint v1`) of the [signal key](signals.md) it handed that contact
and the server took; with no such key it seals none. It is XChaCha20-Poly1305
with a random nonce, `nonce (24) | ciphertext (40) | tag (16)`, the associated
data the length-prefixed transcript of `paranoid-call-hint-v1`, the caller's
account and the callee's. Inside, big-endian: `1 | call ID (16 bytes of the
UUID) | the first 14 bytes of the SHA-256 of the knock's caller_nonce (its 64
hex characters) | flags (video 1) | number (8)`, the number being the knock's
`sent_ms`. The core keeps the last number it sealed for each contact and seals
none that is not greater, and keeps the hint with the queued knock, all in the
state write that queues it; a repeat of the same envelope carries the same
bytes.

Whether a knock still wakes is in that state too, and the send lane decides
nothing beside it. The knock is queued with the run of the calls that place
its call (one per start of the app). As soon as its call is no longer being
placed (answered or ended), the calls take its wake back in the state
(`quiet_knock_v1`, `Calls::quiet_knocks` in `crates/engine/src/voice.rs`), under
the lock every input of the call machine runs under and before anything of
that input is told or queued; a write that storage refuses ends the call. `sign_session_v2` gives a
knock its `wake: call` only while the state keeps it, the run of the calls
named with the signing is the one that queued it, and the clock named with it
is before the knock's `expires_ms` and at most 5 s before its `sent_ms`; any
other knock leaves with `wake: none`. A knock signed as waking and turned away
by the server's ingress limit is signed again after the pause. The hint goes
only with a knock that wakes, only to a server that announces
`"call_hint":"call-hint-v1"` in `GET /health`, and only while it still opens
under the key the contact holds now.

A submission with a hint that the server refuses (`400`, a server taken back) is
sent again at once without it, and no hint goes there until the next run of the
message loop finds `call-hint-v1` again. The server checks their length and
nothing else, keeps a hint in memory only, with its wake, and never stores it;
a submission that is not stored (an exact retry) wakes nobody and its hint is
dropped.

A phone may register a wake key with its `call` handle (`wake_key` in
`POST /v2/push`): 32 random bytes of its own making, for one server, which
count only for the handle they came with. The engine of an iPhone (APNs
handles), the one phone that uses hints, makes one for each server that
announces `call-hint-v1` in `GET /health`, keeps it in the server's
`call_hints` slot and sends it with every registration of a `call` handle
there; while the slot cannot be read or written it registers nothing
(the server keeps what it has) and tries again later. One that refuses the
field (`400`) gets the handles again at once without it. A call wake
that goes to such a `call` handle carries a hint field to the relay while the
relay's `GET /v1/keys` announces `"call_hint":"call-hint-v1"` (asked with its
address, at start and every ten minutes): the hint, or 80 random bytes in place
of a missing one, so every call wake to that phone has the field and the relay
and the platforms never see the bytes a member chose. A call wake sent to the
message handle, a message wake and a wake to a phone without a wake key have
none. A relay that refuses the field (`422`, one taken back to a version
without hints) gets the same wake again at once without it, and no hint until
its keys announce hints again. The `h` of the call wake is

```text
nonce (24 random bytes) | (hint or 80 random bytes) XOR XChaCha20(wake key, nonce, block counter 0)
```

in standard base64 with its padding (140 characters). The phone takes the
layer off with its wake key; what is under it is the hint the caller sealed
(ADR-0056 point 2), or a
filler that opens as no hint. For the wake key `07` repeated 32 times, the
nonce of 24 zero bytes and the hint `03` repeated 80 times, the 80 bytes after
the nonce are `6704965747c789779f80dc26b37217fb19155a8e7e76ca33c10311c961a8bc3d30b194b3413ab654037cc70709665ea7edeba0dab15ba049d7d837797ce61b8d3363edc1752e3d310e65a4261d26ee43`.

The callee's engine weighs what is under the layer
(`Servers::weigh_call_hint`, `call_hint_v1` in `crates/core`) against the
signal key each contact of that server handed it, one AEAD check per contact,
and asks the network nothing. A hint that opens for no contact (a filler,
another phone's, a contact whose key the phone has not received) is
`Unopened`, and the push is handled as before. One that opens counts only
when all of these hold, else it is `Ignored`: the phone's account there is
not being deleted and its nickname did not move; the contact is not blocked,
in the core or by a block of its person not yet carried to this server, and
is not known to be over (refused for good by the server, a replaced phone);
its number is above the greatest number of a hint or `sent_ms` of a knock the
phone took from that contact (`hint_taken`, written in the state write that
weighs it or takes the knock, so it holds across a restart); the call is not
known to the engine (its knock answered, refused or `busy`, rung, ended,
declined, hinted before); and the app's one call is free, of calls and of
another announced call. A hint that counts makes its call *announced*: it
holds the one call against other hints and against calls of anyone else
(ADR-0062):
their knock, or their offer when the knock was answered before, is answered
`busy` (on the announced call's own server at most eight knocks of new
calls for each announced call, later ones get no answer; a call taken over
before is answered `busy` as ever), and a group call does not ring. A call the person places, starts or
joins takes the one call from the announced call, whose own knock and offer
are then answered `busy`. Only a knock whose whole `caller_nonce` has the hint's
digest is its knock. Each announcement has a `serial` of its own, and an
action names it with the call ID. «Answer» and the microphone switch given
meanwhile (`announced_answer`, `announced_mute`) go with its offer, which
rings with `answered_early` and the switch; a decline (`announced_decline`)
answers its knock with `end` and `reject` in place of `ready`, or, when the
knock was answered already, sends that `end` at once and answers an offer
that still comes with `end` and `reject` bound to it; its knock sent again
then gets no new readiness. Once its offer rang, the call's view names the
announcement (`announced_serial`), and those three actions with that serial
are the ringing call's. `announced_withdraw` lets the announced call lapse
with no word to the caller (CallKit refused to show it), and its offer then
rings as any offer. `announced_lapse` says why the announced call of a given
`serial` lapsed, while it is the last one that did, in a few fixed words with nothing of a person or a call in them,
for an app's debug log. The hint is weighed, the blocks are read and its call
is announced in one step under the calls' lock. `Servers::weigh_call_hint`
returns within 1.5 seconds (`CALL_HINT_BOUND`): the work runs aside, and
when it is not done by then the answer is `Unopened`, a hint not yet
weighed is not taken (it counts when its push comes again), and a call
weighed later is not announced: the bound is checked in the same step of
the one call that announces it, so no other caller was answered `busy` for
it (its number may be kept already, and its push again then counts no
more). While the
list does not run, the blocks of linked conversations are carried to their
people first, as a start does; what
cannot be read (a block, a store) gives `Unopened`, the push handled as one
without a hint. The apps weigh only through the list. An announced call
lapses when its knock is dropped, when the readiness its knock got ends,
when a read of the inbox to its end, asked with the hint, brings no knock of
it, after 45 seconds by the monotonic clock, on a jump of the clocks and
when its contact is blocked.

## What the platforms receive

Every push carries the tag as `s`. A call wake may also carry `h`, a call
hint: 104 bytes in standard base64 with its padding, which the server gave the
relay with the wake (ADR-0056
point 3). The relay checks only their length and hands on its own encoding of
them; a call wake without one is the wake below, and a message wake never
carries one. Nothing else varies.

| Kind | APNs | FCM `data` | Huawei Push `data` |
| --- | --- | --- | --- |
| `message` | `apns-push-type: alert`, topic = bundle id, expiration 28 days, `{"aps":{"alert":{"loc-key":"PUSH_NEW_MESSAGE"},"sound":"default","mutable-content":1,"content-available":1},"s":tag}` | `{"t":"wake","s":tag}`, high priority, TTL 28 days with the collapse key `wake`, or 60 s without one (below) | `{"t":"wake","s":tag}` as a string, urgency `HIGH`, TTL 60 s |
| `call` | `apns-push-type: voip`, topic = bundle id + `.voip`, expiration 30 s, `{"t":"call","s":tag}` | `{"t":"call","s":tag}`, high priority, TTL 30 s | `{"t":"call","s":tag}` as a string, urgency `HIGH`, TTL 30 s |

`content-available` in a message wake asks iOS to run the app in the
background as well as showing the alert; iOS decides whether it does, and an
app that does not declare the `remote-notification` background mode is not
run.

Google keeps a message wake for a phone it cannot reach (switched off, without
a network) for 28 days, the longest it allows, and Apple is asked for the same. Only the newest one waits, whichever server
it is from: all message wakes of a phone share one collapse key, since Google
drops everything that waits for a phone once there are more than 100 wakes.
Google holds back wakes with a collapse key beyond 20 at once and one in three
minutes for each phone, so the relay sends a phone at most 10 at once and one
in three minutes, and the message wakes beyond that without the key and for 60
seconds. So it does for a phone it does not count yet while it counts 200000
others. A wake counts unless Google refused it or could not be reached. The relay
tells the server of a wake for 60 seconds (`brief`,
push relay). Such a wake reaches a phone that is connected, and one that is away is told
by a [later wake](#until-the-message-is-fetched) of the server.

Apple and Google try again for 30 seconds, counted from the relay's request, to
deliver a call wake to a phone they cannot reach at once (asleep, between
networks); an APNs expiration of 0 would be a single attempt. The relay does not
know the knock's deadline, which runs for 45 seconds from the caller's phone: a
wake delivered late can announce a knock that has expired or was cancelled. The
app then finds nothing to ring; an iPhone that must report every VoIP push
shows a call until it has read its inbox.

This is the order ADR-0023 requires. The Android app registers its Firebase
token as relay handles for both kinds and reads `s` from `t=wake` and
`t=call`; the iPhone app registers its APNs token as the `message` handle and
its PushKit VoIP token as the `call` handle, and reports every VoIP push to
CallKit at once as ADR-0023 point 5 describes.

On any wake the app fetches first from the server the tag names, then from
every other server it has joined, over the normal authenticated transport
(ADR-0023 point 5). Apple and Google may
deliver only one of several wakes, so the tag says where to look first, never
where to stop: with servers A and B and a single delivered wake tagged for B,
the app fetches B, then A, and both inboxes are read.

## Wake channel

A phone opens `GET /v1/channel` of the relay as a WebSocket and holds it. It
draws a 32-byte channel secret once; the channel identifier is
SHA-256(`paranoid wake channel v1` 0x00 secret) in lowercase hex. A `direct`
handle names the identifier; the channel is opened with the secret, so an
identifier does not open it. The relay sees the secret, a server never does. Every frame is a JSON text of at most 256 bytes.

| From | Frame | Meaning |
| --- | --- | --- |
| phone | `{"v":1,"secret":"<64 hex>"}` | First frame, within 10 seconds. Anything else closes the connection |
| relay | `{"t":"ready","idle":2100}` | The channel is open. `idle`: seconds of silence after which the relay closes it |
| relay | `{"t":"wake","s":tag,"n":number}`, `{"t":"call","s":tag,"n":number}` | A message or a call wake for the server the tag names. `n` counts from 1 on this connection. A call wake may carry `"h"`, the call hint as in a push |
| phone | `{"t":"ack","n":number}` | The wake arrived |
| phone | `{"t":"ping"}` | Keepalive; the relay answers `{"t":"pong"}` |

- The relay answers a server `sent` for a `direct` handle only when the phone
  acknowledged the wake within 3 seconds. A channel that is not open gives
  `failed`. A channel that does not acknowledge gives `failed` and is closed,
  whether the server still waits for the answer or not. A wake beyond eight
  that the phone has not acknowledged yet is `limited`.
- The relay keeps no wake for later. A phone that opens its channel after a
  break fetches from every server it has joined.
- A new connection with the same secret takes the channel; the earlier one
  is closed.
- A handle whose `expires` has passed, or lies more than 31 days ahead, is
  `gone`. A phone that is gone stops being woken when its handles end.
- The engine seals a `direct` handle to end 30 days after it is sealed, and
  registers new handles with every server in its first round of each new
  15-day period (`Servers::set_push_relay("direct", …)`, the identifier
  from `wake_channel_id`), so a handle has at least 15 days left. It remembers, per server, the end of the handles that
  server last accepted, and counts on wakes from it only until then
  (`Engine::push_served`, `Engine::push_platform`).
