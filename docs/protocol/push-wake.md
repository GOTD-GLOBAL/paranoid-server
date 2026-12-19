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

## Call hints

A 1:1 call's knock may come with a call hint
(ADR-0056; today's apps
send none and register no wake key yet): `hint` in
`POST /v2/messages` ([transport](transport.md#session-operations)), 80 bytes
that only the callee's phone can open. The server checks their length and
nothing else, keeps a hint in memory only, with its wake, and never stores it;
a submission that is not stored (an exact retry) wakes nobody and its hint is
dropped.

A phone may register a wake key with its `call` handle (`wake_key` in
`POST /v2/push`): 32 random bytes of its own making, for one server, which
count only for the handle they came with. A call wake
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

## What the platforms receive

Every push carries the tag as `s`. A call wake may also carry `h`, a call
hint: 104 bytes in standard base64 with its padding, which the server gave the
relay with the wake (ADR-0056
point 3). The relay checks only their length and hands on its own encoding of
them; a call wake without one is the wake below, and a message wake never
carries one. Nothing else varies.

| Kind | APNs | FCM `data` | Huawei Push `data` |
| --- | --- | --- | --- |
| `message` | `apns-push-type: alert`, topic = bundle id, expiration 1 hour, `{"aps":{"alert":{"loc-key":"PUSH_NEW_MESSAGE"},"sound":"default","mutable-content":1,"content-available":1},"s":tag}` | `{"t":"wake","s":tag}`, high priority, TTL 60 s | `{"t":"wake","s":tag}` as a string, urgency `HIGH`, TTL 60 s |
| `call` | `apns-push-type: voip`, topic = bundle id + `.voip`, expiration 30 s, `{"t":"call","s":tag}` | `{"t":"call","s":tag}`, high priority, TTL 30 s | `{"t":"call","s":tag}` as a string, urgency `HIGH`, TTL 30 s |

`content-available` in a message wake asks iOS to run the app in the
background as well as showing the alert; iOS decides whether it does, and an
app that does not declare the `remote-notification` background mode is not
run.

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
