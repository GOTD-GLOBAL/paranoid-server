# Transport protocol

How a device authenticates to a server and exchanges opaque ciphertext. Used
by the `identity-v3` server mode. Code: `server/src/self_service_http.rs`,
`server/src/self_service_messages.rs`, `crates/key-protocol/src/lib.rs`,
`crates/engine/src/transport.rs`, `messages.rs` and `realtime.rs` (client
engine).

## Common rules

- HTTPS only. A realm is `https://<ipv4>:<port>`; the client pins the SHA-256
  of the server's TLS SubjectPublicKeyInfo (the "pin", 64 lowercase hex).
- A server whose configuration names it has a second entrance on port 443 of its realm's address
  (ADR-0048):
  the same key, certificate, API and limits. The realm in everything signed
  stays the one with the server's own port. The engine goes there only as
  a route the server lists ([routes](routes.md)).
- The server presents exactly one self-signed certificate. A client accepts
  it only if its key matches the pin, it is within its validity period, it
  allows server authentication and it names the realm's host. Clients use no
  system trust store and no proxy, and follow no redirects. Implementations:
  `crates/engine/src/net.rs` (client engine, used by the Android and iOS
  apps). Other routes to a realm: [routes](routes.md#on-the-phone).
  One exception: a compact invitation carries only the first 16 bytes of the pin, so the phone's first
  `GET /health` accepts a key whose SHA-256 begins with them and takes the whole pin from it; every later
  connection, the code of the invitation included, requires the whole pin ([invitations](identity.md)).
- IPv6-only networks. Most servers have only an IPv4 address. Before it
  connects to an IPv4 host, the engine asks the system resolver for the
  address as a name: on a network with only IPv6 and NAT64, iOS and macOS
  answer with the address synthesized from the network's NAT64 prefix
  (RFC 6052, RFC 7050), and elsewhere with the address itself. The HTTP
  client reaches such a host under an internal alias
  (`<a>-<b>-<c>-<d>.ipv4.paranoid.invalid`) that only the engine's resolver
  answers; the alias stays inside the client: the certificate is checked
  against the realm's IP address, no server name (SNI) is sent, and the
  `Host` header carries the realm's own address and port. A realm named by
  a domain sends that name as SNI and `Host`. The TURN URLs handed to WebRTC and the SSH
  connection of a server installation go through the same lookup
  (`crates/engine/src/nat64.rs`).
- The project's nickname registrar is reached by name,
  `https://registrar.paranoid.global:38444`, with its pin (ADR-0049). Only when
  the name cannot be reached (no address, no connection, or no TLS session
  with the pin under the name) does the engine send the request to the
  registrar's old address, its IP address, with the same pin
  (`net::Http::registrar`). Only when neither can be reached does it go through a relay (ADR-0093): the engine looks up the IPv4 addresses (A records) of `registrar-relay.paranoid.global`, takes the first two, reaches each as it reaches any IPv4 host (IPv6-only networks, above), and opens the registrar's own TLS session there, under the registrar's name and pin. It tries the second only while no such session stands through the first; the relay that last left a request of this run unanswered is the second. The way that answered goes first for the later requests of the same registration, recovery or change; the next one starts at the name. A request that reached a server, also one it
  turned away with `429 ingress_limit`, is never sent another way.
- JSON bodies are strict: unknown or duplicate fields are rejected.
- `LP(...)` is the concatenation of UTF-8 fields, each prefixed with its byte
  length as a 32-bit big-endian integer. Every signed transcript is an `LP`.
- Ed25519 signatures are canonical unpadded base64. Nonces are 32 random bytes
  in padded base64. IDs are canonical lowercase UUIDv4.
- There are no bearer tokens. Every operation is signed by the device-auth key.
- A server restart drops all outstanding challenges and sessions.

## Credential

A device has an Ed25519 root key, an Ed25519 device-auth key and an Olm
identity. The root key signs a `Credential` that binds `root, account, device,
auth, realm, pin, olm` (`olm` is a digest of the device's Olm identity keys). The account ID is derived from the
root key. The credential fingerprint is the SHA-256 of its canonical form.
Test vectors: `key-enrollment-v1-vectors.json`.

## Challenge and proof

`POST /v2/auth/challenge` with `{account, device, credential, purpose, method,
path, body}`, where `body` is the SHA-256 of the intended request body. The
server returns a challenge with, in signing order, `id, nonce, epoch, expires,
realm, pin, account, device, credential, purpose, method, path, body`.
`expires` is now + 60 seconds; `epoch` changes on every server start.

```text
LP("paranoid-proof-v2", id, nonce, epoch, expires, realm, pin,
   account, device, credential, purpose, method, path, body)
Authorization: ParanoidV2 <id>.<signature>
```

A challenge is consumed by its first valid proof; an invalid signature does
not consume it.

| Purpose | Request |
| --- | --- |
| `status` | `POST /v2/auth/verify`, body `{}`; returns `{mode, account, device, credential}` |
| `session` | `POST /v2/session`, body `{}`; opens a signed session |
| `message` | `POST` or `GET /v2/messages` directly with a proof: older clients, and the engine's read of one page for a notification (`GET` with `after=0`), which no app calls yet; the message loop uses a session |

## Signed session

`POST /v2/session` returns `{id, epoch, expires, realm, pin, account, device,
credential}`; `expires` is now + 300 seconds. The session is context, not a
secret. Each request inside it is signed:

```text
LP("paranoid-session-request-v1", session.id, session.epoch,
   session.expires, session.realm, session.pin, session.account,
   session.device, session.credential, request_nonce, method, path,
   SHA256(body))
Authorization: ParanoidSessionV2 <session.id>.<request_nonce>.<signature>
```

`request_nonce` is a fresh UUIDv4 and is accepted once. Limits: as many
accounts with a live session as the host lets connect
([capacity](#capacity); `429 session_capacity` for an account beyond them),
2048 requests per session, and 4 live sessions per account: a fifth ends the account's own oldest, because a phone opens a
session at every start of its app and cannot close the ones its earlier
processes left behind. Before every
operation the server re-checks that the account binding is still active; a
retired or banned binding gets `401`.

## Session operations

| Request | Body | Response |
| --- | --- | --- |
| `POST /v2/messages` | `{id, recipient, ciphertext, wake?, hint?, archive?}`; ciphertext 1..16384 bytes after base64 decoding; `wake` is `message` (default), `call` or `none`; `hint`, with `wake: call` only, is a [call hint](push-wake.md#call-hints): 80 bytes in canonical standard base64 with padding, anything else refuses the submission (`400 invalid_envelope`); `archive`, in a signed session only, holds [records](archive.md#with-a-message) of the sender's archive stored with the message | `{id, sequence}`: durably stored, not yet delivered; with `archive`, what became of the records |
| `GET /v2/messages?after=<cursor>&limit=<1..100>` | empty | `{messages: [{id, sender, sequence, ciphertext}], waited, cursor}`; `after` acknowledges everything up to it, see below; `waited` has a number for each message, in their order: for how many seconds it has waited since the server accepted it, by the server's own clock. The phone counts back from its own and shows a message that waited with the time it was sent, whatever clock the sender's phone or the server has; what is new, read or stands where goes by the sequence and the time it came. A server before release 61 does not say `waited`, and the time shown is when the message came, where the phone knows it: a group message that was held for it or whose key came later then has none. The time counted back from a `waited` above 0, and no other, is kept as `sent_ms` beside `local_ms`, the time the message came; builds from before it refuse a state that holds it (`invalid_state`), so once such a message came, an app or the bot is not rolled back past the build that writes it |
| `GET /v2/events?after=<cursor>&limit=<1..100>` | empty | Same as `GET /v2/messages`, but waits until a message exists or the wait times out |
| `POST /v2/signals` | `{signals?, ack?}`, see [signals](signals.md) | `{results}`; identity-v3 only |
| `GET /v2/voice/turn`, `GET /v2/voice/turn?early=1` | empty | TURN credentials, see [calls](calls.md#turn-credentials); `early=1` is the only query, for a phone that rings |
| `POST /v2/report` | `{id, account, reason, comment, messages}`, see below | `{id}`; `404 unknown_account` if `account` never was a member here; `410 account_deleted` if it deleted its account; `429 report_limit` |
| `POST /v2/attachments` | `{op, id, ...}`, see [attachments](#attachments) | see there |
| `POST /v2/groups` | `{op, ...}`, see [groups](#groups) | see there |
| `PUT /v2/attachments/<id>/<index>` | the chunk's bytes (`application/octet-stream`) | `{id, index}` |
| `GET /v2/attachments/<id>/<index>` | empty | the chunk's bytes |
| `POST /v2/push` | `{platform: "fcm", token}` (legacy FCM), or `{relay: {message?, call?, wake_key?}}` with [wake handles](push-wake.md); an empty token or handle unregisters it, and a kind the request does not name stays as it is, with its wake key ([kinds](push-wake.md#registration); at least one is named); `wake_key`, with a `call` handle only, is the phone's [wake key](push-wake.md#call-hints), 32 bytes in canonical standard base64 with padding, and a registration of a `call` handle without it removes the one before | `{registered}`, for relay handles whether the account has one after the request; one transport per account: a relay handle that is registered, or taking every kind off, replaces a direct FCM token (also one kept while direct FCM is off), and a direct token or direct opt-out replaces relay handles; the reply adds `relay` (the relay base URL) only while the relay's `GET /v1/address` (asked at start and every ten minutes) equals the realm's address and its last answer to a wake was not `refused`; `404 push_disabled` if the server has no FCM credentials, or its relay is `off` |
| `POST /v3/directory/*` | see [identity](identity.md) | |
| `POST /v3/admin/invitation/*`, `POST /v3/admin/member/*` | see [identity](identity.md#closed-servers-and-invitations) | |
| `POST /v3/routes`, `POST /v3/admin/routes`; `POST /v3/archive`, `POST /v3/admin/archive` | see [routes](routes.md); [archive](archive.md) | the server's signed list of routes; a member's archive and the administrator's mode |

Sequences are global and commit-ordered, so a cursor never skips a message.
They grow with every message the server ever accepted, 1:1 and group, and
clients accept any sequence up to 2^53 - 1.
`(sender, id)` is idempotent: an exact retry returns the original sequence, and
different bytes or recipient are `409` (both only while the record is kept, below). Clients retry with the same
ID and ciphertext and never re-encrypt for a transport retry. The one exception is [`POST /v3/devices/message`](devices.md#messages), where other copies under the ID are the same message.

A message waits on the server until its recipient acknowledges it. A
request with `after` (on `GET /v2/messages`, `GET /v2/events` or an [`append` to the archive](archive.md#with-an-acknowledgement)) says that
the phone has stored everything up to that sequence: the server deletes the
ciphertext of the caller's messages up to there, and they are never served
again. The record of each 1:1 message stays, with the SHA-256 digest and size
of its ciphertext, so an exact retry still gets its sequence and a
different one still gets `409`. An hourly cleanup deletes a record 30 days
after the delivery (ADR-0077)
if the recipient's app said that it passes a repeat over, or the recipient's
account is revoked (a replaced phone, a removed member). A retry that comes later is a new message with a
new sequence, which that app [passes over](messaging.md), or is refused because
the recipient is gone. An older app stops receiving at such a second copy, so
the records of what was sent to it stay until the account of the sender or
recipient is deleted, and so does the record of a
[message for several devices](devices.md#messages). Records have a limit of
their own. A read with `repeats=1` says that the caller's app passes such a repeat over (ADR-0077, point 3); any other value is `400`. The server keeps that for the account: it goes with the account, or at the next cleanup (at start and hourly) once the account is revoked (a replaced phone, a banned member), and no read takes it back. A message nobody acknowledged is dropped, as if it had been, 45 days after the server accepted it (the server looks every hour),
and at once when the recipient's account ends: the phone was replaced, its device removed, or the member removed
(ADR-0084). The sender is not told. A phone that returns with an older
cursor than it once sent is not served the acknowledged messages again.

A report (ADR-0017)
names another member's transport `account` (64 hex digits, not the
reporter's own), a `reason` (`spam`, `harassment`, `threat`, `illegal` or
`other`), a `comment` of at most 1000 characters and up to 10 `messages`
`{from, phone_time, text}`: `from` is `reporter` or `reported`;
`phone_time` is Unix seconds when the reporter's phone wrote or received the
text by its own clock (0 if unknown), not when the other phone sent it; `text` is 1..4096
bytes. Text and comment hold no control characters other than line breaks
and tabs. The body is at most 96 KiB. `(reporter, id)` is idempotent like a
message; a member may store 20 reports in 24 hours, counted over every phone it had on this server, and the server keeps at
most 10000 reports (`507 quota_exceeded`). The server keeps a
report for 90 days. The client core builds the body from its own stored
conversation with `account`, naming each text by its ID and author
(IDs are unique per sender only), so a report quotes only texts that are on
the phone. A report started in a group is built from that group's texts
instead ([groups](groups.md#reporting-a-member)); its body is the same, and
the server does not learn the group.

A wait in `GET /v2/events` ends when a message comes into its account's
inbox after the cursor (a 1:1 message stored for the account, or a group
message put into its inbox; one that is held for a phone that has not
acknowledged its welcome is not in the inbox and ends no wait, see
[groups](#groups)) or the account's sessions end. A message for somebody
else does not touch it. A wait that
nothing woke looks at its inbox by itself once a second, which covers a
change made in the database by something other than a request.

An open `/v2/events` waiter does not prove a phone: one that left its network
or was suspended leaves the request open, and the answer reaches nobody. So a
recipient with a waiter has 3 seconds to fetch what was stored: a request
whose `after` reaches it. A recipient for whom that message still waits then,
or that has no waiter, is woken by the server with the kind the sender chose: nothing for `none`; otherwise the legacy FCM wake
`{"t":"wake"}` if FCM is configured and a token is registered, and the
recipient's handle of that kind (for `call` without a call handle, the
message handle) posted to the push relay
(ADR-0023). The commit and the wake are one task that goes on when the sender's connection breaks: what is stored wakes its recipient. `message` wakes are sent at most once per 10 seconds per account, and a message inside that interval gets one
trailing wake when it ends, unless the phone holds a waiter and has fetched everything or was woken since; the legacy FCM and the relay wakes run
independently; `call` wakes are limited by the relay and may carry a [call hint](push-wake.md#call-hints). A
handle the relay reports `gone` is deleted. The server notes what each phone is to be woken for through the relay (ADR-0067). While the relay has taken no `message` wake since the newest of it came (`limited`, `failed`, no answer), one is sent again after about 10, 20, 40 and then every 80 seconds. When it took one, and 15 minutes after the newest message any of these messages still waits, the phone is woken once more; the next message starts this anew. It ends when none of these messages waits (another stored thing, such as a receipt, does not count) and the alert to the administrator is read, when the member or the `message` handle is gone (a replaced handle is woken instead), when the relay answers `refused`, or an hour after the newest of it. This is kept in memory only, for at most 4096 accounts. Once an hour the server prints how many relay wakes ended how, by kind and outcome, naming no account, and nothing in an hour without wakes.

## Signals

Typing, online and last seen between two contacts go through
`POST /v2/signals` and `signals=1` on `GET /v2/messages` and
`GET /v2/events`, described in [signals](signals.md).

## Attachments

An attachment (ADR-0019) is an object of encrypted chunks that the server stores for one recipient, or for the readers of one group message ([group objects](#group-objects)). The server knows its ID, sender, recipient or group, padded size `size` and its fact, nothing else. A chunk holds `min(1 MiB, size - index * 1 MiB)` bytes of plaintext plus the 16-byte tag; an object has `ceil(size / 1 MiB)` chunks, at most 1024. An object whose `size` is above 104857600 (the padded size of a file of 100 MiB; a larger file pads to at least 109051904) is *large* (ADR-0050). `<id>` is a canonical UUIDv4 the sender picks, and `<index>` a decimal number without leading zeros.

`POST /v2/attachments` takes one of:

| `op` | Caller | Fields | Effect |
| --- | --- | --- | --- |
| `capable` | any member | none | The caller's app takes attachments; recorded for the account until it is deleted; `{capable: true}` |
| `albums_capable` | any member | none | The caller's app reads albums (ADR-0042); recorded for the account, so for its current phone; deleted with the account, and for an account no longer active (a replaced phone, a banned member) no longer used at once and deleted at the server's next cleanup (at start and hourly); `{albums_capable: true}` |
| `large_capable` | any member | none | The caller's app reads large objects (ADR-0050); recorded, kept and deleted as `albums_capable`; `{large_capable: true}` |
| `transient_only` | any member | none | The caller's app takes objects only as `transient` (ADR-0068): every object reserved for the account from then on is stored `transient`, whatever `fact` the sender gave; recorded, kept and deleted as `albums_capable`; the «ParanoID Team» bot sends it once per start to every server it is on, whether that takes attachments at the time or not, before `capable` (`Servers::set_transient_only`); `{transient_only: true}` |
| `group_capable` | any member | none | The caller's app reads the attachments of a group ([group objects](#group-objects)); recorded, kept and deleted as `albums_capable`; `{group_capable: true}` |
| `create` | sender | `id`, `recipient` (an account; or `group` in its place, [group objects](#group-objects)), `size` (a multiple of 4096 from 4096 to 1073741824: a padded size), `large` (`true`, present exactly when `size` is large; `400` otherwise), optional `fact` (`"transient"`, ADR-0065; any other value and `null` are `400`) | Reserves the object, with its fact (`transient` also when the recipient sent `transient_only`); `{id, chunks, completed, albums}`, where `albums` says whether the recipient's app had sent `albums_capable` when the object was reserved. An exact retry answers the same, `albums` as stored with the reservation; different fields, or a `fact` the reservation was stored without, are `409 idempotency_conflict`; a retry may give or leave out a `fact` the reservation has, also one the server added for `transient_only`, and the stored fact never changes. A recipient that can no longer read is `409 recipient_retired` or `recipient_removed`; one whose app never sent `capable` is `409 recipient_unsupported`, and a large object for one whose current phone's app never sent `large_capable` is `409 recipient_large_unsupported`, both before any quota is used |
| `complete` | sender | `id` | Every chunk is stored: the recipient may read from now on; `{id, completed: true}`, `409 attachment_incomplete` otherwise |
| `received` | recipient | `id`, optional `sender` (an account) | The recipient needs the object no more: it has the file, or deleted the message without downloading it ([messaging](messaging.md)); for the latter the engine names the message's author as `sender`, and an object of another sender is `404` as for a stranger. The object is deleted; `{id, deleted: true}`, also when it is already gone. It proves no delivery: the end-to-end receipt does |
| `cancel` | sender | `id` | The sender gives the object up: deleted as above |

`PUT` stores one chunk of an unfinished object of the caller; its length must be exact (`400` otherwise). Sending the same bytes again succeeds, other bytes are `409 idempotency_conflict`. `GET` returns one chunk of a finished object to its sender or recipient. Every other caller, and an object that does not exist, gets `404 attachment_unknown`. A chunk request is signed like every session request; its body digest is the SHA-256 of the raw chunk bytes.

The server knows the object ID, uploader, recipient, padded size, its fact and the times of upload, download and acknowledgement; nothing about the file itself. The client engine reserves every object to ParanoID Team (an account linked to its nickname by a current link) with `transient` where the server announces it, whatever the file is (ADR-0065), so the fact tells nothing about the file; it decides the fact once, before the first `create`, and asks every retry with the same one. The server also stores it for a recipient that sent `transient_only`. A `transient` object is never kept beyond delivery: it goes when it is received or by the times below, as every object does today; the stored fact keeps it so whatever the server keeps later.

The server deletes an unfinished object seven days after `create`, a finished
one 7 days after `complete` when its sender's current phone had sent
`large_capable` when it was reserved and 30 days otherwise (also for one
reserved by a server before release 35; each object keeps the time it was
reserved with), and every object whose sender or recipient
account is no longer active (a banned member, a replaced phone), at start
and every hour; account deletion deletes them at once. An object past these times is gone for every request from that moment (`404 attachment_unknown`, and a `create` under its ID is a new reservation). Its rows are deleted by the cleanup and by that `create`, and count towards the limits below until then. Limits: at most 8
unfinished objects per sender, a main phone with all its devices (`429 too_many_uploads`), 1000 objects per sender and 100000 per server, finished or not (`507 quota_exceeded`), and the bytes stored
per sender and per server that `PARANOID_ATTACHMENT_MEMBER_MB` and
`PARANOID_ATTACHMENT_SERVER_MB` set (`507 quota_exceeded`). With either set
to `0` a `create` is `404 attachments_disabled`. `GET /health` announces
`"attachments":"attachment-v1"` while attachments are on, `"off"` otherwise;
the client engine uploads only to a server that announces them. While they are on it also announces the facts `create` takes, `"attachment_facts":["transient"]`, and that an object may be reserved for a group, `"group_attachments":"group-attachment-v1"`. Each is announced on its own and means only what it names: an older server announces neither, or `attachment_facts` without `group_attachments`.

### Group objects

An object of a group (ADR-0088) is reserved with `group` (the group's ID) in place of `recipient`: exactly one of the two is given (`400` otherwise, also for `null`), and with `group` no `fact`. The caller's nickname must be a member of the group (`404 group_unknown`) and its phone must have acknowledged its welcome (`409 group_unwelcomed`); a call group takes none (`409 call_group_refused`). The answer is that of any `create`, with `albums: true`: an app that reads a group's attachments reads albums and large objects, so a large object needs `large: true` and nothing else. A retry must name the same group. The limits are those of every object, counted for its sender. The `id` must be a UUID of version 4, as a group message's is, and none is reserved under the ID of a message the group already took from that member (`409 idempotency_conflict`). The object is announced by the group message with the same `id` and `attachment: true`, sent by the phone that reserved it to the group it was reserved for ([groups](#groups)): `send` refuses that message when there is no such object (`404 attachment_unknown`, also once its time ended) or it is not complete (`409 attachment_incomplete`), refuses a message under that `id` that does not say `attachment` (`409 attachment_expected`), and gives it only to the phones whose app sent `group_capable`, held ones included; no other phone of the group gets it, from its inbox or from `history`, also after the object is gone. A retry of the message must say `attachment` as the first upload did (`409 idempotency_conflict`), and a message cannot both announce an object and start a call (`400`). Those phones are the object's readers. `GET` returns a chunk to the sender and to a reader whose nickname is in the group; before its message is accepted only the sender reads it. `received` from a reader ends that reader's own reading, with `{id, deleted: true}` whoever asks and however often, except the sender (`404`) and a request that names another `sender` (`404`); the object is gone, for every request as one past its time, when its message was accepted and no reader is left. `cancel` is the sender's, as for every object. A reader whose nickname leaves the group or is removed from it reads no more at once, like the messages that waited for it, also when it comes back; it is no longer waited for from the server's next hourly cleanup (the first runs once the server has started), like one whose account is no longer active; account deletion ends its readings at once. The times above delete a group's object like any other.

## Groups

A group (ADR-0029,
[groups](groups.md)) lives on one server, which keeps its membership chain
and delivers its messages. The server reads a change and the outside of a
frame; names, pictures and messages are encrypted on the phones. A member
is named by its nickname identity, so the routes exist only where the server
has identities. `POST /v2/groups` takes one of:

| `op` | Caller | Fields | Effect |
| --- | --- | --- | --- |
| `capable` | any member of the server | none | The caller's app takes group messages; recorded for the account; `{capable: true}` |
| `create` | the signer | `change`: a signed `create` change | A new group; `{group, head}`. The exact retry by the signer, signature included, answers the same, with the creation as `head`, also after later changes; anything else for an existing group is `409 group_change_refused` |
| `change` | a member of the group | `change`: the next signed change | Appended to the chain; `{group, head}`. The exact retry of a change already in the chain by its signer, signature included, answers with the current head, also after a `leave`, when the signer is no member any more; from another caller or under another signature it is `409 group_change_refused` |
| `get` | a member of the group | `group`, `from` (a position, default 0), `limit` (1..32, default 32) | `{group, head, count, from, changes, next, members, roster}`: one page of the chain in order from that position, at most `limit` changes and about 256 KiB of them (always at least one). `next` is the position to ask for next, or `null` when the page reaches `head`; `count` is the length of the chain. `members` is `null` except on that last page, where it holds for every member `{identity, account, welcomed, entry}`: its current transport account (`null` if the server ended the membership or the phone was not replaced yet), whether that phone acknowledged a welcome, and its directory entry, also for a member hidden from search. That page of a server that drops 1:1 messages nobody fetched, which a welcome is one of, also says `drops_unfetched: true` (from release 55), and the administrator's phone then gives a [welcome](groups.md) nobody took again |
| `list` | any member of the server | none | `{groups: [{group, head, roster, held}], me}`: the caller's groups; `held` counts the messages held for the caller's phone. `me` is the caller's own directory entry as its co-members get it, also when it hides from search, or `null` while it has published no card |
| `ack` | a member of the group | `group` | The caller's phone accepted its welcome; `{group, welcomed: true}` |
| `send` | a member of the group | `group`, `id`, `ciphertext` (a group frame, at most 16384 bytes), `wake?` (`message` or `none`; `call` with `call`), `call?` (`{id, ring_end_ms}`: the message starts a [group call](#group-calls)), `attachment?` (`true`: the message announces a [group object](#group-objects)), `archive?` ([records](archive.md#with-a-message) of the sender's archive stored with the message) | Stored once and referenced for every other member's current phone whose app sent `capable`: in its inbox if it has acknowledged its welcome, held for it otherwise; `{id, sequence}`, with `archive` what became of the records |
| `held` | a member of the group whose phone acknowledged its welcome (`409 group_unwelcomed` otherwise) | `group`, `after` (default 0), `limit` (1..100, default 50) | `{messages, waited, cursor}`: what was held for the caller's phone (`waited` as in [`GET /v2/messages`](#session-operations)), in the order it was sent, as `{id, sender, sequence, ciphertext, group}` under the sequence each was sent with. `after` says that the phone has stored everything up to it: those are held no longer |
| `history` | a member of the group | `group`, `after`, `limit` (1..100) | `{messages, cursor}`: the stored messages of a group that shows its history; empty when it hides it |
| `call_capable` | any member of the server | none | The caller's app takes group calls; recorded for the account; `{call_capable: true}` |
| `call_group_capable` | any member of the server | none | The caller's app takes [call groups](call-groups.md); recorded for the account; `{call_group_capable: true}` |
| `call_join` | a member of the group whose phone acknowledged its welcome | `group`, `call`, `offer` (the [offer](calls.md#group-call-sdp) of a group call) | The caller's phone is let into the open call; `{call, answer, lines, connection}` |
| `call_leave` | the phone that joined | `group`, `call`, `connection` | That connection of the caller's phone is closed; `{call, left: true}` |
| `call_view` | a member of the group | `group` | `{group, call}`: the group's open call, or `null` |
| `call_end` | the member who starts the call | `group`, `call` | The call is over, if nobody is connected to it; `{call, ended: true}` |

A change is accepted only if it is well formed, its signer is the caller's
identity, its `auth` is the caller's device-auth key, its signature holds,
it names the latest change as `prev` and follows the
[rules](groups.md#changes). A change on an older head is `409 group_stale`;
any other refusal is `409 group_change_refused`. Every added member must be
an active member of this server (`409 member_unknown`) whose app sent
`capable` (`409 member_unsupported`) and who is in fewer than 32 groups
(`409 group_limit`; [call groups](call-groups.md) are counted apart); the
state names this server's realm. A chain holds at
most 10000 changes. A phone the creator signed with, and one that signed a
`checkpoint`, count as welcomed. Removing a member also removes what waited
in its inbox for that group. A group nobody of the caller's identity is in
is `404 group_unknown`.

`roster` is the [roster](groups.md#frame) of the moment: a digest over the
head and every member's current transport account. The phone learns from
`list` that a head or a roster moved.

`send` first looks the upload up by group, sender identity and `id`: an exact
retry of an accepted message returns the original `{id, sequence}` and reaches
nobody a second time while its record is kept (below), also after the message
itself was deleted or its sender left the group; other bytes under that ID are
`409 idempotency_conflict` as long. Later either is a first upload. A first upload must be
a frame of this group, with this `id`, by the caller's identity, signed by the
caller's device-auth key (`400` otherwise), from a phone that acknowledged its
welcome (`409 group_unwelcomed`). If the frame names another head than the
latest or another roster than the current one (a member's new phone, a
membership the server ended), the upload is `409 group_stale` and not stored,
however recently the phone read the group: it shares its key with the phones of
the new roster and encrypts anew.

A group message appears in `GET /v2/messages` and `GET /v2/events` as
`{id, sender, sequence, ciphertext, group}`, in the same sequence as 1:1
messages; `sender` is the sender's transport account. A message sent while
a member's phone has not acknowledged its welcome is held for that phone:
it is not in its inbox, so the phone's cursor cannot pass it before the
phone knows the group. Held messages never enter the inbox: once the phone
has acknowledged its welcome (or signed a `checkpoint`) it asks for them
with `held`, a page at a time and at its own pace, so nothing reaches it
before it has the keys to keep it. What is sent after the acknowledgement
comes through the inbox as usual. What a phone has not fetched, held or not, is dropped for it 30 days after the server accepted it (ADR-0084). A group's messages are ordered by
`sequence`, whichever way they reach a phone.
A held message counts as not fetched: a hidden history keeps it. A server
updated from a build that did not hold yet holds, at its first start, what
that build had put into the inbox of a phone without an acknowledged
welcome. A request with
`after` says that the phone has stored everything up to it: the server
drops the caller's references up to there. In a group that hides its
history a message's ciphertext is deleted once no reference to it is left;
in one that shows it, it stays for `history` until the group's setting
changes. The record that the message was accepted goes 30 days after its
ciphertext (ADR-0077);
the server looks every hour. The newest sixteen of a phone in a group stay while the
phone serves: it starts an upload to a group only once the last was answered
([groups](groups.md)), so no message before them can come again.

Group messages have their own storage limits, the same numbers as 1:1
messages: 100000 stored and 256 MiB per server, 10000 and 16 MiB per sender
(`507 quota_exceeded`). Only messages whose ciphertext is still kept count,
so a delivered message of a group that hides its history frees its place.
The acceptance records have a bound of their own: 200000 per sender and
5000000 per server; a record that goes frees its place. What waits for a phone that can never fetch (a replaced or removed phone, a banned member) is
given up in the transaction that ends its account; the start and every hour see to accounts ended by an earlier build.
Account deletion removes, in its own transaction, what waited for the
member, the content of what the member sent and, in a group that hides its
history, every message that waited only for that member. `GET /health` announces `"groups":"group-v1"`.
A `send` with `attachment: true` announces the attachment object its sender's phone reserved for the group under the message's ID and goes only to the phones that read a group's attachments ([group objects](#group-objects)).

### Group calls

A server that has a voice relay holds group audio calls
(ADR-0038): it runs a media
forwarder that phones reach through the relay
([calls](calls.md#group-call-sdp)), and `GET /health` announces
`"group_calls":"group-call-v1"`. Any other server announces
`"group_calls":"off"` and answers `409 group_calls_off` to a `send` with
`call` and to every `call_` operation but `call_capable` and
`call_group_capable`. Both apps use
these operations but `call_group_capable`, which the engine sends to a
server that announces `call_groups` only for an app that said it takes
call groups (`set_call_groups`); the Android and iPhone apps say so.

A call belongs to a group and has an ID, a version 4 UUID in its canonical
form, that its starter draws. The upload of the group message that starts
it carries `"wake":"call"` and `"call":{"id","ring_end_ms"}`; one without
the other is `400`. An exact retry of an accepted upload answers as for
any group message and changes nothing; an upload of an accepted message
that says something else of a call than the first did, or says it of a
message that started none, is `409 idempotency_conflict`. A first upload opens the call
together with storing the message, or neither happens:

- `ring_end_ms` is when the ring ends, in UTC milliseconds. One more than
  5 s in the past or more than 50 s ahead by the server's clock (a ring of
  45 s and the tolerance of a [1:1 call](calls.md)) is `409 call_expired`.
- A group has one open call at a time (`409 call_open`). An ID the group
  had a call under is `409 idempotency_conflict` while the record of its
  start is kept, and one its starter cancelled is `409 call_cancelled`.
- A member starts or cancels at most 20 calls in an hour, in all its
  groups (`429 call_rate`).
- The message goes only to the phones whose app sent `call_capable`, in
  addition to the rules of `send`, and `history` leaves it out for any
  other phone. Those that acknowledged their welcome
  are woken as for a call when the group has at most 16 members, and as
  for a message when it has more.

`call_join` lets the caller's phone into the open call `call` of the
group: `answer` is the SDP answer, `lines` the `a=mid` of its fifteen
receiving lines in the order of the offer, `connection` a number that
names this connection. A call the group never had is `404 call_unknown`,
one that is over `409 call_ended`, an offer the forwarder does not take
`400`, a call with 16 participants `409 call_full`, a forwarder that
stopped `503 call_unavailable`. The forwarder holds at most 64
connections, of all calls, that have not completed ICE and DTLS; a join
beyond that is `429 call_busy` and is tried again a moment later.
`connection` is a number drawn at random. A phone joins again with a new offer
whenever it needs a new connection; the one it has carries the call until
the new one is up ([calls](calls.md#group-call-sdp)). `call_leave` closes
the connection it names, if it is the caller's, and no other.

`call_view` answers `{group, call}`; `call` is `null` when the group has
no open call, and otherwise
`{id, starter, opened_ms, ring_end_ms, participants, version, connection, lines}`:
`starter` is a nickname identity, `participants` holds
`{account, connected}` for every phone in the call by its transport
account (which `get` maps to a member), `connected` saying that its
connection is up and it was heard from a moment ago. For a phone that is
in the call, `connection` names the connection that carries it and
`lines` holds `{mid, account}` for each of its receiving lines: whose
sound the line carries, or `null`; for any other caller both are `null`.
`version` is another, greater number after every change of the
participants or of a line, also the change to nobody being in the call,
and 0 before anybody has joined. The
participants, the lines and the version of one answer are of one moment.

A call is over when nobody is in it after some phone had completed ICE
and DTLS in it (the last phone left, or the forwarder gave it up,
[calls](calls.md#group-call-sdp)); when no phone has completed them by
5 s after its ring's end, whoever is on the way or connects later (the
forwarder ends the call itself when the first phone connects later than
that, before it passes any sound on); and 12 hours after it opened when
the forwarder holds nobody in it (a call with somebody in it has no time
limit). A
phone that joins and does not connect changes nothing of that. Nobody
joins a call that is over. Its starter ends it earlier with `call_end`
while no phone is connected to it, as `call_view` says it, also after
one was (`409 call_active` otherwise; from anyone else
`409 call_refused`). A `call_end` for an ID
the group has no call under cancels it: the start that comes later is
refused and nothing of it is stored. The forwarder knows at once that a
call is over and refuses a join (`409 call_ended`); `call_view` and the
start of the next call learn it when they ask, and the server looks by
itself every 10 seconds. Nothing tells the phones, which ask with
`call_view`.

A connection made for a `call_join` whose request ends without its
answer is closed again. The forwarder has closed a phone's connections when the server answers
the request by which the group's chain removes its member (the
connections it had when the change was made; a request given up does
not stop the server from closing them once the change is stored), the server's
administrator removes the member, the account is deleted or the nickname
moves to another phone. A phone the server finds replaced while it
follows the registry is closed out as soon as that is stored. Every 10
seconds the server also closes what the forwarder holds for a call that
is not open, for a phone that is not the working phone of a member of the
call's group (a member banned from the command line), and for a phone
that has held no session for 60 seconds: a phone in a call keeps one
open, and gets none while the server cannot read the registry
([identity](identity.md#following-the-registry)), so a phone whose
nickname moved meanwhile is out of the call a minute after its last
session ended. This last rule needs no database and does not wait for it. A restart of the server
ends every call a phone had joined, and a `call_leave` that ends a call
is answered when the call's row says so. The row of a call is kept for 24
hours after the call was over (a call somebody joined, from when the
server found it over, also at its restart; one nobody joined, at the
latest from 12 hours after it opened), also on a server that has lost
its relay.

## Limits

| Limit | Value |
| --- | --- |
| Request body | 8 KiB; 24 KiB on `POST /v2/messages`, 216 KiB on [`POST /v3/devices/message`](devices.md#messages) and 64 KiB on `POST /v2/groups`, each with 200 KiB more for the [records](archive.md#with-a-message) that come with a message; 200 KiB on `POST /v3/archive`; 16 KiB on the other identity routes, `POST /v3/admin/archive` among them; 1 MiB + 1040 bytes on `PUT /v2/attachments/...` |
| Outstanding challenges | 4 per account; per server as many as people may connect, at least 64 |
| Ingress | per server and second, 2 requests for every person who may connect (at least 200) and half a login request (at least 40); one address has half of each, the rest stays for the others (`429 ingress_limit`; a loopback address is not counted); 10 s handler deadline (60 s for attachment chunks) |
| Sockets | 4 for every person who may connect and at least 256, but never more than the open files the server may hold less 256 kept in reserve (128 sockets with 384 open files, see [capacity](#capacity)); half of them per address; a connection beyond either is closed before its TLS handshake |
| Long polls | one per account (`429 waiter_busy`), as many as people may connect |
| Megabyte bodies | one for every four people who may connect, at least 16 and at most 1024, at a time per server: `PUT` of an attachment chunk or of a piece of a server payload. Such a body is held in memory before its sender is checked; one beyond the limit is `429 ingress_limit` |
| Member search | per server and hour, 2 searches for every person who may connect, at least 600; 60 requests per member ([identity](identity.md)) |
| Logins that ask the registry | per server and minute, one for every 40 people who may connect, at least 8 and at most 120; at a time an eighth of it, at least 2. A verification is two requests to each of the registry's endpoints, and a public endpoint gives one address 100 requests in ten seconds and 40 of one method: counted where they are sent, logins send in any ten seconds at most a sixth of the minute's number of one method, at least 8 and at most 20 ([identity](identity.md#commit)) |
| Identity challenges | outstanding per server, one for every 5 people who may connect, at least 64; an eighth of them per address, at least 4; each waits for its commit for 60 seconds (`429 challenge_capacity` beyond either) |
| Voice relay credentials | per server and minute, one for every 10 people who may connect, at least 32; 4 per phone. The relay itself carries about 200 calls at a time, whatever the host (deploy) |
| Members | not limited; how many may be connected at a time follows from the host, see [capacity](#capacity) |
| Messages | 100000 waiting per server, 10000 waiting per sender |
| Ciphertext | 16 MiB waiting per sender, 256 MiB per server |
| Message records | 200000 per sender, 5000000 per server, waiting or delivered (`507 quota_exceeded`); in these three rows a sender is a main phone with all its [devices](devices.md#messages) |
| Signals | 120 a minute per sender, 20 per sender and recipient; last seen rows 4000 per sender and 2000000 per server, a new pair beyond them getting `limit` and no row evicted; a request body of 40 KiB ([signals](signals.md)) |

Only messages that wait for their recipient count against the first two;
an acknowledged message frees its place and keeps only its record. The
totals are kept as running counts, counted again from the stored messages
at start and after an account deletion. Limits reject; they never evict a message that waits (one goes only by its age or with its recipient's account, above).

### Capacity

The limits on connected people, sockets, sessions, long polls, challenges,
requests, member searches, logins that ask the registry and voice relay
credentials are not constants: they follow from what the host serves, so
that a small host refuses the excess instead of slowing down for everyone
and a large host is not held to a small one's limits.

When it starts, the server measures the processors it may use, how many
Ed25519 signatures one of them verifies in a second (every request costs
one; the best of six runs of 40 ms) and the machine's memory. The people
it serves comfortably are the smaller of

- 200 for every core as fast as the reference core (23000 verifications a
  second), in proportion to the measured speed. A person who holds a long
  poll and sends a text every twenty seconds costs the server and its
  database together about 0.3 percent of such a core (measured with 300
  and with 600 such people on two cores), so the people served take about
  60 percent of the processor and the half as many again who may connect
  about 90 percent;
- the memory above 768 MiB, which the system, the database and the voice
  relay keep, at 2 MiB a person; the memory is the machine's, or the
  limit of the server's control group (or of a group above it) if that is
  smaller;
- the open files the server may hold, less 256 kept for the listener, the
  database and the like, at four sockets for each of the one and a half
  people who may connect per person served. The server first raises its
  soft limit to the hard one, and the installer's unit sets 65536,

in tens, and never fewer than 50, except where the open files hold fewer:
then as many as they hold. Half as many again may be connected at a
time. A host with two cores of half the reference speed and 2 GB serves 200
people and lets 300 connect; sixteen reference cores and 64 GB serve 3200.
`PARANOID_PEOPLE` names the number instead, lowered if its sockets do
not fit into the open files. The socket limit is four for each person who
may connect, at least 256, and never more than the open files less the
reserve, which comes first: a server that may hold 384 files open serves
21 people, lets 31 connect and allows 128 sockets. Below 272 open files
the socket limit stays at 16. The administrator reads the
result in the server's status (`capacity`, `online`, `online_limit`).

Group calls have limits of their own ([group calls](#group-calls)), and what a host carries of them is measured, not computed at start (`scripts/check-call-load.py`, development environment). The measurement is of the path of the sound, the forwarder behind the relay, without the server's sessions. The forwarder passes sound on in one thread: on one core of a desktop processor of 2019 it passes on about 45000 packets a second without loss, each within a few milliseconds. That is 30 calls of sixteen people with two of them talking at a time and the fourteen others keeping their connections and sending no sound, not even the packets of silence a muted or quiet phone may send (480 phones), or four calls in which all sixteen talk at once; the relay, through which every packet goes twice, takes about as much of a second core, and the forwarder holds about 0.4 MiB for a phone. Beyond that sound is lost, the more the further: at 40 such calls about a sixth of it. The relay's allocations (deploy) bound the phones in calls from above.

The width of the host's connection is not measured and bounds no limit:
being connected costs a person about a hundred bytes a second. It bounds
what flows through the host, which the status shows as it happens
(`network`): relayed calls, about 130 kbit/s for a voice call and
3.2 Mbit/s for a video call, counted in both directions, and attachments.

A socket retires 120 seconds after it was accepted: it takes no further
request. A request that is being served at that moment, a long poll that
waits included, is answered in full with `Connection: close`; an idle socket
is closed. A socket is cut 75 seconds after it retired whatever happens on
it, which is longer than any request may take.

## Errors

`400` malformed, `401` invalid proof or inactive binding (deliberately
generic), `409` binding or idempotency conflict, or a recipient that can
never read the message (`recipient_retired`: its phone was replaced;
`recipient_removed`: the membership is banned), `429` capacity or rate,
`507` message quota, `503` storage unavailable. Error bodies are
`{"error": "<code>"}`. Payloads and keys are never logged.

## Client message loop

The client engine runs two lanes over one signed session (and a third
for typing and online, [signals](signals.md#the-engine)):

- The send lane runs a round at the start of every generation (start,
  network change), after a failure pause and when something was queued. It
  sends every queued envelope, oldest first, with the same ID and bytes
  until the server accepts it, then records the acceptance. A `409` for
  one envelope does not hold back the others; a `507` holds back the later
  envelopes to the same recipient until the next round, so a contact never
  gets them out of order (a reaction before its text); so does an envelope
  the phone withdraws before signing it (its contact blocked or its route
  closed meanwhile), until the same round reads the queue again. After
  `409 recipient_removed` the envelope is taken out of the outbox for good
  (a text stays in the history, not accepted) and the round is not counted
  as failed. Each acceptance is
  reported as a change as soon as it is recorded, so a round abandoned
  halfway has already reported what it saved. It
  registers push once per session, either the legacy FCM token or the
  platform tokens sealed as [wake handles](push-wake.md) for the server's
  IPv4 address and the account's tag; a failed registration never holds
  back the outbox and is retried with back-off.
- Every envelope carries the wake its recipient gets: none for a text
  (a message wake), `call` for the knock that starts a call, `none` for
  receipts and every other call control. The field is sent only to a server
  whose `GET /health` announces `"wake":"submission-wake-v1"`, asked once per
  connection; to any other server the envelope goes without it, and no relay
  registration is sent there. A health question that fails holds the envelope
  back for the next round instead of sending it without its wake. An APNs token
  that is not hexadecimal is refused before it can replace a registration.
- The receive lane first fetches `GET /v2/messages` without waiting, then
  waits in `GET /v2/events`; after a whole page (20) it asks without waiting again, until a page comes short. On `429 waiter_busy` it fetches without
  waiting and pauses 3 seconds. Each message of a page is applied and
  stored before the next and reported as a change as soon as it is
  stored; a page is applied only if the stored cursor has not moved since
  it was requested.
- A wait in `GET /v2/events` that loses its connection right after an
  answered request is not reported as a failure: a server closes a socket
  that has lived long enough, also under a waiting request. The lane asks
  `GET /v2/messages` at once on another connection, and only that request
  failing is a failure. Up to three waits in a row are repeated this way
  until one of them is answered (a `429 waiter_busy` answer counts).
- A failure pauses the lane for 1 second, doubling up to 16 seconds (64
  while the phone's storage takes no writes), plus up to 255 ms; the request after the pause does not wait, so its answer
  shows at once that the server is back. A failed wait doubles its own
  pause until a wait is answered, even when the short request after each
  failure succeeds. A network change abandons every request in flight, drops pooled connections and reconnects at once.
  A push wake drops the connections the engine kept (they may be as dead as the one the server did not reach the phone over) and ends a pause, and also a wait in `GET /v2/events` that is out: the lane gives that request up and asks `GET /v2/messages` at once, so what the wake announced does not wait for the end of a wait, nor for a connection that died unnoticed to be found. A `GET /v2/messages` that is out at the wake may have left over a dead connection too: it is given up while it waits for the network's answer, and only then (a pause the server asked for is waited out, an answer that came is worked through), and asked again at once; the read after one given up so is left to its end whatever wakes come, so a server that is slow to answer is still heard. It is no failure, and the link stays as it was reported. Every other request that is out keeps its deadline: the server may have carried it out.
- The engine's connections carry no TCP keepalive probes: on a mobile network a probe wakes the radio, also under a waiting read and on a connection kept for the next request. Every request has its own deadline for the answer (15 seconds, 30 for `GET /v2/events`, longer for a chunk), and a kept connection that died is found by the next request. The same holds for the requests to the registry's endpoint and the project's website.
- The engine counts the requests of its pinned clients (chat servers, the registrar, the registry's service), the connections it opens for them, its signings on the stored state with their processor time, and the looks of the signals lane, for all servers together (`paranoid_engine::tally`). The numbers hold nothing of an account. What a stay on the screen added to them is written to the diagnostic journal as the fields of its `background` entry, if the journal was on for the whole stay (ADR-0064).
- A `401` is followed by a login `status` round; a retired binding stops
  the loop for good, as does a stored state the build cannot read. A failed local save does not: the operation has not happened, and before a lane asks the server for anything, or signs a request, the phone writes its last saved state back. What the operation was to take back (the wake of a knock whose call is over, a group call's start or keys) goes then too, before anything is signed. A key or message of a group is sent only once this process has read the group's members and saved them, and after a group change that could not be saved only once they are read again; only a frame that may have reached the server goes again without that ([groups](groups.md)), and what follows a waiting key for the same phone goes at most 32 positions ahead of it.
- The session is dropped on `401`, `session_exhausted` and a `404` without an error code (a server
  without the route), except on `POST /v3/routes` ([routes](routes.md#on-the-phone)). `404 push_disabled`
  and `404 turn_disabled` keep it; only these two codes mean that the server has no push service or
  no TURN relay. Any other `404` is an error.

## Health

`GET /health` returns `{status, protocol, realtime, admission, wake, push_keep, attachments, groups, group_calls, avatars, signals, devices, device_messages, repeats, stays, archive, archive_mode}` ([devices](devices.md#on-a-server); `stays` is `stay-v1`, [identity](identity.md#closed-servers-and-invitations); `archive` is `archive-v3` and `archive_mode` is `nothing` or `chats`, [archive](archive.md#the-administrators-mode)), and `attachment_facts` and `group_attachments` ([attachments](#attachments)), `call_hint` and `turn_early` where they apply, for
example
`{"status":"ok","protocol":"paranoid-identity-v3","realtime":"signed-long-poll-v1","admission":"open","wake":"submission-wake-v1","push_keep":"push-keep-v1","attachments":"attachment-v1","attachment_facts":["transient"],"group_attachments":"group-attachment-v1","groups":"group-v1","group_calls":"off","avatars":"avatar-v1","signals":"signals-v1","devices":"devices-v1","device_messages":"device-messages-v2","repeats":"repeats-v1","stays":"stay-v1","archive":"archive-v3","archive_mode":"nothing"}`.
`admission` is `closed` on a server that admits only invited people
([identity](identity.md#closed-servers-and-invitations)); `wake` says the
server accepts the `wake` field of a submission; `"push_keep":"push-keep-v1"`, that a relay registration may leave a kind out ([registration](push-wake.md#registration)); `repeats`, that it takes `repeats=1` in a read ([session operations](#session-operations)). A server that wakes through the push relay adds `"call_hint":"call-hint-v1"`: it accepts `hint` in a submission and `wake_key` in a relay registration ([call hints](push-wake.md#call-hints)); one with a TURN relay adds `"turn_early":2`: it gives early credentials to a phone that rings, keeping two of the phone's four of the minute free ([calls](calls.md#turn-credentials)). A trial server adds `trial`, `{"until":<Unix seconds>}`, the time from which it admits nobody new ([identity](identity.md#closed-servers-and-invitations)).
