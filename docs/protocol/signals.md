# Signals

How a server forwards typing, online and last seen, and how the phones
seal them. Code: `server/src/signals.rs`, `server/src/self_service_http.rs`,
`crates/key-protocol/src/signal_v1.rs`, and in the client engine
`crates/engine/src/signals.rs` and `crates/engine/src/presence.rs`. The
phones hand each other their keys ([messaging](messaging.md#signal-key));
the engine sends and takes live signals and last seen notes
([the engine](#the-engine)).

Signals carry typing, online and last seen between two contacts
(ADR-0039), inside the
[signed session](transport.md#signed-session). The server
forwards sealed bytes and reads none of them; it never wakes a phone for a
signal by push, gives it no sequence and keeps no message record of it, and signals
never count against the message quotas. Only an identity-v3 server has
them, and it says so in `GET /health` (`"signals":"signals-v1"`).

`POST /v2/signals` takes `{signals: [{recipient, ciphertext, kept,
version?}], ack: [{sender, version}]}`, each list at most 64 entries and
either may be left out. `ciphertext` is 1..256 bytes after base64
decoding, in canonical base64. `kept: false` is a live signal and has no
`version`; `kept: true` is a last seen note and has one, an integer from 1
to 2^53 - 1. A recipient that is the caller, a malformed entry or an
unknown field refuses the whole request (`400`). The answer is
`{results}`, one per signal, in order: `ok`; `stale` for a note whose
version is not above the one the server holds for that sender and
recipient; `limit` beyond a limit below; or `gone` for a recipient that is
not an active account here. Each result concerns its own signal only.

- A live signal stays in the server's memory for 15 seconds, at most one
  per sender and recipient (the newest, by the order in which their
  requests were committed) and 64 per recipient (the oldest goes); the
  signals of one request are kept at once, after it is committed. It is in the next answer to its recipient's `GET /v2/messages` or
  `GET /v2/events` that adds `signals=1`, and then it is gone. A
  recipient's waiting `GET /v2/events` with `signals=1` ends for it as for
  a message; one without `signals=1` is not touched. Only a signal that
  finds none waiting for the recipient wakes it: the woken wait looks
  again when the signals are due, and those that came meanwhile join that
  answer. An answer carries live
  signals at most once a second per recipient: what comes sooner waits for
  the next answer after that second.
- A note is kept in `ss_signal_notes` (with running counts of rows in
  `ss_signal_totals`: a request adds its new rows and takes off the
  expired rows it deletes, as the hourly cleanup does, which deletes in
  portions of 1000 rows; the cleanup at start and an account deletion count
  them again from the table), one row per sender and recipient
  with the highest version given. It is in every answer to its recipient
  that adds `signals=1` until the recipient acknowledges that version
  (`ack`, with the sender's account); acknowledging deletes the note's bytes
  and leaves the row (both accounts, the version and the time of the last
  note) in
  the row, so a note not above it is still `stale`. A note never ends a
  wait. A row goes 30 days after its last note, with the deleted account
  of either side, and at the next cleanup (at start and every hour) when
  either account is no longer active; a note from an account that is no
  longer active is not served.
- An answer with `signals=1` has `signals: [{sender, ciphertext, kept,
  version?}]`: up to 64 notes, oldest first, then the live signals that are
  due, oldest first. `signals` other than `1` is `400`. A server
  before release 31 also answers `400` to `signals=1`, which is why a client
  adds it only for a server whose `GET /health` names `signals-v1`, and
  reads without it once a server stops naming it.

Limits: 120 signals a minute per sender and 20 per sender and recipient;
rows of notes 4000 per sender and 2000000 per server, a new pair beyond
them getting `limit` and no row being evicted; a request body of at most
40 KiB.

## Sealing

Each phone seals its signals to a contact under its own 32-byte key for
that contact, handed over in Olm. A signal is XChaCha20-Poly1305 with a
random 24-byte nonce: `nonce (24) | ciphertext (24) | tag (16)`, 64 bytes
for every signal, so a live one and a note look alike. The associated data
is the length-prefixed transcript of `paranoid-signal-v1`, the sender's
account, the recipient's account, and `kept` or `live`, so a signal opens
only for its pair and its kind.

The 24 bytes inside are big-endian, zero where unused:

- live: `1`, the flags (`typing` 1, `online` 2, `asking` 4), the counter
  (8 bytes, from 1) and the sender's clock in milliseconds (8 bytes);
- note: `2`, the version (8 bytes, 1 to 2^53 - 1), what is seen (`0`
  hidden, `1` a date, `2` a minute) and its value (4 bytes: days or
  minutes since the Unix epoch; 0 when hidden);
- note that names a photo: `3`, as a note, then the serial (8 bytes, from
  1) of the sender's profile whose photo the sender's server keeps now
  (ADR-0034, point 8). An app that
  does not know this kind cannot open it and shows the sender's earlier
  last seen until the next note.

Anything else, padding that is not zero, or a kind that is not the one
the server gave, does not open.

## The engine

The engine asks for signals (`signals=1`) and sends live signals only while
the app says it is in the foreground (`Engine::set_foreground`); last seen
notes (below) go in the background too. Both go only to a server
whose `GET /health` names `signals-v1` (asked once per connection, and again
when a read with `signals=1` is refused with `400`, which is then read again
without it), and only from a phone that takes part (the core's `signals`).
When the foreground comes or goes, a waiting `GET /v2/events` ends and the
next read asks with or without signals; live signals of an answer that came
back in the background are dropped.

It sends a contact a live signal only once the server took this phone's
key for that contact, while it is not blocked and its conversation is a route
(ADR-0033), at most 64
a request; this is checked again where the request is signed and before it
is sent again after the ingress limit, with all it says is live (the
foreground, the settings, the chat on the screen, the typing, the
contact's asking), and a request one of them fails is withdrawn; what the
core does not hold (the foreground, the settings, the screen, the typing)
is asked once more right before each hand-over to the network, in one
step with marking the request as gone; a signal made before its contact
was blocked does not go, also once the block is lifted. What each
contact of a withdrawn request was told before stays, also when the
contact was blocked after the request first left, so a state it no
longer says (an end) is made again; the repeats count from when that
state was told, the gap from the withdrawn request. A read
asks for signals only if the app is still in the foreground where it is
signed and before a repeat, else it reads without them. The core refuses to
sign one otherwise (`signals_off`, also for a read with signals,
`unknown_contact`, `no_signal_key`, `contact_blocked`). A signal that cannot
go to a contact at all (no route or key now) counts as not sent: what the
contact was last told stays, and the same state is made again after the
gap, twice as long each time it cannot go, up to a minute; another state
goes as it would have, and the state last told repeats on its usual time.
A contact blocked (until unblocked; a block stored before the start counts
from the first signal due to it) or refused for good is owed nothing
more, its open chat included; the time of the last signal to it still
holds the gap, also for a retry put back by a withdrawn request. Each carries
the whole live state toward that contact, as the settings allow it:
`typing` while the person typed in that chat in the last 5 seconds, in the
foreground (leaving it forgets the typing)
(repeated every 4), `online` (repeated every 60) to the contact whose chat
or page is on the screen, with `asking`, and to a contact whose `asking`
came in the last two minutes, through the conversation it came by (the one
the contact's own next text uses), until its end comes there. A person on
several servers is answered through one conversation only, the one its
latest asking came by: another that answered it stops saying online without
an end, which would hide this one's online from a person that shows the
freshest, and lets it lapse there. A change goes at once, a state with
nothing live once; no two signals to one contact go closer than 3 seconds,
counted from when the last one was handed to the network, a repeat
included. The
counter comes from blocks of 1024 reserved in the engine's `signals` slot
before use, so none is sealed twice, also across a crash. A signal that
fails to go is not repeated before its next repeat.

The lane that sends them keeps no clock of its own: it looks when
something changed (the foreground, the screen, a keystroke, a setting, a
block, a signal or a note taken) and at the next time something is due (a
repeat, the end of a gap, of the person's typing or of a contact's asking,
a retry, what the screens show lapsing or a last seen turning a day
older), and sleeps in between; with nothing live it sleeps until
something changes. After a request that failed it looks again a second
later; notes it could not make or send now, for which no time is set, it
tries after 1 second, twice as long each time, up to a minute.

It opens a live signal with the contact's key, from a contact that is not
blocked (also not since the view it read) and is a route, and drops one whose counter is not above the last taken from that
key, whose clock is more than two minutes off, or beyond 30 a minute from
one person across all servers (a wait that only such signals ended is
followed by a 3-second pause). What it heard is kept in memory: typing for
6 seconds, online for 90, and nothing once the app leaves the foreground.
The last counter taken from each key is stored (`signals_heard` slot, by
the key's SHA-256) before the signal is shown, so a signal taken before a
restart is not taken again after it; a slot that cannot be read or written
takes nothing.
The settings are mutual: who shows nobody their online sees nobody's, who
sends no typing sees nobody typing. `Listener::conversations_changed` tells
the screens when what they show of a contact changes or lapses. The list of
servers keeps the settings for the whole app (`presence_settings` slot;
while it cannot be read, presence is off and the slot is read again when
the app asks for the settings),
gives every engine them and the foreground, and shows of a person the live
state taken last on any of its current conversations on a server not
being left (`Servers::person_presence`).

When the server answers a text or an upload with `409 recipient_retired`
(or refuses a recipient for good otherwise), or the registry shows that a
person's phone was replaced (a conversation proved for an older key than
the person's latest, ADR-0012),
the engine forgets that conversation's signal keys and what it heard of it
(`signal_keys_forget_v1`), unless the phone takes no part and holds no keys
of it; each start of the loop finishes this (tried again after 1 second,
then twice as long each time up to 10 minutes, while a place the refusals
are kept in cannot be read) for a conversation, also a
hidden one, that the stored final refusals (the list of people's, and
those stored with the engine's own uploads) or the replaced phones name and
that still holds a key or, on a phone that takes part, is not marked
forgotten yet (the core's view lists them as `signal_key_accounts`). A
link recorded late for a phone its person replaced already (an older
record, through another server) starts this too. The counters taken
from a conversation's keys are dropped from `signals_heard` only once its
keys' end is stored, so a restart in between still refuses a signal taken
before.

It takes the last seen notes of every answer, also one that came back
in the background, on a phone that takes part, and keeps them per contact
account (`signals_notes` slot): the highest version taken, what the
highest opened note says, and the note of that version while it is still
sealed. A note whose version is not above the highest taken is dropped; a
new one is opened with the contact's key, or kept sealed when no key of
the contact opens it (a key that comes later opens it after the next
read that brings messages, with signals or without);
one whose sealed version is not the server's is dropped; of a blocked
contact only the version is kept, and blocking a contact drops what its
notes said (a note judged by a view read before a block is neither taken
nor acknowledged). Each is acknowledged (`ack`, at most 64 a request) once it is
dropped or stored; one whose acknowledgement is lost is given again and
acknowledged again. A note from an account with no conversation here is
acknowledged and not kept, and the notes of a conversation whose keys
are forgotten for good go with its counters. The screens get the note as
`ContactPresence::last_seen`: approximate as "recently" (up to 3 days by
this phone's clock), "this week" (up to 7) or "this month" (up to 30),
exact as its minute, and past 30 days, a `hidden` note or a phone that
shows nobody its own online as nothing. Of a person on several servers
the list shows the note of the highest version among its current
conversations.

It leaves last seen notes from an outbox per server (`signals_outbox`
slot), on a phone that takes part and while the settings could be read.
When the app leaves the foreground, each contact the settings allow ("every
contact") that is not blocked and holds this phone's key gets a note
through the route of its next text only: a conversation linked to no
person, or the person's default route (ADR-0033) as the list of servers
reads it at that moment; when the people cannot be listed, no linked
conversation gets one. The note holds the date of that moment
(approximate) or its minute (exact), only when that differs from what this
server told it last. Such a note goes only while its conversation holds
nothing (checked again where the request is signed), waits while it is
held, and leaves the outbox once the server refused the contact for good. The slot keeps what each contact was told through it,
so the servers that told a contact are known. When the settings change
(also when an engine opens with settings other than its defaults) or a
contact is blocked, every contact a server told something the settings or
the block no longer allow gets, in the same step, a replacing note in that
server's outbox: `hidden` for "nobody" or a blocked contact, the date of
the minute told when exact time is turned off. The outbox holds at most
one note per contact, the newer replacing the older; a note goes, before
the live signals and also in the background, with the same version and
bytes until the server answers `ok`, `stale` (taken before) or `gone`, and
again 3 seconds after it did not, twice as long each time (or the
server's `/health` could not be read), up to 10 minutes; a request
withdrawn because a note was replaced goes again at once; one untaken for 25 days is sealed again with a new version and
what the contact was told; one whose contact no longer holds this phone's
key leaves the outbox. A version is the generation of the person's record
times 2^32 plus one counter per contact person across all servers (by
nickname, or by conversation for one linked to none; once linked, the
higher of the person's and the conversation's, with versions above those
the person's other conversations gave), kept in `presence_note_versions` of the list of servers and
stored before sealing; no note is sealed while the record's generation
cannot be read. A note that replaces one of the same conversation
that never left for the network keeps its version; any other takes the
next. A version is marked as sent right before the request leaves, so a
note that may have reached the server is never replaced under it. No note goes
while a pass over what was told is owed or under way. Leaving a server
waits up to a minute in all, the network included, for the server to take
the replacements queued for it; no note of a leave of the foreground is
made then.

When this server confirms a new photo of the person's profile (or its
removal), the serial is stored in the outbox (`face`), and the photo's
state marks that server's confirmation as not told yet until that is
stored (a stop in between tells them at the next round). Every contact
the server told a note, not blocked, then gets one at once in the same
pass that names the serial (kind `3`): with the value this pass makes for
it, else the value of the newest note made for its person on any server
(kept with the version, `presence_note_versions`, and read in the same
step that gives the version), else the one told, as the settings allow it
now (`hidden` for "nobody", a date for approximate time),
going as the note it replaces would (a replacement through this server)
or else as an ordinary one, waiting while its conversation is held.
For two days every note to that contact names the serial (`faces`), so
a later note that replaces an unread one on the server does not drop it; a block drops it,
and a queued note to that contact that names a serial is made again
without it. A replacement of a setting or a block, and a `hidden` note,
never names a serial, so every app opens it, and for two days after a
replacement (`plain`), and while one waits in the outbox, no note to that
contact names one, nor is one made for it by a photo;
nor is a note naming a serial made for a contact whose person's newest
note was made by another conversation before that value was kept (a
record from an older app), since what this server told may be older. A
contact told nothing through this server gets none. A note from a
contact that is not blocked and names a serial is handed to the list of
servers with the server it came through
([profile](profile.md#other-peoples-photos-on-the-phone)) before it is
taken: one that could not be handed on stays on the server until the
next read.
