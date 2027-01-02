# Messaging protocol (end-to-end encryption)

What travels inside the opaque `ciphertext` of `POST /v2/messages`. The server
never parses it. Code: `crates/core/src/contact_v2.rs`,
`crates/core/src/intro_v2.rs`, `crates/core/src/clean_service.rs`,
`crates/core/src/lib.rs`.

## Primitives

- Olm from vodozemac 0.10 (Curve25519, Double Ratchet) for message
  encryption. Every channel is between exactly two devices, also where a
  person has [several](devices.md#messages-in-the-client-core).
- Ed25519 device-auth keys sign contacts and every outgoing frame.
- SHA-256 for fingerprints and channel IDs. `LP(...)` as in
  [transport](transport.md).

## Contact card (ContactV2)

`{type: "paranoid-contact-v2", credential, bundle, fallback_key, signature}`.
`bundle` is `{device, realm, curve, one_time_key}`: the Olm identity key and a
one-time prekey. The device-auth key signs, and the contact fingerprint is the
SHA-256 of:

```text
LP("paranoid-contact-v2", credential_fingerprint, bundle.device,
   bundle.realm, bundle.curve, bundle.one_time_key, fallback_key)
```

Cards are published through the directory (see [identity](identity.md)). A
receiver checks the credential's root signature, the account derivation, the
Olm binding, the realm and pin, and the card signature before using it. The
first valid card for an account is pinned; keys are never replaced.

## Channel

For two validated endpoints sorted by account ID (`low`, `high`):

```text
channel = SHA256(LP("paranoid-first-contact-channel-v1",
  low.account, low.device, low.credential_fingerprint, low.contact_fingerprint,
  high.account, high.device, high.credential_fingerprint, high.contact_fingerprint,
  realm, pin, "account-id-intro-v1"))
```

Both sides derive the same channel, even if they write to each other at the
same time.

## Frame

The transport ciphertext is the byte `2` followed by strict JSON, at most
16384 bytes in total:

| Field | Value |
| --- | --- |
| `type` | `paranoid-sender-intro-v2` |
| `contact` | the sender's signed ContactV2 |
| `recipient_account`, `recipient_device`, `recipient_credential`, `recipient_contact` | the recipient's account, device and fingerprints |
| `id` | the transport message UUID |
| `profile` | `account-id-intro-v1` |
| `channel` | the channel above |
| `ciphertext` | base64 of the Olm message (pre-key or normal) |
| `signature` | device-auth signature over the transcript below |

```text
LP("paranoid-sender-intro-v2", sender_contact_fingerprint,
   recipient_account, recipient_device, recipient_credential_fingerprint,
   recipient_contact_fingerprint, id, profile, channel,
   SHA256(decoded_olm_message))
```

The receiver checks that the server-reported sender equals the signed sender
and that every recipient field is its own before decrypting. Olm opens a message at most 2000 places after the last one opened of its chain. One further on, where those between never came, is refused (`message_gap`), and the next message to that device begins a new Olm session, once for a chain and for at most three chains of one device, so that neither side comes to the 8 sessions with which it takes no new one. From then on the contact's messages go over it too; if the contact has the phone's [signal key](#signal-key), it gets the key again at once for this. What the contact sent before that stays lost. An app from before this does not begin one, but takes it.

## Plaintext (PlainV1)

Strict JSON `{v: 1, channel, realm, from, to, id, kind, body}` with the
optional fields `reply` and `forwarded` (see [reply and forward](#reply-and-forward))
and `album` (see [albums](#albums)) and, between [several devices](devices.md#what-travels), `devices`; `from`, `to`, `id`, `channel` and
`realm` must equal the authenticated frame.

| `kind` | `body` |
| --- | --- |
| `text` | non-empty string, at most 2048 UTF-8 bytes |
| `receipt` | `{target_channel, target_sender, target_id, target_inner_digest}` naming one of the receiver's own sent texts |
| `call` | call control, see [calls](calls.md) |
| `attachment` | an attachment descriptor, see below |
| `reaction` | `{target_id, target_author, emoji}`, see [reactions](#reactions) |
| `read` | `{read_through}`, see [read](#read) |
| `edit` | `{target_id, text}`, see [edit and delete](#edit-and-delete) |
| `delete` | `{targets: [{id, author}]}`, see [edit and delete](#edit-and-delete) |
| `pin` | `{targets: [{id, author, album?}], pinned, stamp}` or `{clear: true, stamp}`, see [pins](pins.md) |
| `group` | a group control (a welcome, a key share, a history share or a request for a key), see [groups](groups.md#controls); it has no receipt and makes no conversation |
| `delivered` | `{delivered}`, only with `devices`, see [several devices](devices.md#what-travels) |
| `signal_key` | `{signal_key}`, see [signal key](#signal-key) |
| `team_consent` | a request `{openai?, ask?}` or an answer `{openai, applied, ask?}`, see [team consent](team-consent.md) |

A receipt means the peer device decrypted and stored the text. It does not
mean the text was read: that is a [`read`](#read). Receipts are not acknowledged. For an attachment the
receipt means more: the peer downloaded the file and checked its digest; it is held back until then.

## Reply and forward

A `text` or an `attachment` may carry two optional PlainV1 fields; any other
kind with either of them is `unsupported_message`. Code:
`crates/core/src/context_v1.rs`.

| Field | Value |
| --- | --- |
| `reply` | `{id, author, snippet, kind?}`: the message this one answers |
| `forwarded` | `{from}`: the message was forwarded |

`reply.id` is the canonical UUID of the quoted message and `reply.author` the account of its
author, which must be the sender or the recipient of this message. `snippet` is the start of
the quoted text or caption, at most 200 UTF-8 bytes, cut on a character boundary, without
control characters other than line breaks and tabs. `kind` is present when the quoted
message is an attachment (`photo`, `video`, `file`, `voice` or `round`); `snippet` may then
be empty, otherwise it may not. The quote travels with the reply, so it shows even where the
quoted message is gone. The sender's core builds it from its own history: `send_v2` and
`send_attachment_v1` take `reply_to` `{id, mine}`, the quoted message's ID and whether this
phone's account wrote it (an ID names a message only together with its author, since the
contact may send an ID this phone already used), and a message that is not in the
conversation is refused with `unknown_reply_target`. The person's own attachment is in the
history only once its upload has finished; before that, `reply_to` also carries `pending`
`{snippet, kind}` (its caption and kind as the phone knows them) and the core quotes those.
They are the sender's own words; the receiver shows such a quote as unverified until the
attachment itself is on the phone, and then from the attachment. `send_v2` also takes an
`id`, a canonical UUID (else `invalid_message_id`) the engine stored before asking: a text
of this phone's account that has it already, a deleted one included, is refused with
`duplicate_message`, so a text asked for again after a crash goes once. With `hidden` (the
line of a file the person deleted here while it waited) it goes to the contact and leaves only a tombstone here.

`forwarded.from` is the name of the original author as the forwarding phone
showed it (a nickname), at most 64 bytes without control characters, or
empty. It is the forwarder's statement, not a proof: the receiver cannot
check it. A forwarded attachment is a new attachment: the forwarding phone
encrypts its own copy of the file under a new key and uploads it again,
because the server keeps an object only until it is downloaded. A message
that was forwarded again keeps the first `from`.

The receiver stores both fields with the history entry. The engine shows a
quote from the quoted message itself when that message, by ID and author, is
in the conversation on the phone (`ReplyQuote.verified`); a sender cannot put
other words into the person's own message that way. A quote of a message the
phone does not have shows what the reply carries, marked as unverified, and
the apps do not attribute it to anyone. An app version
without them refuses such a message as `invalid_plaintext`.

## Reactions

A `reaction` puts the sender's emoji on a message of the conversation, or
takes it back. Code: `crates/core/src/reaction_v1.rs`.

| Field | Value |
| --- | --- |
| `target_id` | the canonical UUID of the message reacted to |
| `target_author` | the account of its author: the sender or the recipient of the reaction |
| `emoji` | one of the listed emojis, or empty to take the sender's reaction back |

The emojis are a fixed list of 75 in `REACTION_EMOJIS`
(`crates/core/src/reaction_v1.rs`); the engine gives it to the apps as
`reaction_emojis()`, in the order they show it, the six of the quick row
first. Anything else is `invalid_reaction`, so a reaction never carries
free text. Each party has at most one reaction on a message: a later one
replaces it, in the order the receiver accepts them.

The history entry of the target keeps the reactions as `reactions`, a map
from account to emoji. A reaction is not a history entry of its own, gets
no receipt and carries neither `reply` nor `forwarded`. The receiver refuses
a reaction to a message that is not in the conversation as
`unknown_reaction_target`, as the sender's `react_v1` does; `react_v1`
`{account, target: {id, mine}, emoji}` also refuses a reaction that would
change nothing (`reaction_unchanged`). The sender's own reaction shows at
once, before the envelope is sent. Like a call control, an accepted
reaction keeps no row in the replay ledger (the cursor alone refuses it
again). The envelope asks for no push wake
(`wake: none`): the other phone learns of the reaction when it next reads
its inbox. An app version without reactions refuses the message as
`invalid_plaintext` and shows nothing.

## Edit and delete

An `edit` replaces the text of one of the sender's own messages, or the
caption of its attachment; a `delete` deletes messages of the conversation
for both phones
(ADR-0032).
Code: `crates/core/src/edit_v1.rs`.

| Kind | Body |
| --- | --- |
| `edit` | `target_id`: the canonical UUID of a message the sender wrote; `text`: its new text (1..2048 bytes) or caption (0..1024 bytes without control characters other than line breaks and tabs; empty removes it) |
| `delete` | `targets`: 1 to 50 distinct `{id, author}`, each a message of the conversation named by its UUID and the account of its author, the sender or the recipient |

Either person may delete any message of the conversation for both. Like a
reaction, neither is a history entry, gets a receipt, keeps a row in the
replay ledger, carries `reply` or `forwarded` or asks for a push wake
(`wake: none`). An app version without them refuses them as
`invalid_plaintext`; the engine sends them only when `SEND_EDIT_DELETE` is
on (`crates/engine/src/lib.rs`), as it is.

The receiver applies an edit to the sender's own message only
(`unknown_edit_target` otherwise); a forwarded message or a text that does
not fit is `forwarded_message` or `invalid_text`. History entries count their
edits (`edits`, `Message::edits` in the engine), which tells the apps a
message was edited. A later edit replaces an earlier one in the order the receiver
accepts them.

A deleted message becomes a tombstone (`deleted`): its ID and author stay,
its text, caption, quote, reactions, forwarded name, time and delivery marks
go, so it is smaller than the message, and the engine never shows it. A late edit, reaction or the message itself, when its
deletion came first, changes nothing; such a message is taken without a
receipt. A deletion that names a message the phone does not have leaves a
tombstone too (`absent`, until the message comes); a conversation keeps at
most 1024 of those in schema 3, the oldest going first (schema 5 has no such number; the 16 KiB of an unanswered sender hold in both). A deletion alone does not make
a conversation of a contact that wrote nothing else. A reply that quotes a deleted message loses the quoted
words (`quote_deleted`, `ReplyQuote::deleted`), also when it arrives later; of a chat deleted whole, the phone knows that of the last 32 messages, and shows the quote of an older one as not verified (ADR-0079).
A deleted message is not unread, cannot be reacted to, replied to or
reported, and a received attachment deleted before its download is never
downloaded and gets no receipt; the engine tells the server `received`
for it all the same, naming the message's author as `sender`, so the server
frees the object at once and only if that author sent it. A server older
than release 26 refuses `received` with `sender`; the engine does not send it
again without it, and the object stays until it expires there. The engine erases the local file of a
deleted attachment and, for the sender's own attachment deleted for both,
gives its server object up with `cancel`
([transport](transport.md#attachments)); the tombstone keeps the
descriptor until then (`erase`, `cancel`) and the engine reports what it did
with `cleanup_done_v1 {done: [{account, id, mine, erased, cancelled}]}`,
at most 1024 in one, so a task
that came meanwhile stays. A local copy that another message or an upload
still uses is kept, and a downloaded object whose `received` had not reached
the server is still confirmed without the file.

The sender's core takes `edit_v1 {account, target: {id, mine}, text,
now_ms}` and `delete_v1 {account, targets: [{id, mine}], for_everyone}`. An
edit is refused for another's message (`not_own_message`), one that is not
there or deleted (`unknown_edit_target`), a text unchanged
(`edit_unchanged`), an item of an album that is not its lead
(`album_not_lead`, below) and 48 hours after the message was written by the
phone's clock, or for a message without a time (`edit_too_late`); the
receiver does not check the time. A deletion names 1 to 100 messages that are
there and not deleted (`unknown_delete_target`, `invalid_delete`); for both
phones it goes as one `delete` per 50, otherwise nothing is sent. A message
that was queued is sent all the same: it is already encrypted, and the
deletion follows it. The sender's own edits and deletion show at once, each
noted with what it replaced and the envelope that carries it (`pending`,
oldest first). An acceptance settles that change and the earlier ones; a
deletion accepted becomes a tombstone as above. Refused for good
(`refused_v2`), that change and the later ones go and the message is as
before them, with the reactions and receipts it got meanwhile; an edit the
contact made meanwhile is kept for that case too. A deletion that arrives
from the contact meanwhile stands. Deleted on this phone only, the person's
own attachment that is still uploading is hidden, uploaded and then deleted
here; deleted for both, it is held back and given up once the server took
the `delete`, which names its ID all the same (a refusal resumes it). Either
way its ID is named in `delete_v1` (`unsent`), since an answer may quote its
caption: here at once, for both once the deletion is taken. Deleted here, it
is remembered (`unquoted`, the last 128), so an answer still waiting to be
sent does not quote it again. An answer that
waited for its own upload and whose quoted message was deleted meanwhile
goes without its quote. A sender whose `edit` or `delete` the server refuses
because the contact's phone was replaced (`recipient_retired`) ends it as
refused too, and once the server has refused a linked conversation for good
(ADR-0033), nothing
more is sent to it: every edit and deletion still queued for it ends as
refused at the next flush. A conversation that is not linked to a person
is recorded as refused all the same (`recipient_retired`,
`recipient_removed`); from then on nothing is sent to it: what is queued
waits unsent, a text staying in the history as not accepted, its edits and
deletions end as refused, an attachment not yet uploaded ends as failed
(`recipient_refused`), and it is neither written to nor reacted to (`no_route`, `Servers::route_ready`) nor called. While the contact is blocked on this phone its queue waits whole, as any blocked contact's does, until the block is lifted. A refusal `recipient_retired` that is
recorded is not a failure of the connection: the phone stays online with
that server for the other contacts and for calls. One that could not be
recorded fails the flush on this phone's storage and is met again. One the server had taken while its answer was
lost is ended this way too, so its message shows again on this phone
although the contact's phone may have applied it.

Each entry has a `revision` that changes with every change of its text and
never repeats, also when a refused edit is undone. A report quotes a message
as the screen showed it: an app names each quoted message with the
revision its screen showed (`ReportPick::version`), and one edited or
deleted since refuses the report with `report_changed`, so the app shows the
screen again. A name without a version quotes only a text never edited. A
pending report whose texts changed is reviewed and sent under a new ID.

A deletion may use the reserve a snapshot keeps for refusals: it is what
frees a full one. The dialogs list the queued envelopes that carry this
phone's own edits and deletions (`changes`).

## Read

A `read` tells the contact that the person read the conversation on this
phone up to and including the message `read_through`, one of the
receiver's own messages (a canonical UUID). The receiver sets `read: true`
on that history entry and on every earlier one of its own that the
contact's phone confirmed with a receipt; a message it never took (dropped
while the receiver was blocked there, refused) does not turn read. The
apps show read messages with blue ticks; the engine gives a message as
read only once it is delivered too, so a file the contact saw as a card
and has not downloaded stays at one tick. A `read` that names an earlier
message than one before changes nothing. A message that is not the
receiver's own in the conversation is `unknown_read_target`, a malformed
ID `invalid_read`. Code: `crates/core/src/read_v1.rs`.

Each conversation keeps this phone's read mark: `through`, the contact's
newest message read here, `elsewhere`, the server's sequence read up to on
[other devices](devices.md#receiving), and `at_ms`, the client's clock when it
was last read. The view gives each dialog `unread`, the number of
the contact's messages the mark does not cover, and `read_ms`, its time; the apps also count a missed call after `read_ms` as unread (on Android by when the phone learned of it, which may be long after the call, missed calls). The
apps move the mark with `read_v1 {account, through, now_ms, seen_ms,
notify}` when the conversation is on the screen with its newest message,
and when the person marks the chat read in the chat list («Mark as read»,
which reads what the list shows of it):
`through` is the contact's newest message (absent when only the time
moves, for a missed call) and must be one of the contact's messages
(`unknown_read_target`); `seen_ms` is that same time of the newest missed call
shown, so the mark's time is never earlier than what was seen, also when
the phone's clock went back. The time never moves back.

With `notify`, a mark that moves forward owes the contact a `read`, except
while the contact is blocked. It is queued at once, or, while the
contact's outbox is full, kept owed (`owed` in the mark) and queued when
an envelope to that contact leaves the outbox; the local mark is stored
either way, also when the snapshot has no room left for the envelope. When the message goes with a deleted chat meanwhile, the owed `read` still names it (`owes`). The engine sends reads only when `SEND_READ_RECEIPTS` is on
(`crates/engine/src/lib.rs`), as it is. An app version without read
receipts refuses a `read` as `invalid_plaintext`, counts it as a refused
incoming message and says so, and the phone cannot tell which version its
contact runs: the first builds with read marks showed the receipts they
got and sent none.

A new conversation starts with an empty mark: everything it receives is
unread. Conversations stored before read marks have none (`read_ms` is
null and nothing is counted). `read_start_v1 {now_ms}`, which the engine
runs when its message loop starts, gives each the contact's newest message
so far; a snapshot too full for that still starts its loop and tries
again at the next start. A received text or attachment, and a first
`read_v1`, start from the same mark, so old history is never counted or
reported as read.

Like a reaction, a `read` is not a history entry, gets no receipt, keeps
no row in the replay ledger, carries neither `reply` nor `forwarded` and
asks for no push wake (`wake: none`). Read marks and receipts are for
conversations with one contact; groups do not have them.

## Signal key

A `signal_key` hands the contact the key this phone seals its typing,
online and last seen signals with for it
(ADR-0039,
[signals](signals.md#sealing)): `signal_key` is 32 random bytes in
canonical base64 (`invalid_signal_key` otherwise). Code:
`crates/core/src/signal_key_v1.rs`.

The key goes only from a phone that takes part in signals: the state's
`signals`, set by `signals_v1 {on}` and off until then; the engine of a
build that takes part (`TAKE_PART_IN_SIGNALS`) sets it at each start. It is made for the
conversation and owed to the contact once the person sent it something of
their own while the phone takes part: a text, an attachment, a reaction,
or a call control that starts (`knock`) or answers (`answer`) a call. A
phone that does not take part records nothing of it, so its snapshot keeps
the shape an older build reads until a contact's key comes; a snapshot
with keys does not load in a build without signals. A receipt, a `read` or
another automatic message never makes it owed, so a stranger who writes
first gets no key until answered. An owed key is queued right after the
own message, unless the phone does not take part, the contact is blocked,
a key already waits in the outbox, the outbox is full or the snapshot is
within 8 KiB of its growth limit: it then stays owed, and goes with the
next own message, when the block is lifted, when the contact's key comes,
or when the server takes any envelope of that contact. `signals_v1 {on: false}` takes a queued key back out of the outbox
and leaves it owed. A contact that does not know this phone yet takes a call's `knock` on a hidden channel, which its own answer to the knock makes a conversation (ADR-0060) and refuses any other call control (`unknown_call_peer`); a phone of an earlier build
refuses the call and the key behind it (`unknown_call_peer`, `unknown_signal_peer`), so
a key that went before the person's first text or attachment to the
contact (with calls or reactions) is owed again, the same key, with that
first one while no key of the contact came: queued after it, or once a copy
still waiting left the outbox.

A conversation is one phone of the contact, so it keeps one contact key:
the first that came, also from a blocked contact (it shows nothing). A
later key from the same phone changes nothing. When the contact's first
key comes to a phone whose person already wrote to the contact (an own
message above, or a text or attachment queued before keys existed, also
one deleted since), the phone owes it its own key again, this once: the
contact's app may not have known signals when it first came. While the
earlier key still waits in the outbox, the owed one is queued anew once
the server took that. A replaced phone is
another conversation with keys of its own; `signal_keys_forget_v1
{account}` forgets the keys of a conversation that is no route for good,
takes a queued key back, and no key is made, sent or kept for it again
(the history stays); so does `refused_v2` of any envelope of that contact
(on a phone that takes no part and holds no keys it records nothing),
whose recipient can never read again. A `signal_key` from a sender this phone has no channel
with is refused (`unknown_signal_peer`): a key alone never makes a sender
known.

The view gives each dialog `signal_key`, this phone's key once the server
took an envelope that carried it (`accepted_v2`), and
`contact_signal_key`, the contact's; both are null until there is one. A
live signal is signed only to a contact whose `signal_key` the view names
(`no_signal_key` otherwise): before that, the contact could not open it.
The view's `signal_key_envelopes` lists the `signal_key` envelopes in the
outbox, so that the engine tells the message an operation queued from the
key that went with it; `signal_key_accounts` lists every conversation,
hidden ones included, where `signal_keys_forget_v1` would change
something: one that holds a key of either side and, on a phone that takes
part, any whose keys are not forgotten yet (forgetting them then marks the
conversation, so a key the contact sent before it left, coming late, is not
kept).
Like a `read`, a `signal_key` is not a history entry, gets no receipt,
keeps no row in the replay ledger, makes no conversation and asks for no
push wake (`wake: none`). An app version without signals refuses it as
`invalid_plaintext` and counts it as a refused incoming message.

## Attachments

An attachment (ADR-0019)
is a file encrypted on the phone, uploaded as an object
([transport](transport.md#attachments)) to the server that carries the
conversation, and announced by a PlainV1 message of kind `attachment`. Code:
`crates/core/src/attachment_v1.rs`, `crates/engine/src/attachments.rs`.

Encryption: the sender picks a random 32-byte key. The file is padded with
zero bytes to `padded`: the next multiple of `2^max(12, bits(size) - 5)`,
where `bits(size)` is the bit length of the file size, so padding stays
below 1/16 of the file. The padded plaintext is cut into 1 MiB chunks, and
chunk `i` of `n` is sealed with ChaCha20-Poly1305 under the key, the 12-byte
nonce `0x00000000 || u64be(i)` and the authenticated data
`LP("paranoid-attachment-v1", object, i, n, padded)` (numbers in decimal).
`digest` is the SHA-256 of all sealed chunks in order. It identifies the
encrypted object; the key comes with it in the authenticated descriptor.
ChaCha20-Poly1305 is not key-committing, and the protocol does not rely on
it: a sender could make one ciphertext open under two keys, which shows
different content to different recipients, as the sender can anyway. The
engine names a local copy after both key and digest, so a descriptor never
shows a file made with another key. The engine copies the app's file, or links the app's own copy made for this send (`AttachmentDraft.take`) where the file system allows; the app's file stays either way.

An app sends `capable` ([transport](transport.md#attachments)) to its server
once per session; a sender's reservation for a recipient whose app has not
is refused before the upload.

The body of an `attachment` message, strict JSON:

| Field | Value |
| --- | --- |
| `object` | the object ID; it must equal the message `id` |
| `key` | padded base64 of the key |
| `digest` | lowercase hex |
| `size` | bytes of the file, 1 to 1073741824 (ADR-0050) |
| `padded` | as above |
| `kind` | `photo`, `video`, `file`, `voice` or `round` |
| `mime` | media type, 1..127 printable ASCII characters |
| `name` | optional, `file` only: at most 255 bytes, no `/`, `\` or control characters |
| `duration_ms` | optional, `video`, `voice` or `round`: at most 15 minutes for `voice` and 60 seconds for `round` (each plus 999 ms), 3 hours otherwise |
| `width`, `height` | optional, together, `photo`, `video` or `round`: 1..16384 |
| `preview` | optional, `photo`, `video` or `round`: padded base64 of a JPEG of at most 1024 bytes |
| `waveform` | optional, `voice`: padded base64 of at most 64 bytes, one per bar |
| `caption` | optional: 1..1024 bytes without control characters other than line breaks and tabs |

The receiver stores the descriptor in its history with the caption as the
entry's text. An attachment of up to 20 MiB downloads by itself, a larger one, and any from [an archive](archive.md#reading-an-archive), on a tap
(`Engine::set_auto_download`, or `Servers::set_auto_download` for every server, changes the limit; the team bot of ADR-0035
sets 0 and fetches only what it accepted). A tap is kept across restarts until the file is here or fails or its message is deleted. `Servers::downloads` (`DownloadSummary`) counts in `files` the requests that can come now, names in `held` those of a blocked chat, whose download stops until the block goes, and in `came` and `failed` those that ended with and without their file since the engine was opened; a server that cannot be read counts as it was read last. A file that came stays in `files` until its receipt and `received` went, 15 seconds at most.
It fetches every chunk, opens each one, checks `digest` over
the sealed chunks, cuts the padding, stores the file, queues the held-back
receipt and tells the server `received`. A chunk that fails to open or a
wrong digest fails the download for good. An app version without
attachments refuses the message (`unsupported_message`).

## Albums

The core reads and keeps the album an item belongs to
(ADR-0042); both apps show
an album's items as one bubble (Android client,
iOS client), and both send them (`SEND_ALBUMS`).
An `attachment`
message of kind `photo` or `video` may carry the optional PlainV1 field
`album`, an object of exactly `{id, index, count}`: `id` is a canonical
random UUID (version 4, RFC 4122 variant) that names the album,
`index` the item's place from 0 and `count` the number of places, 2 to 10,
with `index < count`. `count` is an upper bound: a place may stay unused.
`album` on any other message or kind is `unsupported_message`, and one out
of this shape (an explicit `null` too) `invalid_album`; the sender's `send_attachment_v1` takes
`album` and refuses it the same way. Code: `crates/core/src/context_v1.rs`.

The receiver checks only the shape and stores `album` with the history
entry; a deleted entry keeps none, except this phone's own lead (below). A stored `album` that is not an object
of the three fields with fitting values (`null` too) makes the state
unreadable (`invalid_state`). The engine gives it to the apps as
`Message.album`, also for the person's own uploads still going.

Each start of the engine tells the server once that this app reads
albums: the core first stores a mark in the account's state
(`albums_declared_v1`), which any build from before the mark refuses as
`invalid_state`, also one that already reads `album`, and signs the
attachments operation `albums_capable` only once the mark is there (`albums_not_declared` before). A server
without attachments is not asked; one that refuses the operation, or a
state too full to take the mark (`local_state_full`), is not tried again
until the next start, and nothing else changes.

Files over 100 MiB (ADR-0050) are told the same way: the core stores `large_declared_v1`, which a build from before it refuses as `invalid_state`, and signs `large_capable` only once it is there (`large_not_declared` before); a server then keeps the objects this phone sends 7 days, as the apps tell the person ([transport](transport.md#attachments)). The engine takes a file of up to 1 GiB (`too_large` above) and reserves an object padded above 104857600 bytes with `large: true`; a server that refuses that as malformed (`400`, an older server) fails the upload as `too_large`, while the network or a `5xx` other than `507` keeps it waiting as for any upload. A recipient whose app has not said it fails the upload as `recipient_large_unsupported`, before any byte goes.

The app gives an item's album with the `AttachmentDraft` (`album`); the
engine refuses one on another kind, or out of shape, as `invalid_album`
before it copies the file, and keeps it in the item's upload record. The
answer to the item's first `create` is kept with it (`albums`), and the
first such answer for any item of an album decides the album, by its
`id`, in the same write; while the first item's reservation failed for now or
its answer is not stored, the other items of its album wait. The item's message carries `album` only when
both say the recipient's app reads albums; otherwise it goes as an
ordinary photo or video. A new reservation (the old one expired) replaces
the item's own answer, never the album's. The app closes an album with
`finish_album(id)` once it handed over the last item or the pick
stopped; the decision goes once the album is closed and no upload of it
is left, or, when it never was closed, a day after it was made and no
upload of it is left. Code: `crates/engine/src/attachments.rs`.

The caption of an album is edited on one item only, its lead. The
sender's core marks the lead in its own history entry (`album_lead`,
never sent): the item at the place the app names
(`AttachmentDraft.album_lead`, passed on as `album_lead` of
`send_attachment_v1`), otherwise the first item of the album to enter
the history, and never a second item once one led. The engine names the
place of an item given a caption or a reply, keeps that place with the
album's decision (`lead`) and gives it to every item of the album handed
over later, also once the lead's upload is gone, so the lead stays the
item with the caption also when a later item goes first; an item with a
caption or a reply at another place than the named one, a named place
outside `count` or other than the one kept, a caption or reply on an
item of an album whose earlier items went without a named place, or a
named place without `album` is `invalid_album`, before the file is
copied. A deleted
lead keeps its `album` and the mark, also while its deletion waits, so
no other item of the album becomes the lead: the contact may still have
its caption. `edit_v1` of an item of an album that is not its lead is
`album_not_lead`, and the engine gives such an item `editable` false. A
receiver marks no lead and applies an edit of any item as before. Code:
`crates/core/src/clean_service.rs`. Builds from before the mark refuse a
state that holds it (`invalid_state`, as `Entry` refuses unknown fields),
so once a lead is marked, and as a rule once albums are sent, an app or
the bot is never rolled back past the build that writes `album_lead`.

Builds send albums since `SEND_ALBUMS` in `crates/engine/src/lib.rs`
was turned on (`albums_sending()` for the apps), after the builds that
read albums (Android 79, TestFlight 35) reached testers. An item still
carries `album` only when the recipient's app told its server that it
reads albums, so an older app, or one on a server without the operation,
gets ordinary photos. With `SEND_ALBUMS` off
the engine drops `album` from a draft and sends the item as an ordinary
one, and `finish_album` changes nothing.

## Client state rules

- The core encrypts, then the platform stores the new state and the exact
  frame before any network call. A retry sends the same bytes; a frame is
  never re-encrypted or re-signed (a message [by device](devices.md#messages-in-the-client-core) that was set aside is).
- An incoming message is applied atomically: either the whole result (Olm
  state, history, receipt, cursor) is stored, or none of it.
- A contact has no trust level and there is no in-person key comparison
  (ADR-0025). The
  first keys seen for an account are pinned; contacts found by nickname are
  also bound to the owner key by the directory proof (see
  [identity](identity.md#directory)). A phone has
  places for 500 conversations per server account (`contact_limit`); a deleted chat, a blocked contact and a sender not answered yet take none. Of senders not answered it keeps 64, up to 16 KiB from each (`unanswered_limit`), and the oldest
  leaves for a new one; the «ParanoID Team» bot gives every sender a place at once. A deleted chat keeps its keys and no history (ADR-0079).
- Blocking a contact suppresses its messages and receipts and keeps its keys.
  What was already queued for it is not sent while the block stands and
  leaves if the block is lifted. The block is read from the
  same stored state the queued message is signed from, and again before a
  message the server's ingress limit turned away is sent again, so a
  message that was not yet signed, or not yet repeated, when the user
  blocked the contact stays on the phone. A request already on the network
  cannot be taken back. Texts and receipts are held; call controls still
  queued for the contact are dropped by the block itself, in the same
  stored update as the flag ([calls](calls.md#call-rules)). The keys of a
  shared group are no part of the conversation: they are still taken from
  the contact's phone, and go to it as far as they can without costing
  what is held ([groups](groups.md#controls)).
- A block can always be lifted: the size limits below count a blocked
  contact as if it were not blocked, so the one byte the flag needs to go
  back is kept, also in a snapshot at its limit.
- The local state is a versioned sealed snapshot (core schema 3 inside the
  client engine's version 4 wrapper). Older formats are refused, not migrated.
  The core can also work on schema 5, the same state with its messages, and what stands beside them (what waits for a message that is not here, a group's sessions, the pins), in rows its caller keeps (ADR-0080). The engine reads and writes such a state through its database (engine); no phone stores one.
- The sealed snapshot, the version 4 wrapper with the core state inside,
  holds at most 8 MiB. The core keeps the state 1 KiB below that, room for the wrapper (realm, pin, token).
  Anything that grows the state (texts, contacts, keys, receipts, queued envelopes) must also leave 80 KiB free ([device lists](devices.md#in-the-client-core) 64);
  an operation that would not is refused with `local_state_full`. An incoming message that would not is not refused:
  `receive_v2` fails with that code and stores nothing, and the message and all behind it wait on the server, at most the time of [every message](transport.md#session-operations)
  (ADR-0074, "Moving" 2). One that makes the state no larger is taken; a group's frame whose
  key has not come is refused (`group_key_missing`), since the key may stand behind it. The engine says that messages wait
  (`Engine::chats_full`), stays online, and asks again when the state got smaller, at a start or a catch-up, and after pauses from a second (off the screen from a minute, whatever got smaller, so that a push wake does not read on by itself) to ten minutes. The last 64 KiB are kept for refusals for another reason, always stored with their cursor.
  The refusal log keeps the last 64 notices. If a snapshot written before this rule
  has no room left, room for the count and the cursor, with 16 bytes to
  spare for their next digit, is taken first from the oldest notices (the
  new one included) and then from the oldest entries of the replay ledger, except those of attachments whose receipt waits for the download.
  History, keys, contacts and queued envelopes are never given up, so
  a snapshot at the limit that has never received a message cannot record
  the refusal or pass a repeat over: `receive_v2` fails with `local_state_full` as above.
- A conversation has no limit of messages. Whenever the core reads a state it drops the entries of the replay ledger but those of attachments whose receipt waits for the download and the newest 64 others of all contacts. An entry only tells an exact re-delivery from a conflicting one: every other envelope at or below the cursor is an error of the server (`conflicting_replay`) and changes nothing. A message the phone has, by its entry or in the history, that comes under a new sequence moves the cursor on and changes nothing else (`exact_duplicate`), so what follows it is received; if its entry shows other bytes under the same ID, it is counted as refused. A message refused because its sender was blocked stays refused when it comes again, also after the block: it is known by the record of its refusal (sender, ID and exact bytes), of which the phone keeps the last 64, fewer in a snapshot with no room for them. What leaves no entry and no place in the history (a reaction, a receipt, a call control) is known by its Olm message key, which can be used once: a message whose key is used up moves the cursor on in the same way and is not counted as refused. That needs its chain, of which Olm keeps the newest five of a device: the engine sends what waits for a recipient in order, so nothing newer comes before a repeat. A message that others of its chain overtook is passed over too once its kept key made room for newer ones (Olm keeps 40 of a chain): nothing tells it from a used one. The engine says so in its reads (`repeats=1`, [transport](transport.md#session-operations)), which the core signs, for a session or without one, only once the state has the mark `repeats_declared_v1` that a build from before it refuses (`invalid_state`; `repeats_not_declared` before), so the server's flag never outlives the build that set it, to a server whose `GET /health` announced `"repeats":"repeats-v1"` in this run of the message loop; it asks no `/health` for that, so a read before the first answer of a run goes without, which changes nothing: the server keeps what one read said. A read refused with `400` goes again without it, and none more says it in that run.
  It drops what a receipt is checked against once the message is delivered or deleted for good, but never below two in all, from which `wrote` is read. A receipt of such a message is taken and changes nothing; one of a message the phone does not know as its own is refused (`unknown_receipt`). Of each kind a contact has at most 1000 in schema 3: further attachments of theirs are then refused (`invalid_or_full_inbox`), while an own text or attachment takes the place of another one that left the outbox and waits, since a message nobody fetched never gets a receipt. A receipt of a message the server took that lost its place still marks it delivered, on the word of the contact alone: there is no digest left to compare. In schema 5 what a receipt is made from or checked against is in its message's row, and there is no such number. So there the ledger keeps the newest 64 entries alone, and an attachment that waits for its download is known, as any message, by its place in the history.
- The sizes above are those of the core's own encoding, which the client
  engine stores unchanged on every platform.
