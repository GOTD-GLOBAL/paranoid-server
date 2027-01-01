# Pins

A `pin` pins or unpins messages of the conversation for both phones, or
unpins every one
(ADR-0054). Code:
`crates/core/src/pin_v1.rs`; groups differ as [below](#groups) says.

| Field | Value |
| --- | --- |
| `targets` | 1 to 20 distinct `{id, author, album?}`: a message by its canonical UUID and the account of its author, the sender or the recipient; with `album: true`, `id` is the ID of an album ([albums](messaging.md#albums)) and the target is the whole album |
| `pinned` | `true` to pin the targets, `false` to unpin them |
| `clear` | `true` instead of `targets` and `pinned`: unpin every message |
| `stamp` | 1..2^53: one more than the greatest stamp the sender's conversation holds (a Lamport counter) |

A `pin`'s body is read only as a `pin`, whatever another kind's body it
would also read as. A body of another shape (`{}`, a missing `pinned` or
`targets`, another field, a field twice, `null`, a list for an object,
`album` other than `true`, `clear` other than `true`) makes the message
`invalid_plaintext`; one in shape but out of these bounds (no `stamp`, a
stamp of 0 or above 2^53, no target or more than 20, a target twice, an
author who is neither party, a target ID that is no version 4 UUID, an
album ID that is no random one) is `invalid_pin`. Like a reaction, a `pin` is not a history
entry, gets no receipt, keeps no row in the replay ledger, carries neither
`reply` nor `forwarded`, asks for no push wake (`wake: none`) and alone
does not make a conversation. An app version without it refuses it as
`invalid_plaintext` ([messaging](messaging.md#plaintext-plainv1)).

Each operation has a key: its `stamp`, then the account that sent it, then
the target's place in `targets`. The conversation keeps one record per
message ever pinned, pinned or not, with the key that set it (`pins` in the
conversation's state); an operation changes a record only under a greater
key, so both phones come to the same pins whatever order the operations
arrive in. A `clear` is kept as a floor: every record under a smaller key
counts as unpinned, and an operation under a smaller key changes nothing. A
pin of a message the phone does not have is kept and shows once the message
is there; such records are at most 1024 in schema 3, an unpinned one dropped first, the
smallest key first, and an operation on a message the phone does not have
under a key at or below the greatest dropped one changes nothing. A
deletion, for both phones or on this one, does not change the records: the
deleted message is just not shown. Whether the history holds a message is
judged, for an entry this phone's own change waits on, by the entry as it
was before that change; the records are brought back within their bound
whenever the history may have stopped holding one (a deletion here or by
the contact, the server's answer to an own one). The greatest stamp
received is kept (`clock`), so the next own one is greater; at 2^53 the
phone can no longer pin there (`pin_stamp_exhausted`). A stored state with
a stamp or clock above 2^53 is `invalid_state`.

A pin that turns a message from unpinned to pinned adds a line «… pinned a
message» for its first target (`lines`, at most 100, the oldest going
first), with who pinned, the phone's time and the message then last in the
chat (`after`). A line is no history entry: it is not unread and takes no
reaction, reply or report.

The dialogs give the apps `pins`: `pinned`, the pinned messages the phone
shows, oldest key first, each `{id, author, album, by, pending, local_ms}`
(`by` is who pinned it, `pending` that this phone's own operation waits for
the server, `local_ms` the phone's clock when the operation that pinned it
was taken: applied, or made here while it waits; 0 when unknown), and
`lines`, the lines of messages the phone shows. A line's `after` is given as
the chat shows it: a message deleted since, also one that an
[archive](archive.md#restoring) has no more, is replaced by the nearest
message before it in the history that the phone shows (none when there is
no such message), and the line is marked `after_deleted`, so that a chat
joining several conversations can place it by its time instead; one the
history no longer holds stays as it is.

The sender's core takes `pin_v1 {account, targets: [{id, mine, album?}],
pinned, now_ms}` or `pin_v1 {account, clear: true}`. A target must be a
message the phone shows, its own one accepted by the server, and an album
only whole: an item of an album is not a target of its own, and neither is
an own upload deleted here while it went (`unquoted`), which the phone does
not show either (`unknown_pin_target`). Targets already as asked are left out, and nothing
to change is `pin_unchanged`; a pin that would make the pins the phone
shows there more than 20 is `too_many_pins`. `clear` unpins every pin in
force, also one of a message the phone does not show (deleted here); with
none it is `pin_unchanged`. A hidden channel to a group co-member is no
conversation to pin in (`verify_peer_first`). The operation is kept apart
(`pending`) and shows at once on top of what the server took; the server's
acceptance applies it as the contact's phone does, with its line and the
time `now_ms`; a refusal for good drops it and changes nothing else, so
what came from the contact meanwhile stands. Its envelope is listed in
`changes`, as edits and deletions are.

## Groups

A group's `pin` (`{targets: [{id, author}], pinned}` or `{clear: true}`)
carries no `stamp` and no `album`, and the author of a target is the
member's identity. A body out of shape or out of bounds, also one with a
field twice, is `invalid_group_plaintext`.

- It is accepted, as a `profile` is, only from a confirmed author who was
  administrator at the change the frame's `head` names
  (`group_pin_refused`); one that names a head this phone has not read
  waits for the chain ([groups](groups.md#plaintext)). Read from the stored
  history it applies as a live one.
- Its key is the frame's sequence on the server, the same on every
  member's phone, then the target's place in the list. The group's record
  (`pins`) keeps records, floor and lines as above, and keeps them when a
  member who left joins again. The history holds a message when the record
  has it or a deletion that waits for it (`tombstones`). A line keeps the
  pin's sequence (`at`); its `after` is the message last in the chat, of
  those the server took, up to that sequence, found each time the chat is
  shown. Lines stand in the order of their sequences whatever order the
  pins were read in, the smallest going first past 100, and one sequence
  makes one line. A pin shows, and so does its line, only for a message
  written before it (a smaller sequence): one that comes later under the
  ID it names, perhaps from a former administrator, is not pinned by it,
  and a later pin of it makes a line if the phone holds that message when
  the later pin is read; a message not come yet voids no record, so a
  later pin read before it makes no line. A sequence is taken only up to
  2^53 − 1, as for every group frame; a stored state with one above it is
  `invalid_state`. A `pin` frame asks for no push wake.
- The administrator's core takes `group_pin_v1 {group, targets: [{id,
  author}], pinned, now_ms}` or `group_pin_v1 {group, clear: true}`, with
  the refusals of `pin_v1` (`invalid_pin` for a request out of bounds) and
  `group_change_refused` for a phone that is not the administrator's, but
  one: with no pin known a `clear` still goes, since pins may be in force
  that the phone never read (a member of a group that hides its history
  holds none made before joining or while away); it is `pin_unchanged`
  only while an own `clear` waits for the server with nothing pinned
  after it. It shows at once above every sequence, in the order it was made, and is
  applied under the sequence `group_sent_v1` gives (without one it goes as
  if refused); read back from the stored history before that answer, its
  line takes the time it was made; refused for good it goes; on leaving the group one on its
  way shows no more. No pin while a hand-over waits for the server
  (`group_change_pending`), no hand-over while a pin is queued
  (`group_pin_pending`).
- The group's view gives `pins` as a dialog does, each pinned message
  `{id, author, by, pending}`.

## Engine

The client engine (`crates/engine/src/pins.rs`) gives the apps what the
core shows: `Conversation::pinned` and `pin_lines` (each pinned message by
ID, whether it is the person's own, whether it is an album, whether the
person pinned it and whether that waits for the server; a line also with
the phone's time, the message it stands after and whether the one it was
made after is deleted; a pinned message also with the phone's time it was
taken, by which an app can put first, in a merged chat, the conversation
whose newest pin in force this phone took last), and the same of a
group in `Group::pinned` and `pin_lines`, by the author's and the
administrator's nickname identities. A conversation the server refused for
good (ADR-0033: the refusals stored with the people, a link marked revoked,
a replaced phone, an upload's, or one kept in memory until recorded) is
`Conversation::refused`, read whether or not it has pins: it shows no
pinned messages, its lines stay, and pinning or unpinning there is
refused with `no_route` (with `Storage` when a place of those records
could not be read and none of the others names it). A refusal kept in
memory leaves it only once its record is written. `Engine::pin_messages`, `unpin_all`,
`group_pin_messages` and `group_unpin_all` ask the core for `pin_v1` and
`group_pin_v1` with the phone's clock and wake the message loop, which
sends them as it sends edits. A build sends pins only with `SEND_PINS` in
`crates/engine/src/lib.rs` (the apps read it as `pins_sending()`); it is
on, the app versions that read pins (release 91 and later) having reached
testers, and with it off each of those calls is refused with `pins_off`. Reading pins does not depend
on it.
