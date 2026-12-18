# Pins

A `pin` pins or unpins messages of the conversation for both phones, or
unpins every one
(ADR-0054). Code:
`crates/core/src/pin_v1.rs`. Groups do not take it yet: a group `pin` is
`invalid_group_plaintext`.

| Field | Value |
| --- | --- |
| `targets` | 1 to 20 distinct `{id, author, album?}`: a message by its canonical UUID and the account of its author, the sender or the recipient; with `album: true`, `id` is the ID of an album ([albums](messaging.md#albums)) and the target is the whole album |
| `pinned` | `true` to pin the targets, `false` to unpin them |
| `clear` | `true` instead of `targets` and `pinned`: unpin every message |
| `stamp` | 1..2^53: one more than the greatest stamp the sender's conversation holds (a Lamport counter) |

A body of another shape (another field, a field twice, `null`, a list for an
object, `album` other than `true`, `clear` other than `true`) makes the
message `invalid_plaintext`; one in shape but out of these bounds is
`invalid_pin`. Like a reaction, a `pin` is not a history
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
is there; such records are at most 1024, an unpinned one dropped first, the
smallest key first, and an operation on a message the phone does not have
under a key at or below the greatest dropped one changes nothing. A
deletion, for both phones or on this one, does not change the records: the
deleted message is just not shown. The greatest stamp received is kept
(`clock`), so the next own one is greater; past 2^53 the phone can no longer
pin there (`pin_stamp_exhausted`).

A pin that turns a message from unpinned to pinned adds a line «… pinned a
message» for its first target (`lines`, at most 100, the oldest going
first), with who pinned, the phone's time and the message then last in the
chat (`after`). A line is no history entry: it is not unread and takes no
reaction, reply or report.

The dialogs give the apps `pins`: `pinned`, the pinned messages the phone
shows, oldest key first, each `{id, author, album, by, pending}` (`by` is
who pinned it, `pending` that this phone's own operation waits for the
server), and `lines`, the lines of messages the phone shows.

The sender's core takes `pin_v1 {account, targets: [{id, mine, album?}],
pinned, now_ms}` or `pin_v1 {account, clear: true}`. A target must be a
message the phone shows, its own one accepted by the server, and an album
only whole: an item of an album is not a target of its own
(`unknown_pin_target`). Targets already as asked are left out, and nothing
to change is `pin_unchanged`; a pin that would make the pins the phone
shows there more than 20 is `too_many_pins`. The operation is kept apart
(`pending`) and shows at once on top of what the server took; the server's
acceptance applies it as the contact's phone does, with its line and the
time `now_ms`; a refusal for good drops it and changes nothing else, so
what came from the contact meanwhile stands. Its envelope is listed in
`changes`, as edits and deletions are.
