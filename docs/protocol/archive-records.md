# Records of an archive, version 1

What a member's main phone seals for the [archive](archive.md) a server
keeps for it
(ADR-0099):
the keys from the recovery words, a sealed record and what it says. Code:
`crates/engine/src/archive.rs` (keys and sealing) and
`crates/core/src/archive_v1.rs` (the contents). Test vectors:
`archive-records-v1-vectors.json`. Of this the engine uses the keys
([a phone's archive](archive.md#a-phones-archive)), the core makes the
contents ([what a phone records](archive.md#what-a-phone-records)), and the
engine seals and sends them
([how a phone writes them](archive.md#how-a-phone-writes-them)). The core
builds the chats from them again from what the engine of a new phone reads
([restoring](archive.md#restoring)).

`LP(...)` is the length-prefixed transcript of [identity](identity.md): each
field as a big-endian `u32` of its length and its bytes. Numbers are
big-endian, `||` joins bytes.

## Keys

```text
root     = HKDF-SHA256(entropy, info "paranoid-archive-root-v1")
wrapping = HKDF-Expand-SHA256(root, LP("paranoid-archive-wrap-v1", realm, pin, identity))
wrapped  = nonce (24) || XChaCha20-Poly1305(wrapping, nonce, archive key,
             aad LP("paranoid-archive-key-v1", realm, pin, identity))
```

- `entropy` is the BIP39 entropy of the recovery words: 16 bytes for 12
  words, 32 for 24; there is no salt. Every key is 32 bytes. The root key
  signs nothing, and no server is given anything derived from it.
- `realm`, `pin` and `identity` are the server's address, its full TLS pin
  and the address of the nickname's registry record, as in the
  [chain](archive.md#records). So no two servers have a wrapping key in
  common.
- The archive key is 32 random bytes, new for every archive. The server
  keeps `wrapped` (72 bytes) under an `id` that is 32 random bytes in
  lowercase hex and tells it nothing of the words. A phone finds the copy its
  words open by trying each: there are at most 4.

## Sealed record

```text
version (1 byte, 1) || nonce (24) || XChaCha20-Poly1305(archive key, nonce, plaintext, aad)
plaintext = kind (1) || length of the contents (u16) || contents || zero bytes
aad       = LP("paranoid-archive-record-v1") || version || position (u64) || chain (32)
```

`chain` is the archive's chain before the record: it names the server, the
nickname and the archive, and holds every earlier record. So a record opens
only at its own place, after the very records it was sealed after.

A record is 256, 512, 1024, 2048, 4096, 8192, 16384 or 24576 bytes long, the
least that holds it. A deletion that empties records is as long as the least
multiple of 128 that holds it. One of a single message is at most 128 bytes
for each record it empties, whoever wrote the message, so a full archive
[takes it](archive.md#limits). A record of a `kind` below of any other size is
damaged; a later kind may have sizes of its own, up to 24576 bytes.

A reader tells apart a record of a version above its own, and one that is
damaged: it does not open, or breaks a rule below. A record is checked by the
same rules before it is sealed. A `kind` or an event a reader does not know,
and a field it does not know in any object, are passed over; a change that
must not be passed over raises the version. An object with a name given twice
breaks the rules.

## Contents

| `kind` | Contents |
| --- | --- |
| 1 | An event: a JSON object with exactly one field, the event's name |
| 2 | Messages were deleted, for everyone or on this phone: `chat (u32)`, how many messages (`u8`, 1 to 200), and for each its author, its ID (16 bytes), how many records held its text (`u16`) and their positions (`u32` each) |
| 3 | Every message the chat had was deleted on this phone: `chat (u32)`, the server's sequence up to which a group's messages are gone (`i64`, 0 in a 1:1 chat), and the positions of the records it empties (`u32` each) to the end |

The author in a deletion is one byte: 0 for the person, 255 for the contact
of a 1:1 chat, and otherwise the number of characters of a member's nickname
identity (1 to 64), which follows it: 6 bits a character, its place in `0-9`,
`A-Z`, `a-z`, the highest bit first, and zero bits to a whole byte. The
positions a deletion names are the [`empties`](archive.md#records) of its
record: at most 1024, each once and each before the record itself, and never
the `chat` record it names. A message none of whose text is in the archive is
named without positions. A deletion that empties nothing is sealed as any
other record.

A **chat** is named by the position of a `chat` record before it. An
**author** in an event is the field `by`: left out for the person, on
whatever phone it was, `""` for the contact of a 1:1 chat, or a member's
nickname identity. A new phone has another account, so the person is never
named by one. The contact and members never meet in one record.

A field that is empty, false, 0 or not known is left out, except these, which
are always there: `chat` (also 0), `id`, the `edits` of an `edit`, the `emoji`
of a reaction (also empty), the `target` of a `line`, the `pinned` of a pin
(also `false`), and every field of `album`; the `place` of a `read`, `after`
and `at` are written where they are known, also as 0. An
empty `by` is the contact and an empty `forwarded` a message forwarded from
nobody named, so neither is left out then. A reader takes `false`, an empty
list, an empty `text`, and 0 as the `ms`, the `edits` of a message or the
`place` of a pin for a field left out. `null` is never a value, not in a field
a later build adds either.

| Event | Fields |
| --- | --- |
| `chat` | `account` (the contact's) or `group` (its ID), 64 hex digits; `name`: the nickname or the group's name as the phone knew it, 1 to 128 bytes without control characters. A later one of the same chat gives it another name |
| `message` | a text or an attachment, [below](#messages) |
| `edit` | `chat`, `id`, `by`: the message; `text`: its new text or caption, at most 2048 bytes; `edits`: how often it was edited, this time included; `seq` |
| `reactions` | `chat`, `id`, `by`: the message; `reactions`: 1 to 50 of `{by, emoji, seq}`, one for an author, the last of each; `emoji` is one of the [listed](messaging.md#reactions), or empty for one taken back |
| `pins` | one operation as [pins](pins.md) orders them: `chat`; `by`, who made it; in a 1:1 chat always `order`, its stamp (1 to 2^53), and `account`, the account that sent it, which orders two of one stamp; in a group `order`, its sequence, which only the person's own may be without, and no `account`; `ms`; and `clear: true`, or `pins`: 1 to 20 of `{id, by, album, pinned, place}`, where `place`, 0 to 19 and another for each, is the target's place in the operation and `album`, only in a 1:1 chat, says that `id` names an album |
| `line` | the line «… pinned a message» of the chat ([pins](pins.md)), which stays when the pin has ended and changes no pin; `pins` alone draws none: `chat`; `by`, who pinned; `target`, `{id, by}` of the message, and `album`, as in `pins`; `ms`; in a group always `seq`, the sequence of the pin, where the line stands, and never in a 1:1 chat; in a 1:1 chat `after`, the `place` of the message shown last when the phone took the pin, after which the line stands, also once that message is deleted (none: before every message) |
| `ended` | what orders the pin operations of the chat and outlives its pins and its messages ([pins](pins.md)): `chat`; `clock`, only in a 1:1 chat, the greatest stamp the phone saw (1 to 2^53): the person's next one is greater; `floor`, the operation up to which every pin has ended; `dropped`, the one up to which the phone keeps nothing more of an operation unless its message is there; at least one of the three. `floor` and `dropped` are `{order, account, place}` as in `pins`, with `account` always in a 1:1 chat and never in a group. Of all `ended` and `pins` of a group the greatest of each holds. In a 1:1 chat a restored phone begins a conversation of its own with the contact: there the greatest `clock` and stamp hold, and a `floor` ends the pins recorded before it |
| `marks` | what became of the person's own messages in a 1:1 chat: `chat`; `delivered`, at most 100 IDs, each once; `read`, `{id, place, seq}` of the message up to which the contact read, with `place` or `seq` or both; one of `delivered` and `read` at least, [below](#marks) |

The deletion of all messages of a chat (`kind` 3) ends every pin and line
recorded before it too, but nothing of what orders them: neither an `ended` nor
the stamps and floors of `pins`.

`seq` and the `order` of a group are the server's sequence of the message
that carried the event. A phone knows it for every message, edit and reaction
of a member of a group, so there it is always present, and so is `edited` with
`edits`. Otherwise it is left out where the phone did not know it: in the
record that goes with an own message the server stores it
[beside](archive.md#with-a-message). `ms` is the phone's clock in
milliseconds since 1970.

### Messages

| Field | Meaning |
| --- | --- |
| `chat`, `id`, `by` | the chat, the canonical UUID and the author |
| `place` | 1 to 2^31 - 1, always there in a 1:1 chat, never in a group, so it tells which of the two a message is of: a later message of the chat has a greater one, in whatever order the records stand. A group's messages stand by `seq` |
| `seq` | the server's sequence |
| `ms` | when it was written, or came to the phone |
| `text` | 1 to 2048 bytes; with `attachment` its caption, at most 1024 |
| `attachment` | the [descriptor](messaging.md#attachments) with the key of the object, without `preview` and `caption` |
| `reply` | `{id, by}` of the message it answers, without the quoted words |
| `forwarded` | the name it was forwarded from, maybe empty |
| `album`, `lead` | the [album](messaging.md#albums) of a photo or video; whether it is the item of an own album whose caption may be edited |
| `edits`, `edited` | how often it had been edited when the record was made, and the sequence of the last edit |
| `at` | in a group: the position of the change of members it was written at |
| `head` | in a group, instead of `at`: the 64 hex digits of the head that the message named and the phone had not read yet, so that its position, which an administrator's deletion is checked against, can still be found. Never with `unconfirmed` |
| `session` | in a group: the ID of the Megolm session the message was sent in, 1 to 64 visible ASCII characters, where the phone knows it. The frame names it openly and nothing can be read by it; an edit or a deletion in the same session is the author's, also where nothing else proves it |
| `unconfirmed` | in a group: the phone could not confirm its author |
| `delivered`, `read` | of an own message of a 1:1 chat |

Never in a record: keys of a device, Olm and Megolm sessions or their keys,
the recovery words or a key derived from them, the quoted words of a reply, a
preview, calls, a diagnostic journal
(an attachment of the type `application/vnd.paranoid.journal+gzip`).

### Marks

`delivered` takes effect first, then `read`. A `read` says what the phone was
told, not each message it changed, so it is one record however many they are.
An own message is read if any of these holds:

- a `read` names it;
- it was delivered, and its sequence is not greater than that of any `read`, or
  of an own message whose record says `read`, whichever of the two records
  stands first: a delivery may be told late;
- it or a `read` has no sequence, its `place` is not greater than that of the
  `read`, and it was delivered by the record of the `read` or an earlier one.

The mark has the place and the sequence itself, since the message it names may
be deleted; the sequence always, if the phone has one of that message. Where a
message that was read is deleted before a record says how far that was, a
`read` names it all the same, with the sequence up to which the contact read.

The sequence of an own message is the one in its record or, for a record that
went with the message, the one the server stores beside it. A phone that keeps
an archive must compare by the same: it keeps with every own message sent with
its record the sequence that the server's answer names, an attachment and a
person without other devices included. So the phone and the one restored after
it come to the same marks, and no record has to say which order was used.
