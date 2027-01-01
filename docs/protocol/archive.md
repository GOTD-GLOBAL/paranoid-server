# Archive protocol

How a server keeps a member's chats for the member's next phone (ADR-0099): the administrator's mode, a member's archive with its wrapped keys and its chain of sealed records, the limits and the deletions. Version `archive-v3`, on `identity-v3` servers only; in `archive-v2` (release 59) copies of the key were brought and removed one by one (`key`, `unkey`), and in `archive-v1` (release 58) a record did not travel with a message or an acknowledgement either. Code: `server/src/archive.rs`.

Not implemented: the server keeps no files (`chats_and_files`). The client engine opens and deletes [a phone's archive](#a-phones-archive), the core finds [what is to be recorded](#what-a-phone-records), and the engine [writes it](#how-a-phone-writes-them), but restores nothing; no app offers the choice, so no archive is opened yet.

## What the server sees

A record is bytes that the phone sealed under the archive key. The server reads none of it. It knows whose archive a record is in, its place there, its length, which records it empties, when it came and, where the phone says that a record is the one of the message it sends, of which message, and it holds the archive key only wrapped under a key derived from the recovery words, which it never gets.

A server keeps nothing by default. An archive exists only where the administrator has turned keeping on and the member's phone has opened one: the person's choice is not stored on the server apart from that.

## The administrator's mode

`POST /v3/admin/archive`, in the signed session of the administrator's current phone ([transport](transport.md#signed-session); another member is `403 not_administrator`, also on an open server, which has no administrator; the session of a [linked device](devices.md) is `401`, as on the other routes of the administrator). The body `{}` reads; `{version, mode?, member_mb?, server_mb?}` changes what it names:

| Field | Value |
| --- | --- |
| `version` | the version of the settings the change was made for, as the last answer told it; with another it is `409 archive_stale` and nothing changes, so a change that arrives after a later one, a repeated one too, does not undo it. Required with a change and refused without one |
| `mode` | `nothing` (the default, also of a server installed before this) or `chats`; `chats_and_files` is `409 archive_mode_unsupported` |
| `member_mb` | what one archive may count, in MiB: 1 to 65536, 64 by default |
| `server_mb` | what all archives may count together, in MiB: 1 to 16777216, 2048 by default |

Anything else is `400`. The answer is `{version, mode, member_mb, server_mb, ends, archives, bytes, full}`: `version` grows by one with each change taken; `archives` and `bytes` are how many archives there are and what they count together; `full` says why the server takes no record that empties nothing from anybody while it keeps, `"server"` (the smallest of them, 256 bytes, would pass `server_mb`) or `"disk"` ([limits](#limits)), and is `null` otherwise; `ends` is below.

- **Turned on.** Members' phones may open archives. The mode is announced to everybody as `archive_mode` in `GET /health`, beside `"archive":"archive-v3"`.
- **Turned off.** From that request on no record that adds to an archive is taken and no archive is opened. The archives there are stay for 7 days, counted from the request that turned keeping off while one existed: `ends` is that time in Unix seconds, and `null` when no archive waits for it. Members still read, delete records and delete their archives. Turning keeping on within the 7 days ends the count and nothing is deleted; turning it off again begins a new one. From `ends` on every archive is gone: the first cleanup after it (at start and every hour), or before that the first request to either route that comes after `ends`, whatever that request is answered, ends them all at once, so turning keeping on again then saves nothing. Ended archives are found by no request and count no more; their rows are deleted by the cleanup, in portions.
- **Limits.** A limit lowered below what is kept deletes nothing: limits refuse and never evict.

## A member's archive

`POST /v3/archive`, in the signed session of the member's main phone, with a body of at most 200 KiB. A [linked device](devices.md) is `403 archive_main_only`: it never gets a key of the archive. The archive belongs to the membership: the person's next phone, once it has taken the membership over, finds it as the replaced phone left it, and the replaced phone has no session any more. The body is `{op, ...}`; an unknown field or `op` is `400`. Without an archive, `append` and `read` are `404 archive_unknown`.

Requests of one phone may reach the server late, twice and out of order, so each request that changes an archive says which state it was made for, and one made for a state that is gone changes nothing:

- A member has a `turn`, a number `state` tells, also to a member without an archive. It grows with every change of the member's archive apart from its records: the copies of the key named, the archive opened or deleted, and the end of every archive when keeping has been off for 7 days. `keys` and `delete` name the turn they were made in; with another it is `409 archive_stale`, also for the same request sent once more after it was taken. The phone then asks `state` and sees what stands.
- An archive has a name, `id`: 32 lowercase hex digits the server draws at random when the archive is opened. A member who deletes an archive and opens one again gets another name. An `append` is bound by the chain, which begins with the name.

| `op` | Fields | Effect |
| --- | --- | --- |
| `state` | none | `{mode, member_mb, ends, turn, archive}`: `archive` is `null` or `{id, head, chain, bytes, keys: [{id, wrapped}]}`; `ends` is the administrator's, told only to a member who has an archive |
| `keys` | `keys`, a list of 1 to 4 `{id, wrapped}`, each with another `id`; `turn` | The wrapped copies of the archive key there are from now on, in place of all there were, and the turn ends, also when they are the same ones. For a member without an archive it opens one with them (`409 archive_off` unless the mode keeps); those of an archive that exists are replaced in any mode. Answers as `state` |
| `append` | `position`, `chain`, `records`, `after?`, `held?` | Adds records, see [records](#records), and with `after` or `held` [acknowledges](#with-an-acknowledgement) what they are the records of |
| `read` | `from?` (default 0), `limit?` (1..100, default 100) | A page for a restore, see [reading](#reading) |
| `delete` | `turn` | Deletes the caller's archive and ends the turn; `{deleted: true}`. Without an archive it only ends the turn, so that a request to open one that is still on its way opens none |

A wrapped copy is opaque to the server: `id` is 64 lowercase hex digits the phone draws at random (which recovery words open a copy it finds by trying), `wrapped` 1 to 128 bytes in canonical standard base64 with padding. An archive holds at most 4 copies: under the present words, under requested ones, and under earlier ones. The phone names all of them in one request, so a change of the words that a lost connection broke off is finished from whatever state it left: there is no moment without a copy that is needed, and old copies never stand in the way of a new one.

## A phone's archive

What the engine does (`crates/engine/src/kept_chats.rs`), for the person's main phone:

- **The choice.** The person has one choice for the app, off until they make it (`Servers.setKeepsChats`), and a switch of each server that takes it out (`setKeptChatsHere`). Both are stored on the phone at once, whatever the servers say; the choice is stored with the address of the device key it was made with and counts for no other, so whoever uses the app next with other words is asked again. A choice that cannot be read is never taken for a «no», which would delete archives; what does not need it, the look for an earlier phone's archive and the deletion of that one or of a server taken out, does not wait for it. What stands on the server is asked for and shown meanwhile. Neither is one that is gone: an archive this phone opened is then left as it is until the person chooses again. What the storage failed to store, of the choice or of one server, does not hold, though it may have got there: what was stored before is put back before the person hears of the failure, or, if that fails too, before anything else is done. Only a phone that ends between two such failures may start with the newer one.
- **What follows.** For each server the engine asks `GET /health` what is offered and `state` what stands, and takes one step at a time until both agree with the choice: with `keys` it opens an archive or names other copies, with `delete` it ends one. It does so when it connects, when the choice or the words change, when any answer of `GET /health` offers something else than before, and every 6 hours while there is an archive or the wish for one; a failure is tried again. `ends` is stored with the archive's `id`, so that it is shown without a connection too. An archive the administrator ended is opened anew once keeping is on again.
- **The key** of the archive is stored on the phone before the request that opens it, with the copies made of it, so a lost answer is made up by the next `state`: an archive is this phone's when it has a copy this phone made. A request that was sent again carries the same copies, and an archive that ended before its opening was heard of leaves its key unused: the next one gets another.
- **A request still on its way.** The phone stores the `turn` that its last `keys` or `delete` named. While `state` shows that turn, the request may yet arrive, so the phone ends the turn with a request of what is wanted now, also where that stands already. A request that waits out the server's limit is not sent again once the person or the words changed.
- **The copies** are one under the words in force and one under requested ones, named in one request, so there is no moment without them. The root keys behind them ([keys](archive-records.md#keys)) are derived while the phone has the words and stay in the sealed `owner` slot; those of words the nickname was held by earlier stay too, the last five, since a server not reached since may have a copy under them alone; new words push none of them out before they take effect. The copies are changed only once this process has read the nickname's record; where they need that, the engine reads it by itself. A phone that let the words go before it kept a root key opens nothing until they are typed once (`KeptChats.waits` is `Words`, `Servers.bookWords`), and while a request for new words is open whose key it never kept, not before that request has ended (`Request`); an archive that is there and has no copy the server showed under these words says the same.
- **Turned off,** for the app or for one server, the phone asks for the deletion until the server has confirmed it, also after a restart, and shows `Deleting` until then. The end of a membership ([the server's](#when-an-archive-goes)) ends the asking too: no archive is shown.
- **An archive of an earlier phone** (`Found`) is one with no copy this phone made. Nothing is added to it and its copies are left as they are; only the person's word deletes it (`deleteFoundChats`), and that word is for the archive it was given for, by its `id`. A phone opens no archive of its own beside it. Every phone looks for one once, whatever was chosen.
- **On a new phone** a server whose membership another phone had before is taken out until the person switches it on, whether a restore ([copy](address-book.md#restoring-from-a-copy)) came back to it or the person added it: neither is a word that chats are kept there. The engine asks for it once, before it opens anything there: the membership's `generation` in its [status](identity.md) is 1 only where no other phone had it. So it holds as well for a membership taken over before the app knew archives.

## What a phone records

The core (`crates/core/src/clean_service/archived.rs`, for groups `groups/archived.rs`) keeps no list of records to be sent. It marks in its state what the archive has: of a message the positions of the records with its text, its place, its edits and reactions with the server's sequence of the last, delivery and reading; of a pin and a line that they are there; of a chat its `chat` record with the name, what orders its pins, and the records a deleted chat leaves to be emptied. What the state says beyond the marks is owed (`archive_next_v1`). So a new message, a delivery, a deletion and what a full archive did not take are found in one way, and a record that never got there is owed still. No chat is read whole for that: a message the archive lacks something of has the mark `waiting` by which it is found where the history stands in a database (ADR-0080, ADR-0086), as has one the archive is to forget; the history from before the archive is walked once, page by page; and the answers to `archive_begin_v1`, `archive_stored_v1` and `archive_end_v1` have the state and `archive` alone, not what the app shows, and `swept` where the last of a deleted chat went with its records. The marks change only with records the archive has (`archive_stored_v1`), by what these say, and only of the archive they name (`id`), so an answer that comes late counts for no later one; a new archive begins without any (`archive_begin_v1`), and without one none stays (`archive_end_v1`).

- **Only what the server confirmed** is recorded: an edit, deletion, reaction or pin of this phone that waits is not, nor an own message the server has not answered for, also when the contact has it already, nor an own upload the person deleted while it went. A group co-member who is no contact, a chat of a stranger the person set aside, a call group and a journal leave no record; the [deletion](#what-a-phone-records) of a journal in a group does, as of any message that its stored history could bring back.
- **Order.** Deletions come first, those of a group without positions too, or right after its `chat` record where that is new. A chat deleted whole is told before anything new of it. Then, chat by chat, what is new: the `chat` record, the marks of the person's messages there, the messages from the newest back with their edits and reactions, the pins and the lines. Last, chat by chat too, the history from before the archive in the same order, so that nothing new waits for it; a line whose place is not known yet goes with it.
- **Places.** Every message of a 1:1 chat gets one, also a deleted one and one that is not recorded, so that whichever is recorded first the places keep the order of the chat. The newest message there is when the archive begins gets 2^30, those before it count down from it and the later ones up. An own message that waits for the server then gets its place at once, in a group too, where the server's answer may move it: it is new, and goes with its record. So does an earlier message that gets an edit or a reaction: it goes with what is new, not with the history. In a state without a database the places of earlier messages that leave no record wait until there is room for them.
- **With a message** (`with`) goes its own record, found as if the server had just accepted the message, with nothing of that stored. Before it go what was deleted, of every chat, and, where the archive lacks that, the message an edit or a reaction is of (not one that waits to be deleted). What else is owed stays owed, for the phone's next request. The message's own record is the last (`sent`), without the sequence, which the server's answer brings. A message that leaves no record of its own takes only what it deletes, or in a 1:1 chat its own pin operation with what ends pins. The records keep within the number and bytes asked for, of which 4 records and 51200 bytes are kept from the deletions, for the chat's record, the word that all before was deleted, the message it is of and its own. While the archive was not told all of what a deleted chat leaves, nothing new of that chat goes with a message. When the message is accepted, the marks change in the same write of the state (`archive` of `accepted_v2`, `copies_sent_v1`, `group_sent_v1`). The answer is taken also where the records do not fit the marks: then `head` stays behind the server's, by which it is noticed.
- **How far the contact read** is always told by a `marks` record of its own, also where the record of the last message read says `read`: that one is emptied with its message. A file read before its delivery has one for itself, since no other counts for it; a journal is named by none.
- **A record that comes too late.** When the phone hears that the archive has a message it has deleted meanwhile, the record is owed a deletion. When it reads there an edit, a reaction or a deletion of its own before it has the server's answer to that, it sends nothing from before it again.
- **A chat deleted whole** before the phone knows of a record of it may have some all the same, whose answer is on its way: when it goes on, the word that all before was deleted follows its first `chat` record. The phone counts these deletions (`turn`), `archive_next_v1` gives the count with the records, and `archive_stored_v1` and the `archive` of an answer give it back. Records from before the last deletion count only as something to be emptied, also of a message that a refusal brought back since, and a deletion of the chat among them does not stand for the last one. Where the count is not known any more, as for records read back from the archive, it is left out, and they are taken as from before. Otherwise it may have had any number of records. Which of them are to be emptied is kept apart from the state, as the messages are (ADR-0080), and told in parts of at most 1024.
- **A group's deleted message** that was never recorded, or whose author deleted it before it came, or an own one the server gave no answer for, is named once without positions: the stored history of the group could bring it back.

## How a phone writes them

The engine (`crates/engine/src/kept_records.rs`) seals what the core finds ([records](archive-records.md)) and sends it, one request to the archive at a time. The record of the chat has the name the phone shows the contact by.

- **With a message.** An own message, edit, deletion, reaction or pin of a chat or group brings its record in the same request, and with it what [goes with it](#what-a-phone-records), at most 18 records and 64 KiB. Nothing of the archive holds a message up: while another request writes, after a lost answer, or when the archive had no room, the message goes alone. One that is refused for its records (`400`, `413`, or a code that begins with `archive_`), or fails where they may be too much for the link or the server (`408`, `5xx`, no answer), goes again at once without them. What did not go is owed still.
- **With an acknowledgement.** Before the read that would tell the server to forget what the phone stored, of the inbox or of a group's held messages, what is owed is appended in requests of at most 64 records and 128 KiB, as far as it is new: the read does not wait for the history from before the archive. Only the request after which nothing new is left (`new` of `archive_next_v1`) has `after` or `held`, and never one of deletions alone to a full archive, whose room the rest is tried with first. So the server forgets nothing that came since the archive began before its record is there, and the read waits for as many requests as that takes. A delivery or a reading of a message from before the archive that is not recorded yet is no exception to be waited for: the message's own record will say it, and without that it says nothing. What the archive itself had no room for stays owed and is acknowledged all the same. If the connection or the server (`5xx`) fails, the read waits for the next try once; if it fails again, or anything is wrong with the archive or with what the phone stored of it, the reads go on without it, and messages without records, until a request by itself got through. While the history goes up, a read waits for the request under way only if something came or changed since that left: it may be of what the request records.
- **By itself.** The history from before the archive, and what the two above left, goes in requests of at most 64 records and 128 KiB, right after the look at what stands ([above](#a-phones-archive)) and again with each look, which first compares the marks with what the archive has.
- **After a lost answer** the phone does not know what the archive has. Before it writes again it asks `state` and reads the records beyond its marks: it opens each and takes the marks from what they say, so nothing is recorded twice. At a record of a [version](archive-records.md) above its own it stops: nothing is written there until a build that reads it is installed.
- **Without room** (`full`) only deletions go, until one of them made room or the next look. `KeptChats.full` says why, until the archive took what it was given.
- **The choice** is asked right before each request leaves, also after a pause and before a repeat: once the person wants no archive here, nothing more goes there, and a message goes without its record.
- **A server without archives**, put back to an older build, is not asked: all stays owed until it announces them again.
- **Another archive than the one written.** Where the server's chain does not go on from the phone's marks, or a record is not the phone's, as after the server was put back to an older state, nothing can be added. The phone has everything that was in it, so it deletes that archive and opens a new one.

## Records

An archive is a list of records at positions 0, 1, 2 and so on; `head` is how many it has. Its `chain` is 32 bytes, in the protocol 64 lowercase hex digits:

```text
chain(0)     = SHA-256(LP("paranoid-archive-chain-v1", realm, pin, identity, id))
chain(n + 1) = SHA-256(chain(n) || SHA-256(record at position n))
```

`LP` is as in [transport](transport.md#common-rules), `identity` the address of the nickname's registry record, `id` the archive's name as it is told, and `||` joins the two 32-byte values. A new archive of the same member has another name and so another `chain(0)`; its records are sealed under another archive key.

`append` names the `position` of its first record and the `chain` the phone has for that position:

- At the head, the chain must be the server's. The records are added in order.
- Below the head it is a retry: every record the request has up to the head must be, byte for byte, the one stored at its position, and name the same `empties` in the same order, and the rest is added. The `chain` of such a request is not compared.
- Anything else (a position above the head, another chain at the head, other bytes or other `empties` below it) is `409 archive_stale` and nothing is stored. The phone asks `state` and seals anew.

One request holds 1 to 64 records of at most 128 KiB together. A record is an object `{record, empties?}`: `record` in canonical standard base64 with padding, 256 to 24576 bytes, or 1 to 24576 with `empties`. `empties` is a list of the positions of earlier records, each named once, at most 1024 in a request: the record is a deletion, and storing it removes the bytes of the records it names. An emptied record keeps its position and its SHA-256, so the chain still holds. A record that empties others is never emptied itself (`400`): a restoring phone accepts an emptied record only with the deletion that names it. A request is checked whole before any of it is stored: one that is not well formed, or that names such a record anywhere, stores nothing, also where a record before the wrong one finds no room.

The answer is `{head, chain, bytes, stored, full}`: the archive after the request, `stored` how many of the request's records it now holds, the ones it held before included, and `full` why the first record not stored was refused, or `null` when all are in.

### With a message

A record travels in the request that sends the message it is of. The body of [`POST /v2/messages`](transport.md#session-operations) in a signed session, of [`POST /v3/devices/message`](devices.md#messages) and of the operation `send` of [`POST /v2/groups`](transport.md#groups) takes the field `archive`, an object of exactly `{position, chain, records, sent}`: the first three are those of `append`, with its limits, and `sent` says whether the last record is the one of the message itself. Records before it, or all of them with `sent: false`, are of other events, such as a message deleted on this phone only; a message that leaves no record goes without the field, or takes others along with `sent: false`.

The server stores the message and the records in one transaction, both or neither:

- What refuses the message stores no record. What `append` refuses (`409 archive_stale`, `404 archive_unknown`, `403 archive_main_only` for a linked device, `400`) refuses the message too: nothing is stored and nobody is woken. The phone asks `state` and sends the message again, with the same ID and ciphertext, with records sealed anew or without the field.
- A record that finds no room (`full`, [limits](#limits)) refuses nothing: the message is stored, and the answer says which records are not. The phone sends those later.

The answer is the message's own with `archive`, the answer of `append`. Beside the record that `sent` names the server stores a digest of the message's ID, with that of its group, and the message's `sequence`, which the phone could not know when it sealed the record; [reading](#reading) tells it. It is the server's word, as in the answer to the message, and no part of the chain. A record the phone sends by itself after the message was taken has the sequence sealed inside.

An exact retry of the whole request gets the same sequence and stores nothing. A retry of a message that was taken without its record, because there was no room or the first request did not bring it, stores the record then, beside the first sequence. A message has one record for as long as the archive exists, by its ID, also when the server has [forgotten](transport.md#session-operations) a message delivered 30 days ago and gives its repeat another sequence: the record keeps the first. So a record that `sent` names and that the archive already holds must be the one of this very message, and a message that has its record gets no second one at another position; either is `409 archive_stale`: the phone finds by `state` that its record is in, and sends the message without it.

### With an acknowledgement

The reads of the inbox carry no body, so the records of what the phone received go with `append`, which then acknowledges it in the same transaction, in place of the next read's `after`:

- `after` says what `after` of [`GET /v2/messages`](transport.md#session-operations) says: the phone has stored everything in its inbox, 1:1 and of groups, up to that sequence.
- `held`, an object `{group, after}`, says what `after` of the operation `held` of [`POST /v2/groups`](transport.md#groups) says: of what was held for the phone in that group, it has stored everything up to there. For a group the member is no longer in, whose welcome this phone has not acknowledged (`ack`), or in which nothing is held, it changes nothing.

A request that is refused acknowledges nothing. One whose records find no room acknowledges all the same, and its answer says so by `full`. A retry acknowledges the same once more, which changes nothing. An `append` without the two fields, as for the upload of earlier history, acknowledges nothing; a phone that has nothing to record acknowledges with its reads, as without an archive.

### Limits

A record counts as its length plus 128 bytes, an emptied one as 128. A record is added only while, in this order:

| `full` | The record is refused because |
| --- | --- |
| `off` | the mode keeps nothing |
| `member` | the archive would count more than `member_mb` |
| `server` | all archives would count more than `server_mb` |
| `disk` | 80 percent of the disk that holds the database is used, the share the administrator is [alerted](../api/server.md#alerts) at; or the server cannot tell: the disk cannot be read, the database does not name its data directory to the server or keeps it on another machine, or the server runs without an administrator and does not watch its host |

A refusal is an answer, not an error: the records before it are stored, and the phone keeps the others for a later request. Nothing is ever evicted to make room.

The limits are checked before a record is stored, with its whole length: what a deletion frees counts as free only after it is in. So a deletion too long for the next rule needs room for all of it first, also when the archive would be smaller with it.

A deletion of what the archive holds is taken whatever these four say: a record whose length is at most 128 bytes for each record it names that still holds bytes. Such a record never makes the archive larger, since a record that can be emptied is at least 256 bytes. So an archive at its limit, or on a server that has stopped keeping, still loses what its person deletes. A deletion that names only records that are emptied already frees nothing and passes the limits like any record.

## Reading

`read` answers `{head, chain, records, next}`: the records from `from` in order, at most `limit` of them and 256 KiB of records (always at least one, if there is one). A record is `{position, record}`, or `{position, digest}` when it was emptied, with its SHA-256 in hex; either has `sequence` too when it came [with its message](#with-a-message). `next` is the position to ask for next, or `null` when the page reaches the head. `from` above the head is `400`.

## When an archive goes

| Event | When |
| --- | --- |
| The member's `delete` | at once |
| The account is deleted ([identity](identity.md)), by the member, the operator or the end of a stay | with the account |
| The administrator removes the member, or the membership is banned | at the next cleanup (at start, every hour, and after any archive or account is deleted) |
| Keeping was turned off | at `ends`: with the first cleanup or request to these routes after it |

A deleted archive is gone for every request from that moment, with its wrapped keys, and no longer counts. The rows of its records are deleted right after, in portions and apart from the transaction that deleted the archive, so that an archive of any size goes without holding up a message; what a stop of the server leaves of them goes at its start. The operator's `account-delete` command deletes the rows of the archive of the account it deleted itself, and leaves them to the server's next cleanup if that fails; those of other archives it leaves alone. Leaving a server on the phone deletes nothing: the membership stays.

The server can withhold an archive, cut its newest records, return an older state or keep what it was told to delete; it cannot read a record (threat model).
