# Archive protocol

How a server keeps a member's chats for the member's next phone (ADR-0099): the administrator's mode, a member's archive with its wrapped keys and its chain of sealed records, the limits and the deletions. Version `archive-v1`, on `identity-v3` servers only. Code: `server/src/archive.rs`.

This is the server's side, and of it the part that stands alone. Not implemented: a record does not travel with a message or an acknowledgement yet, so every record is sent with `append`; the server keeps no files (`chats_and_files`); the client engine derives no key, writes no record and restores nothing, and the content of a record has no format yet; no app shows any of it. Until the engine writes records, nothing is kept anywhere.

## What the server sees

A record is bytes that the phone sealed under the archive key. The server reads none of it. It knows whose archive a record is in, its place there, its length, which records it empties and when it came, and it holds the archive key only wrapped under a key derived from the recovery words, which it never gets.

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

- **Turned on.** Members' phones may open archives. The mode is announced to everybody as `archive_mode` in `GET /health`, beside `"archive":"archive-v1"`.
- **Turned off.** From that request on no record that adds to an archive is taken and no archive is opened. The archives there are stay for 7 days, counted from the request that turned keeping off while one existed: `ends` is that time in Unix seconds, and `null` when no archive waits for it. Members still read, delete records and delete their archives. Turning keeping on within the 7 days ends the count and nothing is deleted; turning it off again begins a new one. From `ends` on every archive is gone: the first cleanup after it (at start and every hour), or before that the first request to either route that comes after `ends`, whatever that request is answered, ends them all at once, so turning keeping on again then saves nothing. Ended archives are found by no request and count no more; their rows are deleted by the cleanup, in portions.
- **Limits.** A limit lowered below what is kept deletes nothing: limits refuse and never evict.

## A member's archive

`POST /v3/archive`, in the signed session of the member's main phone, with a body of at most 200 KiB. A [linked device](devices.md) is `403 archive_main_only`: it never gets a key of the archive. The archive belongs to the membership: the person's next phone, once it has taken the membership over, finds it as the replaced phone left it, and the replaced phone has no session any more. The body is `{op, ...}`; an unknown field or `op` is `400`. Without an archive, `unkey`, `append` and `read` are `404 archive_unknown`.

Requests of one phone may reach the server late, twice and out of order, so each request that changes an archive says which state it was made for, and one made for a state that is gone changes nothing:

- A member has a `turn`, a number `state` tells, also to a member without an archive. It grows with every change of the member's archive apart from its records: a copy of the key brought or removed, the archive opened or deleted, and the end of every archive when keeping has been off for 7 days. `key`, `unkey` and `delete` name the turn they were made in; with another it is `409 archive_stale`, also for the same request sent once more after it was taken. The phone then asks `state` and sees what stands.
- An archive has a name, `id`: 32 lowercase hex digits the server draws at random when the archive is opened. A member who deletes an archive and opens one again gets another name. An `append` is bound by the chain, which begins with the name.

| `op` | Fields | Effect |
| --- | --- | --- |
| `state` | none | `{mode, member_mb, ends, turn, archive}`: `archive` is `null` or `{id, head, chain, bytes, keys: [{id, wrapped}]}`; `ends` is the administrator's, told only to a member who has an archive |
| `key` | `id`, `wrapped`, `turn` | Stores a wrapped copy of the archive key. For a member without an archive it opens one with this first copy (`409 archive_off` unless the mode keeps); an archive that exists takes one more in any mode. The copy the archive already has changes nothing and leaves the turn. Answers as `state` |
| `unkey` | `id`, `turn` | Removes that copy and ends the turn, also when the copy is not there, so that a request to bring it that is still on its way stores none; the last copy stays (`409 archive_last_key`). Answers as `state` |
| `append` | `position`, `chain`, `records` | Adds records, see [records](#records) |
| `read` | `from?` (default 0), `limit?` (1..100, default 100) | A page for a restore, see [reading](#reading) |
| `delete` | `turn` | Deletes the caller's archive and ends the turn; `{deleted: true}`. Without an archive it only ends the turn, so that a request to open one that is still on its way opens none |

A wrapped copy is opaque to the server: `id` is 64 lowercase hex digits by which the phone knows which recovery words open the copy, `wrapped` 1 to 128 bytes in canonical standard base64 with padding. An archive holds at most 4 copies (`409 archive_keys_full`): under the present words, under requested ones, and under earlier ones while the phone replaces them. The same `id` with the same bytes changes nothing; with other bytes it is `409 idempotency_conflict`.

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

### Limits

A record counts as its length plus 128 bytes, an emptied one as 128. A record is added only while, in this order:

| `full` | The record is refused because |
| --- | --- |
| `off` | the mode keeps nothing |
| `member` | the archive would count more than `member_mb` |
| `server` | all archives would count more than `server_mb` |
| `disk` | 80 percent of the disk that holds the database is used, the share the administrator is [alerted](../api/server.md#alerts) at; or the server cannot tell: the disk cannot be read, the database does not name its data directory to the server or keeps it on another machine, or the server runs without an administrator and does not watch its host |

A refusal is an answer, not an error: the records before it are stored, and the phone keeps the others for a later request. Nothing is ever evicted to make room.

A deletion of what the archive holds is taken whatever these four say: a record whose length is at most 128 bytes for each record it names that still holds bytes. Such a record never makes the archive larger, since a record that can be emptied is at least 256 bytes. So an archive at its limit, or on a server that has stopped keeping, still loses what its person deletes. A deletion that names only records that are emptied already frees nothing and passes the limits like any record.

## Reading

`read` answers `{head, chain, records, next}`: the records from `from` in order, at most `limit` of them and 256 KiB of records (always at least one, if there is one). A record is `{position, record}`, or `{position, digest}` when it was emptied, with its SHA-256 in hex. `next` is the position to ask for next, or `null` when the page reaches the head. `from` above the head is `400`.

## When an archive goes

| Event | When |
| --- | --- |
| The member's `delete` | at once |
| The account is deleted ([identity](identity.md)), by the member, the operator or the end of a stay | with the account |
| The administrator removes the member, or the membership is banned | at the next cleanup (at start, every hour, and after any archive or account is deleted) |
| Keeping was turned off | at `ends`: with the first cleanup or request to these routes after it |

A deleted archive is gone for every request from that moment, with its wrapped keys, and no longer counts. The rows of its records are deleted right after, in portions and apart from the transaction that deleted the archive, so that an archive of any size goes without holding up a message; what a stop of the server leaves of them goes at its start. The operator's `account-delete` command deletes the rows itself, and leaves them to the server's next cleanup if that fails. Leaving a server on the phone deletes nothing: the membership stays.

The server can withhold an archive, cut its newest records, return an older state or keep what it was told to delete; it cannot read a record (threat model).
