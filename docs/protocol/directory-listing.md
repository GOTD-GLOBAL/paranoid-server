# Directory listing and device signatures

The additions to the [directory](identity.md#directory) that let a phone find
the same person on several servers
(ADR-0033). They are
session operations for active members, like the rest of the directory.

## Requests

| Request | Body | Answer |
| --- | --- | --- |
| `POST /v3/directory/member` | `{account, attested: true}` or `{name, attested: true}` | `{member}` as for `{account}`, by account or by nickname; the entry inside `member` also has `device_signature`, `null` for a binding not attested yet. `member` is `null` for a hidden member (but for [their devices](devices.md#another-members-devices)), one without a card, or nobody |
| `POST /v3/directory/listing` | `{after}`; `after` absent, a `cursor` or a `next` from an earlier page | up to 50 changes, oldest first: `{entries, next, cursor, reset}` |
| `POST /v3/directory/own` | `{}` | the caller's own `{name, identity, owner, proof, attested}`, also when hidden |
| `POST /v3/directory/attest` | `{device_signature}` | `{name, attested: true}`, or `409 attestation_invalid` |

`{account}` without `attested` answers exactly as before, with no
`device_signature`. A nickname is looked up only with `attested: true`. With it,
`devices: true` adds the member's [devices](devices.md#another-members-devices).

## Device signature of a binding

Every commit carries the device signature over its challenge
([commit](identity.md#challenge-and-dual-proof)). The server keeps it with the
binding of that commit. `DirectoryProof::verify_device`
(`crates/key-protocol/src/identity_v3.rs`) checks it with the key of the
credential the challenge names. With `DirectoryProof::verify` and the registry
check of the nickname's key, it shows that both the nickname's key and the
transport device agreed to this binding.

A binding committed before the server kept the signature has none, and is
not listed until its phone attests it (the client engine's
`Servers.attestBindings`, `Engine.attestBinding`; the Android app attests with each contact card it publishes, status). A phone that does reads `own`, checks the proof with `DirectoryProof::verify` against its own
nickname, identity, nickname key, realm, pin and credential as kept on the
phone, sends nothing if that fails, and otherwise sends `attest` with its
device signature over that challenge: no new credential, generation or account,
and repeating it changes nothing. A proof written without its signature (by a
build before this one) clears an older signature, and the phone attests
again. When a binding is retired (a replacement, the registry), its signature
goes with it.

## Listing

A member is listed while it is active, visible, has a card and its binding
has a device signature. A listed member has an opaque `entry` id, new each
time it is listed again. Every change of a listed member (card, proof, device
signature, nickname key or registry generation) gets the next `seq`; so does
the removal of an entry when the member hides, is banned or removed, deletes
the account, replaces its phone or loses its binding to the registry. A
removal names only the entry id.

An entry of the answer is `{seq, entry, member, device_signature}`, where
`member` is the entry of [search](identity.md#directory), or
`{seq, entry, removed: true}`. The caller is not listed.

A phone reads from the start (no `after`), follows `next` while it is not
`null`, and keeps `cursor`. Later it sends that cursor and reads only what
changed since. A reading from the start returns every listed member and only
the removals made after it began; its `next` is `f<start>.<seq>`, where
`start` is the newest change when it began.

Removals are kept at least 30 days; older ones go, a hundred at a time,
whenever a removal is written or the listing is read. A cursor that still
needed a removal that is gone (a plain cursor, or the later of `start` and
`seq` of an `f` cursor, older than the oldest kept one), or that is ahead of
the newest change, gets `reset: true` and the first
page of a new reading from the start; the phone then forgets what it had
listed.

Every writer of these rows holds `ss_meta FOR UPDATE`, so the order of `seq`
is the order of commits.

A database restored from a backup would hand out numbers that phones have
already read. Before such a server serves again, its operator moves the
listing to a number that only grows with time, past every cursor handed out
before, also after an earlier restore of the same backup, so that each of
them is reset:
`SELECT setval('id_listing_seq', GREATEST(last_value, floor(extract(epoch FROM clock_timestamp()))::bigint * 1000000)) FROM id_listing_seq;`
then `UPDATE id_meta SET listing_floor = (SELECT last_value FROM id_listing_seq);`.

## Limits

The listing has windows of its own, apart from searches: 200 pages per member
per day, and per server per hour as many pages as the server allows searches
([capacity](transport.md#capacity)). `member`, `own` and `attest` count
against the member's 60 requests per hour; `member` also counts as a search.
