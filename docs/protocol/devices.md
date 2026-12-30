# Device protocol (devices-v1)

How one nickname has several devices on a server
(ADR-0069). Code:
`crates/key-protocol/src/devices_v1.rs` (the signed list),
`device_link_v1.rs` (what a linked device signs), `server/src/devices.rs`,
`server/src/device_messages.rs` and, in the client core,
`crates/core/src/clean_service/devices.rs` (lists) and `copies.rs` (messages).
Test vectors: `device-list-v1-vectors.json`; the transcripts of a linked
device are fixed in `crates/key-protocol/tests/device_link.rs`.

The server's part exists and is announced in `GET /health` by
`"devices":"devices-v1"` and, for [messages](#messages) to several devices,
`"device_messages":"device-messages-v2"`. The client core checks and keeps
lists ([below](#in-the-client-core)) and encrypts and reads
[messages for several devices](#messages-in-the-client-core), and the client
engine asks the server for lists and sends and receives such messages
([below](#in-the-engine)). No app signs a list, links a device or sends
`capable`, so in practice a nickname has one device on a server
([identity](identity.md#membership-on-a-server)).

`LP(...)` is the length-prefixed transcript of [transport](transport.md).

## Roles

- The **main phone** holds the device key that the registry names for the
  nickname ([identity](identity.md#nickname-registry-solana)).
- A **linked device** has a **link key**, an Ed25519 key pair of its own.
  Its private half never leaves the device.

## Device list

For each server the main phone signs one list. Strict JSON:

| Field | Value |
| --- | --- |
| `genesis`, `program` | the registry network and program |
| `identity` | the address of the nickname's registry record, Base58 |
| `owner` | the nickname's device key, Base58 |
| `record_generation` | the generation of the registry record when the list was signed |
| `realm`, `pin` | the server |
| `account` | the main phone's transport account on this server (64 hex digits) |
| `version` | raised with every new list, also when new recovery words raise the generation |
| `signed` | when the list was signed, Unix seconds by the main phone's clock |
| `leaves` | `true` in the last list of a main phone that leaves the server; `devices` and `removed` are then empty |
| `devices` | the link keys of the allowed devices, 0 to 4, unpadded base64, sorted by their text |
| `removed` | every device removed so far, the earliest removal first: `{key, account, through}` |
| `signature` | Ed25519 signature of `owner` over the transcript, unpadded base64 |

`devices` and `removed` together name at most 128 devices. That is how many a
main phone can link on a server under one transport account; removing one
never needs room. The list and each removal are JSON objects of exactly these
fields.

Numbers are JSON integers from 1 to 2^53 - 1; `through` may be 0. A key is
the canonical encoding of a prime-order point. No key appears twice, none is
`owner`, and no account appears twice. Anything else is `devices_invalid`.

```text
LP("paranoid-device-list-v1", genesis, program, identity, owner,
   record_generation, realm, pin, account, version, signed,
   "leaves" or "stays",
   number of devices, each key,
   number of removed, for each: key, account or "", through)
```

The list's **digest** is the SHA-256 of the transcript in lowercase hex.

### Removed devices

`through` is the server sequence of the last message of the device that
counts; a later one does not. With 0 none counts, which is how the main phone
removes a device it knows to be stolen: whoever has not read a message of it
yet refuses it, whatever sequence the server names. `account` is the device's
transport account on this server, or `null` for a device that never enrolled
(`through` is then 0). The main phone's signature over the pair of key and
account is the proof that the account belonged to that device, for a peer
that reads a message of it for the first time after the removal. The three
fields are always there; `null` is written out.

### Checking a list

`verify` checks the form, the signature and that the list names the server,
network, record and owner the caller expects (`devices_other_server`,
`devices_other_person`, `devices_signature`) and no later generation of the
record than the one the caller confirmed (`devices_ahead`): such a list would
stand above every list signed before the record gets there. A list signed at
an earlier generation counts as long as the record names the key that signed
it. The caller itself has to know that the finalized registry record names
`owner` today, at which generation, and that `account` is the transport
account `owner` bound on this server ([identity](identity.md#directory)).

### Order

Of two lists of one nickname on one server the one with the higher
`record_generation` is newer, then the one with the higher `version`. Two
different lists of the same generation and version are `devices_conflict`. A
main phone therefore never reuses a version within a generation, also not
after it left the server and joined it again under a new account.

A list may take the place of an earlier one (`follows`) when it is newer
(`devices_stale` otherwise) and, as long as `account` is the same:

- its `version` is higher, whatever the generation (`devices_stale`), since a
  message names a list by its version;
- every device of the earlier list is still allowed or is in `removed`, and
  `removed` is all the earlier removals in their order followed by the new
  ones (`devices_missing`), so a message counts alike whenever it is read;
- no removed device is allowed again (`devices_returned`);
- a removal keeps its account, and its `through` stays or becomes 0
  (`devices_removal_changed`);
- the earlier list does not say `leaves` (`devices_left`).

The list that says `leaves` names nobody: of these rules only the first and
the last hold for it.

A list with another `account` starts anew: it is another main phone, or the
same one after it left and joined again. A peer that may have missed lists
between two goes by the order alone.

## On a server

The main phone is the member: its transport account is the membership's. A
linked device gets a transport account of its own with its own credential, and
with it sessions, an inbox, wake handles, TURN credentials and attachments
like any device ([transport](transport.md)). Groups, profile photos,
administration, the deletion of the account and the settings of the directory
(`own`, `attest`, `visibility`) know the main phone only. A linked device may
search and list the directory, look a member up and publish its own card, on
the main phone's budgets. A report by or about a linked device is kept as one by or about its main phone.

| Request | Auth | Body | Answer |
| --- | --- | --- | --- |
| `POST /v3/devices/list` | session, main phone | the device list, at most 24,576 bytes | `{version, digest}` |
| `POST /v3/devices/stop` | session, main phone | `{key}` | `{key, account, through}` |
| `POST /v3/devices/own` | session, any device of the member | `{}` | [below](#own-devices) |
| `POST /v3/devices/capable` | session, any device of the member | `{}` | `{capable: true}`: the caller's app reads device lists |
| `POST /v3/devices/message` | session, any device of the member | [below](#messages), at most 221,184 bytes, and 204,800 more with `archive` | `{id, sequence}` |
| `POST /v3/devices/challenge` | none | `{genesis, program, identity, owner, main, key, credential_object}` | the challenge |
| `POST /v3/devices/enrol` | link key and device-auth key | `{id, link_signature, device_signature, card}` | `{key, account, since}` |
| `POST /v3/devices/leave` | link key | `{main, key, signature}` | `{key, left: true}` |

Every one of them can be sent again after a lost answer: the same list, a
device already stopped, one already enrolled with the same credential (over a
new challenge) and one that already left get the answer they got.

### Handing in a list

The server takes a list that [checks](#checking-a-list) for itself, for the
caller's record, device key and transport account, at no later generation of
the record than it has seen, and that [follows](#order) the newest list it
has of this member. It keeps that one list, also when another phone becomes
the main one, whose first list has to be newer. Beyond the rules of the list:

- a device in `removed` was stopped before (`device_not_stopped`), and is
  named with the account and the sequence the server answered, or 0
  (`device_boundary`);
- a device that was stopped or left is not allowed again (`device_ended`).

A list that says `leaves` stops every linked device at once.

### Enrolling

A device enrols when its key is on the current list. `main` is the transport
account of the main phone. The challenge is issued without a look at the
database, lives as long as that of a login and takes a place among them, with
their one limit and the same share per address.
It carries `id`, `nonce`, `epoch`, `expires`, `realm`, `pin`, `genesis`,
`program`, `identity`, `owner`, `main`, `key`, and `account`, `device` and
`credential_fingerprint` of the device's new credential. The link key and the
credential's device-auth key each sign it:

```text
LP("paranoid-device-link-v1-link" or "paranoid-device-link-v1-device",
   id, nonce, epoch, expires, realm, pin, genesis, program, identity,
   owner, main, key, account, device, credential_fingerprint)
```

`card` is the device's contact card, signed by the credential's device-auth
key ([messaging](messaging.md)).
The server asks the finalized registry whether the record still names
`owner`, as for a login, and binds the key, the credential and the card in one
step. While the record is not what the server last saw of it, the answer is
`503 registry_unavailable`; the device asks again after the server has followed
the change ([identity](identity.md#following-the-registry)): with the same `owner` it then
enrolls, with another one its main phone is over (`device_not_listed`). No key of a credential that was ever bound on the server is bound again
(`403 identity_invalid`), and a link key has one credential for good
(`device_bound`). `since` is the server's sequence at that moment: later
messages are for the device too.

The challenge with both signatures is the device's **proof**. A peer checks it
(`LinkProof::verify`) against a list it has checked: the list allows the key
and names the same server, record, owner and main account, both signatures
hold, no key has two roles, and the credential is the card's.

### Stopping and leaving

A removal has two steps. `stop` ends the device: the server takes nothing more
from it, ends its sessions, deletes what waited for it and refuses messages to
it (`409 recipient_retired`; `recipient_removed` once the administrator removed
the member). `through` in the answer is the sequence of the
last message it sent, 0 if none. The next list names the device as removed
there. The device is over whether or not that list comes, and a key that never
enrolled is stopped the same way (`account` is then `null`).

A device leaves by itself with a signature of its link key, without a session:

```text
LP("paranoid-device-leave-v1", realm, pin, main, key)
```

The main phone finds it among the ended devices and names it as removed in its
next list. Until then the list a peer reads still allows the key, but the
device is not among the active ones.

Linked devices end with their main phone, whatever ends it: another phone that
takes the nickname over, a change of the record that the registry feed sees,
removal by the administrator, deletion of the account. A database trigger
revokes them in the same transaction. The server keeps the ended keys of a
main phone (`id_devices`) until the account is deleted, and the public keys
of every credential for good ([identity](identity.md#account-deletion)).

### Own devices

`own` answers `{main, list, active, ended}`: `main` is the main phone's
`{account, name, identity, owner, contact, proof, device_signature}`; `list`
the newest list, or `null`, which may be one of an earlier main phone;
`active` the devices that serve now, `{key, account, since, contact, proof}`;
`ended` those that are over, `{key, account, through, left}`, with `left` for
one that left by itself.

### Another member's devices

`POST /v3/directory/member` with `attested: true` and `devices: true`
([listing](directory-listing.md)) adds `devices` to the entry, and `account` may then be that of a linked
device, also of one that is over: the entry is its member's. After another phone
became the main one, the devices of the earlier phone are found no more, like that
phone itself: no list in force speaks of them. `devices` is `null` for a
member whose main phone has handed in no list, else `{list, active}` as
above. An allowed device that has not enrolled is not active.

A member who hides from search and has a card and a list is shown this way
too, by `account` only (ADR-0081):
whoever gets a message of a new device could not check it otherwise. So
whoever knows the account of one of their devices learns the nickname. By
`name`, without `devices: true` or without a list the answer for a hidden
member stays `null`.

### Messages

`POST /v3/devices/message` stores one 1:1 message with a copy for each device
it is for, all or none:

| Field | Value |
| --- | --- |
| `id` | the message's ID, as in `POST /v2/messages` |
| `from` | the sender's own list as `{version, digest}`, `null` while its main phone has handed in none |
| `to` | `{account, list}`: the person's main phone, and that person's list as in `from`; `null` for a message to the sender's own other devices only |
| `copies` | 1 to 9 of `{account, ciphertext, wake, hint}`, one for each device |
| `archive` | optional, from a main phone: [records](archive.md#with-a-message) of the sender's archive stored with the message; the answer then has `archive` too |

The copies are for exactly the devices that serve now: the main phone and the
active devices of the person, and those of the sender without the sending one.
`ciphertext`, `wake` and `hint` are each device's own, as in
[`POST /v2/messages`](transport.md#session-operations); a copy for an own
device that should not notify says `wake: "none"`. `from`, `to` and `list` are
written out also when they are `null`.

Every copy has the message's `id` and one `sequence`, and is an inbox entry
like any 1:1 message, whose `sender` is the account of the sending device. It
waits for its own device and is deleted once that device has it, or as any message nobody fetched ([transport](transport.md#session-operations)). One record
stays until the sender's account is deleted, also where that of a plain message [goes after 30 days](transport.md#session-operations) (with a digest of the ID and of whether it was for a contact, not of the copies nor of whom it was for); for a
sender without other devices also only until the person's is. A message taken
before gets its sequence again, whatever changed since, and nothing is stored or woken: an exact retry, and also other copies under its ID, again for a contact or again for nobody else, which are the same message [encrypted anew](#messages-in-the-client-core) by a sender that could not know whether the first ones arrived. What the record holds to know a repeat (`request`) is a digest of the message's ID and of whether it was for a contact, not of whom it was for, since the record of a sender with other devices outlives the contact's account (the record of a sender without other devices is a copy of the contact's and names that device until the contact's account goes): an ID is drawn at random for one message, and the core refuses one that any conversation still has (`duplicate_message`); what a deleted chat had it no longer knows. The ID of a plain message, or of one for a contact where the first was for the own devices only (or the reverse), is `409 idempotency_conflict`; so is, from build 51, a repeat of a message that an earlier build took.

When a list named is not the newest one or the copies are for other devices,
nothing is stored and the answer is `409` with

```text
{"error": "devices_changed", "from": ..., "to": ...}
```

where `from` and `to` are the sender's and the person's `{list, active}` as
[a peer reads them](#another-members-devices), or `null` without a list; `to`
is absent for a message to own devices. This is also how the devices of a
person hidden from the directory are read, by whoever knows the account. The
sender checks the lists and encrypts anew.

A person whose main phone never sent `capable` is `409 recipient_unsupported`:
that app gets plain messages from a main phone only, and `POST /v2/messages`
of a linked device to such a person has the same answer, as has reserving an
attachment for them. A main phone that is
over is `recipient_retired` or `recipient_removed`; an account that is no main
phone, or the sender's own, is `400 invalid_envelope`.

Storage limits count a main phone together with all devices it ever linked
(another main phone of the member starts anew): messages and ciphertext that wait, each copy as one, records,
one for a message, and attachments, whose objects still belong to the
account that reserved them ([limits](transport.md#limits)).

### Refusals

| Code | Meaning |
| --- | --- |
| `400 devices_invalid` | the list has not the form above |
| `409 devices_*` | the code of the [check](#checking-a-list) or of the [order](#order) that failed |
| `409 device_not_stopped`, `device_boundary`, `device_ended` | [above](#handing-in-a-list); `device_ended` also for a device that enrols after its end |
| `409 devices_changed`, `recipient_unsupported` | [above](#messages) |
| `409 device_bound` | the link key has another credential here |
| `409 card_mismatch` | the card is not one of the credential |
| `403 not_main_phone` | a linked device asked for `list` or `stop` |
| `403 device_not_listed` | no current list allows the key, or there is no such main phone; the two are not told apart |
| `403 identity_invalid` | a key of the credential was used before; without a followed registry also: it does not name `owner` |
| `404 device_unknown` | `stop` of a key that is not on the current list and was no device before |

The challenge, the registry request and the binding count against the limits
of logins (`challenge_capacity`, `verification_budget`, `mutation_budget`).

## In the client core

The core keeps the devices of the phone's own person (`devices` in its state)
and of each contact (`devices` of the conversation with the contact's main
phone): the newest list it accepted and the linked devices whose proof it
checked, each with its contact card and the pairwise
[channel](messaging.md#channel). Both are absent until the first of them is
taken; a build from before them refuses a state that has them (`invalid_state`).

| Operation | Effect |
| --- | --- |
| `contact_devices_v1 {account, entry?, device_signature?, generation, devices}` | takes the devices of the contact with the main phone `account`; `devices` is the `{list, active}` or `null` of the server's answer, `entry` the contact's directory entry (`name`, `owner`, `identity`, `contact`, `proof`) and `device_signature` the attestation beside it |
| `own_devices_v1 {main, generation, devices}` | the same for the phone's own person, from the answer of `own`: its `main`, and `list` with `active` |
| `link_device_proof_v1 {intent, challenge, now}` | the `device_signature` over the challenge of a phone that enrols, only for its own credential on its own server; the link key signs outside the core |
| `prepare_contact_v2 {linking: true}` | the contact card that `enrol` takes, on a phone that is not registered yet |

The core does not see the registry. Its caller first confirms on the finalized
registry that the record `identity` of the nickname names `owner` as its
device key, and passes the record's `generation`. Without `entry` that key is
the one that signed the list held, with none held the one an earlier `entry`
proved, and with none of those the `nickname` that a message
[named](#what-travels); where there is none either, the answer is
`devices_unproved`. That is for a list: `null` without `entry` is always
`devices_unproved`, or `devices_stale` where a list is held.
After `devices_unproved` for a list that came without an entry, as in
`devices_changed`, the caller asks the directory by the `account`.

What the core checks:

- the entry's proof binds the nickname's key to the main phone, which is the
  one the conversation pinned (`peer_already_pinned`), at the registry's
  `generation`, and that phone signed the binding too (`devices_unproved`,
  `invalid_device_signature`): a server and the holder of some nickname cannot
  attach their devices to somebody else's phone. A phone that is linked asks the
  same of its main phone the first time;
- a main phone stays the nickname's it was first shown as, and once a list was
  accepted under that key (`devices_other_person`);
- the list by itself ([above](#checking-a-list)), and that it names that main
  phone's account (`devices_other_person`);
- it is the list held or a newer one by the [order](#order), also against a
  list of the same nickname in another conversation: an older one, or `null`
  where one is held, is `devices_stale`;
- each active device by its [proof](#enrolling) and its card; a link key keeps
  its first credential and card, also this phone's own and in a removal
  (`peer_already_pinned`), no device is named twice (`link_mismatch`), and one
  account is a device of one person only, also after its removal or once the
  main phone left the server, and never a contact of its own
  (`device_account_taken`). The core keeps link key, account and card
  fingerprint of each device apart from the lists, for 128 of a main phone, as
  many as it can link.

Whoever is no contact yet needs `entry` and a list: the conversation is made
and stays hidden until a message of that person is taken.

Nothing is taken when a check fails. The devices of the list held that the new
one allows stay, marked as not serving while the server does not name them; a
removed one stays only while the phone has not read as far as its `through`.
The devices of an earlier main phone serve no more once a list of the next one
was taken, or its entry with `null` at a later generation of the record than
that of the list held; that list does not bring them back, only a newer one. At
the same generation `null` does not tell which phone is the later one and
changes nothing. A list of an earlier generation than the one at which the next
phone was learned of, or a phone was shown without a list, is `devices_stale`,
whichever account it names and also where no list was held then; so for the
phone's own person, whose `null` counts only with a proof of that generation
(`devices_unproved`). What the server says of devices is taken also when the
state is [full](messaging.md#client-state-rules): 16 KiB are kept for it there.
Where that is not enough the list held stays (`local_state_full`) until something was deleted.

`own_devices_v1` also settles whether the phone is the main one (`main` is its
own account) or a linked device. A linked device is named by its first list and
as active (`link_not_listed`); a later list may be the one that removes it.
Another main phone, nickname or key than the first is `own_main_changed`: a
phone keeps what it held. A list of an earlier main phone counts as none.

The view gives each dialog `devices`: `null` or `{version, digest, signed,
leaves, linked: [{account, key, serves}]}`, and at the top the phone's own
`devices`: `null` or `{main, linked, listed, identity, owner, devices_wanted,
devices}`, where
`linked` says that this phone is a linked device, `listed` that the newest list
allows it, and the inner `devices` are the person's others in the form above.

`sign_session_v2` signs `devices_own`, `devices_list` (a signed list of this
phone, the one it accepted last or one that [follows](#order) it),
`devices_stop` (a link key), the last two on a main phone only (`not_main_phone`),
`devices_of` (the entry of the member whose device the
account given is, with that member's devices) and, for messages,
`devices_message` and `devices_capable` ([below](#messages-in-the-client-core)).

## Messages in the client core

### What travels

A copy is a [frame](messaging.md#frame) over the channel of the two devices,
with the message's `id`. Its plaintext is a
[PlainV1](messaging.md#plaintext-plainv1) between those devices with one more
field, `devices`, which says whose message it is. A person is named by the
transport account of the main phone:

| Field | Value |
| --- | --- |
| `from`, `to` | the person who wrote and the person written to; authors in a quote, a reaction, a deletion or a pin are these two |
| `list` | `{version, digest}` of the newest list that the sending device holds of its own person, `null` while there is none |
| `contact` | only to the person's own devices: the contact card of the other person's main phone |
| `nickname` | `{identity, owner, generation}` of the sender's own nickname from a main phone with a list, or beside `contact` of that person's as far as it is known; left out otherwise |
| `sequence` | only beside `message`: the server's `sequence` of the message itself, which orders it; always there in what the main phone passes on |
| `through` | only in a `read`: the server's `sequence` of the message `read_through` names; left out where the device does not know it |
| `written_ms` | only to the person's own devices, in the person's own `text`: when it was written, by the clock of the device it was written on; the others show that time and count the time to edit from it, also when that device deleted the text for itself before the copy went |
| `message` | only in a copy that went apart from the message (below): the message's own ID |

Such a plaintext carries the kinds of a conversation that every device keeps:
`text`, `reaction`, `read`, `edit`, `delete`, `pin` and `delivered`. Calls,
attachments, group controls and signal keys stay in the plain form between
main phones: a linked device sends none (`main_phone_only`) and refuses every
plaintext without `devices` (`device_message_required`). So does a [`team_consent`](team-consent.md), which waits its turn among the messages for several devices all the same ([Sending](#sending)).

`nickname` is for a person whom the directory hides: it says whose key signs
their first list where the server shows no `entry`. It is kept only while
neither a list nor an entry was taken, and proves nothing by itself: the list
has to be signed by that key and to name the account of the main phone.

`delivered` `{delivered}` names a text of the receiver that is on a device of
the sender now. It stands for a `receipt`, whose digest is of one device's
copy. The first device that takes a text says so; another one that sees this
before its own went out does not repeat it.

### Which form a message takes

A message goes to all devices when the phone's person or the contact has a
list, also one of the contact that is only known to exist, always from a
linked device, and from every phone that told its server that it reads lists (`devices_declared_v1`): where neither person has a list that is one copy for the contact's main phone, and the server's answer to it (`devices_changed`) is how the phone learns of a device the contact linked since. Otherwise it stays the plain message
that every app reads.

While the contact's app reads no lists (`recipient_unsupported`), the main
phone writes to the contact in the plain form, and its own other devices get
the message in a copy apart: a request of its own, with `to: null` and an ID
of its own. What the contact answers in the plain form the main phone passes
on to them the same way, a `receipt` as `delivered`. An edit, a reaction or a `read` of
the contact that goes to every device itself is passed on as well while a
text it is about is still on its way to them apart, or came to them after it,
and so is a `read` without `through` of a message whose sequence this phone has
by then. A text, an edit or a deletion that waits in the plain
form since before the first device was linked gets its copy apart when the server
takes it, but not a text that the person deleted on this phone alone until then.
From the moment the main phone took a list that allows a first device, copies
apart are made as if that one were there: it may register, and messages are for
it from then on, before the main phone hears of it. So the caller hands a list
that the server took to the core before it receives or sends anything else.
Where there is no place or no room for what is passed on, the other devices go
without it and the main phone keeps it. A deletion has places of its own, and
joins one that waits, which names each message once. Whatever way a deletion for everyone comes, also this
phone's own once the server took it, a text it names that waits to be told apart
is not encrypted for them any more, and an answer that waits, or comes later, is
encrypted without the words it quotes. What was deleted on one device alone
stays on the others, quotes of it too, unless its whole chat was deleted on the
main phone: that no longer knows for whom, and passes an answer to one of its
[last 32 messages](messaging.md#edit-and-delete) on without the words. The main phone reads that word for a message only at its turn (`copies_prepare_v1`), never when it is written: what was written while it stood and goes after it ended goes to every device. A linked device cannot
write to such a contact (`contact_app_old`); its `read` goes to the main
phone, which tells the contact. This ends with a list or a message with
`devices` of the contact, and is tried anew with `copies_retry_v1`.

### Sending

A message for several devices waits in the state as it was written, in the
order of its conversation, and is encrypted when its turn comes. The view
lists what waits as `copies: [{id, account, apart, sealed, kind, plain}]` (`plain`: it takes the plain form at its turn on this phone, as a `team_consent` does and, on a main phone, a message for a contact whose app reads no lists; the caller prepares the first such message for the contact of a conversation whatever the server serves, one at a time and only once it has sent what the outbox had for that contact, since the form cannot be taken back and the contact's app may be another by the time an earlier envelope has gone; it sends the outbox before anything else of the queue, and leaves out a recipient with no room on the server; an envelope queued after such a message is in `behind` as after a `team_consent`), and as `behind` the outbox envelopes of the person's messages written after one of them: a file goes after the text before it (`earlier_first` when its `send` is signed), also once that text took the plain form, and unless more than 32 would wait, or that message, encrypted now, would stand more than 32 positions past the oldest of them (they go first then): the contact's phone keeps 40 keys of messages it has not had. A `team_consent` written while a message waits there for the contact's devices waits behind it in the same queue (`kind: team_consent`, never `sealed`), since the history, from which the two queues take their order, has none: at its turn it takes the plain form in the outbox, before the envelopes of messages and changes queued after it, which are in `behind` until then (within the same 32), and what waits behind it for the contact's devices goes after its envelope (a copy for the person's own devices alone does not wait for it). A `team_consent` that is in the outbox holds up a message written after it for several devices as a text there does. A message whose
copy would not fit a frame is refused when it is written
(`introduction_limit`), and a deletion of more than ten messages goes in
several. What may grow the state is measured with the largest message that
waits counted as encrypted for all devices known, and with every session that
what waits will start, so there is room to send what was queued. A list whose devices would leave none is not
taken (`local_state_full`).

| Operation | Effect |
| --- | --- |
| `copies_prepare_v1 {id}` | a `team_consent` goes to the outbox in the plain form once no message for the contact waits before it, in the queue or, queued before it, in the outbox (`earlier_first`; `contact_blocked`); anything else: encrypts the first message of its conversation for the devices known now (`earlier_first` for a later one, or while a text, an attachment or a change queued before it, or the message itself of a copy apart, waits in the outbox); what the contact did waits also for a text, an edit or a deletion that is still to get its copy apart; one already encrypted stays byte for byte, so that a retry is exact, unless it was set aside (`copies_held_v1`); what waits in the outbox for the contact (an attachment, say) was encrypted for the contact's main phone before, and the phone keeps the keys of at most 40 messages it missed, so the answer is `earlier_first` too, and nothing changes, when the message would stand more than 32 positions past the oldest envelope that waits: that goes first; where the person has other devices only one message is encrypted at a time, whatever its conversation (`earlier_first` while another one is): the channels to the own devices are shared by all conversations, and what is encrypted first has to go first; of a deletion of more than ten messages the rest goes after it; a copy for own devices only is dropped when there are none; while the list allows a device that has not registered as far as the phone knows, the answer is `own_devices_wanted` first, and the caller asks for the own devices and comes again with `lists_asked: true` |
| `copies_sent_v1 {id, sequence}` | the server took it |
| `copies_held_v1 {id}` | the server took nothing of the message, which does not go now (the answer said so, as when the recipient has no room), and another is to go first: its copies are dropped, as by `copies_changed_v1`, since those for the person's own devices would come on their channels after what is encrypted next, and a device keeps few keys of what it missed. It is encrypted anew at its next `copies_prepare_v1`. A request whose answer did not come is not set aside but sent again as it is: the server may have taken it. What is encrypted for a contact who was blocked since cannot be sent again, so the core sets it aside itself when another message is prepared; the answer to its first request is still taken (`copies_sent_v1`), and if the server has it, it answers the new copies, once the contact is no longer blocked, with the sequence it gave (`device-messages-v2`). Each time copies are given up, here or by `copies_changed_v1`, leaves a position of the channels unused, and a device opens nothing more than 2000 positions after what it has: after 1000 times in a row without a message sent, in all conversations or for one contact (a copy apart counts for the first only), the answer is `held_limit`, the message stays encrypted and is tried again until the server takes one (`copies_changed_v1` is counted but never refused: the copies it drops are for devices that are no longer the ones). It is not refused for want of room |
| `copies_parked_v1 {id}` | the message is encrypted for a contact whose conversation does not go now for a reason the caller knows (its route is held), and no answer says that the server took nothing: it is set aside as the core does for a blocked contact, within the same limit (`held_limit`), and the answer to its first request is still taken |
| `accepted_v2 {id, sequence}` | the server took the plain message: `sequence` orders it on every device; a copy apart that was not queued with it is queued now, in that order |
| `copies_changed_v1 {id}` | the answer was `devices_changed` and its lists were taken: the message is encrypted anew at its next turn, unless the lists held name the very devices it was encrypted for (`devices_same`) |
| `copies_plain_v1 {id}` | the answer was `recipient_unsupported`: the message takes the plain form, and what waits behind it or is written later does so at its own `copies_prepare_v1`, so that the order stays, also behind copies for the person's own devices alone while the conversation has a place for its copy apart (the places for deletions stay free); on a linked device each that waits is refused. |
| `refused_v2 {id}` | it was refused for good: a text stays as not sent, a change or a reaction is undone, a change with the later ones of the same message, which are not sent in either form; the copy apart of a refused plain message goes with it |
| `copies_retry_v1 {}` | at each start of the app, and each hour after it when the engine sends: contacts with an older app may have a newer one; the view's `older_apps` says whether any conversation, also one that is not shown, has such a contact |
| `devices_declared_v1 {}` | the mark that this phone tells its server that it reads lists, taken also when the store is full; a build from before it refuses the state |

`sign_session_v2` signs `devices_message` for a message prepared
(`not_prepared`) and `devices_capable` only after the mark
(`devices_not_declared`). A conversation has room for 400 messages that wait,
in whichever form (`outbox_full`; one more while a message that takes the plain
form waits with its copy apart), and for 64 deletions of the contact, of up
to ten messages each, that the main phone passes on.

Nothing is encrypted for a linked device of the contact while a newer list
than the one held is known to exist (`devices_wanted` in the dialog): the main
phone alone gets a copy. A server that has the newer list, or any where none is
held, takes no such message but answers `devices_changed` with it, also for a
person whom the directory hides. When that answer brings nothing newer, the
caller waits before it tries again. Nothing is encrypted for anybody while a
newer list of the own person is known (`own_devices_wanted`) or the newest one
does not allow this phone (`device_removed`).

### Receiving

`receive_v2` takes a copy from a device that a list held names. The channel is
the one with that device; its card has to be the one its proof had
(`peer_already_pinned`). Then:

- a contact's device speaks for its own person to this one, and an own device
  for this person; only the own main phone passes on what a contact wrote
  (`context_mismatch`);
- a device that was removed counts up to its `through` (`device_removed`), also
  one that this phone first hears of after the removal: the list gives its
  account, which is the digest of the key that signed the card it sends;
- nothing that a blocked contact wrote is taken, whoever passes it on
  (`contact_blocked`);
- a list of the same version as the one held and another digest is
  `devices_conflict`; a linked device always names one (`context_mismatch`).

When the sender is not known, or names a newer list than the one held, nothing
changes, the cursor included: `acceptance` is `waiting` and `wanted` is
`{own, device, known}`, `known` for a sender this phone has a channel with. The caller asks the server for the own devices (`own: true`)
or for the entry of `device`, hands the answer to the core and receives the
same message again with `lists_asked: true`. A sender still unknown is then
refused (`unknown_device`). A list still missing is one the server holds
back: the message is taken, and less goes out, as above, until that list
or a later one came, or one that removes the device that named it
(`devices_wanted` in the dialog and in the own `devices`).

A device has the conversation since it was linked, so a change or a
`delivered` that names a message it does not have changes nothing. An own
device brings the contact with its card: each device ends up with the same
contacts.

Whom the person answered (taking a pin off is no answer), on whatever device since this one was linked, takes a
[place](messaging.md#client-state-rules) on each of them. A linked device does
not know of the answers before that, so nobody waits for one there while it has
places left; the main phone does know, and holds a stranger to the limits. A
chat deleted on one device stays on the others. Its tombstones go once nothing
of it is on its way to several devices, no `read` is owed, and this phone read
what the server had before the texts it told apart; those of a blocked contact
do not wait for what is on its way.

Of two edits, or two reactions, of one person the one with the higher server
`sequence` (that of the message itself where it was told apart) stays on
every device, whichever came first.
A reaction refused for good gives way to what another device put there since,
else to the one it replaced. A `read` only moves forward, and covers the texts
that the server had up to its `through`, also one whose sending the server
confirms only later. For the own devices it covers what they have up to there
(`elsewhere` in the [read mark](messaging.md#read)), and says nothing of missed
calls. A device names in its `read` the message it read that the server had
last. What has no known `sequence` goes by its place in the
history. Pins are ordered by their `stamp`, then by the
account of the device that made them ([pins](pins.md)).

## In the engine

`crates/engine/src/devices.rs` is the core's caller. It asks `own` or, by the
account, for the entry with the devices of whoever it needs, and passes the
answer on with the record's generation, which it reads from the finalized
registry; for the nickname this phone holds it takes what it last read there.

- **Receiving.** For a message that is `waiting` it asks and receives again. A
  message of a device the core knows is taken without the newer list too. One
  of an unknown device stays on the server with all behind it
  (`Received::held`) and is tried again after 1 to 16 seconds, the server
  staying online (no longer than the sender's time lasts): while the registry does not answer (the server is then not
  asked again), and for up to 10 seconds while no answer confirms the sender,
  whose main phone may not have signed up to where a stopped device counts
  yet. The notification reader asks nobody
  and tells nothing of a page with such a message.
- **Sending.** Each flush sends the outbox and what waits for several devices
  in turn until neither has anything left to go; what is for several devices waits for a server with `device-messages-v2`, but a `team_consent` whose turn has come goes to the outbox whatever the server announces. A message of which the server answered that it took nothing, and that does not go now, is set aside (`copies_held_v1`) so that those of other conversations go, and is encrypted anew at its next turn; after `held_limit` it stays as it is and is tried again. A request without an answer is sent again as it is; where the conversation does not go meanwhile (its route is held), the message is set aside with `copies_parked_v1`, as the core does for a blocked contact, and the answer to its first request is still taken. After `devices_changed` it
  asks for both people's devices and sends once more if they are others. What still waits for a
  list is tried again together after 1 second to 5 minutes, twice as long each
  time, and at once when a list comes with a message received.
- **Handing in a list** (`Device::hand_in_devices`): nothing is sent or taken
  until the core has taken the server's answer, however many tries that takes
  (on a server without `devices-v1`: `devices_unsupported`); before this phone's card and its signature are on the server it is refused (`card_unpublished`, `device_unattested`). A main phone that knows its devices asks at each start; questions for the own devices go one at a time.
- **A linked device** asks nothing about groups and their calls.
- **`capable`** is sent only by a build with `READS_DEVICE_LISTS`, which is off.
