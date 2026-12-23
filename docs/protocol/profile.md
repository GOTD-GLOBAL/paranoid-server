# Profile of a nickname

The on-chain record that decorates a nickname
(ADR-0034). Code:
`solana/profile/` (the program), `crates/key-protocol/src/profile_v1.rs`
(address, reader, message), `solana/runtime-tests/tests/profile.rs` (the
program and the library against each other).

The program is deployed on Devnet and on Mainnet (`DEVNET_PROFILE` and
`MAINNET_PROFILE` in `crates/key-protocol/src/network.rs`;
solana/README.md), and `network::profile` returns
both: a build of either network reads it, and its registrar pays for
`SetProfile` ([below](#paid-by-the-registrar)). Keeping and
serving the photos its members bring is a server's own, on any network
([below](#on-a-server)). The client engine sets and removes the person's
own photo and brings it to the person's servers
([below](#the-persons-own-photo-on-the-phone)), and fetches and checks
the photos of the people it follows
([below](#other-peoples-photos-on-the-phone)). The Android app sets,
changes and removes the person's own photo on its Profile tab where its
build offers photos (Android client), and shows
other people's photos on its screens there; the iPhone app sets, changes and
removes the person's own photo the same way (iOS client)
and shows other people's photos on its chat and call screens and, for linked
members, on a group's page and in a group call.

## The profile program

A second Solana program next to the nickname registry
([identity](identity.md)). It reads the registry's name records and writes
only its own accounts. It holds the address of the registry program it
trusts, so it builds with exactly one feature: `test-registry` (the registry
of the made-up test network), `devnet` or `mainnet`.

## Profile record

One per nickname, the PDA of the profile program for the seeds
`["paranoid-profile-v1", name record address]`. 128 bytes:

| Offset | Size | Field |
| --- | --- | --- |
| 0 | 8 | magic `PNDPROF1` |
| 8 | 1 | version, 1 |
| 9 | 1 | bump of the address |
| 10 | 32 | address of the name record |
| 42 | 32 | `avatar`: digest of the photo's manifest; zero when there is no photo |
| 74 | 8 | `serial`, u64 little-endian: 1 at creation, one more with every change |
| 82 | 46 | reserve: written as zero, not read |

`Profile::parse` takes the bytes found at the profile address of a name
record. It requires the size, the magic, the version, the bump and the name
record's address, a `serial` above zero, and a photo in a record of
`serial` 1. It does not read the reserve. The caller establishes separately
that the account belongs to the profile program, is not executable and was
read at finalized commitment from the pinned cluster.

## SetProfile

Instruction data: the tag `1`, `avatar` (32 bytes), `serial` (u64
little-endian); 41 bytes. Accounts, in order:

| Account | Signer | Writable |
| --- | --- | --- |
| payer of the rent | yes | yes |
| the nickname's current device key | yes | no |
| name record | no | no |
| profile record | no | yes |
| system program | no | no |

The program accepts the instruction only when all of this holds:

- the name record is an account of the registry program of 160 bytes with
  the magic `PNDNAME2` and version 1, and the device key in it is the
  signer in the second place;
- the profile record is the address derived from that name record;
- when the profile record exists, it is this program's record of that name
  record and `serial` is its `serial` plus one;
- when it does not exist, the account at the address belongs to the system
  program, has no data and is not executable (it may hold lamports somebody
  sent ahead), `serial` is 1 and `avatar` is not zero: a record is created
  for a photo.

It then writes `avatar` and `serial`. A new record gets its rent from the
first account of the instruction, less the lamports the address already
holds; a change takes nothing from it. That account need not be the fee
payer of the transaction, which pays the fee whatever the outcome. Nothing
closes a profile record; a removal writes the zero digest.

So only the device key the registry names for a nickname changes its
profile, a device key the words have replaced no longer does, and of two
changes made from the same state only one takes effect.

`profile_v1::set_profile(program, registry, payer, device, name, avatar,
serial, blockhash)` returns the exact bytes of a legacy Solana message with
this one instruction, in which `payer` pays both the fee and the rent, as
the builders of
[registry transactions](identity.md#registry-transactions-library) do. It
builds no message the program would refuse for its data: a zero `serial`,
a zero digest given as a photo, or a removal at `serial` 1.

## The photo

Code: `crates/key-protocol/src/avatar_v1.rs`, used by the server.

A photo is two JPEG files, both squares:

| File | Side, pixels | At most |
| --- | --- | --- |
| `small` | 192 | 32 KiB |
| `large` | at most 1024 | 512 KiB |

The **manifest** is 122 bytes: the label `paranoid-avatar-v1` (18 bytes), a
random salt (32), then for `small` and for `large` the SHA-256 of the file
(32) and its length (u32 big-endian). `avatar` in the profile record is the
SHA-256 of the manifest. `Manifest::parse` requires the size, the label and
lengths from 1 to the limit of each file.

Whoever receives a file, a server, the account service or a phone, checks
it itself with `Manifest::check`, whatever the manifest claims: the length
and the digest the manifest names, the byte limit of its kind, and that the
file is a plain JPEG of the right side. The last check reads the file
marker by marker and decodes nothing:

- the file runs from the start marker to the end marker with nothing after
  it, every segment whole and its marker exactly where the one before
  ends: fill bytes before a marker, which JPEG allows, are not accepted;
- one frame header, baseline, extended sequential or progressive, 8 bits,
  one or three components with different identifiers, width equal to
  height, before the first scan;
- at least one scan and at most 32: a header that names one or more
  components of the frame, none twice, in exactly its length, followed by
  at least one byte of data that is not part of a restart marker;
- quantisation and Huffman tables, whose content is not read, at least one
  of each before the first scan, and a restart interval of exactly two
  bytes;
- of application segments only two, judged by their content: the JFIF
  header without a thumbnail (APP0, 14 bytes, `JFIF\0`, both thumbnail
  sides zero) and Adobe's colour marker (APP14, 12 bytes, `Adobe`);
- a comment or any other application segment, whatever its number (Exif,
  XMP, a JFXX thumbnail, a colour profile, IPTC), is refused with
  `picture_metadata`; any other marker with `invalid_jpeg`.

The byte limit is applied before a file is hashed.

`without_metadata` is for whoever publishes a photo: it removes exactly the
segments refused as metadata and keeps every other byte, so that a manifest
is built over files every receiver accepts. A colour profile and the Exif
orientation go with them, and the library converts no colours and turns no
picture: the caller gives pictures already encoded in sRGB with the
orientation applied to their pixels.

## Paid by the registrar

Code: `server/src/registrar.rs`. A server started with a registrar key pays
for `SetProfile` where the profile program of its network is turned on in
the code (`network::profile`: Mainnet and Devnet; elsewhere it answers
`404 profile_unavailable`), so that a person
needs no SOL to have a photo (ADR-0034, point 5). The route is
`POST /v4/registrar/profile` with `{name, device, avatar, serial,
blockhash, device_signature}`: `avatar` is the manifest's digest in hex or
`null` for a removal, `device_signature` is base64 of the device key's
signature. The answer is `{registrar, registrar_signature}`, as for the
other registrar routes ([identity](identity.md#registrar)); the phone
assembles and sends the transaction.

The registrar builds the message itself, with one `SetProfile` instruction
of the pinned profile program and itself as the fee payer, and signs
exactly those bytes. So a transaction anybody else pays for never carries
its signature. First it checks what costs it no RPC call:

- the name is canonical and the device key is a key a key pair can have and
  not the registrar's own;
- the message can be built (`invalid_request` for a serial of zero or a
  removal at serial 1);
- that device key signed the message (`invalid_signature`);
- the blockhash is one the registrar handed out less than 150 seconds ago
  (`unknown_blockhash`).

Then it reads the chain, for at most three requests in any ten seconds
(`429 registrar_limit` beyond them; each makes up to six calls), so that
photos leave its RPC's allowance to logins and registrations. First the
finalized block height with its slot, and every account after it must come
from a bank at least that new, whichever node answers; then the two
records, which say who asks:

- the name record must name that device key (`not_current_device`);
- the profile record must be at the serial before (`serial_mismatch`) and
  hold a photo when the request is a removal (`nothing_to_remove`); or, for
  a photo at serial 1, there is no profile yet: no account at the address,
  or one of the system program without data, as lamports sent ahead leave
  it.

Only a request that passes costs the larger reading: the same two records
with both programs and their data accounts, in one answer of bounded size.
The registry program and the profile program must each be exactly the
pinned deployment: owned by the upgradeable loader, with the pinned data
account, upgrade authority and binary (`503 registry_program_changed`,
`503 profile_program_changed`), and the records are judged again as that
answer has them. An account the RPC does not state as not executable, or
encodes otherwise than asked, is `503 registrar_unavailable`. The wallet is
asked last (`registrar_empty`).

A message whose blockhash the chain has already left behind is refused
(`400 blockhash_expired`) and not charged: the finalized height must not
have passed it, and the newest bank must still take it, asked just before
the charge.

What this check does not give: the message names the program's address,
not its binary. A transaction the registrar signed stays valid until its
blockhash expires, about a minute, and would run whatever code is at the
address then, with the registrar as a writable signer. Whoever holds the
profile program's upgrade authority is trusted not to use that. So the
program is upgraded in this order: the registrars stop paying for photos
(or run a build that pins the new binary only after it), the finalized
block height passes the last valid height of everything they signed, and
only then the program is replaced.

Photos have a budget of their own in the registrar's ledger, so they never
use up registrations and recoveries: 20 signatures an hour and 100 a day
for all nicknames together (`registrar_limit`), and one new photo per
nickname per rolling day (`registrar_used`). A removal is paid whenever the
nickname has a photo. The same message again is free. Another message for
the same nickname and serial waits until the finalized block height has
passed the last height at which the first one's blockhash is valid
(`registrar_pending`), whatever the clock says and however long the chain
stood still: two messages for one serial can never both land. The one exception is a registrar whose ledger came back from a backup after its host was lost ([registrar installer](../../server/deploy/registrar/README.md#moving-backups-and-a-lost-host)): what the lost one signed after the copy is not in the ledger, so it may sign a second message for such a serial; the program still takes only one of them, and the other costs at most a failed transaction's fee. Every
signature is written to the database before it leaves the registrar, so a
restart hands out no fresh budget.

## On a server

Code: `server/src/avatars.rs`. An identity-v3 server keeps one photo for
each membership and announces it in `GET /health` as
`"avatars":"avatar-v1"` (`"off"` when the operator set the storage to 0).
All three routes are session operations ([transport](transport.md)) of an
active member; a member that was replaced or removed gets `401`.

| Request | Effect |
| --- | --- |
| `PUT /v3/avatar/<serial>` | The caller's photo at that `serial` of its profile. Body: the manifest, then `small`, then `large`, raw, in the lengths the manifest names; at most 557178 bytes. Answer `{serial, manifest}` with the manifest's digest in hex |
| `POST /v3/avatar` `{"op":"drop","serial"}` | The caller's files go; `{serial, dropped: true}` |
| `POST /v3/avatar` `{"op":"photo","account","have"}` | The photo of the member whose transport account is `account`; `have` is the hex digest of the manifest the caller holds, or `null`. Answer `{"photo": null}`, `{"photo":{"same":true}}` or `{"photo":{"manifest":"<base64>"}}` |
| `GET /v3/avatar/<account>/small`, `.../large` | That file, raw; `404 avatar_unknown` |

**What is accepted.** The server applies `Manifest::check` to both files
and stores nothing it refuses: `400` with `invalid_envelope` for a body
that is not a manifest and its two files, or with the code of the check
(`file_mismatch`, `picture_size`, `picture_side`, `picture_metadata`,
`invalid_jpeg`). It does not read the chain: whether the manifest is the
one the nickname's profile names is checked by the phone that shows the
photo.

**Serial.** The serial orders the requests of one phone. The server keeps
the serial of the last upload or drop, also after a drop, and the transport
account that made it. From that account a lower serial is
`409 avatar_stale` and a higher one replaces what was there. At the same
serial the two differ: a drop always takes effect (a phone that leaves a
server drops at the serial its photo has, without changing the profile),
while an upload succeeds only as the repeat of the manifest that is there
and is stale otherwise, so an upload that was sent before a drop cannot
undo it. Another transport account of the membership is
the person's next phone: the earlier one's sessions are over and nothing
of it can arrive late, so what the new phone brings or drops is taken at
the serial it names, and from then on it is the one held to its serial,
also when it only repeats the photo that is there. A phone that told a
wrong serial therefore does not bind the next one.

**Who is served.** A member always gets its own photo. Another member's is
given only while that member is active and listed in search, by the rule
of `directory/search`: a member hidden from search, a removed one and an
account nobody has give the same answers as a member without a photo
(`{"photo": null}`, `404 avatar_unknown`), also to a caller who names the
right digest. An entry obtained another way, as inside a group, opens
nothing.

**Limits.** One member makes at most 600 photo requests and file downloads
an hour and 20 uploads and drops a day (`429 avatar_rate`). A request for
a file counts whether or not the file is there. A refused upload or drop,
and a retry that changes nothing, take none of them, and the directory
budget is not involved. An upload is checked before the server takes the
lock its other requests wait for. The files of all photos together fit in
`PARANOID_AVATAR_SERVER_MB` (1024 MiB unless set): an upload beyond it is
`507 quota_exceeded`, and a member's own earlier photo does not count
against the one it brings. With `0` photos are off: an upload is
`404 avatars_disabled`, and photos the server already has are served to
nobody, their owners included (`{"photo": null}`, `404 avatar_unknown`); a
drop still works.

Deleting the account deletes the photo and its serial. The files of a
member the operator removed are not served from that moment and are
deleted at the next start or within the hour.

## The person's own photo on the phone

Code: `crates/engine/src/photo.rs` (the state and the servers),
`crates/engine/src/registry/profile.rs` (the chain), exported on the list
of servers (`Servers`).

`photos_available` says whether the build pins a profile program for its
network: the Mainnet and the Devnet builds do; a build that pins none
offers no photo. Where a program
is pinned, photos are available until a read finds another deployment
(`Servers::photos_available`). It is also
false, `own_photo` gives nothing and no server is told anything while the
last read found the program not the pinned deployment, until a read from a
bank not older than that one succeeds; the phone remembers that bank's
slot and reads from no older one.

`set_photo(realm, pin, small, large)` takes the two square JPEGs the app
encoded (sRGB, the orientation applied to the pixels), removes their
metadata (`without_metadata`), makes the manifest with a fresh salt, and
applies to both files every check a receiver applies, so a picture that
fails (`picture_side`, `picture_size`, `picture_metadata`,
`invalid_jpeg`) goes nowhere. It needs a verified nickname
(`nickname_required`). The upload body, the manifest and both files, is
kept in an owner-level slot named by the first 24 hex digits of its
manifest's digest (`photo_<digits>`, within the 32 characters both
platforms allow) for as long as the profile, a signed change or the
person's choice names it, and used only when its manifest has that digest.
`remove_photo(realm, pin)` asks for the zero digest.

Then the phone reads its profile record, finalized, in a request of its
own together with the profile program's account and data account, which
must be the pinned deployment, with nothing after the binary in the data
account, as the registrar checks it (otherwise `photos_unavailable`: a choice
already kept stays, to be signed by a later `check_photo` once a read finds
the pinned program again, and nothing else of the nickname is touched). It asks the registrar behind `realm` for
a blockhash, signs `SetProfile` at the record's `serial` plus one with its
device key (`profile_sign` of the registry key library, which builds the
message itself), stores the attempt (serial, digest and the blockhash's
lifetime) and only then sends the signature to `/v4/registrar/profile`,
since from that moment the registrar could put the transaction on chain;
it puts both signatures on, stores the transaction and only then sends it.
The answer is `Sent`. An attempt whose answer from the registrar was lost
is waited for until its blockhash can no longer land.
`check_photo(realm, pin)` follows it: `Done` once a bank shows the record
at that serial or later; while the transaction may land it is sent again
unchanged, three times in all, then `Waiting`, and not at all once the
person chose something else since (it is then only followed); once its blockhash can no
longer land (the same test as for the steps of new recovery words,
[identity](identity.md)) a bank from that moment on decides, and a change
the record still does not show is signed anew at the next serial the
record allows. A choice counts as done only when a read with no signed
change under way shows it: a removal asked while a photo may still land
waits for it and is then signed over it. The phone keeps the slot of the
newest bank it read the record from and reads it from no older one, nor
from one older than the name record that names this phone. In the
background it reads the profile the same way, without a registrar, so
nothing new is signed and nothing is sent again: in the first round of the
app's process and at a start whenever the phone holds a profile, a
choice, a signed change or the mark that the photos are off (another phone
of the nickname may have changed the photo meanwhile), or has never read
the profile (a new phone), and when a network
or a server's link returns only while a signed change may still land or
an earlier read of the round failed (it is kept to be tried again). A
nickname without any of these causes no read. Such reads and the passes over the
servers below run as one round at a time; a round asked for while another
waits is done by the waiting one, which reads and passes as asked of
either. `own_photo` gives the files the
profile screen shows: the chosen photo while it is on its way (`pending`),
otherwise the one the chain names. `photo_status` says where the photo
stands apart from the files: whether one is chosen or named (it can be
removed, also on a new phone that does not keep its files yet) and whether a
change, a removal too, is on its way and is followed with `check_photo`:
one not named on chain yet, or a signed one that may still land. A
choice a registrar refuses (an answer in the 4xx range other than the
chain's RPC) is dropped with the refusal, so that nothing is signed for it
later without the person choosing again; an attempt the registrar already had
the device's signature for is still followed, with its files, until it lands
or its blockhash lapses. A 5xx answer keeps the choice for a later
`check_photo`; `photo_status().chosen` says whether the choice is kept to
be signed later, false after a refusal also while a handed-over attempt is
still followed. `photo_status` fails when the photo's record cannot be read,
and says nothing only for a phone without a confirmed nickname.

**The servers.** Once the chain names the photo, every joined server is
told in the background: `PUT /v3/avatar/<serial>` with the body, or after a
removal `POST /v3/avatar` with `{"op":"drop","serial"}`, both session
operations of that server's engine (`avatar_put`, whose signature covers
the digest of the raw body, and `avatar`). The phone remembers what each
server confirmed and tells a server again only when that differs from what
the chain names (a server where the account is being deleted is told
nothing): after every step of a change, after joining a server,
when the network returns or the server's message loop reaches it again,
and at every start, also a server that answered that it keeps no photos
(`404`). A pass reads the state when it runs. Before each server the pass
stops if the chain no longer names what it brings or the photos are off.
A confirmation that arrives after the entry was removed is not recorded.
Once a server confirmed an upload, the contacts that server told a last
seen note are told the profile's serial in a note at once
([signals](signals.md#the-engine)), so their phones ask for the photo
then and not at their next look. An upload counts as confirmed only by an answer that names its
serial and manifest, a drop only by `{serial, dropped: true}` for its
serial. A server that refuses the serial as stale (`409 avatar_stale`) is
not asked again for it; one that could not be reached, or answered otherwise,
is tried at the next of those moments. A photo whose body this phone does
not keep, as on a new phone, is first asked of the joined servers: the
photo request for this phone's own account, then both files
(`GET /v3/avatar/<account>/small` and `.../large`, the session operation
`avatar_get`), taken only when the manifest has the digest the chain names
and both files match it, and kept only while the chain still names it.
When no joined server has it, or there is none, the phone asks for the
[project's copy](#the-projects-copy) and takes it under the same checks.
Otherwise it is not brought.

**Leaving a server.** The remote step of leaving (several
servers) reads the
profile first, since another phone of the nickname may have told the server
a later one and a new phone has read nothing, and then tells the server to
drop the photo, at the profile's serial or the higher one that server
confirmed, whenever the nickname has a profile. A server that refuses the
drop as stale has the profile read once more and is asked again. A server
that already revoked this phone ends the step without a read; a nickname
that moved to another phone is still dropped from a server that takes this
phone's sessions. A `404` never counts as a drop: the server may have
taken an upload whose answer was lost, or one of an earlier phone, and have
no route for photos now (an older build) while it keeps the files. A read that
fails, or a drop the server does not confirm, leaves the entry
`Unconfirmed`, as an unconfirmed push token does, with `photo_kept` set
so that both apps say the server may still keep and show the photo
(`wakeups_kept` tells whether the push token's drop was unconfirmed too);
`at_once` leaves anyway, and that server keeps the files until its
operator deletes the membership.

A photo restored on a new phone goes, like any photo the profile names, to
every server that phone joined, whose operators can read it, without the
person choosing the photo again on that phone: the photo note of both apps
(«Members of your servers … and so do the operators of those servers»)
covers every server of the nickname, those joined later and on another
phone included.

## Other people's photos on the phone

Code: `crates/engine/src/faces.rs`, exported on the list of servers (`Servers`).

The phone follows the photos of the linked people
(ADR-0033) it has not
blocked: their nicknames are confirmed in the registry. A person merely found in a
search is not followed.

`look_at_person(nickname, server)` is called when the person's chat on `server`
opens (only that server is asked) or its profile (`None`: each server of its
current conversations). A profile not read for a day is read first, since a
server's answer proves nothing about the chain; a read that fails is not tried
again within the hour, by any opening and also not for a server's new manifest;
one withdrawn before its addresses went out does not count as failed. A server
that did not answer counts as not asked; a profile not read after its answer
leaves it asked, unless a note called for the look (below). What any read shows of
the program counts even when the person was blocked meanwhile. "Nothing" takes
back that server's allowance for the account asked about at once. Each server, at
most once in 12 hours, gets the photo request for the person's account there,
naming the manifest digest whose files the phone keeps. An answer with a photo
(`same` or a manifest) allows the photo on that server's screens for that account
until the server's next answer
(ADR-0076);
"nothing" ends that at once. An answer about an account that is no longer the
person's current one there, or from a server left, allows nothing. A manifest
whose digest is not the one the phone accepted for the nickname has the profile
read first, alone, finalized, with the profile program's accounts as for the
person's own profile. Only when the profile then names that digest is `small`
fetched (`avatar_get`), and kept when it matches the manifest (`Manifest::check`),
while the profile kept still names it. Before each request and before anything is
kept, the phone checks that it still follows the person through that conversation,
also where a server request is signed, before it is sent again after the server's
ingress limit, and right before a profile read's addresses go to the RPC provider,
so a block stops what has not gone out yet. `person_photo_large(nickname)` fetches
`large` the same way when the photo is opened, from a server that allows it, and
gives it only if it is still the photo that server allows once it has come.

A new photo does not wait for that: a last seen note of the person that names the
serial of a profile whose photo the server it came through keeps now
([signals](signals.md#sealing), from a conversation the phone follows the person
through) has that server asked in the background, by one worker for all such
notes, and the screens told when what the photos stand on changed. Nothing is done
for a server never asked about the person (its first look asks anyway), a serial
below the one accepted, the one accepted while its `small` is kept and that server
allows it, or one not above the last acted on there. At most once every five
minutes a person and server, whatever serial a note names: a note within them is
kept and acted on once they are over. It counts that server as not asked and a
failed read as not tried (`Faces::nudge`, `nudged`, `nudged_at` and `pending` in
the server's entry; the five minutes count from when the look starts, and a note
kept, or a look owed (`queued`), is queued again after a look and at a start or
connection; a look that failed before it was over stays owed, and so do one a
server did not answer or whose profile could not be read (that server then counts
as not asked) and one an open chat's request still waits on, until any look's
request after the note is answered or the next start or connection, unless the
server is left; one a stop cut short asks again, while one an open chat asked for
meanwhile does not), what the server allowed an earlier account of the person
counts for nothing, no server where the phone's account is being deleted is asked,
and an answer is recorded only for the request that is the last one sent there
(`request`), so an earlier one answered late cannot undo it. "Nothing" after a
note that named a serial above the one accepted has the profile read (unless a
read failed within the hour), so a removal ends the photo on all the person's
servers at once.

The phone keeps, for each person, the highest `serial` it accepted, and a read
that shows a lower one changes nothing. Reads come from a bank not older than the
newest one read for these photos, and an answer from an older bank that arrives
after a newer one changes nothing. A bank that shows another profile program turns
all photos off, the person's own included, until a bank not older shows the pinned
one, whichever profile that read was for. At a start and when a network returns,
the profiles of all the people followed are read at most once a day, one such read
at a time, 62 to a request with the program's two accounts (the registry service
answers 64 accounts at most), apart from any reading of the registry; a request
left out because a newer bank was taken meanwhile is read once more from that
bank, or the day's read stays due, as it does when the list of people cannot be
read after a request. Each person's day counts from the request of theirs that was
taken (`took` in the state, written in the same change that keeps the profiles): a
read asks only about the people taken a day ago or never, so one that stopped
after some requests is continued by the next, and the next read is due a day after
the oldest request taken. A person no longer followed when the answer comes keeps
nothing of it and is forgotten, with its files, also when a second such read was
asked while one ran. A step of the person's own photo stops before the device's
signature goes to the registrar once any read turned the photos off (the registrar
may already have been asked for a blockhash).

After that read, which an hourly clock also starts while the list runs
(`faces_clock`), one background round (`faces_renew`) asks each joined server, at
most once a day, about each followed person there whose profile names a photo
(`Faces::round`), those asked about longest ago first and at most 400 reads an hour. A
request cut short (`open`) counts as not sent, a silent server is left until the next
round, leaving or adding a server forgets its answers, and `avatar_unknown` for a file
ends what the server allowed and has it asked again, as another photo in that read does.

`faces_seen()` counts the changes of the photos' state since the start, all photos going
off or on included; when a noted look, the daily read or a photo of the round moved it, the
screens are told (`conversations_changed`) and the apps read `person_photos` again at once.

`person_photos(wants)` gives, for each nickname and server asked for, the manifest
digest and `small`, without the file for a photo the caller names as held
(`have`), for the screens of `server`, or with no server for the person's own
screens, where an answer of any of its current servers counts. It reads only what
the phone keeps, however long ago the profile was read or the server answered. It
shows the photo the profile names when its files are kept. Until they arrive it
shows the photo kept before, but only when the profile's serial is the next after
that photo's. A removal (no digest) shows the letter at once. `caller_photos()` names, for a copy outside the app (iOS client), the photos each person may show now and the conversations whose server allows them; it opens no file and fails when a joined server cannot be read, so neither is taken for a photo that is gone. The files are kept
in owner-level slots `face_<digits>` (the manifest and `small`) and
`facel_<digits>` (`large`), with the first 24 hex digits of the manifest digest. A
file is used only when the whole digest and the manifest's checks match. Members
of a group who are not linked people and the checks before a decoder runs that are
stricter than `Manifest::check` are not part of the engine yet.

## The project's copy

The account service keeps one more copy of each photo, for the website
account and for a new phone that reaches none of its servers (ADR-0034,
point 9): a phone hands it the manifest and both files in a statement its
device key signs, the service keeps them when the finalized profile names
that manifest at that serial and drops them for a profile of a higher
serial (account service). It runs only
where the network's profile program is turned on.

The engine hands it the photo in the same background pass that tells the
servers, at the same moments, once the chain names a photo: the
statement `put` for the profile's serial and digest
(`account_photo_v1` of the registry key library, which signs it only for
a fresh challenge of the phone itself from the website compiled into the
build), then the body as the servers take it. It records in the photo's
state what the service confirmed, an answer that names that serial and
manifest, and does not send it again while the chain names the same. A
service that keeps no photos (`404`) is asked again only at a start; one
that keeps a newer copy (`409 photo_stale`), or refuses the files
(`400`, other than `invalid_statement`), is not asked again for that
serial; any other failure, also `not_on_chain` while the service's
finalized bank is behind the phone's, is tried again at the next of those
moments. A removal sends nothing: the service drops the copy when it
reads the newer profile. A phone that restores the photo from the copy
(`get`) records it as confirmed when the copy is at the chain's serial.
While an account deletion is under way on a joined server, or its note
cannot be read (also when a joined server's stored state cannot be
opened), the pass hands the service nothing new, and this is checked
again right before the upload, after its challenge; the restore for a
new phone still runs. Only a build of the network the service at the
compiled website serves (Mainnet, `ACCOUNT_NETWORK` of the production
service) reaches it; a Devnet build, whose statements that service would
refuse, keeps no copy there. Lists over a test chain reach no service
unless a test names one; on a network without a profile program the
photos, and so the copy, are off. The apps' photo note names the copy
among those who keep the photo.

## Tests

`make solana-test` builds the three variants of the program, prints the
size and SHA-256 of the Devnet and Mainnet ones, and runs the LiteSVM tests
of the program and of `SetProfile`: each of their rules, every account and
flag wrong one at a time, and a stream of random instructions checked
against a model after every transaction
(solana/README.md).

The manifest and the checks of a file are tested by the `key-protocol`
suite (`make suite S=key-protocol`); one of its tests has the JDK's JPEG
writer make a baseline and a progressive picture in a temporary directory
and so needs the JDK of the dev container. The server's routes are tested
in `server/tests/identity_v3.rs` against a real PostgreSQL. The engine's
own photo is tested in `crates/engine/tests/photo.rs` against two real
servers, the real account service and the stand-in chain of the test network, whose profile program
(`network::TEST_PROFILE`) its `SetProfile` executes as the program does;
other people's photos and a new phone's own in
`crates/engine/tests/faces.rs`, and the rules of what is shown in the unit
tests of `faces.rs`.
