# Group protocol (group-v1)

The formats and checks of group chats
(ADR-0029). Code:
`crates/key-protocol/src/group_v1.rs` (state, changes, frame transcript),
`crates/core/src/group_v1.rs` (everything else),
`crates/core/src/clean_service/groups.rs` (a phone's groups in its state),
`server/src/groups.rs`. The client core implements everything in this
document and the server orders the chain and delivers the frames
([transport](transport.md#groups)); the engine carries between them
([below](#in-the-engine)) and the Android app offers groups. `LP(...)` is the length-prefixed transcript of
[transport](transport.md), `H` is SHA-256 in lowercase hex.

## State

A group's state lists its members, its administrator and its history
setting:

| Field | Value |
| --- | --- |
| `members` | 1..100 entries `{identity, realm}`, sorted by `identity`, no duplicates; `identity` is the nickname identity (1..64 ASCII letters and digits), `realm` the server (`https://...`, at most 512 bytes). Every member has the same realm: guests from other servers are not accepted yet |
| `admin` | the identity of one member |
| `history` | `shown` or `hidden`: whether a phone new to the group gets the sessions written before it came |

Inside a transcript the state is the string `identity@realm\n` for every
member in order, then `|admin|history`, then `|call` in a [call group](call-groups.md).

## Changes

The membership is a chain of changes. A change is strict JSON:

| Field | Value |
| --- | --- |
| `v` | `1` |
| `op` | `create`, `add`, `remove`, `leave`, `hand_over`, `history` or `checkpoint` |
| `group` | the group ID (64 hex digits); empty in `create` |
| `prev` | the hash of the change before; empty in `create` |
| `nonce` | 64 hex digits of randomness in `create`; empty otherwise |
| `state` | the whole state after the change |
| `signer` | the signer's identity |
| `auth` | the signer's device-auth key (Ed25519, base64) |
| `entry` | the signer's directory entry, exactly as the server returned it; present in `create`, `hand_over` and `checkpoint` (the authority path), absent otherwise |
| `signature` | Ed25519 signature of `auth` over the transcript below |

```text
LP("paranoid-group-change-v1", v, op, group, prev, nonce, state,
   signer, auth, H(entry JSON) or "")
```

The change's hash is `H` of that transcript. The group ID is the hash of its
`create` change.

| `op` | Signer | Rule |
| --- | --- | --- |
| `create` | the administrator | `state.admin` is the signer |
| `add` | the administrator | members strictly grow; administrator and history unchanged |
| `remove` | the administrator | members strictly shrink; the administrator stays; history unchanged |
| `leave` | the leaving member, not the administrator | exactly the signer leaves |
| `hand_over` | the administrator | members unchanged; another member becomes administrator |
| `history` | the administrator | only the history setting changes |
| `checkpoint` | the administrator's identity, with a new phone's key | members and administrator unchanged; the history setting as chosen anew |

A member's phone applies each change after the one it has: `group` and
`prev` must match, the rule must hold, and `auth` must be the key it pinned
for the signer, which it pins after checking the signer's directory entry
like a contact's (for `hand_over` and `checkpoint`, from the carried entry).
A change that removes a member forces a new outbound session.

## A phone new to a group

A new member's phone, a member's new phone and the administrator's new
phone start from the server's chain. `check_chain` checks, up to the head it
was given:

1. The first change is `create` with a valid signature; every later change
   names the group and the hash of the one before, and follows the rules.
2. Every change on the authority path (`create`, `hand_over`,
   `checkpoint`) has a valid signature by the key its `entry` binds, and the
   entry names the signer. The caller checks the entry against the server's
   pin and the registry and says whether the registry still names that key.
3. Other changes' signatures are not checked: the state the administrator
   signed states their result.

A broken chain is refused. If every entry on the path is current, the phone
may join by itself; otherwise it must ask the person, saying that it
could not join by itself, and joins only if they accept.

A welcome, carried inside the 1:1 Olm channel from the administrator's
phone, is `{group, head, profile, profile_head, call?}`; the hash `head` covers
the state it speaks of, and `profile_head` is the head the frame that set
this profile named (empty for the profile the group was created with); `call` only for a [call group](call-groups.md#on-the-phones). It is accepted only if it names the checked group and a head
the checked chain holds, its sender was the administrator at that head,
and the chain's state lists the receiving phone's own identity. `profile` is `{version, name, picture?}`: `name` is
1..128 bytes without control characters (a call group's is `{version: 1, name: ""}`), `picture` a valid `photo`
attachment descriptor ([messaging](messaging.md#attachments)), and `version`
only grows. The new phone sends nothing to the group before
it accepted a welcome. The administrator's new phone accepts no welcome:
after the person confirms the members and chooses the history setting it
signs a `checkpoint`.

A peer's reported head relates to the checked chain as `same`, `lagging`
(an ancestor), `ahead` (a descendant) or `unknown`. An unknown head after a
fresh fetch is a conflicting branch.

## Sessions

Every member's device has one outbound Megolm session per group (vodozemac
0.10, session config version 1). It starts a new one before its next message
after a member left or was removed, after it accepted a member's new phone
or after it took an entry of a later generation of its own (new recovery
words), and otherwise after 100 messages or seven days, but only when a message is about to be sealed: every member stores each session, so a silent group makes none.

Inside the 1:1 Olm channel:

- A key share `{group, session, key}` carries the session key at the
  session's current position, never an earlier one: to every member after a
  rotation and to a newly admitted member. A message written before cannot
  be decrypted with it. With `exported: true` the key is the sender's own
  session exported from the position at which it first shared it with
  that phone, sent again once the phone has acknowledged its welcome.
- A history share `{group, sessions: [{sender, key}]}` carries, when the
  history is shown, every session the forwarding phone holds for the group,
  exported from the earliest position it has, with the identity it checked
  each session's sender as.

The receiving phone keeps one copy per session, the one that starts
earliest. A session two members attribute to different senders is dropped
and never used again.

## Frame

A group upload's ciphertext is the byte `3` followed by strict JSON, at most
16384 bytes in total:

| Field | Value |
| --- | --- |
| `type` | `paranoid-group-message-v1` |
| `group` | the group ID |
| `head` | the latest change the sender knows |
| `roster` | the roster whose phones the sender shared the session's key with (below) |
| `sender` | the sender's identity |
| `id` | the message UUID (v4) |
| `session` | the Megolm session ID |
| `ciphertext` | base64 of the Megolm message |
| `signature` | the sender's device-auth signature over the transcript below |

```text
LP("paranoid-group-message-v1", group, head, roster, sender, id, session,
   H(Megolm message))
```

A roster is `H` of the text `head`, then for every member in order of
identity a line feed, the identity, `=` and the member's current transport
account on the server, or `-` for a member without a working phone there.
A device records the roster once every phone of it has its session's key
(after a rotation, a share to a new member, a share to a member's new
phone) and sends nothing before; the server stores a first upload only
while that is still the group's roster ([transport](transport.md#groups)),
so a frame encrypted for a member's old phone is never delivered to the
new one.

A receiver decrypts with the session of that ID, which must belong to the
named sender. Each session keeps the sender's device-auth key the phone
checked it against: the pinned key when the sender shared the session
itself, or when a forwarded session names a sender the phone has checked.
With such a key the frame signature must check against it, and the author
is confirmed; the key stays with the session, so earlier messages stay
verifiable after the sender leaves. When the registry takes a phone from
the sender's nickname (it names another phone for the nickname, or
confirms the phone no longer for it), every session of that sender checked
against that phone's key, forwarded ones included, drops the key, also
when the phone is no checked peer of the nickname any more: a frame of
those sessions opened from then on has an
unconfirmed author, also one the phone sealed before the change that
arrives only after it. A message already stored keeps the author it was
stored with, also when the stored history is read again. A phone that
takes an entry of a later generation for the same credential (new
recovery words) starts a new session in every group ([Sessions](#sessions)),
so that what it writes next is confirmed on every phone that has
confirmed the new entry. A forwarded
session can only carry today's pin, which the sender's older phone did not
sign with: a frame of it that does not check opens with an unconfirmed
author instead of being refused. A session
forwarded for a sender the phone never checked has no key: Megolm's own
signature still proves the content unchanged; the apps do not show the
name such a message claims (it stands under «Member»).

## Controls

Keys and welcomes travel in the 1:1 Olm channel as a
[PlainV1](messaging.md#plaintext-plainv1) message of kind `group`, whose
body is one of `{welcome: {...}}`, `{key: {...}}` (a key share),
`{history: {...}}` (a history share of at most 24 sessions; a phone sends
several), `{need: {group, session}}` (a request for a key share), or a `call_key` or `call_need` of a group call, which is never kept for later ([calls](calls.md#group-calls-on-the-phone)). They wake nobody, but a welcome that rings for a [call group](call-groups.md#on-the-phones)'s call, which has a call wake, and a welcome to an ordinary group, which wakes as a message does (`wake: message`; it takes no place in the order of the 1:1 messages) (ADR-0102 point 11), and leave no entry in a conversation. A push wake is over only once the phone has read a group it was invited into, with what the server held for it, or a later list leaves that group out (`Device::welcomes_unread` in `crates/engine/src/groups.rs`). From the acknowledged welcome to the end of that read the stored group says so (`entering`, ended by the empty page of `group_held_v1`), also over a restart. Where the read stops at a frame whose key has not come, a wake waits for it 55 seconds from then, again without that bound once a new key came and until it is read on, and not at all for a group there is no room for or that the core refused to read (for want of room in a member's queue only once the outbox was flushed since; members the registry could not confirm are no such refusal), until it is read again. A channel
that has carried nothing else is hidden: it is no conversation and does not
take one of the [places](messaging.md#client-state-rules) of a server account. It becomes one when one of the two writes
to the other. Blocking a contact ends the conversation with it, not a
shared group: controls are still taken from a blocked member's phone,
under the checks below, and still go to it, as far as the next paragraph
lets them; nothing else does.

What was queued for a contact before the block waits in the same Olm
channel and leaves when the block is lifted
([messaging](messaging.md#client-state-rules)). A control sent ahead of it makes the
contact's phone skip the keys of what waits, and a phone keeps the keys of
at most 40 skipped messages of a chain, and five chains. So a control goes
ahead only while that cannot cost what waits: everything held before it is
in the control's own chain, at most 32 positions back. Otherwise the
control waits with it until the block is lifted. The texts this phone
writes to the group wait for a key shared for the first time, the first
welcome and the history, not for a request for a key or for a key or welcome
given again, so the blocked member cannot bring that wait about by asking.

A control is applied only if its sender is the current phone of a member
whose directory entry the receiving phone checked and the registry
confirmed; until then it is kept (at most 512) and looked at again whenever
the group is read; the oldest key or history share goes first, and a
welcome is never pushed out by them (at most 4 welcomes from one phone for
one group and 256 in all are kept).

A share that was pushed out, or lost in any other way after its sender
was told it had arrived, is asked for: a phone that holds a frame it
cannot open (one the server held for it, or one from its inbox) sends
`need` for the frame's session to the current phone of the frame's
sender, once for a session between two settlings and for at most 32
sessions; while requests of the group that it queued for that phone
earlier are still in the outbox, it queues no more for it. The sender's
phone answers only for a session it began itself
and shared with the asking phone, with a key share exported from the
position that phone was first given: the first key it was sent in its
present membership marks where it may read from, every later session is
given from its start, nothing earlier is given at all. An answer is not
repeated while it is on its way. A request or an answer that cannot be
queued (the outbox to that phone is full, or for all requests but the first of a reading the
state has no room) changes nothing else: the frame stays kept, and the request is made, or the
answer sent, at the next settling.

When the registry names a new phone for a nickname, the
earlier phone stops being a checked peer: its key shares and the changes it
signs are no longer accepted, and a frame of a session it began opens with
an unconfirmed author ([Frame](#frame)).

## In the phone's state

The core keeps, per group, the chain as far as it was checked, the phones
its keys went to, its sessions, the texts queued for sending and the
history. The caller reads the server and feeds it in whole operations:

1. The members with their directory entries and the head they belong to;
   the caller says which entries it confirmed on the registry.
2. The changes from the position reached, a page at a time. A phone still
   new to the group checks them as [above](#a-phone-new-to-a-group), but
   only as far as the head its welcome names: it reads nothing without a
   welcome, joins with exactly the state of that head, and checks every
   later change like a member. If a welcome names a head it has read past,
   it reads the chain again from the start. A member checks each change
   against the signer's key from a checked entry. A
   `leave` signed by a member this phone never checked (it joined and left
   between two reads) is applied without its signature.
3. Settling: the head must be the one the members were reported for. A new
   phone joins if its welcome is there, or asks the person. A member starts
   a new session if a member's phone is gone or replaced, sends the key
   of its current session to every phone that lacks it (once that session has served its 100 messages or seven days, the phone gets only the key of the session made for the next message), and to a phone that has acknowledged
   its welcome since, once more every key it was sent before that, each
   exported from the position it was first shared from (`exported` in the
   key share): the messages the server held for the phone start there, the welcome to phones that have not
   acknowledged one (the administrator only; again after 20 days without an acknowledgement, if the server drops what nobody fetches (`drops_unfetched`), the outbox to that phone holds nothing but controls, the last welcome not among them, and the group is not a call's), and, with a shown history,
   its sessions to phones that just acknowledged theirs. It then records
   the roster. An envelope the server refuses for good counts as not
   delivered: its phone is given the key, welcome or history again. A key
   given again stays owed, session by session, until the server has
   accepted the envelope that carries it. Owed keys go out as far as the
   outbox to the phone has room; the rest follows at later settlings. A
   member who is removed is forgotten at once, so that added back, also
   before the group is read again, its phone is new. What the group
   queued for a phone and has not left is taken out of the outbox as soon
   as that phone is no member's checked phone any more, however this
   phone learns it, and all of it when this phone itself is out of the
   group; a welcome or history taken out so is given again if the phone
   is a member's after all.

A text is queued as plaintext. It is encrypted only when nothing is in the way:
the phone has acknowledged its welcome, a session exists, every member's phone
in the server's roster was checked and given the key, and every 1:1 envelope
with keys for the group has left the outbox (a request for a key, and a key or a
welcome given again, are none). Before the frame is sent it is recorded as submitted. A
submitted frame keeps its bytes until the server answers, whatever changes
meanwhile, because the server may have accepted it: the exact retry then gets
the original acceptance; after `group_stale` it is dropped and the text is
encrypted again once the group was read. No other frame of the group is
submitted before that answer: the server relies on it when it deletes acceptance
records. A frame that was never submitted is dropped as soon as the head moves,
a member's phone is replaced (learned in any group) or the roster changes, and
only a submitted frame is signed for sending.

A frame from the inbox whose key has not arrived waits and is opened when the key comes; so does
a profile that names a head the phone has not read yet, until the chain is read. The server
holds group messages for a phone until it has acknowledged its welcome
([transport](transport.md#groups)) and hands them out only when the phone asks, so a phone knows
a group before anything of it arrives. The phone asks from the position it has reached and takes
a page in order: at a frame whose key it lacks, from a member of the group, it stops there and
asks again when a key share has come, so nothing is passed over and nothing has to wait in the
phone, however much was held. It takes no page before it has settled the roster after its
acknowledgement, and stops as well at a frame for a head of the chain it has not read. Only a
frame from somebody known to be gone is passed over, because nobody can give its key: no member
any more, or a member whose phone is another now. Only the starts of calls in the rest of the
page are taken at once, since a ring does not last until then
([calls](calls.md#group-calls-on-the-phone)). A page asked for from another position is not
taken.

Against a server that does not hold, and for a group the phone left and
may be added back to, a frame of a group the phone has not started to
read is kept and joins the waiting frames of the group when the phone
reads it. The phone keeps up to 1 MiB of frames it cannot open per group
and as much again for groups it has not read. The inbox is one sequence
for everything, so a frame cannot hold it up: beyond that bound it is
refused like any message the phone cannot take.

A frame of the stored history
that cannot be read yet is passed over; whenever a key share or a history
share brings a session that was missing or starts earlier, the stored
history is read again from the start, and a page that was asked for from
the earlier position is not taken. It is read again as well once the chain
has moved on, if a frame it passed over named a head not read yet. The frame must name its envelope's group and message ID
before anything of it is kept. A reaction whose message is not there yet
waits for it (at most 64 in schema 3). Each member's latest reaction on a message is
kept with its order, the server's sequence, so that an older one read
later does not undo it. A phone's own choice that the server has not
taken yet is kept apart from what is confirmed and shown in its place;
accepted, it becomes the confirmed one under the server's sequence;
refused for good, only that choice goes and the confirmed one shows again.

A welcome is kept until the chain is read as far as it names; a member
drops one for a head it has read and keeps one for a head it has not,
which may be its welcome back after a removal it has not learned of yet.
Joining uses up only the welcome it joined by.

Of two profiles the one whose frame names the later head of the chain
stands, and for the same head the one with the higher version: after a
hand-over the new administrator's rename wins on every phone, also if it
never saw the former administrator's last one. A profile that came with a
welcome is ordered by the `profile_head` the welcome names, so a rename
that was on its way when the phone joined still takes its place. The phone
keeps every head of the chain it checked with its administrator (about 200
bytes a change), so a profile frame is authorized and ordered by its head
however late it arrives.

The administrator's own rename is shown while it waits and becomes the
group's profile when the server has accepted it; refused, the earlier one
shows again. Administration is not handed over while a rename is queued, and nothing
is renamed while a hand-over waits for the server. It is handed only to a
member whose present phone the administrator's phone has seen acknowledge
its welcome (`group_member_not_joined` otherwise): a member who has not
joined, or declined on their phone, would hold a group they do not see. A
former member the server lists again reads the chain anew and keeps the
history it had. Leaving discards the queue and with it every reaction this
phone chose and never sent; the confirmed ones stay.

A phone marks a group to be read again when a frame arrives that was
written under a change it has not read, and when a key comes from a phone
it has not seen acknowledge its welcome: that phone has, and gets what it
is owed (keys given too early, the shown history) once this phone has read
the group and seen so. A key that is owed is also given at once to the
phone that asks for it.

A removed member is not given the chain any more and so cannot read the
change that removed it. When the server lists a group for a phone no
longer, the phone takes its word: it is out, keeps the history it has and
sends nothing. A server can withhold a group anyway; listed again, the
phone reads the chain anew. A group the phone created and the server has
not taken yet is not affected.

Not in the state yet: the checkpoint of an administrator's new phone.

An `attachment` (ADR-0088) is a message of the chat as a text is: its caption is the message's text (an edit of it keeps a caption's bounds, and is ignored otherwise), and a report quotes it by its kind and caption. The core takes one with `group_send_attachment_v1` (the descriptor of an object for the group, and the `album` of a photo or video; an ID held, queued or sent already is `duplicate_attachment`; a phone whose own leave waits for the server is refused as `group_not_joined`, since the confirmed leave would drop the file) and shows its message from then on. With `hold` its descriptor is not queued yet: the file is still going up, the message is listed in `uploading` in the group's view and is an unsent message of the queue in everything but being sealed (what is sent after it goes first; its caption is edited in place; deleted for everyone it is taken off and nothing is sent; it counts toward the queue's limit; a reaction on it is `unknown_reaction_target`), until `group_attachment_up_v1` queues it (`unknown_attachment` for one no longer held); `group_attachments_drop_v1` gives up those of its `ids` that are still held, shown or deleted on this phone (`dropped` counts them). One still held or queued when the phone leaves the group, or refused by the server for good, reached nobody and is deleted. An album's item without a caption takes none by an edit (`invalid_edit`). A deleted one stays named with its descriptor (`erase` in the group's view, with `hidden` for one deleted on this phone only, `unsent` for one the server never took and `account`, the phone another member's came from; one this phone is deleting for everyone is named with its descriptor in `files_deleting` until the server answered, and is fetched as one shown) until the engine erased its file (`group_cleanup_done_v1`). The phone signs the attachments operation `group_capable` only once its state has the mark `group_attachments_declared_v1` stores (`group_attachments_not_declared` before), which a build from before it refuses as `invalid_state`, as with [albums](messaging.md#albums).

## In the engine

The engine carries between the core and the server
([transport](transport.md#groups)); it decides nothing about a group.

Every round of its send lane it tells the server once per account that
the app takes group messages (`capable`): a nickname can be added to a
group only after that. It asks for the list of groups only when something
calls for it: a group of the phone is not settled since the app started,
an invitation or a frame it cannot open arrived, the user changed a group, the core marked one to be read again,
messages are still held, or the server called a frame stale; and, for a
phone that has groups, when the list was last read five minutes ago,
because a roster can change without a word to this phone (a member's new
phone sends nothing before it is welcomed). A listed group whose welcome
has not come is left alone until it does. The list
also gives the phone its own directory entry, which says who it is in a
group; a phone that has published no card has none and takes no part.

For a listed group that moved or is not settled it sends its own waiting
change, reads the chain from where the phone stands, gives the core the
members and the changes, settles, acknowledges the welcome and reads
again, then asks for what was held and, where the history is shown, for
the stored history. A group the server no longer lists is reported to the
core as gone.

Before the core is given a directory entry (a member's, a signer's, the
phone's own, one the user picked for a new group), the engine confirms on
the finalized registry that the nickname belongs to the entry's owner and
that the entry was made for the registry record as it stands; the core
then treats exactly those entries as current. A confirmation is of one
proof of one nickname: the credential, the nickname whose record the
proof names and the generation of that record. After new recovery words
([identity](identity.md#new-recovery-words)) the same credential has a
proof of a later generation, and an entry with the earlier one, such as
one in the signed chain, is not confirmed by it; nor is the same phone's
entry under another nickname, whatever its generation. The registry does
not bind a phone to a nickname: an entry does that on the proof of the
nickname's owner alone, so the registry can confirm the entries of two
nicknames for one phone. Each nickname's confirmation stands on its own,
and the core is given every confirmation of a reading. A phone is the
checked peer of one nickname at a time: another nickname's confirmed entry
for it does not take it from a nickname whose entry for it still stands,
and until a reading finds that entry no longer confirmed, the other
nickname counts as one whose entry this phone could not check (it is not
added to a group, and a group that lists it with that phone gets nothing
sealed). A reading judges the entries no longer confirmed before the
confirmed ones. The
phone's own entry is replaced by the later one before the phone signs a
group change. A confirmation stands
for ten minutes from the moment the registry gave it, also where a later
read reused it; after that a group is read and its members confirmed
again also when nothing on the server moved, so a nickname that was moved
to another phone is found within about fifteen minutes while the app
runs. A member's phone that the registry confirms no longer is no checked
peer from then on: it gets no further key, a key, welcome or history
still queued for it is taken out of the outbox (also for the earlier
phone when a nickname's new phone is listed), it is a new phone again for
a group that lists it as another member's (welcomed and given the history
anew), its signing key is trusted no
longer: a change it signs does not pass, and a frame it signs opens with an
unconfirmed author (a chain that
goes on with its change is read no further until the nickname's phone is
confirmed again), and nothing is sent to the group until the nickname's
new phone is there. If the registry cannot be asked, the round fails and is
repeated: nobody is treated as unchecked because a node did not answer.
The attachments of a group are read as a conversation's ([messaging](messaging.md#attachments)): on a server that announces `group_attachments` the engine (a phone that does not say so is given no such message) stores the mark and says `group_capable` once per start, fetches another member's file by itself up to the automatic limit or on `download_attachment`, and tells the server `received` once the file is in place; there is no receipt to the sender. When the server took the first `group_capable` of an account, the core hears of it at the next round of the groups (`group_attachments_told_v1`) and each group's history, which the server left such messages out of until then, is read again from its start, once. A file sent before this phone joined is not its to fetch (ADR-0088): the try ends it as `Unavailable`. The file of a deleted message is erased, and an object never fetched is released by `received` naming the phone it came from, which the core noted when the message came (`account` in `erase`) if it had checked that phone then (this phone's own, deleted for everyone, by `cancel`). Sending is behind the build switch `SEND_GROUP_ATTACHMENTS` (on), and only to a server that announces `group_attachments`: `Group.sends_attachments` says whether both hold (the engine keeps the server's last word in its book, so a start without a connection knows it; the upload asks again) in a group this phone is in and is not leaving (what a member queues while the leave waits is dropped once it is taken), and `send_group_attachment` is refused with `not_supported` otherwise. It prepares the file as for a contact (no reply, no journal) and hands the message to the core with `hold` at once, so the core owns it while the file goes up: the app sees it in `Group.messages` as `Uploading`, edits and deletes it as any message, and `cancel_attachment` gives it up while the core still holds it. The engine's book of uploads follows the core before every pass: an upload whose message is no longer held leaves the book (the message went on, or it was deleted or the phone is out of the group, and then `erase` names its object, given up by `cancel`), and a held message without an upload is given up. One deleted on this phone while it goes up still goes, and its failures are handled as those of such an upload to a contact. When the membership ends first (ADR-0089), its message leaves the core and its copy the phone. `Engine.uploads` counts a group's file from the core: on its way until the server took its message, and `held` once it was given up before it reached anybody (`unsent` in `erase`) or left the queue without the server's answer when the phone left the group (`unanswered` in the group's view, shown or deleted on this phone). The object is reserved by `create` with `group` once the phone's welcome is acknowledged, and when the file is up the engine says `group_attachment_up_v1`. A report from a group never quotes a journal (ADR-0066).

Sending: the keys first (settling queues them in the 1:1 outbox, which is
flushed), then the frame, recorded as submitted before it leaves. A
refusal of the 1:1 outbox that concerns one recipient only (`409`, or
`507` when that recipient's quota is full) is reported and does not stop
the round's frames, which have a quota of their own; any other failure of
the outbox ends the round. The round reports the first failure of its
outbox, also when a later pass meets none; a later failure that is no such
refusal (the network, the session) is reported in its place, and so is any later failure in place of a `recipient_retired` refusal, which alone leaves the phone online with the server and does not stop the round's remaining work. The round
goes on while a frame went or preparing one queued new keys (a new
session), so a text never waits for an unrelated wake-up. On `group_stale`
or `group_unwelcomed` the group is read again in the same round and the
text encrypted anew; another refusal ends that frame; a failure to reach
the server leaves it to be sent again with the same bytes. A group that
cannot be read (a chain the core refuses) is reported and retried with a
pause; nothing is sent to it meanwhile, and the other groups go on. A
failure of the groups alone does not mark the server as unreachable.

The core lists, with the groups, the 1:1 envelopes with their controls
that may go to a member's phone while the channel to it is blocked
([Controls](#controls)), and names every blocked channel, also one that is
no conversation (a member who is no contact, blocked with a report). To a
blocked phone the engine sends exactly the listed envelopes; anything else
queued for it waits.

A change of this phone that the server refuses is undone in the core (a
group that was being created is gone) and kept as a notice with the
server's reason until the app has asked for it and told the person. For
the members of a new group the engine reads a contact's directory entry
by its account; a contact who hides from search has none that can be read.

The apps get the groups with their members and texts, and create, add,
remove, leave, hand over, set the history, rename, write, react, answer
an invitation that waits for the person and report a member (below). A
change in a group is announced like a change in a conversation.

## Reporting a member

A member reports another through the route of a 1:1 report
([transport](transport.md#session-operations),
ADR-0017), naming the
member and its current transport account, a phone this phone checked. It
quotes up to ten of the group's texts on this phone written by that member
(`reported`) or by this phone's nickname (`reporter`): only texts whose
author this phone confirmed (none from the stored history with an
unconfirmed author, none from a phone the registry has taken from the
member's nickname since), this phone's own once the server has taken it,
an edited one only as the revision the screen showed, a deleted one never.
The core builds the quotes from the group's texts, so the server gets the
body of a 1:1 report and does not learn the group.

The engine offers the report screen these texts as the operator will read
them: a report the server has not confirmed with the texts it quoted, a
new one with the text it was started from or the last ten. It keeps a
report until the server confirms it, per group, member and phone, apart
from one about the same person in a 1:1 chat, and sends it only for the
phone it was opened for: if the member has moved since, nothing is kept,
blocked or sent and the screen opens again (`report_changed`). While that
phone is not that member's in the group, nothing is offered or sent
(`unknown_member`; a request naming a group without a member is refused
before it is signed, `invalid_report`), and a request the server's ingress
limit turned away is repeated only while it still is. A kept report is
dropped once this phone, a member of that group, knows every other
member's phone and the member is not on that one; until then it keeps its
ID, so that sent again unchanged it is no second report. With the person's
block choice the engine blocks the member's private messages first, in one
stored update with the check that the phone is that member's; the group
goes on, and its controls go to that phone as [Controls](#controls) says.

## Plaintext

Strict JSON `{v: 1, group, from, id, kind, body}`; `group`, `from` and `id`
must equal the frame. `kind` is `text` (a string of 1..2048 bytes),
`attachment` (a valid attachment descriptor whose `object` is the message ID; of a photo or video the plaintext may also carry `album`, as a 1:1 message does, [messaging](messaging.md#albums), and on anything else `album` is `invalid_group_plaintext`), `reaction` (`{target_id, target_author, emoji}`: the message UUID, the
identity of its author, and one of the emojis of a 1:1 reaction
([messaging](messaging.md#reactions)), or empty to take the reaction back;
the latest by sender order wins), `pin` ([pins](pins.md#groups)) or `profile` (a profile
as above). A `profile` is accepted only with a confirmed author who was the
administrator at the change the frame's `head` names, whoever is
administrator when it arrives; the phone keeps the administrator of every
change it checked for this. Receipts and the control of a 1:1 call are not sent to a group; `call` starts a group call ([calls](calls.md#group-calls-on-the-phone)).

`edit` (`{target_id, text}`: one of the sender's own messages and its new text,
1..2048 bytes, or the new caption of its attachment, 0..1024 bytes; a phone gives none to an album's item without one) and `delete` (`{targets: [{id, author}]}`: 1 to 50 distinct
messages, each by its UUID and its author's identity) edit and delete
messages (ADR-0032,
[messaging](messaging.md#edit-and-delete)). Code:
`crates/core/src/clean_service/groups.rs`.

- An `edit` applies to the sender's own message only, proven by a confirmed
  author or by the same Megolm session as its target; the phone keeps with
  every message the session it came in (`session`), and an entry stored
  without one by an earlier version allows only a confirmed author. The
  latest by the server's sequence stands (`edits`, `edited`).
- A `delete` applies to a message of its sender (proven the same way), and,
  from a confirmed author who was administrator at the change the frame's
  `head` names, to any message written up to that change (`at`, the
  position of the head its own confirmed frame named; for a head not read
  yet it is filled in once the chain reaches it (`head`), and an
  administrator's deletion waits for it; an unconfirmed forwarded frame and
  an entry of an earlier version have none, and no administrator's deletion
  reaches them): a former administrator cannot reach a message
  written after the hand-over. A deletion that names a
  head this phone has not read waits for the chain, as a `profile` does.
  A deleted message becomes a tombstone (`deleted`) without text or
  reactions, never shown, that a late edit or reaction does not change.
- A deletion whose message is not here leaves a tombstone of its own
  (`tombstones`, at most 1024 per group in schema 3, the oldest going first; the same
  deletion read again keeps one) that, if it reaches the message when it
  comes, keeps the message as a deleted entry with what waited for it
  dropped; an edit whose message is not here waits (`early_edits`, the
  latest per message and proof, in whichever order they come, with the latest before it that fits where it does not (it may fit only a caption or only a text), at most 64 per group in schema 3), applied when the
  message comes from its author's session or with a confirmed author. Both
  stay with the history when a member who left joins again.
- The first start of a version that knows these kinds reads the stored
  history of each group again from its start, once (`edits_read`), which
  also gives the messages it has their place in the chain.
- An `edit` or `delete` frame asks the server for no push wake
  (`wake: none` in `send`).
- A frame that makes the snapshot no larger is taken also into a full one, within the hard limit; any other
  [waits on the server](messaging.md#client-state-rules), or is refused if its key has not come. A deletion being queued, sealed, sent and settled
  may use the reserve kept for refusals.

The sender's core takes `group_edit_v1 {group, target_id, text, now_ms}` and
`group_delete_v1 {group, targets: [{id, author}], for_everyone}`. An edit is
refused for a message that is not the phone's own or is deleted
(`unknown_edit_target`), an unchanged text (`edit_unchanged`), 48 hours
after the message was written (`edit_too_late`), and, in a group that hides
its history, when a phone of the roster was not given the message's session
from its index (`edit_hidden_history`; the phone keeps with each own message
the session and index it went under), checked again for the roster it is
sealed for, which drops an edit a member who came since may not see; and
one that would not fit a frame (`invalid_edit`). A text not sent yet changes in the
queue itself, edits queued for it included. A deletion names 1 to 100 messages that are there; for
everyone it needs the phone's own messages or an administrator
(`not_own_message`), and none of another member's message while a hand-over waits (`group_change_pending`);
a hand-over waits for a queued deletion of another member's message
(`group_delete_pending`). An own text that never reached the server is taken
off the queue with its queued edits and reactions and nothing is sent for it; a submitted
one goes on, and the deletion follows it unless the server answers `stale`,
when both are dropped. A text the server refused for good (`refused`) counts as never sent:
nothing names it afterwards (its queued edits, reactions and deletions go,
and it cannot be edited); one whose answer was lost, when the phone left
meanwhile, is deleted for everyone like a sent one. An own text has its
place in the chain from the moment it is sealed. A deletion for everyone
leaves room to seal a frame and read the group, and reading the group
(its members, changes, held messages and history) while one is queued
may use the reserve too; a page of held messages or history that no longer
fits never fails the group's sending (the engine reads it again later), and
while a deletion is queued a page may not take the room its frame needs. Nothing else is promised: where the state has no room to read the group or to seal its next frame, the engine gives up the deletions it knew of (`group_delete_drop_v1 {group, ids}`) and the messages show again, but only if there is none again after the 1:1 outbox was flushed, which may free it; such a group goes first then. The deletion of a text that may have reached the server stays; a frame that may have goes again, alone, until the server answers.
With a deletion queued, the key goes to as many phones at once as the state has room for outside the reserve, one at least, and nothing is sealed before all have it. Keys owed again always keep to that room; the rest go at a later settling. A deleted entry keeps only its ID, author, order and the
session of an edit still on its way; a mark that cannot reach the message that came goes then. An edit queued while the text was on its way becomes the text itself when the
server answers `stale`. The rest goes as one `delete` per 50. Deleting on this
phone only sends nothing. Pending edits and deletions show at once
(`editing`, `deleting`); accepted, they apply; refused for good, the message
shows as the phone now holds it. An edit or deletion that may have reached the server
when the phone leaves the group keeps showing as it went, the message
underneath unchanged.
