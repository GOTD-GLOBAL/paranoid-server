# Copy of the servers and the contacts, version 1

What a phone keeps outside the app so that the servers and the contacts
survive a reinstallation, and how it is sealed
(ADR-0098).
Code: the engine, `crates/engine/src/address_book.rs` (the format),
`src/own_book.rs` (the copy of a phone) and `src/servers/restoring.rs` (the
restore). Test vectors: `address-book-v1-vectors.json`. The engine makes the
copy of a phone's own lists, opens one to show what it says and restores from
one. The Android app keeps a copy of a phone and restores from one
(Android client);
the iPhone app can keep one
(iPhone client),
does not offer it yet and does not restore. No server ever gets a copy.

`LP(...)` is the length-prefixed transcript of
[identity](identity.md): each field as a big-endian `u32` of its length and
its bytes.

## Sealed copy

```text
"PNAB" | version (1 byte, 1) | key slot (168) | key slot (168) |
nonce (24) | XChaCha20-Poly1305 ciphertext | tag (16)
```

- **Size.** The whole copy is 4096 bytes or that doubled as often as needed.
  A copy for a cloud is at most 256 KiB, a file at most 16 MiB; a reader
  refuses any other size.
- **Contents.** Sealed under 32 random bytes, new for every copy. The
  plaintext is the length of the JSON as a big-endian `u32`, the JSON as
  UTF-8, and zero bytes for the rest. The associated data is
  `LP("paranoid-address-book-v1")`, the genesis, the registry program and the
  address of the nickname's record (32 bytes each), and everything that
  stands before the nonce.
- **Key slot.** `nonce (24) | ciphertext (128) | tag (16)`: the random key,
  the genesis, the program and the address of the record, sealed with
  XChaCha20-Poly1305 under a wrapping key, with the associated data
  `LP("paranoid-address-book-v1-key")`.
- **Two slots, always.** The first is sealed under the words in force. The
  second is sealed under the requested words while a
  [request](identity.md#new-recovery-words) is open, and is 168 random bytes
  otherwise, so that a copy does not show whether there is one.
- **Wrapping key.** HKDF-SHA256 without salt over the BIP39 entropy bytes of
  the recovery words (16 for 12 words, 32 for 24), info
  `paranoid-address-book-key-v1`, 32 bytes. It signs nothing, and the master
  key encrypts nothing.

In the clear a copy says that it is one, its version and its size.

## Opening

A reader tries its wrapping key on both slots and tells apart:

| Outcome | When |
| --- | --- |
| Not a copy | It does not begin with `PNAB` |
| Newer | Its version is above the reader's |
| Other words | Neither slot opens: a copy from before new words, or somebody else's |
| Other network, other identity | A slot opens and names another registry, or another nickname's record |
| Damaged | Its size, its seal or its contents are not as described here |

## Contents

```json
{"made":1800000000,
 "servers":[{"realm":"https://203.0.113.7:38443","pin":"<64 hex>","name":"Family","routes":null}],
 "people":[{"nickname":"bob_1","name":"Bob","accounts":[{"server":0,"account":"<64 hex>"}],
            "chosen":0,"blocked":false,"mute":{"until":null,"at":1799999000000}}],
 "switches":{"found":true,"online":true,"typing":true,"exact":false}}
```

| Field | Meaning |
| --- | --- |
| `made` | Unix time at which the phone made it |
| `servers` | At most 64, in the order of the list, none twice by `realm` and `pin` |
| `servers[].realm`, `servers[].pin` | The address and the full TLS pin (64 lowercase hex digits). The address is `https://`, the host and an optional port, at most 512 bytes: an IPv4 address of four decimal numbers without leading zeros, an IPv6 address in brackets in any of its forms, or a DNS name in ASCII; the port is above 0. It stays as it is written: signatures and links hold it so |
| `servers[].name` | The name the person gave the server: 1 to 64 characters, no control character, no space at either end |
| `servers[].routes` | The [list of routes](routes.md) the server signed, whole, or `null`. Its JSON is at most 4096 bytes as written |
| `people[].nickname` | None twice; `null` for a conversation that is linked to no nickname, which then has exactly one account |
| `people[].name` | The name the person gave the contact, at most 256 bytes, or `null` |
| `people[].accounts` | The accounts by place of their server in `servers`, from 0; an account of a server stands once in the whole copy. Empty for a contact with none |
| `people[].chosen` | The place of the server chosen for sending, one where the person has an account, or `null` |
| `people[].blocked` | Whether the person blocked the contact |
| `people[].mute` | `null`, or until when messages give no notice (`until`, milliseconds since 1970; `null` until turned on again) and when that was chosen (`at`) |
| `switches` | The person's own: found by search, online, typing, the exact time last seen |

Every object is a JSON object with its fields by name.
A copy is checked against these rules before it is sealed and after it is
opened. A reader passes over fields it does not know; a change that a reader
must not pass over raises the version. The exception is `routes`: it is the
server's signed object exactly as [routes](routes.md) describes it, and one
with any other field makes the copy damaged, so a new form of that list
needs a new version of the copy too.

Nothing in a copy is a key to trust: accounts and nicknames in it are names
to check again, and the servers in it are a list to show the person before
any of them is asked.

## The copy of a phone

The engine makes the copy; the app keeps it where the person agreed to. The
app writes one copy at a time: it asks for another only once the write of the
last one ended, kept or failed, or can change nothing any more (a write to a
cloud replaces only the version the app saw there). So an older copy, which
words withdrawn since may open, never lands over a newer one.

- **Keys.** The phone keeps the wrapping key of every set of recovery words
  it holds, from the moment it has them, with the owner's keys, under the
  address of the master key of those words. A copy is sealed under the key of
  the master key the registry showed for the nickname and, while the registry
  shows a request for new words, under the key of the requested master key
  too. The master key shown is the one of the registry's last reading, kept
  together with the request and the device of that reading; a reading that
  names another device stops the copies, and so does one that the phone's
  state does not say yet (it could not be written down, or was not read to
  be kept), until a check of the nickname writes it. Such a reading is kept
  in memory only, so after a start the phone makes no copy until it has read
  the registry once. That first reading is not older than the state says; two
  nodes that both lag behind a reading the phone did not write down can still
  show what it had replaced, until the next check. An answer that came while
  the phone could not read whose nickname it holds stops the copies too, until
  the registry is read from a newer bank. A phone that let its words
  go before it kept a key asks for them once: they must be the words of the
  nickname's master key, give the key and are not kept. While a request is open and the phone has no key
  of the requested words, it makes no copy. Nor does it while the registry is
  asked, or once a server said that the nickname is another phone's; when any
  server leaves the list, the registry has to be read again first, from a
  newer bank than before, since what the server said goes with it. The state
  of the ParanoID Team bot has no such key: `team-bot prepare` drops it, and
  `serve` does not start with one.
- **Servers.** Those the person is a member of on this phone, also where a
  login was finished and the list does not say so yet: not one being
  joined or left, one whose membership ended, or one where the person asked
  for the account to be deleted. A server whose address cannot stand in a
  copy (Contents) is left out with its accounts. Whom the person keeps on a
  server where the membership ended or the account is being deleted still
  counts for the people.
- **People.** A person linked to a nickname who is blocked, or for whom the
  app keeps a name or a choice about notifications, or with whom the person
  has a conversation of their own: a contact added, written to or answered,
  also after its chat was deleted or lost its place. A person is blocked whom
  the phone blocks as a person, or a conversation of whom is blocked while no
  change of the person's block is under way. Its accounts are the conversations linked
  to it on the servers of the copy. A conversation of the person's own that
  no nickname is linked to stands as an entry without a nickname; so does one
  that is blocked or that the app keeps something for, also when it has no
  chat (a group's co-member, a chat deleted unanswered); a chat set aside
  that the person wrote in before counts as their own. A contact added or
  answered in any way, whose deleted chat got a new message while every place
  was taken, waits among the unanswered senders and still counts as the
  person's: the core keeps a mark of it (`answered` in its view). A sender
  never answered, of whom nothing is kept, is not in the copy. The server
  chosen for sending is copied while the choice holds: not once the account
  there was refused for good or replaced, nor after the person wrote or
  called through another one since
  (ADR-0033); a pause
  of the person's confirmation does not end it.
- **From the app.** The names the person gave and the choices about
  notifications, by nickname or by conversation, and whether the person is
  found by search. A name longer than 256 bytes is cut at a character. Of two
  choices about notifications made at the same time the longer one counts.
- **When.** The first copy is due at once. A later one is due when what it
  says changed, at most once a minute, and at once when the words that open
  it changed: a request for new words opened, took effect or was withdrawn.
  The engine numbers the copies and remembers, as two SHA-256 digests and a
  time, what the last copy said that the app reported kept, and the words
  of the copies handed out after it; a copy the app did not report is due
  again, and so is any copy while one handed out later is not reported. A
  copy is noted before it is handed out, since the app may keep it and
  stop: while the app may hold a copy that other words open than the
  present ones, every answer is a copy that replaces the earlier one
  wherever it is kept, also when the words are the reported ones again. The
  report of an older copy does not settle that; one that comes after a
  newer copy was reported makes another copy due, since the app may have
  written the older one over it.
- **Lost.** An app that no longer holds the copy it reported (the person
  turned the copies off, or the file is gone), or that saves a file which is
  to say what the phone has now, says so (`book_lost`): the next answer is a
  copy, also when nothing changed or the last one is less than a minute old.
- **Words in doubt.** The app takes its copy out of its backup's sight before
  it asks for new words, cancels a request or carries one out.
  `book_words_changed` then tells whether the words are other ones, by what the
  registry was last read to say, also where that could not be written down, no
  copy can be made or the phone has no key: the copy comes back, or it goes.
  While a cancellation or a completion that was given to the registrar or sent
  may still land, also after a lost answer or a restart, there is no such answer and no copy is made (`registry_unread`):
  the copy stays out until the registry tells the outcome.
- A copy is not made while the state of a server cannot be read: it never
  leaves out what the phone only could not read.

## A phone that opens a copy

`book_open` opens a copy on a phone that holds the nickname, with every
wrapping key the phone keeps, or with recovery words the person types: those
of a copy from before new words are not the nickname's any more, and are not
kept: `earlier_words` gives the key they open their copies with, and the app
holds only that while it is at the copy. Each outcome of "Opening" is a failure of its own. While the state of a
server of the list cannot be read it opens nothing: that state may hold the
only word that the nickname is another phone's. Nor does it
before the phone, since it started or last left a server, read in the
registry that the nickname is its own, as for making a copy. It asks no
server and changes nothing, and gives what the person is shown first: when the copy was
made, its servers with the ones already in the phone's list, how many contacts
it has and how many servers more the list takes.

## Restoring from a copy

The person chooses servers of the opened copy, or none. `book_restore` keeps
that choice and the contacts of the copy in the slot `restore` and asks
nobody; `restore_run` does the work and is called again, also after a
restart, while a server waits; `restore_end` closes it. One restore is under
way at a time. A contact without a nickname is taken only if it is blocked or
one of its accounts is on a server in the list or among the chosen.

1. **First, on the phone.** Before a server of the copy is asked anything,
   and at a start before any server delivers anything,
   the blocks of the copy hold on every server the phone has, and the
   switches for online, typing and the exact time are set: during set-up to
   the values of the copy, on a phone in use, or where the person has set one
   already, to the stricter of the two. The
   phone shows the switches so from the moment the restore begins, and one the
   person sets from then on stays as they set it. A
   person or a conversation blocked on this phone is blocked with every
   account of the copy too, and a conversation the copy blocks without a
   nickname blocks its person if this phone has linked it. From then on the
   phone's own list of people says whether a person is blocked, as it does
   without a restore, and a block of a conversation without a person is that
   server's core's once the phone is on the server. Until this step is done
   no block already set on a server is lifted, unless the person lifts it.
   Two copies that name one
   account, one with a nickname and one without, give one contact; no contact of the copy is looked for before. Without this step the restore does not end, also
   when no server was chosen.
2. **Coming back to a server.** Each chosen server is asked once per run, all
   of them at the same time, with a login that only takes over the membership the
   nickname has there and never begins one ([identity](identity.md#commit)).
   It ends as *returned*, *not a member* or *banned*; the last two leave no
   entry in the list. The `403 not_admitted` of an open server that names no
   end of a trial is *not a member* too: it says so of a membership whose stay ended. Any other failure leaves it *waiting*, and the rest are
   asked all the same. The person may give a waiting server up; removing it
   from the list does the same: no `replace` is sent from then on, also no
   repeat of one the server put off, and an answer to an earlier one does not
   undo it. The routes of the copy are only
   tried: the server's first list takes their place, whatever its key
   ([routes](routes.md)). The restore notes which entry of the list it is
   about to add before it adds it. One given up leaves the list before the restore ends, unless it was
   there before the restore or the person added it again since (while something else is asked of it the restore
   does not end: `server_busy`), or the list notes that a commit of any login was
   sent to it and got no answer: then its entry and its keys stay
   (ADR-0016). A server
   that was in the list keeps the name the person gave it.
3. **A block before the conversation.** An account of a blocked contact is
   known before the contact's card is. The core keeps such accounts, at most
   4096 per server, those it has already among them (`contact_limit` refuses
   a copy with more; an account with a conversation takes no place), apart from the conversations (`block_contact_v2` with
   `ahead`): what one of them sends is refused as a blocked contact's, and a
   conversation that begins with it, whoever begins it, begins blocked. They
   are set when the server is opened, before anything is delivered there. A
   block of a nickname also holds for an account linked to it later.
4. **Found by search.** While the restore is under way no server is told that
   the person is found. The engine reads what each server of the list shows,
   keeps that first answer, and then asks the server to hide the person. Once
   no server waits, the restore gives the value from then on: found only if
   the phone (during set-up: the copy alone), the copy and every server the
   phone returned to said so. A server given up counts as hidden; one where
   the nickname is no member or is banned shows nobody and has no say. The
   app stores the value and ends the restore, and only then are the servers
   told it.
5. **Contacts.** A kept contact is shown under its kept name and nothing can
   be sent to it until the phone proves it. The phone looks for the kept
   nicknames in the pages of the listing every member gets, asks no server
   about any of them, and proves and links each one it meets as any candidate
   of ADR-0033. The
   server the copy had chosen for sending is chosen again once the contact
   has a route there, however it was linked, unless the person has chosen on
   this phone. One whose nickname is paused for now, or whose registry record
   the nodes did not give or give well enough, or give older than the entry's, holds up no other: the
   listing of that server is read from its start again, once the reading
   under way came to its end, and `read_listings` names that server among
   those to be read again soon. Where the registry as a whole does not answer
   (its nodes do not even agree about the pinned program), or its nodes are of another cluster, no other contact is looked up until
   the listings are read the next time, which goes on with the same page. An account linked already is proved
   again when its entry is of a newer registry record, or when it has no
   conversation on the phone; its chat stays as it is then, deleted,
   unanswered or neither. A contact whose only conversation was deleted unanswered before
   the restore comes back the same way; deleting such a one later deletes the
   kept contact too. A blocked contact is not looked for; once it is
   unblocked the listings are read from their start. One that no
   listing names stays under its kept name, with its block and its choice
   about notifications, until the person deletes it; a blocked one has to be
   unblocked first. The kept contacts outlive the restore, stand in the next
   copy of the phone, and go with the last server they were on, by an
   account of the copy or a link made since, except a blocked person's.
6. **No copy meanwhile.** Until the restore ends the phone makes no copy of
   its own lists. When the words change in that time, or later while the copy
   still waits for the person's answer about keeping copies, `book_again` seals the
   last complete copy, which the app hands back, under the keys of the
   present words; once the new words are in force it opens only with the
   earlier ones, typed for this and not kept.
