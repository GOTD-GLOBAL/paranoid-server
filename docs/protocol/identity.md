# Identity protocol (identity-v3)

How a person gets a nickname, how a phone joins a server under it, and how
people find each other. Code: `solana/`, `crates/key-protocol/src/identity_v3.rs`,
`registry_v2.rs` and `registry_tx.rs`, `server/src/identity_v3.rs`,
`server/src/registry_feed.rs`, `server/src/identity_directory.rs`,
`server/src/registrar.rs`, `crates/engine/src/login.rs`,
`registry.rs`, `directory.rs` and `owner.rs` (client engine). Test vectors:
`identity-login-v3-vectors.json`.

## Nickname registry (Solana)

- Every pin of a registry network lives in one table,
  `crates/key-protocol/src/network.rs`: cluster genesis, the public RPC
  endpoint, its public mirrors (`mirrors`: phones and servers take a reading of the registry's accounts when two endpoints show it alike, the genesis from the first that answers with the pinned one, ADR-0045; a phone's steps of a registration, a move, new words and a photo (block height, blockhash, signature statuses, sending) go to one of them, the sender: `rpc`, given 3 seconds of head start to name the pinned genesis itself, else the first endpoint that names it; kept until a step fails there, which the phone reports, a mirror for a minute at most; one pass of a flow (what became of the stored transaction, its resending or the building of the next) asks one endpoint throughout, so that nothing is sent to, or built on the word of, an endpoint that was not asked for that fate; an endpoint that was let go or did not name the genesis is left out for 10 minutes or until all are, and `rpc` is asked again before a new transaction is signed for unless it is left out; never the registry service; a question for statuses that an endpoint refuses counts as no status, ADR-0095; a server's own `PARANOID_REGISTRY_RPC` is read alone; the project's registry service answers the same readings from a copy, with the bank's time and the program data as its binary's hash, size, padding and authority, [server API](../api/server.md#paranoid-registry); `services` names its two instances and their pinned TLS keys, which phones, and a server reading the registry through `rpc` and the mirrors (its login check, and its feed for the records it reads, a batch in parts of the 64 addresses the service takes, each with the program and its ProgramData, the instance counting only when every part agrees with the public endpoint's answer; the feed names no bank to an instance, which so answers from its copy, and leaves out an answer of a bank older than the one it asks for, ADR-0094; the history is `rpc`'s alone), ask together with `rpc` and the mirrors as one voice (a server compares two public endpoints' answers whole, and puts a public answer in the service's shape only to compare it with the service's): a reading is taken when the service and one public endpoint, or two public endpoints, show it alike, compared in the service's shape (program data as its summary, only accounts of the registry's programs, no lamports), and the service alone is never enough; a reading that asks for its bank's time (the Clock sysvar) is not asked of the service, whose time is only a bound below its bank's, ADR-0053; a phone reads a linked person without the Clock unless the person is paused, so that the service is asked, and the service alone renews, in the running app only and without writing it, a confirmation that only its age ended, when it shows the key and generation the phone keeps from a bank not older than the one it last saw: the reading goes on, and a change two voices then show is taken, point 6; a call to a person confirmed within the hour starts at once and the person is read beside it, point 7) and, in its `v2` entry, the registry program, its ProgramData
  account, upgrade authority, registrar key and the exact size and SHA-256
  of the program binary. Nicknames live on Solana Mainnet
  (ADR-0026): program
  `4BQETct7DY1b7NYdBtpdEFQfVXXgdKtn6RVF31SZQzFK`, genesis
  `5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d`. Solana Devnet (program
  `6GzGpqHJ56CNiKSd3VH3SmBghQazwGnCoZcg878bG9dC`) is kept in the table for
  the repository's own tests; its nicknames are test data. The first
  registry program (`RegisterV1`, one key per nickname) stays deployed on
  Devnet; nothing reads it any more, and its nicknames are not carried over.
- A server is pinned to one network for the life of its database:
  `identity-v3-init` stores the genesis and registry program of
  `PARANOID_NETWORK` (default `mainnet`), and the server starts only on a
  database whose pins match a known network and, when `PARANOID_NETWORK` is
  set, that network. A database initialized for the first registry program
  is refused. Login requests and directory proofs that name another
  network's genesis or program are refused.
- An app build talks to exactly one network, `network::APP`. The Android
  and iOS builds set the `mainnet` feature of the engine, which selects
  Mainnet; without it the library is built for the repository's tests.
- Names: 3 to 24 ASCII characters, first `a-z`, then `a-z`, `0-9` or `_`.
  Clients normalise case visibly.
- A nickname has two keys
  (ADR-0027).
  The **master key** is Ed25519, derived from 12 English BIP39 words (24 are
  accepted) with an empty passphrase on SLIP-0010 path `m/44'/501'/0'/0'`.
  The **device key** is an Ed25519 key of 32 random bytes made on the phone;
  every phone has its own. The words restore the nickname, not the message
  history.
- The registry holds one record per nickname, at the program address of
  seeds `"paranoid-name-v2"` and the name: the name, the master key, the
  device key, a generation that starts at 1 and grows by one whenever the
  master or the device key changes, and a pending request for a new master
  key, if there is one. An index account at the program address of seeds
  `"paranoid-master-v2"` and the master key points to the record, so that
  words lead to their nickname and one master key holds one nickname. No
  transfer, rename or close.
- An identity is the tuple `(genesis, program, name record address)`. The
  record address follows from the name; who may act for the nickname is what
  the record says now.

## Registry transactions (library)

`paranoid-key-protocol` holds the one implementation of the registry
formats: `registry_v2` derives record addresses and parses records,
`registry_tx` builds transactions.

Each builder returns the exact bytes of a legacy Solana message with one
instruction of the registry program, derived only from its arguments:

| Builder | Fee payer | Other signers | Instruction accounts, in order |
| --- | --- | --- | --- |
| `register(program, registrar, master, name, device, blockhash)` | registrar | master | registrar, master, name record, master index, system program |
| `recover(program, payer, master, name, device, pending, blockhash)` | payer | master | master, name record; with a pending request also its reserved index and the payer (refund) |
| `request_master(program, payer, device, new_master, name, blockhash)` | payer | device, new master | payer, device, new master, name record, new master's index, system program |
| `cancel(program, payer, master, new_master, name, blockhash)` | payer | master | master, name record, reserved index, payer (refund) |
| `finish_master(program, payer, old_master, new_master, name, blockhash)` | payer | none | payer, name record, old index, new index |

The message lists the fee payer first, then the other keys in the order
Solana requires (writable signers, read-only signers, writable others,
read-only others), each group sorted by key bytes; a key that appears twice
is listed once with its strongest role. `signers(message)` gives the keys
that must sign, in order, and `transaction(message, signatures)` puts the
signatures in that order before the message.

Signing contract: nobody signs bytes received from another party. A phone
and the registrar each build the message from their own inputs with the same
builder and sign only that; a signature made over a message with a different
fee payer, name, key or blockhash therefore does not fit. The builders are
executed against the program in `solana/runtime-tests`.

## Registrar

A nickname is created only with the signature of the registrar, the key
compiled into the program
(ADR-0026). A server with `PARANOID_REGISTRAR_KEYPAIR_FILE` is that registrar, and so is
`paranoid-registrar`, the registrar alone with its own database ([server API](../api/server.md#paranoid-registrar)); it pays the fee
and the rent of the new records:

1. `POST /v4/registrar/prepare` with `{genesis}` returns `{registrar,
   program, blockhash, last_valid_height}`. The registrar remembers the
   blockhash for 150 seconds.
2. The phone builds the `Register` message for its master key, name and
   device key (`registry_tx::register`, in which the registrar is the fee
   payer) and signs it with the master key.
3. `POST /v4/registrar/register` with `{master, name, device, blockhash,
   master_signature}` (the signature in base64). The registrar rebuilds the
   same message itself, checks the master's signature over exactly those
   bytes and returns `{registrar, registrar_signature}`. It signs nothing
   else, so a transaction with another fee payer never carries its signature.
4. The phone assembles the transaction (registrar's signature first), stores
   it, and only then broadcasts it.

The registrar also pays the fee of the later changes of a nickname, which
the nickname's own keys authorise. `POST /v4/registrar/pay` takes `{kind,
name, blockhash}` (a blockhash from `prepare`) and exactly the fields of
its kind, and returns `{registrar, registrar_signature}` over the message
of the matching builder with the registrar as payer:

| `kind` | Fields | Signatures checked before the registrar signs |
| --- | --- | --- |
| `recover` | `master`, `device`, `pending` (the requested master key, only when a request is pending), `master_signature` | master |
| `request` | `device`, `new_master`, `device_signature`, `new_master_signature` | device and new master |
| `cancel` | `master`, `new_master`, `master_signature` | master |
| `finish` | `old_master`, `new_master` | none: anyone may finish a request whose delay has passed. The registrar first reads the finalized record and pays only when it holds `old_master` and a request for `new_master` that is due (`409 request_not_due` otherwise); what it pays is charged to the record, not to a master key. Its own signature is all a completion needs, so the registrar also sends the transaction itself, one attempt for a message, five seconds after its answer, whatever the asker did with the signature: a node that already sees the request carried out does not send it. For that it signs a completion only for a blockhash that has 40 blocks of life left (`400 blockhash_expired` otherwise, nothing charged). That a completion landed is known only from the finalized record |

The registrar refuses (`error`): a name that is not canonical (`invalid_name`) or, for a registration, is protected (`name_protected`, 403; the list is `server/protected-names.txt`, matched also through `_`, trailing digits and digits written for letters), a blockhash it did not hand out in the last 150 seconds (`unknown_blockhash`), an RPC that is not on the pinned cluster (`wrong_cluster`, 503), a wallet below 0.02 SOL (`registrar_empty`, 503), a master or device key that is not a key the program accepts, or a device equal to the master (`invalid_master`, `invalid_device`), a signature that does not fit the message it built (`invalid_master_signature`, `invalid_signature`), fields that do not belong to the kind (`invalid_request`), more than its hourly or daily number of signed transactions (`registrar_limit`, 429) and a seventh distinct transaction for one master key in a day (`registrar_used`, 409). The same request again returns the same signature and is not counted. What
is signed is charged in a ledger in the registrar's database before the
signature is returned, so the limits hold across restarts. A registrar that drains before a stop answers `prepare`, and once nothing it handed out can be signed any more every route, with `503 registrar_draining` ([drain](../api/server.md#paranoid-registrar)): the apps do not retry a registration or a change of words by themselves, while a chosen photo stays chosen and is tried again later.

## The phone's keys and the recovery words

The client engine creates the 12 words and the device key together
(`create_owner`) and shows the words once. Before it registers a nickname
the person puts back three of the words, at positions the engine chose at
random (`word_check`, `confirm_words`; a wrong answer makes it choose others),
or says that the words are saved and skips that check after a warning that the words leave the phone
(`skip_word_check`); there are no later reminders. The
phone keeps the words only until the registry names its device key for the
nickname: from then on it holds the device key, the secret of the
administration key ([server API](../api/server.md#the-root-helper)) and no
words (`OwnerProfile.words_kept`).

The phone reads every registry account together with the program account
and its ProgramData in one finalized request and requires the pinned binary
in that very answer, on the pinned cluster.

`check_nickname` reads the finalized record and answers:

| Status | Meaning |
| --- | --- |
| `Absent` | no nickname, and no registration that could still land |
| `Pending` | a registration transaction is within its lifetime |
| `Verified` | the record names this phone's device key; the words are forgotten |
| `Elsewhere` | the record names another device |

Words typed on a new phone (`recover_owner`) find their nickname through
the index of their master key. The record then names the old phone
(`Elsewhere`), and `take_nickname` moves the nickname: the master key signs
`Recover` with the new phone's device key, the registrar pays, and the
generation grows by one. That cuts the old phone off on every server (see
"Following the registry"); it is the person's explicit choice, and `login`
answers `ReplaceRequired` until it is made. Like a registration, the
transaction of a move is stored before it is sent and sent again unchanged
until it expires, so that never two of them land. A transaction the cluster
reports as executed has landed, whatever a later read of the record shows:
the phone then reads the record at a slot not older than the transaction's
and builds no second one. A transaction whose lifetime has passed is
replaced only after the record was read at a slot not older than the one
at which the end of the lifetime was finalized: it may have landed in its
last moment, after its status was asked for. If that record names another device at a generation other than the one the move was built on (the phone stores it with the move; a move stored without it is asked for by its signature once more and dropped either way, so that «Move» is asked again), the
words were used again elsewhere while this phone's move was on its way, whether it landed or not: the phone builds no other move, drops
its move, answers `move_superseded` and is `Elsewhere` again, and moving the nickname back is a new choice of the person; until that choice `OwnerProfile.move_superseded` is set, only while the words on the phone are still the record's master (when new words took effect meanwhile the phone forgets the name, `words_do_not_hold_nickname`), and the apps say it in the question whether to move, not as a failure. A move that never landed while the record stayed as it was is dropped and says nothing.
`check_nickname` settles a
move that was sent earlier the same way and sends nothing (the app may have
been closed before it saw the outcome): the nickname becomes this phone's
when the move landed, and a move that can no longer land is dropped. While
`OwnerProfile.moving` is set the apps wait for that instead of asking again
whether to move. A phone whose nickname went
elsewhere and that has no words answers `Revoked`.

A phone that reads the record of its own nickname and finds another device there records that the nickname moved, whatever operation read the record and whatever that operation then answers. With it the phone keeps the generation of that record. The nickname is this phone's again only by a record of that nickname at a later generation: an answer that names this phone at that generation or an earlier one comes from a node that lags behind, changes nothing and is reported as a network failure. The same holds the other way: a phone that holds the nickname at some generation is not told that it moved by a record that is not later. A state written before the generation of a move was kept counts the generation at which the phone last held the nickname instead.

A registration transaction is stored before it is sent, an unexpired one is
sent again unchanged (three times at most), and another name can be chosen
only after the earlier transaction has expired, or at once when somebody
else got the name: the phone then drops the lost attempt and keeps its words
and device key.

### Age of a nickname

The record holds no time, the transactions that wrote it do. `Servers.nickname_age` tells of a contact's nickname when it was registered and when its device key last became another one (`PhoneChange`: `Never`, `Moved` with the time, `Unknown`); new recovery words, or a move to the key that was there, are no change of phone. It reads the finalized record, from no older bank than the last time it did; the answer is of that record. It only tells: what the phone keeps of a contact, its confirmation, routes and links, is neither used nor changed. When another call has told of a newer record meanwhile, the call fails and is to be repeated. Then it asks the public endpoints, all at once (never the registry service), for the transactions that name the record's address, pages of 50 up to 500, from no older bank than the record's: an endpoint that has not come to it is asked again. The lists are gone through while others are still coming, the longest there is at each moment, since some endpoints keep the last days only; a slow endpoint holds nobody up, and a transaction that cannot be had is passed over. Each transaction is asked only of as many endpoints as must agree, those that list it first, then those that give no list, those that list it not, and those whose list has not come, since public endpoints refuse questions that come too fast; one that takes longer than a second is asked last from then on and another one in its place, and one that refuses for now is left alone for 2 seconds, then 4 and 8; while all are, nothing is taken up. A transaction that could not be proved because an endpoint refused or did not answer is asked for again, while there is time. So is one that an endpoint did not have and then names in its list. An endpoint that does not serve the question is asked no more. The whole, the reading of the record included, takes 30 seconds at most, which does not reach through dozens of moves. For the nickname this phone holds or held it answers `own_nickname`.
Such a list proves nothing. An answer that is not the transaction asked for, by the signature that names it, is no answer, and a step later than the bank the record was read from is left out. What counts is a transaction that is byte for byte the `register`, `recover` or `finish_master` message of this library for that nickname, with the pinned registrar as the payer of a `register`, whose signatures verify, and that two endpoints show executed in the same block at the same time; the time is the block's. A `register` counts when it made the accounts (it has inner instructions): the program accepts the same one again and does nothing. Every later step raises the record's generation by one, so the change of phone is told only when the registration and as many steps as the generation says are found, and they end at the record's present key: then none is missing. The order of steps within one block is not known: where it matters, the change is unknown. At generation 1 there was no step, so the phone never changed, also when the registration is not found. What is not found so, also because somebody buried it under transactions that name the record, or because the words signed a transaction of another form, is unknown in the answer, never guessed. A complete answer is kept in memory for that device key and generation while the app runs; nothing of the history is stored, and no route, link or login depends on it.

### New recovery words

A person who has the phone and has lost the words gets new ones from the
phone that holds the nickname
(ADR-0027):

1. `new_recovery_words` makes 12 new words and returns them, the same ones on
   every call; none while an end (point 5) is untold (`words_end_untold`).
   Confirmed like the first ones (`new_word_check`, `confirm_new_words`,
   `skip_new_word_check`), they can be given up until a request was sent
   (`discard_new_words`), and go when an earlier one ends.
2. `request_new_words` sends `RequestMaster`: the device key and the key of the
   new words sign, the registrar pays. When the registry shows the request, the
   phone forgets the new words and `OwnerProfile.words_request` gives `{since,
   effective}`, Unix seconds by the cluster clock; `effective` is 7 days after
   `since`.
3. Until the request is carried out the present words cancel it:
   `cancel_new_words` takes them as typed, signs `Cancel` and keeps nothing of
   them. Moving the nickname to another phone with them (`take_nickname`) drops
   the request as well; a phone on which the words were typed shows the request
   before that.
4. `finish_new_words` sends `FinishMaster` once `effective` has passed (`409
   request_not_due` before): the new words hold the nickname, the old ones
   nothing, and the generation grows by one with the same device key.
5. The nickname's phone keeps in `OwnerProfile.words_ended` how the request
   ended, once `check_nickname` or a step of new words shows it, until the app
   has told it (`words_end_seen`; `request` is the key asked for).
   `TookEffect`: the record names this phone and another master key than
   recorded, whoever did it; `EarlierTookEffect`: that key is of other words
   than the last ones given, as far as it knows; `Withdrawn`: the request is
   gone without that, or never arrived. Nothing is told while a request is open
   or the last words can still be requested; a new one drops `Withdrawn`, a
   move any end. A membership proof records only a move.

Each step answers `Done` (the registry shows it, finally), `Sent` or `Waiting`, and is safe to repeat: its transaction is stored before it is sent, sent again unchanged while it can land, and replaced only after a record read past the end of its lifetime shows that it did not land, as for a move. `check_nickname` records a request or its end whoever made it. The phone keeps the slot of the newest bank it recorded the nickname's record from, and reads that record from no older bank, in these steps as in `check_nickname`: every answer must name its bank, and one that does not, or names an older one, is refused (`rpc_behind`), so a node that still shows the record from before a request can neither pass for a cancelled request nor make the phone forget one it has seen. A reading is recorded before the step that made it goes on, whatever becomes of the step. A request counts as sent from the moment its signatures leave the phone for the registrar, whatever the registrar answers, a refusal included, and also when its answer is lost: until it is settled the new words cannot be given up, and `request_new_words` answers `Waiting` and signs nothing else. The phone does not take the registrar's word for how long a signed step can land: it signs nothing whose named lifetime ends more than 300 blocks past the finalized height it read itself, nor a blockhash the finalized bank it reads does not call valid, and a signed step is over only when the finalized height is 300 blocks past that reading and the cluster, from a bank not older than the one that knew the blockhash, says that it is no longer valid. New words whose request was executed and is gone from the record, or was sent or went to the registrar and can no longer land without the record showing it, are let go: nothing tells a request that never arrived from one the present words cancelled, and asking again takes new words, confirmed anew. A step whose transactions were executed, or can no longer land, is over at the next `check_nickname`, and is dropped only together with a record read from a bank that has seen that: the words of a request that never landed go with it. Every reading of the record that a step makes is recorded, also one that does not show what the step was sent for. After a renewal the phone replaces its own entry for groups before it signs a group change, and signs none with a proof of an earlier generation ([groups](groups.md)). What makes, confirms or gives up new words answers `owner_busy` while a registry step of the same phone runs, so words that were given up are never asked for.

The higher generation makes the membership proof of every server out of date. The phone stays each server's device (see "Following the registry") and, after `finish_new_words` and on every `check_nickname` until all its servers have it, commits a `replace` of itself there ("Commit"). A server says in every `status` answer whether it keeps such a member (`renews`); one that does not is from before this rule and would revoke the phone when the generation grows. Anyone who pays may carry a request out once its delay has passed, so the protection is before it: `request_new_words` asks every server the phone has joined or started a login on (an entry that was only added, or is being left, is none) and answers `server_outdated` if one does not renew, and from the request until its end a login on a server that does not renew answers `server_outdated` as well. `finish_new_words` asks again. The check and the step are one operation under the lock a login takes too, so no server is joined between them. A check that fails proves nothing: the phone remembers, per entry of its list (address and TLS key), every server that said it renews, forgets one that stops saying so or leaves the list, and a server that cannot be asked at that moment passes only if it is remembered (every `status` answer, also the one a login begins with, is put on record at once, and an entry that is added again starts without one); otherwise the step fails as the check did. The engine of one server of the list answers `words_through_server_list`: only the list asks all of the phone's servers. The renewal stays owed until one pass has found every such server with the proof of the present generation; a server that fails does not keep the others from being renewed.

The administration key of a server ([server API](../api/server.md#the-root-helper)) is derived from the words the administrator had when it was made, and new words do not change it: the phone that asked for them keeps it and goes on administering. A phone on which the new words are typed later derives another key, which the host does not obey until that server is updated over SSH from that phone, which writes the new key to the host.

## Membership on a server

A server keeps a membership per identity: the name, the device key and the
generation of the registry record it was last proved with, state (`active`
or `banned`), its own generation and the current transport account (see
[transport](transport.md)). The membership's own generation starts at 1 and
increases by one on every phone replacement and is never reused. A
replacement retires the old device binding forever. The number of
replacements is not limited and there is no cooldown between them; the
request rate limits bound how fast they happen
(ADR-0012). The number of
memberships on a server is not limited. Every account, device, key and
credential ever bound is unique in the database and is never reused.

A membership is shown only to the device key it is bound to. To any other
key the server answers as if there were none (`inspect` says `absent`) until
the registry has proved that key for the nickname, so asking a server about
a nickname does not reveal whether its holder is a member.

A phone whose binding was retired gets `401` on transport requests and
`revoked` from `status`. The client engine then records that the nickname
moved to another phone and stops talking to the server
(ADR-0012); the rest of that
decision is not implemented.

## Challenge and dual proof

`POST /v3/identity/challenge` with `{purpose, operation, genesis, program,
identity, owner, name, credential_object, expected_generation,
record_generation}`. `identity` is the address of the name record, `owner`
is the device key of the nickname, and `record_generation` is the record's
generation as the phone last read it.

| Purpose | Proves | Next request |
| --- | --- | --- |
| `inspect` | nickname key and device | `POST /v3/identity/inspect`: `{mode, generation}`, mode `absent`, `active` or `banned` |
| `status` | device only | `POST /v3/identity/status`: `{mode, generation, operation}`, mode adds `revoked`; an active binding adds `record_generation`, the generation of the registry record its proof was made for, and `leaves`, the end of the membership or null when it has none, always there, so that an answer without it is a build's from before stays and changes nothing the phone kept (ADR-0089); every answer has `renews: true` (the server keeps a member whose record grows a generation with the same device key) |
| `enroll` | nickname key and device | `POST /v3/identity/commit`: first phone under this identity, or the phone the registry now names |
| `replace` | nickname key and device | `POST /v3/identity/commit`: the same nickname key with a new server device, generation + 1; or the bound device itself at a higher `record_generation`, a renewal |

The challenge echoes the request plus `id, nonce, epoch, expires, realm, pin,
account, device, credential_fingerprint`; it expires after 60 seconds. Issuing
it never touches the database or the blockchain, so it reveals nothing about
membership. Both keys sign:

```text
T(role) = LP("paranoid-identity-v4-" + role,
  id, nonce, epoch, expires, realm, pin, purpose, operation,
  genesis, program, identity, owner, name, account, device,
  credential_fingerprint, expected_generation, record_generation,
  "POST", path)
```

`role` is `owner` (the nickname's device key in the registry) or `device`
(the phone's key on this server). Requests are `{id, owner_signature,
device_signature}`, or `{id, device_signature}` for `status`. An `enroll`
commit may add `invitation`, the code of an invitation (below). The client
accepts `expires` within 300 seconds of clock skew; the server enforces the
real 60 seconds.

## Commit

1. Exact retries of the current operation return the original result.
2. A global budget of verification starts protects the RPC
   (`429 verification_budget` beyond it): so many a minute and so many at a
   time; 8 and 2 on the smallest host, at most 120 and 15 on a larger one
   ([capacity](transport.md#capacity)). As many logins a minute may change
   a membership (`429 mutation_budget` beyond them). The requests
   themselves are counted where they are sent, for each endpoint apart,
   each attempt of each: a verification is two to each endpoint (step 3), and a login whose request would be beyond
   8 to 20 of its method by logins (by the host) or 90 (80 on a registrar) of all the server's
   requests in any ten seconds sends none and is answered
   `429 verification_budget`. The feed (below), whose requests of a method are counted apart from the logins', waits beyond 30 of a method, 20 of each of the two that read records (10 on a server that is a registrar too, whose own requests are not counted),
   and 80 (70) in all, so the server stays within the 40 of a method and 100
   requests a public endpoint gives one address in ten seconds.
3. The server reads the name record from its network's endpoints (two agreeing) together with
   the program account and its ProgramData, in one finalized request, parses
   the record strictly, and requires its device key to be `owner` and its
   generation to be `record_generation`; it also checks the cluster genesis
   and, in the same answer, the pinned program binary (after the binary only
   zero bytes may follow, as an upgrade leaves them). Budget: 6 seconds.
4. Under one database lock it checks generation and global
   uniqueness, creates or replaces the binding and the transport account,
   and stores the device key and record generation it proved.

The record only moves forward. When step 3 proved a device key other than
the one the membership is bound to, a `record_generation` above the stored
one takes the membership over, with `enroll` as with `replace`: the
membership's generation grows by one, the earlier binding is retired, and
the membership is bound to the new device key. An equal or lower one is a
device the words have already replaced: `409 record_superseded`.

A phone that comes back to a server of its restored list
([copy of the servers](address-book.md)) is to become no member where the
nickname was none, so it never sends `enroll`. `inspect` shows it no
membership that another device key holds; it then commits a `replace` with
`expected_generation` 1, which the takeover does not compare. Where there is
no membership the answer is `409 generation_conflict`, after the registry
proof. `403 not_admitted` of a closed server says only that the registry did
not show the server this record: the phone tries again later.

A renewal is a `replace` by the membership's present device, with the device
key the membership is bound to, its present `expected_generation` and a
`record_generation` above the stored one: new recovery words took effect.
After step 3 the server stores the new record generation and the proof of
this commit, which is the one the directory hands out from then on. Nothing
else changes: the binding, the transport account, the membership's
generation, the contact card and the open sessions stay, and the answer adds
`renewed: true`. The renewal becomes the membership's current operation:
the same request again returns the same answer, and another `replace` at
the record generation that is now stored is `409 binding_used`, as any
commit by a credential that is already bound. Its `operation` is kept for
good (`id_operations`) and refused ever after, like the operation of a
binding, also once a later renewal or replacement took its place.

On a closed server an `enroll` is also checked for admission, before step 2
and again under the lock of step 4.

`operation` is a client UUID chosen once per round. A round that was
rate-limited is retried with the same UUID; the clients do not persist it.
A lost response is recovered by the `status` round that starts every login.

## Following the registry

When the words move a nickname to another phone, the old phone must lose
its servers before the new one has logged in anywhere. A server does not
poll its members. It keeps a durable cursor, the last finalized transaction
of the registry program it has processed in full, and once a minute reads
the program's transactions after the cursor (pages of 1000), re-reads the
records of its own members those transactions touch, and revokes the
binding of every member whose record no longer names the stored device
key. A record that names the same device key at a higher generation has new
recovery words and the same phone: nothing is revoked, and the phone renews
its proof ("Commit"). A reading below a generation the server has already
seen for that record comes from a node that lags behind: it revokes nobody
and the pass is incomplete. Either way the server stores the generation it saw, and a
login proved for an older generation of that record is refused from then on
(`409 record_superseded`): such a proof was read from a node that lagged
behind. Only then it stores the new cursor and the time of the reading.

Passes begin 60 seconds apart; one that took 60 seconds or longer is
followed after 5 seconds. Nobody waits for the feed, so each of its requests (up to eight transactions, or batches of records, at once)
to the RPC gets 15 seconds and is made up to three times, one second apart,
(history and transactions to the network's own endpoint only, never a mirror; the records it reads again from all endpoints, two agreeing, up to 98 in one request with the program and its ProgramData, checked as at a login; ADR-0045, ADR-0078), before the pass fails: the public endpoint refuses some of a server's steady
requests, and a login's budget of 6 seconds is too short for a slow node.

A pass that cannot be completed leaves the cursor where it was and is tried
again after 15 seconds; the devices it had already revoked stay revoked, and
their live sessions are ended at once. While the last complete pass is older
than 120 seconds the server opens no session and neither reads nor stores
messages for a device outside of one (`503 registry_unavailable`). That is
decided when the request is authorized, so a challenge given earlier does
not help. With sessions of five minutes a replaced device is served for a
few minutes at most.

The apps name this refusal for what it is: the connection line says that the
server cannot check nicknames in the Solana registry right now (engine
`Problem::RegistryUnavailable`, not the generic "server is busy"), and a
refused request says so too and tells the server's owner to check its
connection to Solana.

A server without a cursor does not walk through the history: it notes the
newest transaction, reads every member at a slot not older than it, and
takes it as the cursor. The same happens when the cursor is no longer in
the history, and when the new transactions that did not fail are more than one and a half times the batches of 98 that hold the server's members (the feed's pace lets three transactions go in the time of two batches; beside a registrar three times the batches, at half that pace) and more than 30, a page of the history that does not reach the cursor counting as one more: the pass then reads neither them nor further back. A pass that reads every member also reads those bound while it ran before the cursor moves; a pass that read transactions leaves them, where it touched their records, to the next one. One transaction that the node cannot show must not hold the cursor for good: a pass that cannot read what it reads first goes the other way at once, from the same look at the history: every member in place of a transaction or a further page of the history, or the transactions, up to 180 of them and pages of the history (a repeated request is not counted), in place of members that cannot be read or that logins keep binding meanwhile; then the cursor moves. A pass that can read nothing of the history, not even its newest page, reads every member too, at a slot not older than the cursor's, and is complete, dated by the moment it turned to the members; it reads no history from a mirror and leaves the cursor where it is, so the pass that reads the history again reads what came since (ADR-0092). A page of the history is read up to 16 MiB and a transaction up to 8 MiB: an entry of the history carries its transaction's memo, and a transaction's answer the inner instructions and the log of whatever other program it called. The position never goes back: a history whose newest
transaction is older than the one already applied comes from a node that
lags behind, and the pass is incomplete.

## Directory

Session operations (see [transport](transport.md)) for active members only:

| Request | Body | Effect |
| --- | --- | --- |
| `POST /v3/directory/card` | a signed `ContactV2` (see [messaging](messaging.md)) matching the caller's credential | publishes the caller's contact card |
| `POST /v3/directory/visibility` | `{visible}` | shows or hides the caller in search |
| `POST /v3/directory/search` | `{query, after}`; `query` empty or a name prefix | up to 50 visible members with a card: `{members: [{name, owner, identity, contact, proof}], next, me}`; `owner` is the member's device key |
| `POST /v3/directory/member` | `{account}`; the client signs it only for a contact it has | `{member}`: the entry of the visible member with a card on that transport account, or `null` |

`proof` is the member's own `DirectoryProof`: the enroll or replace challenge
of its current binding and the owner signature over it. The client accepts an
entry only if the proof names this server's realm and pin, the entry's owner,
name and identity, and exactly the credential inside `contact`, and the owner
signature verifies (`crates/key-protocol/src/identity_v3.rs`, `crates/core`
`verify_directory_entry`). Before an entry becomes a contact, the client
engine also checks in the finalized registry that the name's record names
that device key at the generation the proof was made for; it does not show
entries the first check refuses. So the server cannot attach other keys to a
nickname, and a proof made by a phone the words have since replaced no
longer counts.

A contact who wrote first is known to the phone by its account only. The
client asks `member` for that account, applies the same two checks, and also
requires the entry's credential to be of exactly that account; only then does
it show the contact by the nickname. A member hidden from search is not named
this way either.

Limits: 60 requests per member per hour, and per server per hour two searches for every person who
may connect, at least 600 ([capacity](transport.md#capacity)); a `member` request counts as a search.
Device signatures, `own`, `attest`, the listing and `member` by nickname: [directory listing](directory-listing.md).

Contact links `https://paranoid.global/c/<server>/<nickname>` open the app,
which then looks the name up in the directory.

## Account deletion

`POST /v3/account/delete` is a session operation (see
[transport](transport.md)) with body `{name}`. Only the current phone of an
active membership may call it, and `name` must be its nickname
(`name_mismatch` otherwise). One transaction deletes, for every generation
of the membership: all stored messages sent or received and the conversation
index, push tokens, device credentials, the invitation for one person that admitted it on a
closed server (an invitation for many names nobody and stays, with its count: while it has places the same person can join by it again, which takes another place; for the administrator the deletion revokes its open invitations), the
abuse reports it sent, the attachment objects it sent or that wait for it and its attachment capability
(ADR-0019), and the membership with its name,
device key, identity, owner proof, contact card and directory settings, and its [archive](archive.md#when-an-archive-goes), whose records the server deletes right after. It
answers `{deleted: true}` and drops the member's sessions.

Reports other members sent about it stay for their 90 days
(ADR-0017), and so does
the link from the reported account to the nickname, so that the operator
still sees whom they are about; nothing is banned by it. A report filed
after the deletion is refused (`410 account_deleted`). What stays are public-key tombstones with no link to the name: the revoked
transport accounts, the retired bindings and the operations of the
membership's renewals (`id_operations`, the operation alone, no time), with
`membership` set to `NULL`, so that no deleted key or operation is ever
bound again. Messages
to a deleted account are refused with `recipient_retired`. `status` for a
deleted device answers `absent`; the client engine takes a `401` followed by
`absent` as a deletion whose answer was lost.

The operator runs the same deletion for a request made without the app
(by email) with `paranoid-server account-delete <nickname>`; it also
deletes a banned membership, which can then enroll again.

In the apps, «Delete account» in Profile, «Account», works only after the nickname is
typed and explains that the nickname stays in Solana. The engine notes the
deletion before the request and keeps it pending until that server's data is erased from the phone,
unless the server's answer shows the account still exists (the deletion
handler refused it, or `status` found the binding); meanwhile the app hides
the account and repeats the deletion, also after a restart. A note it cannot
read is no intent: the account stays hidden, the app reads the note again and
sends a deletion only after the ordinary confirmation. Deletion is per server
(ADR-0016): an app on
several servers deletes the account on the one the person confirmed and then
leaves only that server, keeping its keys and the other servers. On its
only server Android then runs its reset
(Android) in the
application's scope; iOS erases as described in iOS.

The nickname stays in the Solana registry and still belongs to its master
key. The same nickname may enroll again; that is a new, empty membership, except that the deletion of a membership with an end keeps the address of the nickname's record, which no invitation of that server admits again (ADR-0089). The phone erases what it stores for that server after the
server answered.

## Closed servers and invitations

A server with an administrator (`PARANOID_ADMIN_OWNER`, the address of the
administrator's name record) is
closed (ADR-0018).
`GET /health` says `"admission":"closed"` or `"open"`.

On a closed server `enroll` succeeds for the administrator's nickname, for a
member, and for anybody else only if the commit carries the `invitation`
code of an open invitation. That enrollment takes a place of the invitation
in the same transaction: the only place of an invitation for one person,
which is then used, or one of the places of an invitation for many
(ADR-0030). Every other case answers `403 not_admitted`. With an
invitation that admits nobody, the refusal comes after both proofs verified
and before any registry call. Without one the request may be a member who
came back with the recovery words on a new phone, which nothing tells from a
stranger before the registry is asked: the server spends at most two
registry calls a minute on such requests (`429 verification_budget` beyond
that) and answers `403 not_admitted` alike for a name that is no member's
and for a key the registry does not name. The client engine therefore
repeats a refused invited login once without the code when the nickname was
moved to the phone. `replace` is not checked. An open server answers
`403 not_admitted` to an `enroll` that carries an `invitation`: a login
meant for a closed server does not become an ordinary one.

A trial server (issue #439) runs for a time; its end is in the database, set by the administrator (`POST
/v3/admin/trial`, in force at once) or by a new value of the operator's `PARANOID_TRIAL_UNTIL` (`off` ends it), and
`GET /health` names it: `"trial":{"until":<s>}`. No open invitation ends later, except one made in the end's own
second, which ends a second after it was made (used and revoked ones keep their dates); and after the end `create`
answers `403 trial_over`. From then on nobody new is admitted, also with an invitation: `inspect` and a coded `enroll`
answer `403 not_admitted` before any registry call (a client offers a member to come back; `/health` tells why); one
without a code is refused after the registry was asked, within the same two calls a minute. Members keep the rest.

An invitation has an ID, a code of 32 lowercase hex digits (128 random
bits), a number of people it admits (1 to 100000; one unless its creation
names more), a state (`open`, `used`, `revoked`; an open one past its time
is listed as `expired`, and one whose places are all taken as `used`) and a
lifetime of 1 to 365 days (seven unless its creation names them). A place
that was taken stays taken when the member's account is deleted or the
member is removed. The server stores the
SHA-256 of the code and the record address of the administrator who created
it. Only invitations of the present administrator admit anybody; when the
server starts with another administrator, the open ones of the former are
revoked. At most 100 invitations are open at a time. An invitation may name a stay of 1 to 365 days (ADR-0089): the enrollment that takes a place of it writes the membership's end, that moment plus the stay, which `replace` and a renewal keep and nothing moves. Within an hour after the end, and at its start, the server deletes the account as [account deletion](#account-deletion) does, a banned membership excepted, and keeps the address of the nickname's record: no invitation admits that address again (`403 not_admitted` before any registry call). The administrator's membership has no end: the server takes off one it finds, for good. `GET /health` says `"stays":"stay-v1"`. An app that knows stays sends with a commit that carries an `invitation` the header `Paranoid-Shown-Stay`: the days of the stay the person was shown, or `none`. When the invitation says otherwise the answer is `409 stay_differs`, before any registry call, and no place is taken; a commit without the header is an app's from before stays and is admitted. A place of an invitation with a stay is taken only in a transaction that set `paranoid.stays`, so a server build from before stays admits nobody by one. The client engine creates such an invitation only on a server that says `stays` (`create_staying_invitation`, else `stays_unsupported`), sends the header with the stay the app says it showed (`login_invited` and `join_invited` with the answer of `inspect_invitation`; without one, no header) and on `stay_differs` keeps nothing of that server. It asks `status` when the end is after every login and at every start of the message loop, until it is answered, and keeps `leaves` with the server's entry. `absent` or `banned` told to a phone that was a member, and that did not delete the account itself, is kept as the end of the membership with its reason (the stay was over by then, the account was deleted, the member was removed): the loop halts, every request to that server but a login of the person's, and whatever would be queued for it, fails with `membership_ended`, and the entry and its history stay (an attachment that was not sent yet, to a contact or a group, carries `membership_ended` and opens from this phone while its file is there, one not on the phone is unavailable, and the file of a message being deleted for everyone goes), to be read or cleared, until the person leaves the server. A link opened meanwhile goes to the server; one that admits the nickname again serves only after that, since the keys of a deleted account stay used.

| Request | Auth | Body | Answer |
| --- | --- | --- | --- |
| `POST /v3/invitation/inspect` | none | `{code}` | `{expires, administrator, stay}` for an open invitation, `stay` being the days of its stay or null, `administrator` being the administrator's nickname or null (the server's own statement: a client shows it as such, not as a verified inviter); otherwise `403 not_admitted` |
| `POST /v3/admin/invitation/create` | session | `{}`, or `{people, days, stay}` with any of them: how many people it admits, for how many days, and for how many days a person it admits stays | `{invitation, code, created, expires, people, stay}`, `stay` null when not named; the only time the server returns the code |
| `POST /v3/admin/invitation/list` | session | `{}` | `{invitations: [{invitation, created, expires, state, used, name, people, joined, stay}]}`, newest first: every invitation that can still be used and the newest 100 others; `people` is how many it admits and `joined` how many it has admitted; `name` and `used` are the nickname that used an invitation for one person and when, null for an invitation for many |
| `POST /v3/admin/invitation/revoke` | session | `{invitation}` | `{invitation, state: "revoked"}`; the people it admitted stay; `409 invitation_closed` unless it could still be used (an expired one stays expired) |
| `POST /v3/admin/member/list` | session | `{after}`: null, or the previous page's `next` | `{members: [{name, administrator, leaves}], next}`: the active members by nickname, 100 a page, `leaves` being the end of a membership that has one, else null; `next` is null on the last page |
| `POST /v3/admin/member/remove` | session | `{name}` | `{name, state: "removed"}`; `404 member_unknown` for a name that is not an active member, `409 member_is_administrator` for the administrator |
| `POST /v3/admin/trial` | session | `{until}`: Unix seconds after now, or null to end the trial | `{until}` as now held, in force at once; open invitations end with it at the latest |

Removing a member bans the membership: its transport account is revoked in
the same transaction and its live sessions end with the commit. `status`
then answers `banned` to that phone, and `enroll` and `replace` under that
nickname answer `403 membership_banned`, with or without an invitation.
A message sent to the removed member is refused for good with
`409 recipient_removed`. There is no way back.

The `admin` requests are session operations (see [transport](transport.md))
of the phone that currently holds the administrator's nickname; any other
member gets `403 not_administrator`. Times are seconds since 1970.

The administrator's requests about the server's host
(`/v3/admin/server/status`, `/v3/admin/server/history`) are session
operations of the same kind; their answers are in the
[server API](../api/server.md#the-host-for-its-administrator).

`POST /v3/admin/server/command` carries a command for the root helper of
the server's host, signed a second time: by the administration key, an
Ed25519 key derived from the administrator's recovery words, over the
server's realm, the command, its time and a nonce. The server passes it on;
the helper verifies it. A command the helper refuses because it is installing
an update keeps its own nonce: the same signed command may be sent again in a
new request, with a new session proof. `PUT /v3/admin/server/update/<digest>/<index>` and
`POST /v3/admin/server/update` upload a server payload and carry the order
to install it, signed by the same key over the payload's digest.
`POST /v3/admin/server/support` returns the report for support that the
signed command `report` had the helper leave. The fields,
the transcripts and the answers are in the
[server API](../api/server.md#the-root-helper).

The invitation link is, in the long form that the engine creates and in the compact one that it also reads,

```text
https://paranoid.global/j#1/<host:port>/<pin>/<code>
https://paranoid.global/j#<base58 of 0x02, IPv4 address (4), start of the pin (16), code (16)>
```

with the server's `host:port` (its realm without `https://`), the 64 hex digits of its TLS key pin and the code. The compact form (ADR-0090) always has 50 characters after `#` and means port 38444; `#6Rtm3hf5sGexx7Vgp6GZr1pwJCyAd9mzu5MAtvz1jsuUNhRLP4` is address `203.0.113.7`, pin start `a0a1f6579948c38632a0f73f07700b52` and code `e35101ecc9933894f1af21cfb2965bcb`. The phone first opens a TLS session that accepts only a key whose SHA-256 begins with that start, asks `GET /health` in it, and takes the whole pin it saw (`whole_invitation`); only the invitation with that pin is compared, kept, asked about and joined with.
The engine keeps the link of an invitation it created in the slot `issued` of that server and gives it with the open invitation in the list (`InvitationRecord.link`), until the invitation is revoked there, the list says it is over or `403 not_administrator` answers (ADR-0091). The fragment is not sent to the site. There is no `paranoid://` form of the link: another application can
claim a custom scheme, and an invitation admits whoever presents it first. The client
engine parses the link (`parse_invitation`), makes the QR code of a link the
administrator's phone shows (`invitation_code`), asks the server about it and
joins with it (`inspect_invitation`, `login_invited`); a phone that a closed
server refuses on its first login is not left bound to that server. A phone
bound to another server by a login that never finished keeps that binding
while it tries an invitation: the stored snapshot is set aside in its own
slot (`core_aside`) and comes back unchanged unless the phone becomes a
member of the invited server, also if the process ends in between.

## Errors

Besides the transport errors: `not_admitted`, `stay_differs`, `trial_over`, `not_administrator`,
`invitation_closed`, `invitation_capacity`, `member_unknown`,
`member_is_administrator`, `identity_invalid`, `identity_mismatch`,
`device_revoked`, `operation_conflict`, `generation_conflict`,
`membership_banned`, `binding_used`,
`mutation_budget`, `verification_budget`, `registry_unavailable`,
`card_mismatch`, `directory_rate`, `name_mismatch`, `record_superseded`.
Registrar: `wrong_cluster`, `invalid_name`, `name_protected`,
`invalid_master`, `invalid_device`, `invalid_blockhash`,
`unknown_blockhash`, `invalid_master_signature`, `invalid_signature`,
`invalid_request`, `request_not_due`, `registrar_limit`, `registrar_used`, `registrar_empty`,
`registrar_unavailable`, `registrar_draining`.
