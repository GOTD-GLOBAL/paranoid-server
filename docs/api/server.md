# Server API and configuration

Reference for `paranoid-server` in `identity-v3` mode. Wire formats are in
[transport](../protocol/transport.md), [identity](../protocol/identity.md) and
[calls](../protocol/calls.md).

## Routes

| Route | Auth | Purpose |
| --- | --- | --- |
| `GET /health` | none | Liveness, protocol name, admission mode, for a trial server until when it admits new members ([identity](../protocol/identity.md)), whether it takes call hints and gives early TURN credentials, and the facts an attachment reservation may carry (`attachment_facts`), and that it takes linked devices (`devices`) and messages to several devices (`device_messages`), that invitations can name a stay (`stays`), and that a call nobody fetched is followed by a message wake (`missed_calls`) ([transport](../protocol/transport.md#health)); `503 unavailable` when the database cannot be read; `archive` and `archive_mode`, that it knows archives and whether it keeps chats now ([archive](../protocol/archive.md)) |
| `POST /v2/auth/challenge` | none | Challenge for a device proof |
| `POST /v2/auth/verify` | proof | Device binding status |
| `POST /v2/session` | proof | Open a signed session |
| `POST /v2/messages` | session or proof | Store a ciphertext; a call's may carry a call hint for the recipient's wake ([transport](../protocol/push-wake.md#call-hints)) |
| `GET /v2/messages` | session or proof | Read the inbox from a cursor, with how long each message `waited`; `repeats=1` says that the caller's app passes over a 1:1 message that comes again under a new sequence, on a server whose `GET /health` announces `"repeats":"repeats-v1"` ([transport](../protocol/transport.md#session-operations)) |
| `GET /v2/events` | session | Long-poll the inbox; `repeats=1` as for `GET /v2/messages` |
| `GET /v2/voice/turn` | session | TURN credentials; `?early=1` for a phone that rings, given only while two of the phone's four of the minute stay free after it, which `"turn_early":2` in `GET /health` announces ([calls](../protocol/calls.md#turn-credentials)) |
| `POST /v2/report` | session | Report another member to the operator |
| `POST /v2/push` | session | Register or remove an FCM token or wake handles for the push relay, each kind of handle on its own, with the phone's wake key for call hints and whether its app tells of missed calls (`missed_calls`, [push wakes](../protocol/push-wake.md#until-the-message-is-fetched)) |
| `POST /v2/attachments` | session | Create, complete, receive or cancel an attachment object; a `received` that names a `sender` frees only an object of that sender; `capable`, `albums_capable` and `large_capable` say that the caller's app takes attachments, reads albums and reads files over 100 MiB, `transient_only` that it takes objects only as `transient` (ADR-0068), `group_capable` that it reads the attachments of a group; `create` reserves for an account or for a group (ADR-0088), `create` takes an optional `fact` (`transient`, ADR-0065) and answers with `albums` ([transport](../protocol/transport.md#attachments)) |
| `PUT /v2/attachments/{id}/{index}`, `GET /v2/attachments/{id}/{index}` | session | Upload or fetch one encrypted chunk of an object |
| `POST /v2/signals` | session | Forward sealed typing and online signals and last seen notes to contacts, and acknowledge notes received ([transport](../protocol/signals.md)) |
| `POST /v2/groups` | session | Group chats: create a group, change its members, read its chain, send and read group messages ([transport](../protocol/transport.md#groups)); group calls on a server with a voice relay: start, join, leave, see and end a call ([transport](../protocol/transport.md#group-calls)); the last page of a group's chain says `drops_unfetched: true` (from release 55): 1:1 messages nobody fetches are dropped (ADR-0084); call groups that exist for one call ([call groups](../protocol/call-groups.md)) |
| `POST /v3/identity/challenge` | none | Identity challenge |
| `POST /v3/identity/inspect` | owner + device | Membership of the proving identity |
| `POST /v3/identity/status` | device | Status of the proving device binding; for an active one also `record_generation`, the generation of the registry record its proof is of, and `leaves`, the end of the membership or null (ADR-0089); always `renews` ([identity](../protocol/identity.md#new-recovery-words)) |
| `POST /v3/identity/commit` | owner + device | Enroll or replace a phone; with an invitation, an app that knows stays says in the header `Paranoid-Shown-Stay` the days of the stay its person was shown, or `none`, once (`409 stay_differs` when the invitation says otherwise) |
| `POST /v3/directory/search` | session | Search members by nickname prefix |
| `POST /v3/directory/member` | session | The directory entry of one contact's account; with `attested: true` and `devices: true` also that of a hidden member who has a [device list](../protocol/devices.md#another-members-devices) |
| `POST /v3/directory/visibility` | session | Show or hide self in search |
| `POST /v3/directory/card` | session | Publish own contact card |
| `POST /v3/directory/listing` | session | Changes of the listed members after a cursor (ADR-0033) |
| `POST /v3/directory/own` | session | Own directory proof, also when hidden |
| `POST /v3/directory/attest` | session | Keep the device signature of own binding |
| `POST /v3/devices/list`, `POST /v3/devices/stop` | session of the main phone | Hand in the signed list of the nickname's devices, end one of them ([devices](../protocol/devices.md#on-a-server)) |
| `POST /v3/devices/own` | session | The member's own devices, for each of them |
| `POST /v3/devices/capable` | session | The caller's app reads device lists |
| `POST /v3/devices/message` | session | A 1:1 message with a copy for each device; `{id, sequence}`, also for a repeat under the ID with other copies, `409 idempotency_conflict` where one is for a contact and the other for the own devices only ([devices](../protocol/devices.md#messages)) |
| `POST /v3/devices/challenge` | none | Challenge for a device that enrols with its link key |
| `POST /v3/devices/enrol` | link key + device | Enroll a linked device |
| `POST /v3/devices/leave` | link key | A linked device removes itself |
| `POST /v3/avatar` | session | Profile photos: drop the caller's own, or ask for a member's manifest ([profile](../protocol/profile.md#on-a-server)) |
| `PUT /v3/avatar/{serial}` | session | Bring the caller's photo: the manifest and both files as raw bytes |
| `GET /v3/avatar/{account}/small`, `GET /v3/avatar/{account}/large` | session | One file of a photo the caller may see |
| `POST /v3/account/delete` | session | Delete own account ([identity](../protocol/identity.md#account-deletion)) |
| `POST /v3/archive` | session of the main phone | The member's archive of sealed records of its chats, on a server whose administrator turned keeping on: its wrapped keys, all of them named at once (`keys`, `archive-v3`; `key` and `unkey` of `archive-v1` and `archive-v2` are refused as unknown operations), appending records to its chain, also with the acknowledgement of what they are of, reading them back, deleting it; the record of a message comes [with the message](../protocol/archive.md#with-a-message) ([archive](../protocol/archive.md)) |
| `POST /v3/invitation/inspect` | invitation code | Whether an invitation can still be used, and the days its people stay (`stay`, or null) |
| `POST /v3/admin/invitation/create` | session, administrator | Create an invitation, for one person or for many, with `stay` for the days its people are members (1 to 365) |
| `POST /v3/admin/invitation/list` | session, administrator | List invitations, each with its `stay` |
| `POST /v3/admin/invitation/revoke` | session, administrator | Revoke an invitation that still admits somebody; the people it admitted stay |
| `POST /v3/admin/member/list` | session, administrator | List the members, each with `leaves`, the end of its membership or null |
| `POST /v3/admin/member/remove` | session, administrator | Remove a member for good |
| `POST /v3/admin/trial` | session, administrator | Set, move or end the server's trial (#439) |
| `POST /v3/admin/archive` | session, administrator | Read or set whether the server keeps its members' chats (`nothing` or `chats`) and the limits of a member's archive and of all of them ([archive](../protocol/archive.md#the-administrators-mode)) |
| `POST /v3/routes` | session | The server's list of routes, signed by its routes key ([routes](../protocol/routes.md)) |
| `POST /v3/admin/routes` | session, administrator | Name the server's routes and how many days the list lasts ([routes](../protocol/routes.md)) |
| `POST /v3/admin/server/status` | session, administrator | The state of the server's host ([below](#the-host-for-its-administrator)) |
| `POST /v3/admin/server/history` | session, administrator | Stored samples of the host for a day or a week |
| `POST /v3/admin/server/command` | session, administrator, administration key | A signed command for the root helper of the host: restart, reboot, cleanup or report ([below](#the-root-helper)) |
| `POST /v3/admin/server/support` | session, administrator | The report for support the helper last left ([below](#the-report-for-support)) |
| `POST /v3/admin/server/reports`, `POST /v3/admin/server/report/remove`, `POST /v3/admin/server/report/dismiss` | session, administrator | Read the reports members sent, a page at a time, remove the member one is about, and close one ([below](#reports-for-the-administrator)) |
| `PUT /v3/admin/server/update/<digest>/<index>`, `POST /v3/admin/server/update` | session, administrator; the order also by the administration key | Upload the server payload the app carries, then order the root helper to install it ([below](#updating-the-server-from-the-app)) |
| `POST /v4/registrar/prepare` | none | Registrar address, registry program and a blockhash; only with a registrar key ([identity](../protocol/identity.md#registrar)) |
| `POST /v4/registrar/register` | master key signature | The registrar's signature for one nickname registration; only with a registrar key |
| `POST /v4/registrar/pay` | the signatures of the nickname's keys | The registrar's signature as fee payer of one change of a nickname (move to a new phone, request for new words, its cancelling or finishing); a finishing, which needs no other signature, the registrar also sends to the network itself ([identity](../protocol/identity.md)); only with a registrar key |
| `POST /v4/registrar/profile` | the signature of the nickname's device key | The registrar's signature as fee payer of one `SetProfile`: the digest of a photo's manifest, or its removal ([profile](../protocol/profile.md#paid-by-the-registrar)); only with a registrar key and on a network whose profile program is turned on in the code (Mainnet and Devnet) |
| `GET /v2/updates/android`, `GET /v2/updates/android/apk/{sha256}` | none | APK feed; only with `PARANOID_ANDROID_UPDATE_ROOT`. Production clients use the static feed on `paranoid.global` instead. |

Any route answers `429 ingress_limit` to a request beyond the requests the server takes in a second, or beyond the share of one address in them; the phone sends it again ([limits](../protocol/transport.md#limits)).

There is no registration route: accounts are created only by
`POST /v3/identity/commit`.

## The host, for its administrator

A server with an administrator reads its own host every minute and stores a
sample every five (ADR-0028).
Both routes are session operations of the administrator's current phone, like
the invitation routes ([identity](../protocol/identity.md#closed-servers-and-invitations));
any other member gets `403 not_administrator`. A server without an
administrator does not watch its host.

`POST /v3/admin/server/status` with `{}` answers:

| Field | Meaning |
| --- | --- |
| `release` | The number in `server/RELEASE` this server was built from. `server/NEWS.json` has one entry per build, in English and Russian: `new`, what the build brings, and `breaks`, what does not work on a server older than it; a line has at most 120 characters. The engine is built from the same file and gives the entries of the builds after `release` up to the one the application carries (`server_news`) |
| `now`, `started`, `boot` | The server's clock, the start of the server process and the boot of the machine (0 if unknown), seconds since 1970 |
| `system` | `PRETTY_NAME` of the host's `/etc/os-release`, at most 64 characters; may be empty |
| `restart_required` | The distribution asks for a reboot (`/run/reboot-required`) |
| `cores`, `cpu` | Processor cores, and the working share of the processor over the last minute, 0 to 1 |
| `memory` | `{total, available}` in bytes; a `total` of 0 means that the host did not say |
| `disk` | `{total, free, data}` in bytes: the filesystem of the database's data directory (of its socket when the server's role may not read that setting), and the size of the database, attachments included. A `total` of 0 means that the filesystem could not be read |
| `network` | `{in, out}` bytes per second over the last minute and `errors` on the interface of the default route; `day` and `month`: `{received, sent}` bytes of the last 24 hours and the last 30 days, both counted back from now over the stored samples, so to five minutes |
| `calls`, `wake` | The voice relay and the push relay: `ok`, `down`, or `off` when the server has none. `calls` is a TCP connection to the relay's port; `wake` is whether the push relay can be used |
| `alerts` | What an alert to the administrator is due for, as the monitor confirmed it at its last reading: any of `disk_critical`, `disk_low`, `calls_down`, `restart_required`, `new_report`, and `wake_down` when `wake` is `down`. `calls_down` is here only after the voice relay missed three readings in a row, while `calls` is the last probe alone |
| `helper`, `action` | Whether the host has the root helper (a key is configured and its socket exists), and its last command: `{command, at, state, freed}` with `at` the host's clock when the helper accepted the command (comparable with `now`, not the phone's signing time `issued`), `state` `running`, `done` or `failed` and `freed` the bytes a cleanup freed, or null when it never ran |
| `update` | The update of the server the helper installed or tried to, when that was the last thing it did: `{release, at, state}` with the build number, the host's clock when the helper accepted the order, and `running`, `done` or `failed` (taken back: the build that ran before runs again); else null. `action` is null then: it names commands only, as applications built before updates existed expect |
| `members`, `invitations`, `reports` | Active members, invitations that can still be used, reports kept. Totals only: nothing about one member |
| `reports_unread` | Reports that arrived after the newest one the administrator has seen in the list ([below](#reports-for-the-administrator)); before the list was first opened, all that arrived since the server started |
| `reports_seen` | The server's number of the last report the administrator has seen in the list; it grows when the list is opened. Null until the server has looked at its reports after a start |
| `online`, `online_limit` | People connected now (accounts with a live session), and how many the server lets connect at a time. Totals only |
| `capacity` | What the host was measured to serve when the server started ([transport](../protocol/transport.md#capacity)): `{people, bound, cores, speed, memory, descriptors}` with the people it serves comfortably, what bounds them (`processor`, `memory`, `descriptors`, or `operator` when `PARANOID_PEOPLE` names the number), the processors the server may use, the speed of one against the reference core, the memory it may use in bytes (the machine's, or its control group's limit if smaller) and the files it may hold open (0 when unknown) |

`POST /v3/admin/server/history` with `{range}`, `day` or `week`, answers
`{step, points}`: `points` are `[at, cpu, memory, disk, received, sent]`,
oldest first, with the used shares averaged and the bytes summed over
`step` seconds: 300 for a day, 3600 for a week. `memory` and `disk` are
`null` for a step in which the host gave no such reading; a missing reading
is never stored as empty or full. Steps in which the server did not run are
missing. Samples are kept for 30 days (`id_status_samples`).

### Alerts

The server judges its host at every reading, once a minute. When something
that needs the administrator is new, it wakes the administrator's phone as a
message would: the same content-free wake through the push relay, to the
administrator's message wake handle, with nothing in it about the server. The
phone then asks for the status and tells its owner. What counts: the disk used
to 80% and to 90% (each is new when it is reached), the voice relay not
answering three readings in a row, the system asking for a restart, and a report from a member that the administrator has not seen in the list yet (`new_report` in `alerts`; it lasts until the list is opened). Each is
told once while it lasts and again when it comes back after it went away; a
disk at 90% that stays there is told again a day after it was last told. A wake the relay did not take is tried again as any message wake is ([transport](../protocol/transport.md#session-operations)). Apart from that, until the administrator's phone has read a status, a new wake is sent every 15 minutes, eight times at most. A status acknowledges each thing that was waiting when it began, and only once it was put together without a failure; what joins meanwhile (also the same thing coming again) stays waiting, and what is no longer wrong is not waited for. A phone
that is attached to the server at that moment is not woken: the application
asks by itself while it is open. A server that is down wakes nobody; the
administrator's phone looks at it from time to time (`Engine::server_watch`)
and says when it stopped answering.

### Reports for the administrator

The reports members send with `POST /v2/report` are kept for 90 days. The
administrator of a server reads them in the app; the operator of any server
can also read them with `paranoid-server reports`.

`POST /v3/admin/server/reports` takes `{}` or `{after}` and answers
`{reports, next}`: at most 20 open reports, newest first, and `next` to hand
back as `after` for the following page (null after the last one). Reports
are ordered by the second the server received them and, within a second, by
the order it stored them, so the last to arrive is first also when a page
ends inside a second. A report is
`{report, created, reporter, reported, removed, removable, reason, comment, messages}`:
`report` names it (the reporter's account and the report's id, joined by a
dot), `created` is when the server received it, `reporter` and `reported`
are nicknames, `removed` says that the member it is about was removed from
the server, `removable` that this member is still a member whom the
administrator can remove (a member now, and not the administrator), and `reason`, `comment` and `messages` are what the
reporter sent (`messages`: `{from, phone_time, text}` with `from` `reporter`
or `reported`).

The server numbers the reports in the order it stores them. Asking for the
newest page marks the last report that had arrived as seen, whether or not
it is still kept (a report goes with its reporter's deleted account):
`reports_unread` in the status counts the open ones after it, and the alert
for a new report ends at that moment. A server that starts takes the last
report there is as seen, after its tables are ready and before it takes
requests.

`POST /v3/admin/server/report/remove` takes `{report}` and removes from the
server, for good, the member that report is about:
`{report, name, state: "removed"}`. The member is the one the report was
filed against, found by the report in the transaction that removes: also
after that member replaced the phone. A nickname is not handed from one
person to another, so a member who deleted the account and enrolled again
is the same person: the report then concerns the membership that holds the
nickname now. `409 member_gone`
when that member is no longer one, `409 member_is_administrator` for a
report about the administrator, `404 report_unknown` for a closed report and for one whose 90 days have ended.
The report stays open and then says `removed`.

`POST /v3/admin/server/report/dismiss` takes `{report}` and closes that
report: `{report, state: "dismissed"}`, or `404 report_unknown` when it is
not open (any more). What the reporter disclosed is erased. A receipt stays
for the rest of the 90 days: the reporter's account, the report's id, the
reported account, the time it was received and the SHA-256 of what was
sent. With it a reporter's phone that sends the same report again (it never
got the answer) gets the same answer and the report stays closed, other
content under that id is `409 idempotency_conflict`, and the report still
counts towards the reporter's twenty a day. A closed report is in no list
and no count.

## The root helper

The server runs without privileges. What needs root goes to a helper on the
host (ADR-0028):
`paranoid-helper maintain` (the server binary under a name of its own, root-owned, which only the installer replaces: a deployment from GitHub replaces `paranoid-server` alone), started by systemd as root, one instance per
connection to the Unix socket `/run/paranoid-helper/socket`, which only root
and the server's group can reach. An instance reads one line, answers one
line, closes the connection and then acts. The installer sets the units up
only for a server with an administration key and removes them otherwise.

`POST /v3/admin/server/command` takes `{command, issued, nonce, signature}`:

| Field | Meaning |
| --- | --- |
| `command` | `restart` (the server's database, voice relay and server services), `reboot` (the machine), `report` (a report for support is left for the server to hand over, [below](#the-report-for-support); nothing else changes and the record of the last action stays) or `cleanup` (the system journal's active files closed and its archived files cut to 100 MB, new entries going on after that; the package cache emptied; the installer's unpacked payload removed under the installer's own locks, unless an installation is staging or running; no message and no file of a member is touched). Every step is tried; the result is `failed` if one of them could not be done |
| `issued` | When the phone signed it, seconds since 1970; refused when more than 600 seconds from the checking clock |
| `nonce` | 32 lowercase hex digits; accepted once |
| `signature` | Ed25519 signature of the administration key, base64, over the length-prefixed fields `paranoid-admin-command-v1`, the server's realm, `command`, `issued`, `nonce` |

The administration key is derived on the phone from the recovery words of
the administrator's nickname: HKDF-SHA-256 without salt over the words'
BIP39 entropy bytes, info `paranoid-admin-command-key-v1`, 32 bytes of
output as the Ed25519 seed. The words «abandon … about» (16 zero bytes of
entropy) give the public key
`3e1e7bd40def67f99915c95396ac1964ef5edb862016a122f91cd24ec95730c1`; its public half, 64 hex digits, is in the
host's root-owned configuration as `PARANOID_ADMIN_KEY`. The server checks
the signature, realm and time and refuses with `403` and the helper's code
what it can see is wrong. The helper checks all of it again by itself, and
the nonce: it does not take the server's word, and a request carries nothing
else to it. Answers: `{state: "accepted", command}`; `409 helper_missing` on
a host without a key, or whose helper socket does not exist (the status then
says `helper: false`); `409 command_replayed`; `409 update_busy` to a `restart`, a `reboot` or a `cleanup` while the helper receives or installs an update (the command's own nonce is not spent: the same signed command may be sent again while its signature is fresh, in a new request with a new session proof, since the proof of a request is spent before the helper is asked; a request already taken and sent again then gets `command_replayed` as ever). This is the helper's doing, from the helper of build 19: a deployment from GitHub replaces the server alone, so a status that says `release` 19 does not prove it, and only an installation or an update through the installer brings that helper;
`403 command_signature`, `command_stale`, `command_unknown` or
`command_invalid`; `503 helper_unavailable` when the socket is there and the helper does not
answer. The helper gives the whole request ten seconds by one monotonic clock,
however it is cut into pieces, answers `request_timeout` to one that is not
complete by then, and reads its clock for the freshness check after the whole
request has arrived. `accepted` means that the
action starts: a restart or a reboot then ends the connection, and the next
status tells what became of it in `action`.

### The report for support

`report` makes the helper write what a person helping the administrator
needs to see: what `diagnose` returns ([below](#the-administrators-login-over-ssh)),
`system` (the host's operating system), `units` (for each of the three
services what `systemctl show` says: `ActiveState`, `SubState`, `Result`,
`NRestarts`, `ExecMainStatus`), `action` and `update` as the status has
them, `for` (the nonce of the command that asked) and `log`: the last 80
lines, each cut to 300 characters (and the oldest of them dropped until the whole report is at most 256 KiB), of the journal of `paranoid-server.service`
(`server`), of the helper's own units (`helper`) and of the last update's
installer log (`update`: only the installer's own lines, which begin with `[paranoid]`, from the last 64 KiB of the log; what the programs it ran wrote, the package manager among them, may name the host's own repositories and their credentials and is left out). The journals of the database and of the voice
relay are not read: they name the addresses of people who call. The server
writes no message, nickname, key or password to its journal.

Asked through the server, the report goes to `report.json` in the helper's
state directory, readable by root and the server's group, each one
replacing the one before. `POST /v3/admin/server/support` with `{}` returns
`{report}`; `404 report_missing` when there is none, `409 helper_missing` on
a host without the helper. The helper answers a command before it acts, so
the application asks until the report is `for` its own command. Asked over
the administrator's SSH login, the report comes back in the result and
nothing is left on the host.

### The administrator's login over SSH

A server that does not answer cannot pass a command on. The installer
therefore adds one line to root's `authorized_keys` for a server with an
administration key (`paranoid-helper authorized-key <key>` prints it):

`restrict,command="/opt/paranoid/bin/paranoid-helper repair" ssh-ed25519 <key> paranoid-administrator`

The SSH key is the administration key itself, in OpenSSH's form. Its login
gets no shell, terminal or forwarding: only `paranoid-helper repair`, which
reads one request from
standard input within ten seconds and then the server's configuration as it
is at that moment (`/etc/paranoid/identity.env`, refused unless it is root's
and nobody else can write it), so a request is judged by the key the server
has now. The request is a signed command as above, or the order
of an update followed by its payload (which has 15 minutes to arrive). It checks the request
exactly as `maintain` does, with the same store of used nonces, and accepts
one more command, `diagnose`, which the socket refuses with
`command_unknown`. The result of `report` there carries the report itself (`report`). It answers with one line, `{"state":"accepted"}` or
`{"error": <code>, "at": <the host's clock>}`, and after an accepted request
with a second line when the action has ended: `{"result": ...}` with the
record the status shows in `action` or `update`. The action, or the installation of an update whose payload has arrived, runs whether or
not the login is still there to hear of it. A reboot's result is what
systemd answered to the request; the login may end before it arrives. A
refused update is answered at once, without reading the payload. Before an
accepted update is installed, under the installer's locks, the helper reads
the configuration again and installs nothing if the key or the realm is no
longer the one that signed. `diagnose` changes nothing and returns
`{command, at, state, release, services, disk: {free, total}, memory:
{available, total}, certificate, listening}`: the installed build, the
state systemd gives for each of the three services (`active`, `inactive`,
`failed`, …, or `unknown`), bytes of disk and memory, the certificate as
`valid`, `ended` (it parses and its time is past), `missing` or `unknown` (also a file that is not a certificate), and whether anything accepts a
connection at the server's address. The line is kept by `paranoid-helper administrator-login`, which the
installer runs as the unit `paranoid-administrator-login.service` (an update
from the app runs the installer inside the helper's unit, where root's home
is out of reach). It makes the file agree with the configuration: one line
for the administration key, none for a server without one. Only a line of
exactly this form is replaced or removed; every other line stays byte for
byte, also one of the owner's that ends in the same name. The new file is
written beside the old one and moved over it. A configuration that cannot be
trusted, a bad key or a failed write changes nothing and fails the
installer's run. An `authorized_keys` that is a symbolic link is left alone.

### Updating the server from the app

The administrator's app carries the server payload (`install.sh` and the
server binary, the archive an installation over SSH sends) and updates the
server with it; the server downloads nothing.

1. `PUT /v3/admin/server/update/<digest>/<index>` takes a piece of the
   payload as the raw request body, as an attachment's chunk travels:
   `<digest>` is the SHA-256 of the whole payload (64 hex digits), `<index>`
   the number of the piece from 0 (at most 31), and a piece is at most 1 MiB;
   the session signature covers the piece's own SHA-256. The server keeps
   the pieces of one payload in memory, for at most 15 minutes; a piece of
   another digest starts over; an order for another digest than the one
   being uploaded is refused and leaves the upload as it is. Answer:
   `{digest, index, staged}` with the bytes held; `409 payload_invalid` for
   an empty piece. A payload is a handful of requests, well inside the
   server's limit on requests a second.
2. `POST /v3/admin/server/update` takes the order
   `{release, digest, size, issued, nonce, signature}`: the build number of
   the payload, its SHA-256 and length (at most 32 MiB), and the time, nonce
   and signature as for a command. The signature is over the length-prefixed
   fields `paranoid-admin-update-v1`, the server's realm, `release`,
   `digest`, `size`, `issued`, `nonce`. The server checks the signature
   (`403` as for a command), puts the pieces together (`409 payload_invalid`
   when one is missing or the length or digest differ) and hands the order's
   line and then the bytes to the helper on one connection. It waits for the helper's answer up to 35 seconds (`503 helper_unavailable` after that); the route has 45 seconds and the engine waits 50, so the helper's answer is the one that arrives.

A helper takes one update at a time: it holds a lock from before it reads
the order until the update is installed or given up, and another order
meanwhile gets `409 update_busy`. A `restart`, a `reboot` and a `cleanup` hold a share of the same lock until they are done (together, so one command does not keep another out): none of them runs while the helper itself receives or installs an update (through this route or the administrator's SSH login), which a reboot would cut short before the new build is checked and rolled back, and no such update begins under one of them. An installation over SSH from the app and a deployment from GitHub hold the installer's own locks, not this one: the helper still takes a reboot under them. From the moment a reboot is asked of the system an update is refused until the machine has gone down and come up, with `409 reboot_pending`, or with `update_busy` for as long as the reboot command itself or another command still holds the lock (the lock is looked at first, so `update_busy` does not say that no reboot is pending) (the system only queues a reboot): the helper notes each asking in `/run/paranoid-helper`, which the system empties at boot, before it asks, and asks nothing when it cannot note it. A reboot that was cancelled by hand, or that the system was asked for and answered with a failure (the answer does not prove that it was not taken), leaves updates refused until the next boot. The helper checks the order itself, as it checks a command, refuses a
`release` below the installed build with `409 update_older` (the greater of its own build number and the installed server's, which it asks with `paranoid-server release`, run as the unprivileged service user without an environment: a deployment from GitHub replaces the server alone, and what it brought never runs as root), reads exactly `size` bytes
within 30 seconds of the connection into `/var/lib/paranoid-helper/update` (root only) and
compares their SHA-256 with the signed `digest` (`409 payload_invalid`).
A refused order's payload is read off the connection and dropped before the
refusal is written. Only then it answers `accepted`, and the route returns
`{state: "accepted", release}`. Then, holding the installer's locks so that no installation over
SSH and no deployment from GitHub runs beside it, it compares the order with the installed build once more (a deployment may have finished while the payload was on its way; an order that is older by then is recorded as `failed` and nothing is changed), it unpacks the payload, keeps the present
`paranoid-server` and `paranoid-helper` binaries as `*.before-update` (the deployment receiver's fallback `paranoid-server.previous` is not touched; the receiver takes the installer's lock too, so a deployment from GitHub and an update never replace the binaries at the same time), and runs
the payload's `install.sh --binary ./paranoid-server`, which takes the address the server listens on from the configuration (`PARANOID_BIND`) under its lock; for a configuration that names none it adds `--ip <address>` with the IPv4 address of the server's realm, since the installer would otherwise choose the address of the default route, which on a host with several addresses is another one (ADR-0057), as an update over SSH
does: keys, data, the administrator and the administration key stay, the
services restart, and the installer's health check must pass. If the
installer fails after it began to change the server, the helper moves the previous binaries back and restarts
the server on them; an installer that says it refused before that (it writes `unchanged`, then `changed`, into the file the helper names in `PARANOID_INSTALL_CHANGES`) leaves the server running untouched. A helper of a release before 38, which is the one that runs the update to 38, restarts the server after any failure. The status tells it in `update` with `running`, then
`done` or `failed`; the installer's output of the last update is in
`/var/lib/paranoid-helper/update.log` on the host, for root. A rollback restores the
binaries only: units and configuration the failed installer already wrote
stay as it left them.

## Environment

| Variable | Required | Meaning |
| --- | --- | --- |
| `PARANOID_MODE` | yes | `identity-v3` (production) or `identity-v3-local` (loopback tests) |
| `PARANOID_DATABASE_URL` | yes | PostgreSQL URL over a private Unix socket |
| `PARANOID_BIND` | yes | `<ipv4>:38444` |
| `PARANOID_STANDARD_PORT` | no | `443`: the server also listens on that port of the bind address, its second entrance (ADR-0048); the unit must give the server `CAP_NET_BIND_SERVICE` and the firewall must pass the port; the installer does neither yet, an operator sets it up as [below](#second-entrance-on-port-443). A server that cannot take the port does not start |
| `PARANOID_REVIEWED_IDENTITY_V3_IP` | yes | Must equal the bind IP; guards against binding the wrong address |
| `PARANOID_TLS_CERT`, `PARANOID_TLS_KEY` | yes | PEM files |
| `PARANOID_KEY_REALM`, `PARANOID_KEY_PIN` | for `identity-v3-init` | Realm URL and SHA-256 of the TLS public key |
| `PARANOID_TURN_SECRET_FILE`, `PARANOID_TURN_RELAY_IP` | no | Enable TURN credentials; the file holds 64 lowercase hex characters, mode 0400 or 0600. The relay's address is the realm's, which credentials name. With them the server also holds group calls and listens on UDP 34782 of the relay's address on this machine (deploy) |
| `PARANOID_TURN_MACHINE_IP` | no | Only with the two above: the address the relay runs on, when it is not the realm's, on a server moved to another machine under its name (ADR-0057). The group-call port and the server's check of the relay use it; credentials still name `PARANOID_TURN_RELAY_IP` |
| `PARANOID_PUSH_CREDENTIAL_FILE` | no | Enable legacy FCM wakes |
| `PARANOID_PUSH_RELAY` | no | Push relay base URL, default `https://push.paranoid.global`; `off` turns relay wakes off |
| `PARANOID_ADMIN_KEY`, `PARANOID_HELPER_SOCKET` | no | The public administration key (64 hex digits) and the socket of the root helper; with both and an administrator the server hands signed commands to the helper. `PARANOID_HELPER_STATE` names the helper's state directory, `/var/lib/paranoid-helper` by default |
| `PARANOID_ADMIN_OWNER` | no | Address of the registry record of the administrator's nickname. With it the server is closed: only the administrator, members and invited people can enroll ([identity](../protocol/identity.md#closed-servers-and-invitations)) |
| `PARANOID_NETWORK` | no | Nickname registry network: `mainnet` by default, `devnet` for tests. `identity-v3-init` pins it in the database; the server refuses to start when it is set and differs from the database ([identity](../protocol/identity.md#nickname-registry-solana)) |
| `PARANOID_REGISTRAR_KEYPAIR_FILE` | no | Serve the registrar routes: Solana keypair JSON that must be the registrar key of the network's registry program, or the server does not start |
| `PARANOID_REGISTRAR_PER_HOUR`, `PARANOID_REGISTRAR_PER_DAY` | no | Transactions the registrar signs per rolling hour (default 20) and day (default 60). Profile photos have their own numbers, 20 signatures an hour and 100 a day and the chain read for three requests in ten seconds, which no setting changes ([profile](../protocol/profile.md#paid-by-the-registrar)) |
| `PARANOID_REGISTRY_RPC` | no | Solana RPC read alone. Unset: the network's public endpoint (`https://api.mainnet-beta.solana.com` on Mainnet) with its public mirrors, two agreeing (ADR-0045). A URL that holds an access key is a secret: it is set in the host's environment file, not in the repository |
| `PARANOID_REGISTRY_SERVICE` | no | Unset: with the public endpoint and its mirrors (no `PARANOID_REGISTRY_RPC`), a login check, and the feed for the records it reads, also ask the network's instances of [`paranoid-registry`](#paranoid-registry) (`network::services`, on Mainnet `registry1` and `registry2.paranoid.global:38445`, each by its pinned TLS key) as one voice: a reading is taken when it and one public endpoint show the same accounts, compared in the service's shape, or when two public endpoints do, and the public endpoint's own answer is the one checked; the service alone never suffices; the feed asks an instance for a batch in parts within the service's 64 addresses, and the history is never asked of it (ADR-0053, ADR-0094). `off`: the endpoints only, a line the installer keeps. Any other value stops the server, also beside `PARANOID_REGISTRY_RPC`, which is read alone either way |
| `PARANOID_TRIAL_UNTIL` | no | A trial server's end, Unix seconds (a positive 64-bit number) or `off` to end it, issue #439: kept in the database, which takes it when it differs from the value taken last; the administrator changes it with `POST /v3/admin/trial` (engine `set_trial`; both apps offer it on the server's card); open invitations are shortened to the end; a server before release 21 ignores it ([identity](../protocol/identity.md), deploy) |
| `PARANOID_PEOPLE` | no | The number of people this host serves comfortably, 1 to 100000, instead of the number the server works out from the host's processors and memory when it starts ([transport](../protocol/transport.md#capacity)); a number whose sockets do not fit into the open files is lowered to what fits. The limits follow from it |
| `RES_OPTIONS` | no | Not read by the server but by the system's name resolver. The installer's unit sets `single-request-reopen timeout:1 attempts:3`: on some hosters' networks one of the two lookups glibc sends from one socket is lost, or a name server loses questions, and every new connection would then wait 5 seconds; a lost question is asked again after one second (deploy also names the name servers the server is given) |
| `PARANOID_ANDROID_UPDATE_ROOT` | no | Directory served as the APK feed |
| `PARANOID_AVATAR_SERVER_MB` | no | Storage for the files of profile photos on the whole server, in MiB (default 1024); `0` turns photos off: none is accepted and none the server has is served; the installer keeps the line (ADR-0034) |
| `PARANOID_ATTACHMENT_MEMBER_MB`, `PARANOID_ATTACHMENT_SERVER_MB` | no | Attachment storage not yet received per sender, a main phone with all its devices (default 3072) and for the whole server (default 8192), in MiB (ADR-0050); `0` turns attachments off (ADR-0019) |
| `PARANOID_REGISTRY_FIXTURE` | no, `identity-v3-local` only | JSON registry fixture instead of a Solana network |
| `PARANOID_LOCAL_SESSION_SECONDS`, `PARANOID_LOCAL_WAIT_SECONDS`, `PARANOID_LOCAL_SOCKET_SECONDS` | no, `identity-v3-local` only | Shorter session lifetime (default 300), long-poll wait (20) and age at which a socket retires (120) for tests; rejected in production mode |

Secrets are passed as file paths, never as values.

### Second entrance on port 443

A server answers on port 443 too when its configuration names the port (ADR-0048). The installer does not set this up. It rewrites `identity.env` (keeping the lines whose names it does not write itself) and the unit `paranoid-server.service` on every run, an update from the app included, so an operator keeps the setting where the installer writes nothing, in a drop-in of the unit, on a host where nothing else holds port 443:

```sh
mkdir -p /etc/systemd/system/paranoid-server.service.d
cat > /etc/systemd/system/paranoid-server.service.d/standard-port.conf <<'EOF'
[Service]
Environment=PARANOID_STANDARD_PORT=443
AmbientCapabilities=CAP_NET_BIND_SERVICE
EOF
ufw allow proto tcp to <server address> port 443 comment 'paranoid server, standard port'
systemctl daemon-reload && systemctl restart paranoid-server.service
```

`/health` then answers on both ports with the same certificate; check both after the change and after every update, since the installer's own check asks port 38444 only. The server needs release 35 or later: an older one ignores the setting. A server that cannot take the port does not start, on either port. An [update from the app](#updating-the-server-from-the-app) and a deployment from GitHub then put the earlier binary back; a direct run of the installer does not, it ends with an error and the operator frees port 443 or takes the entrance away, then restarts the server.

To take the entrance away: delete the drop-in and the firewall rule, run `systemctl daemon-reload` (without it systemd keeps the setting it has loaded) and restart the server; `ss -ltn` then shows nothing of the server on port 443.

## Commands

| Command | Effect |
| --- | --- |
| `paranoid-server` | Run the server |
| `paranoid-server identity-v3-init` | Create the identity-v3 schema in an empty database and store realm, pin and the registry network |
| `paranoid-server account-delete <nickname>` | Delete that member's account as the route does ([identity](../protocol/identity.md#account-deletion)), for a request made without the app; prints `{name, deleted}`. Needs `PARANOID_DATABASE_URL`; runs beside the server |
| `paranoid-server voice-turn-capabilities` | Print the TURN issuer version |
| `paranoid-server capacity` | Measure the host and print what the server takes it for: `{people, online, bound, cores, speed, verifications, memory}`. Reads nothing but the host and changes nothing |
| `paranoid-server release` | Print the build number (`server/RELEASE`); the root helper asks the installed server before an update |
| `paranoid-server maintain` | The root helper: read one signed command, or the order of an update and its payload, from standard input, answer on standard output, run its action. Needs `PARANOID_ADMIN_KEY` and `PARANOID_KEY_REALM`; meant for the helper unit only |
| `paranoid-server repair` | The root helper for the administration key's SSH login ([above](#the-administrators-login-over-ssh)): one signed request from standard input, the answer and the result on standard output |
| `paranoid-server authorized-key <administration key>` | Print the `authorized_keys` line that lets that key start `paranoid-helper repair` and nothing else |
| `paranoid-server administrator-login` | Make root's `authorized_keys` agree with the configuration's administration key; prints `written`, `unchanged`, `none` or `linked`. Run by `paranoid-administrator-login.service` |
| `paranoid-server check-administrator <owner address>` | Exit 0 if the address is one `PARANOID_ADMIN_OWNER` accepts; the installer asks before it changes a host |
| `paranoid-server reports` | Print the reports of the last 90 days, oldest first, one JSON object per line, read 100 at a time: `id`, `created`, `reporter`, `reported` (nicknames), `banned`, `reason`, `comment`, `messages` |
| `paranoid-server ban <nickname>` | Ban a member: its phone is refused from then on and the nickname cannot enroll here again. There is no unban |

`reports` and `ban` run next to the running server with the same
`PARANOID_DATABASE_URL`, as the service user. Reported messages are plain
text the reporter chose to disclose; the server cannot check them against
the encrypted originals (ADR-0017).

The server refuses to start on a database created for another mode.

## paranoid-registrar

`paranoid-registrar`, the second binary of `server/`, is the nickname
registrar as a program of its own
(ADR-0049).
It serves the four routes `/v4/registrar/*` of the table [above](#routes)
and nothing else, with the same rules and limits as a server with a
registrar key ([identity](../protocol/identity.md#registrar)), and keeps
both ledger tables, `registrar_signed` and `registrar_profile_signed`, in a
database of its own. `paranoid-registrar create-ledger` lays them out once in
a new database (`PARANOID_DATABASE_URL` only; a database with both is left as
it is, one with only one of them or a chat server's is refused); a registrar
never makes them at a start, and does not start on a database without both,
so one restored without them never starts an empty history under the same
key. It terminates TLS itself on
each of its entrances, which count against one limit of 256 sockets, 32 of
them from one address; it takes in 20 requests a second, half of them from
one address, and gives each 10 seconds. It takes no other arguments. Its installer, with
its own user, database, unit and certificate, is
[`server/deploy/registrar/install.sh`](../../server/deploy/registrar/README.md).

| Variable | Required | Meaning |
| --- | --- | --- |
| `PARANOID_MODE` | yes | `registrar` (production) or `registrar-local` (loopback tests, where the RPC may also be plain HTTP on a loopback address) |
| `PARANOID_BIND` | yes | `<ipv4>:38444`; any loopback address in `registrar-local` |
| `PARANOID_REVIEWED_IP` | yes, in `registrar` | Must equal the bind IP |
| `PARANOID_STANDARD_PORT` | no | `443`: a second entrance on that port of the bind address, as for the [server](#second-entrance-on-port-443); a registrar that cannot take it does not start |
| `PARANOID_TLS_CERT`, `PARANOID_TLS_KEY` | yes | PEM files; the certificate names every address the apps reach the registrar at, since they check the name as well as the pinned key |
| `PARANOID_DATABASE_URL` | yes | PostgreSQL URL over a private Unix socket, the registrar's own database; a chat server's database (one with `id_meta`) is refused. One `paranoid-registrar` runs per socket directory: a second one does not start, by a lock file `paranoid-registrar.lock` there and a lock in the database |
| `PARANOID_REGISTRAR_KEYPAIR_FILE` | yes | Solana keypair JSON that must be the registrar key of the network's registry program |
| `PARANOID_REGISTRAR_PER_HOUR`, `PARANOID_REGISTRAR_PER_DAY` | no | As for the server |
| `PARANOID_NETWORK` | no | `mainnet` by default, `devnet` for tests |
| `PARANOID_REGISTRY_RPC` | no | The Solana RPC the registrar reads, asks for blockhashes and sends the finishing of a request for new words to (`sendTransaction`); the network's public endpoint when unset. A URL that holds an access key is a secret, set in the host's environment file |

`SIGUSR1` drains the registrar, in it and in a server with a registrar
key: from then on it hands out no blockhash (`503 registrar_draining`),
while requests with a blockhash it handed out before are still signed
within that blockhash's 150 seconds. The journal says `registrar drains on
SIGUSR1` at start (a process that has not said so since its start ends on
the signal instead: send it only after that line), `registrar draining`
when the drain starts, and `registrar drained` once the window of the last
blockhash it handed out has ended (at once when none is open) and no
request is in progress, its answer included; from then on every request is
refused at once with the same answer. A drained process stays drained
until it is restarted. `paranoid-registrar` stops on `SIGTERM` (as
`systemctl stop` sends it) gracefully: it takes no new connection and lets
the answers in progress finish, for up to 15 seconds, and then gives a transaction it is about to send itself (the finishing of a request for new words) up to 15 seconds more. `SIGHUP` (`systemctl reload`) makes
`paranoid-registrar` load its certificate and key again from the same files,
without a restart, so that renewing the certificate loses no blockhash it
handed out: the journal says `registrar certificate reloaded`, or `registrar
certificate not reloaded: keeping the one in use` when the files do not load.

## paranoid-registrar-relay

`paranoid-registrar-relay`, a binary of `server/`, is a relay on the way to the registrar (ADR-0093). It takes TCP connections and passes each, byte for byte, to
`registrar.paranoid.global:38444`, whose IPv4 addresses it looks up every second until it knows one and every minute from then on, one lookup at a time (until it knows one it passes nothing; a lookup that fails leaves the addresses known in use). It ends no TLS, holds no key, certificate or data, and writes nothing down about a connection. It takes at most 32 connections at a time, 4
of them from one address, and 30 new connections a minute from one address, the refused ones counted. It remembers the minute of at most 4096 addresses and forgets each within a second of its end, used or not: while it does, a connection from an address not among them is refused, uncounted, until a remembered minute has ended. A connection over a limit, or one whose registrar does not answer within 8 seconds, is closed with nothing sent. A connection
is closed when the registrar ends its side, and at the latest 240 seconds after it was taken; a phone that sent something and ends its side first still gets the registrar's answer, and a connection whose phone breaks it, or ends its side having sent nothing, is closed at once. On `SIGTERM` it takes no new connection, forgets every remembered minute and gives the connections in progress up to 15 seconds. Run without arguments it is the relay; `paranoid-registrar-relay check <pin> [<ipv4:port>]` only says, by its exit code, whether the registrar with that pinned key answers a registrar route, directly or at a relay's address, checked as the apps check it. Its installer is
[`server/deploy/registrar-relay/install.sh`](../../server/deploy/registrar-relay/README.md). Apps find relays by the records of `registrar-relay.paranoid.global` and go through one only when they cannot reach the registrar directly ([transport](../protocol/transport.md)).

| Variable | Required | Meaning |
| --- | --- | --- |
| `PARANOID_MODE` | yes | `registrar-relay` (production) or `registrar-relay-local` (loopback tests) |
| `PARANOID_BIND` | yes | `<ipv4>:38444`; any loopback address in `registrar-relay-local` |
| `PARANOID_REVIEWED_IP` | yes, in `registrar-relay` | Must equal the bind IP |
| `PARANOID_RELAY_TO` | only in `registrar-relay-local` | The loopback address and port connections are passed to in tests; refused in `registrar-relay`, which passes only to the registrar |

## paranoid-registry

`paranoid-registry`, the third binary of `server/`, is the registry service
of the project's own
(ADR-0053). It keeps
a copy of every account of the registry programs of its network (the registry
v2 program and the profile program, their program accounts and program data)
and answers readings of them from that copy. Its installer is
[`server/deploy/registry/install.sh`](../../server/deploy/registry/README.md).

**How it follows.** Every 15 seconds, counted from the start of one pass
to the start of the next, it reads, in one finalized bank, both
program accounts, the first 45 bytes of their program data (the deployment
slot and the upgrade authority) and the Clock; then every account of each
program (`getProgramAccounts`, each in one finalized bank not older than the
first); then the same head again, from a bank not older than any of those. A
pass whose two heads differ publishes nothing: a program was upgraded or
handed over meanwhile. The upgrade authority it names is the one both heads
show; the binary is the same throughout, so no other code ran in between. The program data is read whole, and the binary hashed
by the service itself, when the deployment slot changes; an answer that is no
program data is a failed reading of its source. The copy is
published as of the oldest bank its accounts were read from, with the cluster
time of the first head, which is not later, and only when that time is still
within the freshness bound below. Every reading of a pass is from a
bank not older than the newest any reading of the last published pass came
from, so no account goes back to what it was before. A pass takes 40 seconds
at most: each of its readings gets what is left of them. No
transaction history is read. Lamports are not followed: a transfer to
an account does not run its program.

**Where it follows from.** `PARANOID_REGISTRY_PROVIDER` first, and when it
does not answer, the network's public endpoints
(ADR-0045),
of which a reading is taken only when two show the same accounts (each from
its own bank, the older taken, as a phone takes them). A source whose bank is
older than the freshness bound below is passed over for the next. A provider
that fails a reading of the copy's (no usable answer in the time the reading
has, so also a reading the pass has no time left for), answers it from such
a bank, or gives the bank of a pass that is no longer fresh when read, is
left out for 60 seconds, its readings going to the public endpoints at once;
what the public endpoints fail or take too long for never leaves it out. An endpoint
is used only once it has named the network's genesis hash. The service does
not start with a provider whose host is one of the public endpoints', nor
without a provider and fewer than two public endpoints (Devnet has one: give
it a provider or `PARANOID_REGISTRY_PUBLIC`).

**What it answers.** `POST /` takes a JSON-RPC 2.0 call of 16 KiB at most:

- `getGenesisHash`: the network's pinned genesis hash, while the copy is
  fresh (below).
- `getMultipleAccounts` with up to 64 addresses and an optional configuration
  of `commitment` (`finalized` only), `encoding` (`base64` only) and
  `minContextSlot`. The result is `{"context":{"slot","time"},"value":[...]}`:
  the slot of the bank the program's accounts were read from and a cluster
  time not later than that bank's (Unix seconds), and for each address
  `{"owner","executable","data":[<base64>,"base64"]}`, or `null` when no
  account of the registry's programs is there. For a program's program data
  the answer carries `binary` in place of `data`: `{"sha256","size",
  "padding","authority","deployed"}`, the SHA-256 and size of the binary (the
  data after the 45-byte header, the pinned binary when the data starts with
  it and only zero bytes follow, else without its trailing zero bytes), the
  number of zero bytes after it, which a reader holds to the padding it allows
  for that program as when it reads the bytes, the upgrade authority in that
  bank (base58, or `null`) and the slot of the deployment; `binary` is `null`
  when the data is not a program's.

The accounts of one reading belong to one program, the registry's or the
profile program's (a program account and its program data to that program,
any other account to its owner), since the copy may hold the two programs'
accounts from two banks: a reading of both is `400 one_program_per_reading`.
A reading that names an address at which the copy holds no account is
answered from the copy only while it holds both programs from one bank;
otherwise it is passed to the upstream as below, from a bank not older than
the newest the copy holds, since an account may be absent from one program's
bank and present in the other's.
Any other method is `400 method_not_served`, a call it cannot read `400
invalid_request`, and a larger body `413`. It answers nothing (`503 registry_stale`) until it has a
copy, and once the cluster time of the copy's bank is more than 60 seconds
older than the host's clock. A reading whose `minContextSlot` is newer than
the copy waits up to a second for the copy; it is then passed to the upstream
as one finalized reading of the accounts, both programs and the Clock (3
seconds for the provider, then 5 for two public endpoints, of which each is
sent at most 20 such readings in any 10 seconds, half of what a public endpoint
gives one address, the rest left to the copy's own readings), and answered
the same way, from a bank within the same 60 seconds when it is answered. Readings of the same
accounts (in any order) from the same slot that wait together, from the
start of that second on, are one; an answer still needs a fresh copy when it
comes; the service passes at most 4 readings in any second, all addresses
together, and refuses the rest with `429 registry_busy`; one that brings no
answer is `503 registry_unavailable`. `GET /health` answers `{"slot","time","fresh"}`, `200`
when the copy is fresh and `503` otherwise.

**Limits.** It terminates TLS itself on each of its entrances, which count
against one limit of 1024 sockets, 64 of them from one address; it takes in
400 requests a second, half of them from one address, and gives each 10
seconds. It writes no address, time or account asked for to its log or to
storage; its limits count addresses in memory.

| Variable | Required | Meaning |
| --- | --- | --- |
| `PARANOID_MODE` | yes | `registry` (production) or `registry-local` (loopback tests, where upstreams may also be plain HTTP on a loopback address) |
| `PARANOID_BIND` | yes | `<ipv4>:<port>`, any port but 0; any loopback address in `registry-local` |
| `PARANOID_REVIEWED_IP` | yes, in `registry` | Must equal the bind IP |
| `PARANOID_STANDARD_PORT` | no | `443`: a second entrance on that port of the bind address, as for the [server](#second-entrance-on-port-443) |
| `PARANOID_TLS_CERT`, `PARANOID_TLS_KEY` | yes | PEM files; the certificate names every address the apps reach the service at |
| `PARANOID_NETWORK` | no | `mainnet` by default, `devnet` for tests |
| `PARANOID_REGISTRY_PROVIDER` | no | The project's provider; a URL that holds an access key is a secret, set in the host's environment file. Without it the service follows the public endpoints alone |
| `PARANOID_REGISTRY_PUBLIC` | no, `registry-local` only | Comma-separated public endpoints in place of the network's |

`SIGHUP` (`systemctl reload`) makes it load its certificate and key again
from the same files, without a restart: the journal says `registry
certificate reloaded`, or `registry certificate not reloaded: keeping the one
in use`. The journal also says `registry copy fresh` and `registry copy not
fresh: answering nothing` when that changes.
