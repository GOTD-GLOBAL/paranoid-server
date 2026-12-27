# Servers in the website account, version 1

How a phone hands the website account the list of servers the person
administers, sealed for the browser it signs in
(ADR-0044). The
account service carries the sealed list from the
sign-in to that browser's session and cannot open it. Code: the service
`account/src/lib.rs`, the engine `crates/engine/src/account_servers.rs` and
`crates/engine/src/site.rs`. Test vectors:
`account-servers-v1-vectors.json`. The engine hands a list over only while
`site::HANDS_OVER` is on, and it is on; both apps say so in Profile and
offer the switch (ADR-0044, point 7), and a sign-in of an earlier build
hands none over. The account page
(`account/web/account.js`) opens a list and shows it ([on the
page](#on-the-page)).

## The exchange

1. Before it signs a [challenge](site-login.md#challenge), the phone asks
   the service `POST /account/api/snapshot` with the challenge's `id`. A
   service that does not answer `200` takes no list: the phone signs in as
   [website sign-in](site-login.md) describes and hands over nothing. An
   answer of `200` names the key to seal to (`public`):
   - for an `app` challenge `null`: the phone seals to a fresh **link
     key**, 32 random bytes, and opens
     `<origin>/account/#c=<code>&k=<link key>` with the key in unpadded
     URL-safe base64;
   - for a `browser` challenge the **public half of the page's X25519 key**,
     32 bytes in unpadded URL-safe base64, which the page sent with its
     challenge request; `null` when the page sent none, and then the phone
     hands over nothing.
2. The phone posts the [signed statement](site-login.md#signed-statement)
   with one more field, `snapshot`: the sealed list, in standard base64
   with padding. The signature does not cover it; the statement is the one
   [website sign-in](site-login.md) describes.
3. The browser that the sign-in opens gets the sealed list back from
   `GET /account/api/servers` and opens it with the link key, or with the
   private half of its X25519 key.

## Sealed list

```text
header (32 bytes) | nonce (12 bytes) | AES-256-GCM ciphertext and tag (8192 + 16 bytes)
```

8252 bytes in all, the same for every person. `nonce` is random.

| Sealed to | `header` | Input key | HKDF-SHA256 salt |
| --- | --- | --- | --- |
| Link key | 32 zero bytes | the link key | `header` |
| Page's public half `B` | the phone's fresh X25519 public key `E` | X25519 of the phone's fresh private key and `B`; the phone refuses an all-zero result | `E` followed by `B` |

The AES-256-GCM key is HKDF-SHA256 of the input key, with that salt and the
info `paranoid-account-servers-v1`, 32 bytes long. The associated data is
`paranoid-account-servers-v1` followed by `header`.

The plaintext is 8192 bytes: the length `L` of the list as a big-endian
`u16`, `L` bytes of the list as UTF-8 JSON, and zero bytes for the rest.
`L` is at most 8190.

## The list

```json
{"made":1800000000,"left_out":0,
 "servers":[{"name":"Family","address":"https://203.0.113.7:8443",
             "status":{"at":1799999000,"release":81,"carried":82,"members":5,
                       "concerns":["disk_low","update_available"]}}]}
```

| Field | Meaning |
| --- | --- |
| `made` | Unix time at which the phone made the list |
| `left_out` | Servers the person administers that did not fit in 8190 bytes or past the first 16; the page says that the app shows them |
| `servers` | At most 16; empty when the person administers none or has turned the hand-over off |
| `name` | The name the person gave the server on the phone |
| `address` | The server's address as the phone joined it (`https://`, host, optional port) |
| `status` | The last status answer the phone kept for the server, or `null` without one |
| `status.at` | Unix time of that answer |
| `status.release`, `status.carried` | The build number of the server that ran, and of the one the app carries |
| `status.members` | The member count the server answered |
| `status.concerns` | What needed attention, the most urgent first, as the engine's concern names: `disk_critical`, `calls_down`, `wake_down`, `disk_low`, `restart_required`, `update_available` |

The page ignores fields and concern names it does not know. The list names
no member.

## In the engine

- **What is kept.** The list of servers keeps, per server, whether its
  last answer to an administrator's request named this phone its
  administrator, and apart from that role the last answer about its host.
  Every administrator's request tells the role: an answer names it, an
  answer `403 not_administrator` drops it together with the host's status
  (invitations, members, the trial, reports, history, commands and updates
  as much as `Engine::server_status`). Only the status answer
  (`Engine::server_status`, and `server_watch`, which asks it: the
  administration screen and the background watch) describes the host: its
  build numbers, member count and concerns, with the phone's time of the
  answer; another answer that names the role keeps the status kept before.
  Each request of an engine is numbered as it is asked. The role and the
  host are ordered apart: an answer about the role is taken only if no
  request asked after it answered about the role first, and a status only
  if no status asked after it was taken first, so a late answer does not
  overwrite a newer one and a role-only answer does not drop a fresher
  status asked before it. A refusal of the role drops every answer asked
  before it: when a newer answer naming the role came first, the role
  stands and a status asked before the refusal is dropped. A refusal leaves the server out of the list at once: when it
  cannot be written, the server's slot is removed instead, so the role is
  not read back when the list is opened again; when that fails too, the
  server stays out in memory and the removal is tried again each time the
  list is made, until it succeeds or an answer of that server is written. Each server's record is its own slot
  (`s_<id>_admin`) and goes with the server's entry when the phone leaves
  it. No request is made for the list.
- **What is handed over.** `Servers.account_link` and
  `Servers.account_confirm_sign_in` hand over the joined servers whose last
  answer named this phone their administrator, in the order of the list of
  servers, with the name the person gave each, its address and its kept
  status, `null` where the phone kept the role without one; the first 16
  that fit, the rest counted in `left_out`. A phone that administers
  nothing, or whose person turned it off, hands over an empty list.
- **The switch.** `Servers.account_servers_shown` and
  `Servers.set_account_servers_shown`: on unless the person turned it off; a
  choice that cannot be read counts as off. An app shows the notice and the
  switch only while `Servers.account_servers_offered` (the build hands a list
  over) and `Servers.account_servers_administered` (some joined server last
  answered this phone as its administrator, the switch aside) are both
  true. `Servers.account_servers_heard` grows with every administrator's
  answer the list takes, so an app can keep the last
  `account_servers_administered` and read it again only when this count or
  its joined servers changed; a record that could not be read moves the
  count too. Both apps show them in Profile, «Account», under «Website account»; a sign-in
  asked after a change of the switch finds the change saved.
- **The order of a sign-in.** The engine asks `snapshot` only about a
  challenge it would sign, before it signs; whatever the answer, the signed
  statement is the same. It reads the list only once the service answered
  that it takes one, right before sealing, so the switch, a leave or a
  refusal of the role that came while it waited is in what it hands over.
  A browser's sign-in link is read and confirmed against the same account
  service (`Servers.account_sign_in_request`, `account_confirm_sign_in`).

## On the page

- **The key.** A link's `k` is the key of the list the session its code
  opens holds. For a sign-in started on the page, the page makes an X25519
  pair with the browser's Web Crypto, sends its public half with each
  `browser` challenge and keeps the private half; a browser that cannot
  make one sends none and gets no list. Once the service has opened the
  session, and only then (a refused or failed code leaves the browser's
  earlier session, which the key does not open), the page keeps one entry
  in local storage, `paranoid.account.servers`:
  `{"session","end","link"}` or `{"session","end","d","x"}` (the pair as
  JWK fields), with the session's `id` and `expires` from `me`. It deletes
  the entry when it is of another session, when its end has passed (on
  load, before `me` answers or whether it answers at all), when it does
  not open the list, when the service says the browser is signed out and
  on a sign-out; it deletes only an entry it read, if no other tab has
  replaced it since. The key is chosen from storage read again after `me`
  answered: an entry another tab kept for the same session meanwhile is
  tried first and not overwritten, and the key the sign-in brought is
  tried after it and replaces it only if it opens the list, the kept one
  does not, and storage still holds what this tab last read or wrote. Where storage takes nothing, the list opens in that tab
  only, and the entry of an earlier session is still deleted. An opened
  list leaves the screen when its session's end passes, in an open tab and
  when a suspended tab is shown again, and a list whose session ended while
  it was fetched or opened is neither shown nor its key kept.
- **What it shows.** «My servers», right under the nickname, where the
  session holds a list: each server's name, address and kept status (needs
  attention or all fine, the concerns it knows by name, the server build and
  the newer one the app carries, the member count, when the phone got the
  answer), «state unknown: open the app» for a server without one, how many
  more the app shows (`left_out`), when the phone made the list, and that
  restart, update and invitations are in the app. An empty list says the
  phone administers none or has the hand-over off. A session without a list
  (an older app, or `HANDS_OVER` off) shows no block.
- **Without the key.** Where the session holds a list this browser cannot
  open, the page says so and offers to sign in here again («Sign in
  again», back to the account at any moment, and back by itself when
  nobody confirms; going back while the page waits for the service's
  answer about the session takes a session that answer opened); where sign-in cannot start on the page, or the browser
  cannot make a pair, it says to open the account from the app again,
  which may open it in another browser.
