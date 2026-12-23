# Sign-in at a service, version 1

How a phone proves to a sign-in service on another site's origin that it
holds a nickname (ADR-0058).
Code: `crates/key-protocol/src/service_sign_in.rs`,
`solana/client/src/site_login.rs` (`sign_service`). Test vectors:
`service-sign-in-v1-vectors.json`.

The key library builds, checks and signs these messages; the engine asks
the person and posts the statement ([in the engine](#in-the-engine)); the
sign-in service issues the challenges and checks
the statements. The Android and iOS apps ask the question (Android, iOS).

## Which key signs

The **device key** of the nickname's registry record
([identity](identity.md)), as for the [website](site-login.md#which-key-signs).
A recovery (`Recover`) and new recovery words (`FinishMaster`) raise the
record's generation, so a statement signed at an older generation no longer
matches it; asking for new words or cancelling that request does not. After the nickname moves to
another phone the old phone's key is no longer the record's device key and
cannot sign in. New recovery words replace only the master key: the same
phone keeps its device key and signs in again at the new generation.

## Origin

A service is named by its origin, in one canonical form
(`canonical_origin`):

- `https://`, then a host name of at least two labels separated by dots;
- each label 1 to 63 bytes of lowercase ASCII letters, digits and `-`, not
  starting or ending with `-`; a name in another script is written in its
  `xn--` form; the host name is at most 253 bytes;
- the last label starts with a letter: a URL parser reads a host whose last
  label is a number (`192.0.2.1`, or `0x` and hex digits as in
  `192.0.2.0x1`) as an IPv4 address and rewrites it, so the origin the phone
  posts to would not be the one it showed. An IPv6 literal, a user, a path,
  a query, a fragment and a trailing dot are not origins either;
- the URL parser of the apps' HTTP client (WHATWG, crate `url`) reads it
  back unchanged, so an `xn--` label that is not valid Punycode is refused;
- `:<port>` only when the port is not 443: canonical decimal, 1 to 65535,
  no leading zero;
- at most 255 bytes in all;
- never the project's website, `https://paranoid.global`
  (`site_login::APP_ORIGIN`).

The phone shows this string whole. A build for tests (`test-network`) also
takes `http://127.0.0.1:<port>`, for a local sign-in service, by the same
rule of reading back unchanged (so not port 80).

## Challenge

The sign-in service issues:

```json
{"id":"11111111-1111-4111-8111-111111111111",
 "nonce":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
 "origin":"https://console.example","expires":1800000060}
```

| Field | Values |
| --- | --- |
| `id` | UUID v4, canonical lowercase |
| `nonce` | 32 random bytes, standard base64 with padding |
| `origin` | The service's canonical origin |
| `expires` | Unix time, 60 seconds after issue. The issuer in the library (`ServiceChallenge::try_issue`) takes the time of issue and derives the deadline; it has no way to make a longer one |

There is no `kind`: the session is always for the browser that showed the
challenge.

### Challenge link

The service shows the challenge as a link, in a QR code or behind a button:

```text
<origin>/paranoid/v1/sign-in?c=<id>.<nonce>.<expires>
```

`<nonce>` is the 32 bytes in unpadded URL-safe base64, `<expires>`
canonical decimal. `ServiceChallenge::from_link` reads exactly the form
`ServiceChallenge::link` writes and nothing else: a link that does not read
back to itself, of a non-canonical origin or of the website's origin, is
refused. A website link (`/account/in?c=`, [site-login](site-login.md#challenge-link))
is not one of these, and one of these is not a website link.

On the phone that shows the page, the page's buttons hand the link to the
app, since a browser keeps a link of the page's own origin, which the app
cannot claim: on an iPhone `paranoid://service/in?link=<the link>`, on
Android `intent://service/in?link=<the link>#Intent;scheme=paranoid;package=global.paranoid.messenger;end`,
which names the app's package so that no other handler of the scheme gets
it; the link is percent-encoded as a form value. The link's own page, which a phone's
camera opens in the browser when it reads the QR code, has the same two
buttons for that link. The link holds
no secret: what lets the browser that showed it take the session stays in
that browser.

### Comparison code

The page and the phone both show six decimal digits, for the person to
compare:

```text
code = u64_be(SHA-256(T)[0..8]) mod 1000000, written with leading zeros
T    = "paranoid-service-sign-in-code-v1", id, nonce, origin, expires
```

`T` is length-prefixed like the signed transcript below. The code is
derived from the public challenge: it shows that the phone and the page
hold the same link, and cannot show that the browser is the person's.

### The phone's check

Before signing, the key library checks that the link is in the exact form,
that the challenge is well formed (its origin canonical and not the
website's) and that `expires` is no more than 60 seconds ahead of the
phone's clock and not in the past, with 300 seconds of tolerance for clock
difference (`ServiceChallenge::acceptable`). The operation `service_sign_in_v1`
takes the link, the stored device seed, the nickname, its record generation
and the time, builds the statement itself and signs nothing else. The
caller must have shown the person the origin, the nickname and the
comparison code and have their confirmation: the signature signs in a
browser the phone does not see. That check of the wall clock, with its
tolerance, does not replace the caller's own: consent is for one link for
at most 60 seconds on a monotonic clock, and just before signing the
caller checks again that the consent, the link and the identity are still
the ones the person confirmed (ADR-0058).

## Signed statement

The phone posts, as `application/json`, to `<origin>/paranoid/v1/statement`:

```json
{"challenge":{"id":"...","nonce":"...","origin":"...","expires":1800000060},
 "genesis":"<cluster genesis>","program":"<registry v2 program>",
 "identity":"<name record address>","owner":"<device key>","name":"alice_1",
 "record_generation":"3","signature":"<Ed25519, unpadded standard base64>"}
```

The fields are those of the [website statement](site-login.md#signed-statement)
without `kind`. The signature covers, with every field prefixed by its
length as a big-endian `u32`:

```text
"paranoid-service-sign-in-v1", id, nonce, origin, expires,
genesis, program, identity, owner, name, record_generation
```

The service answers `200` with `{"approved":true}` once it has checked the
statement and admitted the nickname; the browser that showed the challenge
then goes on. Any other status is a refusal, with `{"error":"<code>"}` where
the service gives a reason. The phone follows no redirect: a `3xx` is a
refusal like any other, and nothing goes to the address it names.

## Other statements

No signature of this kind stands for another, or the other way round:

- the label differs from `paranoid-site-login-v1` and
  `paranoid-account-photo-v1`, the statements the same device key makes for
  the website: a transcript of one is never a transcript of another;
- the website's operations sign only for the website's origin, and this
  operation never for it; the verifier here refuses the website's origin,
  and the website's verifier (`SiteLogin::verify`) checks only its own
  origin and label; the JSON of each is refused as the other (unknown or
  missing fields);
- the transcript begins with a zero byte (the label's length), so it is
  neither an identity-v3 transcript, whose labels differ, nor a Solana
  transaction message, which needs a signer.

## Verification

`ServiceSignIn::verify(network, origin)` checks what needs no state:

- `origin` is canonical and not the website's, and the challenge is well
  formed and names it;
- `genesis` and `program` are those of the verifier's network;
- `name` is canonical and `identity` is the record address of `name`;
- `owner` is the canonical encoding of a usable Ed25519 key;
- `record_generation` is canonical and at least 1;
- the signature is canonical and `owner` made it over the transcript.

The verifier must also check, and the library cannot (the
sign-in service does):

- the challenge is one it issued, has not expired and has not been used;
- the finalized record at `identity` holds `owner` as its device key at
  exactly `record_generation`, and no higher generation has been seen.

Unknown JSON fields are refused.

## In the engine

`crates/engine/src/service_sign_in.rs`; the apps call it through `Servers`.
Each owner holds at most one consent, in the one place the owner keeps it.

- `service_sign_in_request(link)` reads the link (`ServiceChallenge::from_link`,
  then `acceptable` by the phone's clock) and the phone's nickname, and
  answers the origin, the nickname, the comparison code, the seconds the
  person has to confirm and a `ticket`, random, that names this one
  question. It signs and sends nothing. It starts the consent to this
  question, which lasts 60 seconds on a monotonic clock that counts while
  the phone sleeps, or less when the phone would stop signing the link
  sooner (its expiry and the 300 seconds of tolerance, by the phone's
  clock read after the nickname), and ends any
  consent before it, also when the new link is refused. Refusals:
  `sign_in_link_invalid` (not such a link, the website's or a
  non-canonical origin, a challenge the phone would not sign),
  `sign_in_link_expired`, `nickname_required` (no keys, no nickname the
  registry confirmed for this phone, one known to have moved, a server's
  engine writing down a move or an account deletion at that moment, or a
  joined server that said it moved, whose account deletion is unfinished
  or whose state could not be opened, unless no login was ever sent to it,
  or, joined and not yet left, whose login is not complete, as when its
  state was lost and no new login bound the phone again), `sign_in_replaced` (another link or a
  withdrawal came while this one was read; that one stands). What a
  server's engine says is checked against its entry under the list's lock:
  a server left or abandoned while it was asked bars nothing.
- `service_confirm_sign_in(link, ticket)`, called only after the person
  confirmed what the request answered, uses the consent up whatever happens
  next. It refuses with `sign_in_not_confirmed` without a live consent to
  this very link and ticket (an answer to an earlier question of the same
  link does not count), or when the nickname, its record generation or the
  keys (kept only as a digest) differ from those of the question; with
  `Storage` while the phone's storage takes no save of the owner's state; with
  `sign_in_consent_expired` once the 60 seconds are over; with the
  refusals of the request when the link, the nickname or a server no
  longer passes. Under the consent's lock it checks consent, link,
  identity and time, then the key library signs the statement
  (`service_sign_in_v1`, from the link alone); the seed and the state it
  was read from are wiped. Changes of the owner's state run under the same
  lock, so no confirmation signs across one. The
  statement goes only to the link's origin, over the engine's public
  client (fixed web roots, no proxy, no cookies, no redirects); a refusal
  of the service comes back as `Rejected` with its status and code (an
  empty code when its page is longer than the phone reads or breaks off).
- The consent ends, also for a statement on its way, through
  `service_cancel_sign_in()` (the app leaves the question or the phone
  locks; it returns at once, from any thread: it moves the epoch and
  clears the consent only if its lock is free, since a consent of a past
  epoch signs nothing), another link (of a service or of the website), the end of the
  60 seconds, and every change of what a sign-in signs as: the owner's
  keys, nickname, record generation, pending request for new words,
  confirmation or move, a server's engine that learns the nickname moved
  or begins to delete the account (withdrawn before the note of it is
  written and again after, with nothing signed in between),
  the creation, recovery or discarding of keys, a nickname registered or
  taken over, new recovery words requested, cancelled or finished, and a
  stop of the message loops. Each of them moves the consent's epoch at
  once, before it waits for the consent's lock or writes anything, and
  ends only a consent given before that; a question answered after it
  stands. A save of the owner's state is announced so only while the
  consent of the last question may last. Up to
  the last check of the epoch before the signature, both made under that
  lock, a withdrawal or the end of the 60 seconds means nothing is signed;
  `service_cancel_sign_in()`, which does not wait for that lock, may
  return while a confirmation that passed that check signs, and that
  statement is then never posted, since the epoch is read again before it
  leaves. After it the statement is the
  answer the person gave: the engine drops the request before each next
  step it would take (epoch and clock read again, also after the phone
  woke) and confirmation ends with `sign_in_not_confirmed` or
  `sign_in_consent_expired`, but what the HTTP client already took to send
  cannot be called back; the service's own checks (the challenge's minute,
  used once) bound it. The apps ask only on an unlocked phone.
