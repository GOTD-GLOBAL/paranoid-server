# Sign-in at a service, version 1

How a phone proves to a sign-in service on another site's origin that it
holds a nickname (ADR-0058).
Code: `crates/key-protocol/src/service_sign_in.rs`,
`solana/client/src/site_login.rs` (`sign_service`). Test vectors:
`service-sign-in-v1-vectors.json`.

The key library builds, checks and signs these messages. No sign-in
service, engine call or app screen uses them yet; nothing on a phone can
reach the signing operation.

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
is not one of these, and one of these is not a website link. The link holds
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

The phone posts to the origin:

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

The verifier must also check, and the library cannot:

- the challenge is one it issued, has not expired and has not been used;
- the finalized record at `identity` holds `owner` as its device key at
  exactly `record_generation`, and no higher generation has been seen.

Unknown JSON fields are refused.
