# Website sign-in, version 1

How a phone proves to the project's website that it holds a nickname
(ADR-0014). Code:
`crates/key-protocol/src/site_login.rs`, `solana/client/src/site_login.rs`,
`crates/engine/src/site.rs`, `account/`. Test vectors:
`site-login-v1-vectors.json`.

The account service issues and checks these messages.
The client engine signs them (`Servers::account_link`). The entry that calls
it is in the Android and iOS apps, shown while `site::OFFERED` is on. The
website can also start a sign-in and show its challenge
([challenge link](#challenge-link)); the key library signs such a challenge
(`site_login_browser_v1`) for the engine (`Servers::account_sign_in_request`,
`account_confirm_sign_in`), and the Android and iOS apps open these links.

## Which key signs

The phone signs with the **device key** of the nickname's registry record
([identity](identity.md)). ADR-0014 names the owner key; since registry v2
(ADR-0027) the
device key is what replaces it in every proof a phone makes, and the master
key from the 12 words is not on the phone. A person never types the words to
sign in to the website. After the nickname moves to another phone the old
phone's key is no longer in the record, so it can no longer sign in.

## Challenge

The website issues:

```json
{"id":"11111111-1111-4111-8111-111111111111",
 "nonce":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
 "origin":"https://paranoid.global","expires":1800000060,"kind":"app"}
```

| Field | Values |
| --- | --- |
| `id` | UUID v4, canonical lowercase |
| `nonce` | 32 random bytes, standard base64 with padding |
| `origin` | `https://` and a lowercase host name with an optional port; no path, query or trailing slash; at most 255 bytes |
| `expires` | Unix time, 60 seconds after issue. The issuer in the library takes the time of issue and derives the deadline; it has no way to make a longer one |
| `kind` | `app`: the session is for the phone that signs. `browser`: the session is for a browser on another device that showed the challenge |

Before signing the phone checks that the challenge is well formed, that
`origin` is exactly the origin compiled into the app
(`site_login::APP_ORIGIN`, `https://paranoid.global`), that `kind` is the one
it is handling, and that `expires` is no more than 60 seconds ahead of its
clock and not in the past, with 300 seconds of tolerance for clock
difference. These checks are made by the registry key library, the only
code that holds the device key: it builds the statement itself and signs
nothing else. Each kind has its own operation: `site_login_v1` signs only
`app` challenges, `site_login_browser_v1` only `browser` ones;
`account_photo_v1` signs the statement about the profile photo
(account service) under its own domain,
for `app` challenges only, after the same checks. Before it
calls `site_login_browser_v1` an app must show the origin and the nickname and have the
person's confirmation: that signature signs in a browser the phone does not
see.

### Challenge link

A `browser` challenge is shown as a link, in a QR code or behind a button:

```text
https://paranoid.global/account/in?c=<id>.<nonce>.<expires>
```

`<nonce>` is the 32 bytes in unpadded URL-safe base64, `<expires>` canonical
decimal; the origin is the link's own and the kind is `browser`.
`SiteChallenge::from_browser_link` reads exactly the form
`SiteChallenge::browser_link` writes and nothing else. The link holds no
secret: what lets the browser that showed it take the session stays in that
browser (account service).

## Signed statement

The phone answers with the challenge, the nickname it signs in as and the
signature:

```json
{"challenge":{"id":"...","nonce":"...","origin":"...","expires":1800000060,"kind":"app"},
 "genesis":"<cluster genesis>","program":"<registry v2 program>",
 "identity":"<name record address>","owner":"<device key>","name":"alice_1",
 "record_generation":"3","signature":"<Ed25519, unpadded standard base64>"}
```

`identity`, `owner`, `genesis` and `program` are Base58. `owner` is the
device key; the field keeps its identity-v3 name. `record_generation` is the
generation of the record the phone signs for, in canonical decimal.

The signature covers, with every field prefixed by its length as a
big-endian `u32` (the encoding of the identity-v3 transcripts):

```text
"paranoid-site-login-v1", id, nonce, origin, expires, kind,
genesis, program, identity, owner, name, record_generation
```

The label is used by nothing else, and the bytes are neither an identity-v3
transcript nor a Solana transaction message, so the signature cannot be
presented to a messenger server or to the chain. Nor is it a
[sign-in at a service](service-sign-in.md), which has a label of its own
and never names the website's origin.

## Verification

`SiteLogin::verify` checks what needs no state:

- the challenge is well formed and names the verifier's own origin;
- `genesis` and `program` are those of the verifier's network;
- `name` is canonical and `identity` is the record address of `name`;
- `owner` is the canonical encoding of a usable Ed25519 key;
- `record_generation` is canonical and at least 1;
- the signature is canonical and `owner` made it over the transcript.

The verifier must also check, and the library cannot:

- the challenge is one it issued, has not expired and has not been used;
- the finalized record at `identity` holds `owner` as its device key at
  exactly `record_generation`.

Unknown JSON fields are refused.
