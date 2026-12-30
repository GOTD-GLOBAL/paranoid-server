# Copy of the servers and the contacts, version 1

What a phone keeps outside the app so that the servers and the contacts
survive a reinstallation, and how it is sealed
(ADR-0098).
Code: the engine, `crates/engine/src/address_book.rs`. Test vectors:
`address-book-v1-vectors.json`. The engine has the format alone: it makes no
copy of a phone's own lists and restores none yet, and no app offers either.
No server ever gets a copy.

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
