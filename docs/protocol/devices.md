# Device protocol (devices-v1)

How one nickname has several devices on a server
(ADR-0069). Code:
`crates/key-protocol/src/devices_v1.rs`. Test vectors:
`device-list-v1-vectors.json`. Of the protocol only the signed device list
exists, in the shared library: no server stores one, no app signs or reads
one, and a nickname has one device on a server
([identity](identity.md#membership-on-a-server)).

`LP(...)` is the length-prefixed transcript of [transport](transport.md).

## Roles

- The **main phone** holds the device key that the registry names for the
  nickname ([identity](identity.md#nickname-registry-solana)).
- A **linked device** has a **link key**, an Ed25519 key pair of its own.
  Its private half never leaves the device.

## Device list

For each server the main phone signs one list. Strict JSON:

| Field | Value |
| --- | --- |
| `genesis`, `program` | the registry network and program |
| `identity` | the address of the nickname's registry record, Base58 |
| `owner` | the nickname's device key, Base58 |
| `record_generation` | the generation of the registry record when the list was signed |
| `realm`, `pin` | the server |
| `account` | the main phone's transport account on this server (64 hex digits) |
| `version` | raised with every new list, also when new recovery words raise the generation |
| `signed` | when the list was signed, Unix seconds by the main phone's clock |
| `leaves` | `true` in the last list of a main phone that leaves the server; `devices` and `removed` are then empty |
| `devices` | the link keys of the allowed devices, 0 to 4, unpadded base64, sorted by their text |
| `removed` | every device removed so far, the earliest removal first: `{key, account, through}` |
| `signature` | Ed25519 signature of `owner` over the transcript, unpadded base64 |

`devices` and `removed` together name at most 128 devices. That is how many a
main phone can link on a server under one transport account; removing one
never needs room. The list and each removal are JSON objects of exactly these
fields.

Numbers are JSON integers from 1 to 2^53 - 1; `through` may be 0. A key is
the canonical encoding of a prime-order point. No key appears twice, none is
`owner`, and no account appears twice. Anything else is `devices_invalid`.

```text
LP("paranoid-device-list-v1", genesis, program, identity, owner,
   record_generation, realm, pin, account, version, signed,
   "leaves" or "stays",
   number of devices, each key,
   number of removed, for each: key, account or "", through)
```

The list's **digest** is the SHA-256 of the transcript in lowercase hex.

### Removed devices

`through` is the server sequence of the last message of the device that
counts; a later one does not. With 0 none counts, which is how the main phone
removes a device it knows to be stolen: whoever has not read a message of it
yet refuses it, whatever sequence the server names. `account` is the device's
transport account on this server, or `null` for a device that never enrolled
(`through` is then 0). The main phone's signature over the pair of key and
account is the proof that the account belonged to that device, for a peer
that reads a message of it for the first time after the removal. The three
fields are always there; `null` is written out.

### Checking a list

`verify` checks the form, the signature and that the list names the server,
network, record and owner the caller expects (`devices_other_server`,
`devices_other_person`, `devices_signature`) and no later generation of the
record than the one the caller confirmed (`devices_ahead`): such a list would
stand above every list signed before the record gets there. A list signed at
an earlier generation counts as long as the record names the key that signed
it. The caller itself has to know that the finalized registry record names
`owner` today, at which generation, and that `account` is the transport
account `owner` bound on this server ([identity](identity.md#directory)).

### Order

Of two lists of one nickname on one server the one with the higher
`record_generation` is newer, then the one with the higher `version`. Two
different lists of the same generation and version are `devices_conflict`. A
main phone therefore never reuses a version within a generation, also not
after it left the server and joined it again under a new account.

A list may take the place of an earlier one (`follows`) when it is newer
(`devices_stale` otherwise) and, as long as `account` is the same:

- its `version` is higher, whatever the generation (`devices_stale`), since a
  message names a list by its version;
- every device of the earlier list is still allowed or is in `removed`, and
  `removed` is all the earlier removals in their order followed by the new
  ones (`devices_missing`), so a message counts alike whenever it is read;
- no removed device is allowed again (`devices_returned`);
- a removal keeps its account, and its `through` stays or becomes 0
  (`devices_removal_changed`);
- the earlier list does not say `leaves` (`devices_left`).

The list that says `leaves` names nobody: of these rules only the first and
the last hold for it.

A list with another `account` starts anew: it is another main phone, or the
same one after it left and joined again. A peer that may have missed lists
between two goes by the order alone.
