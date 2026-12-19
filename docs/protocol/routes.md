# Routes of a server

A server's name is its realm and pin; a *route* is an address and a port
that lead to it (ADR-0055).
The server signs the list of its routes and gives it to its members. Code:
`crates/key-protocol/src/routes_v1.rs`, `server/src/route_list.rs`. The
client engine does not read the list yet.

## The list

```json
{"realm": "https://203.0.113.7:38444", "pin": "<64 hex>", "version": 1,
 "expires": 1900000000, "routes": ["203.0.113.7:38444"],
 "key": "<base64>", "signature": "<base64>"}
```

The signature is over the [transport](transport.md#common-rules) transcript
`LP("paranoid-routes-v1", realm, pin, version, expires, n, route_1, ..., route_n)`
with the numbers in decimal and `n` the number of routes. `version` and
`expires` (Unix seconds) are 1 to 2^53 - 1. `key` is the server's Ed25519
routes key and `signature` its signature, both unpadded base64.

A route is `<ipv4>:<port>` or `[<ipv6>]:<port>` written as Rust writes a
socket address: lowercase, the shortest IPv6 form, no leading zeros, no
scope. The port is 1 to 65535; an unspecified, multicast, broadcast, link-local
(`169.254.0.0/16`, `fe80::/10`) or IPv4-mapped address is refused. A list holds 1 to 8 routes, none twice, in
the order a phone tries them. A route is nothing else: no name, no path, no
other pin.

## On the server

The server makes its routes key and its first list when it starts for the
first time with this code, before it takes a request, and keeps both in its
database (`id_routes`), apart from its TLS key; they are backed up with the
database (rollback).

| Request | Body | Response |
| --- | --- | --- |
| `POST /v3/routes` | `{}` | the list; a session operation of any member; `404 routes_unset` while there is none |
| `POST /v3/admin/routes` | `{routes, days?, held}` | the new list; the administrator only, others get `403 not_administrator`; `409 routes_stale` when the server's version is above `held` |

Until the administrator names routes, the list holds the realm's own address
and port in canonical form and lasts 90 days; a realm named by a domain has no list until
then. `days` is 1 to 365, 90 when the field is left out; a body that breaks a
rule above, `null` for `days` included, is `400 invalid_envelope`. `held` is the version of the list the
administrator's app holds, 0 for none, at most a day above both the server's
version and the Unix second (`400 invalid_envelope` beyond). A new list's version is above both
the server's and `held`: one more than the higher of them, or the Unix second
when that is higher. Apart from the first list, the server signs only what
the administrator saves, never on its own, and gives the list as it was last
signed, run out or not. After an earlier copy of the database is put back,
the server gives the copy's list, whose version is lower than one phones may
hold; a save that names the newer version held gives a version above it.
Under ADR-0055 the administrator's app keeps the list alive and saves its
routes back after such a restore; the apps do not do that yet.

## Security

Only members read the list, through a signed session: whoever knows the
realm and the pin learns no other address. A route is an IP literal and a
port, so a list cannot send a phone to a name, a path or another server's
key; under ADR-0055 a phone checks the pin on every route. A copy of the database
gives the routes key, which can sign lists but cannot hand them to a phone
without the TLS key; whoever holds the host holds both
(threat model).
