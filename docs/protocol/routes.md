# Routes of a server

A server's name is its realm and pin; a *route* is an address and a port
that lead to it (ADR-0055).
The server signs the list of its routes and gives it to its members; the
client engine keeps it and goes by it. Code:
`crates/key-protocol/src/routes_v1.rs`, `server/src/route_list.rs`,
`crates/engine/src/server_routes.rs`.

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
The administrator's phone keeps the list alive and saves its routes back
after such a restore ([below](#on-the-phone)).

## On the phone

The engine asks for the list (`routes_read`) after a login, once in every
session it opens and again while connected when the list it holds is a day
old; a server that answers `404` (none yet, or a server before routes, which
keeps the session) is not asked again in that session, and a failure
changes nothing held. A final `401` on it is a refusal like any other. A realm named by a domain has no routes and is not
asked. The engine keeps, per server (slot `server_routes`), the list as the
server signed it, when it last took a list, the route that worked last and,
on the administrator's phone, the list saved there.

- **Taking a list.** A slot that cannot be read, or whose list no longer
  verifies, is an error, never taken for no list, also when the app reads
  the list; meanwhile the realm alone is tried. The signature must hold for the server's realm and pin.
  The first list's key is trusted from then on; a list signed by another key
  is refused, since no server gives a statement of a new key yet. A list is
  taken only with a higher version, or the same version unchanged; a lower
  one is refused, and what is held stays. A list from
  [a copy of the servers](address-book.md#restoring-from-a-copy) (`copied`) is
  only tried until the server gives its first: its key is not trusted.
- **Trying routes.** The order is the route that worked last while the
  list names it, then the list in its order, then the realm's own address if
  the list leaves it out; an expired list starts at the realm. Until a route
  answered in the present connection pool, or once it cannot be reached, the
  routes race: each gets `GET /health`, the first in the order at once and
  the next ones 250 ms apart, and the first to reach the server with the pin
  wins (an answer that refuses counts; a connection that breaks after its TLS
  session does not). The winner is remembered as the route that worked last, and the request is then sent once, to the
  winner, and the next ones go there; a request that reached the server is
  never sent on, and one no longer wanted is not sent at all. So a route that
  does not answer costs a quarter of a second, not its connect timeout, and a
  challenge and its proof go the same way. The pool is made again when the
  network changes, when the list runs out and when a list with other routes
  or another lifetime is taken. Every route runs the realm's TLS: its pin, the
  certificate naming the realm's host, no SNI, and `Host` naming the realm
  ([transport](transport.md#common-rules)). A newer list that leaves out the
  route that worked last makes the phone forget it, and so does an answer
  over the realm when the list leaves it out. Only an answer counts as the
  route that worked; a broken connection changes nothing.
- **Saving, as the administrator** (`routes_set`, «Пути до сервера»), only
  for a realm named by its address, and only over the version the
  administrator was shown (else `409 routes_stale` at once). The engine sends the routes, the days and as `held` the version it holds (0
  for none), and takes the list the server signs as saved on this phone,
  with its days. On `409 routes_stale` it reads the server's list, takes it,
  and the save fails, so that the administrator sees that list before saving
  again. That holds for a save whose answer was lost or could not
  be kept too: made again, it shows the list the server took, and one more
  save signs it anew. Nothing is saved over a list the administrator did
  not see.
  A list without the route this phone reached the server by last (other
  than the realm's own address, tried whatever the list says) can cut the
  phone off from the server: the engine sends it only when the app names
  that route as the one the administrator was warned of, and otherwise
  sends nothing (`Core { route_in_use }`). It weighs the route right before
  the request is handed to the network, once the session stands and the
  route it goes by is known; a list that can no longer be read, or is no
  longer the one shown, stops the save the same way (`Storage`,
  `409 routes_stale`).
  The page reads the list with `Engine::read_server_routes`: the server is
  asked at once, whatever was asked in the session, in a session opened for
  it if none stands; no list (`404`, whatever the phone holds) is told from
  a server that does not answer or a list the phone refuses, which are
  errors. When the server gives its own older list (its database was put
  back) and the phone did not save the list it holds, the page gets the
  list held and is told so (`RoutesRead::Older`), for the administrator to
  save it back by hand. A newer list met while keeping the held one alive
  (`409 routes_stale`) is taken and is the answer.
  The apps read what the administrator types as a route with the engine's
  `route_entry`: an IPv4 or IPv6 address, alone (the port is then the
  realm's) or with a port, made canonical and refused when the page lists it
  already or holds 8 routes; `realm_route` gives the realm's own route.
- **Keeping the list alive.** On the phone that saved the list held, after
  each read: with at most two thirds of its lifetime left by the server's
  clock, the engine saves the same routes for the same days again; when the
  server gives a lower version under the same key, it saves its own routes
  back. A list saved elsewhere is held and tried but not kept alive here; a
  `403` on a save stops this phone keeping the list alive.

## Security

Only members read the list, through a signed session: whoever knows the
realm and the pin learns no other address. A route is an IP literal and a
port, so a list cannot send a phone to a name, a path or another server's
key; the phone checks the pin on every route. A copy of the database
gives the routes key, which can sign lists but cannot hand them to a phone
without the TLS key; whoever holds the host holds both
(threat model).
