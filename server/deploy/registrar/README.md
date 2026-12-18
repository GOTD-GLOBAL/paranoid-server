# Installing the nickname registrar

`install.sh` sets up `paranoid-registrar`
([server API](../../../docs/api/server.md#paranoid-registrar),
ADR-0049)
on a Debian or Ubuntu host whose public IPv4 is on a local interface. Run it
as root:

```sh
install.sh --binary ./paranoid-registrar --name registrar.paranoid.global \
  --tls-key ./server.key --pin <hex> --registrar-keypair ./registrar.json \
  [--ip <ipv4>] [--start]
```

## What it sets up

| Item | Where |
| --- | --- |
| System user | `paranoid-registrar` |
| Binary | `/opt/paranoid-registrar/bin/paranoid-registrar` |
| TLS key and certificate | `/etc/paranoid-registrar/tls/server.key`, `server.crt` |
| Registrar keypair | `/etc/paranoid-registrar/registrar.json` |
| Configuration | `/etc/paranoid-registrar/registrar.env`, written whole by every run |
| Ledger database | PostgreSQL of its own (`paranoid-registrar-postgres.service`), data in `/var/lib/paranoid-registrar/pgdata`, Unix socket only, database `registrar` |
| Service | `paranoid-registrar.service`, on `<ipv4>:38444` |
| Certificate renewal | `paranoid-registrar-certificate.timer`, weekly |

The TLS key is the key the apps pin, and the registrar keypair is the
registrar key of the registry program: both come from 1Password on the first
run and are kept. The key goes with `--pin`, the 64 hex digits the apps pin
for the registrar's realm (also allowed alone, to check the installed key).
The keypair must be a Solana keypair file (a JSON array of 64 numbers from 0
to 255); whether it is the program's registrar key is checked when the
registrar starts. A run stops, changing nothing but perhaps installing
`openssl` and `iproute2` for these checks, when the key is not the pinned
one or a key or keypair given differs from the installed one: a later run
never makes or replaces either. The installer never deletes data. It lays
the ledger out once (`create-ledger`, mark `ledger-created` in
`/etc/paranoid-registrar`); a later run that finds the cluster or the
database missing stops until it is restored, and the registrar itself does
not start without both ledger tables. An existing cluster keeps its PostgreSQL
version. The distribution's own PostgreSQL service is left alone: the registrar's
cluster has its own directory and socket and no TCP.

Two optional files are the operator's (1Password, `0640`,
`root:paranoid-registrar`), read by the unit at its next start and never
written by the installer: `rpc.env` with `PARANOID_REGISTRY_RPC` (the URL
holds an access key) and `limits.env` with the two `PARANOID_REGISTRAR_PER_*`
limits.

If ufw is active and does not allow `38444/tcp`, the installer allows it. It does not set up the second entrance on port 443.

## The certificate

One self-signed certificate over the kept key names `IP:<ipv4>` and
`DNS:<name>`, since the apps check the name as well as the pinned key. It
lasts 825 days. The first run keeps the pin (`tls/pin`); every run and every
renewal checks the key and the certificate against it. The installer and the
weekly timer make it anew when it has less than 60 days left, names other
addresses (kept in `tls/addresses`) or carries another key; the timer then
has a running registrar load it with `systemctl reload` (`SIGHUP`), without a
restart; the load counts once the registrar is seen serving the new
certificate (until then it is owed, `tls/reload-owed`, and the next run pays it).

## Starting, updating and checking

Without `--start`, the registrar is left stopped and disabled, ready for a
switch. With `--start` it is started only if no other program holds port
38444, and enabled only once it has passed the checks below. A running
registrar is never changed under it: the installer refuses to run then. An
update drains and stops it as below, then runs the installer with `--start`.
That exactly one registrar signs is the procedure's to ensure (below).

After a start, the installer checks both addresses over the pinned
certificate (a `GET` of a registrar route answers `405`) and that the port is
the service's own; a registrar that fails is stopped and disabled. It prints
both addresses and the pin. From outside:

```sh
curl -sS -o /dev/null -w '%{http_code}\n' --cacert server.crt \
  https://registrar.paranoid.global:38444/v4/registrar/prepare
```

The name has an `A` record of the host's IPv4 address and no `AAAA` record,
since the registrar listens on IPv4 only. It is not proxied (Cloudflare
"DNS only"): the registrar terminates TLS itself with the pinned key, and its
per-address limits must see the client.

## Stopping and moving

Exactly one registrar signs at a time. A move first runs the installer on
the new host without `--start`. The old registrar is then drained
(`SIGUSR1` once its journal has said `registrar drains on SIGUSR1`, then
`registrar drained`), stopped and disabled; its `registrar` database is
copied (`pg_dump --data-only`) into the new host's, and the rows of `registrar_signed`
and `registrar_profile_signed` counted on both sides; then the installer runs
with `--start`, the DNS record changes, and both addresses are checked from
outside. While builds that know only the IP address are in use, the
registrar keeps that address (ADR-0049, decision 4).
