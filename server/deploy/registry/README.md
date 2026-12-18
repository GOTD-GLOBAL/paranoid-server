# Installing the registry service

`install.sh` sets up `paranoid-registry`
([server API](../../../docs/api/server.md#paranoid-registry),
ADR-0053)
on a Debian or Ubuntu host whose public IPv4 is on a local interface. Run it
as root:

```sh
install.sh --binary ./paranoid-registry --name <name>.paranoid.global \
  --tls-key ./server.key --pin <hex> [--ip <ipv4>] [--port 38445] \
  [--standard-port 443] [--start]
```

## What it sets up

| Item | Where |
| --- | --- |
| System user | `paranoid-registry` |
| Binary | `/opt/paranoid-registry/bin/paranoid-registry` |
| TLS key and certificate | `/etc/paranoid-registry/tls/server.key`, `server.crt` |
| Configuration | `/etc/paranoid-registry/registry.env`, written whole by every run |
| Service | `paranoid-registry.service`, on `<ipv4>:<port>` (38445 unless `--port`, from 1024 on), and on port 443 of the same address with `--standard-port 443` |
| Certificate renewal | `paranoid-registry-certificate.timer`, weekly |

Each instance has a name of its own and a TLS key of its own, whose pin the
apps carry (ADR-0053, decision 3). The key comes from 1Password on the first
run and is kept; it goes with `--pin`, the 64 hex digits the apps pin (also
allowed alone, to check the installed key). A run stops, changing nothing but
perhaps installing `openssl`, `iproute2` and `curl` for these checks, when the
key is not the pinned one or differs from the installed one: a later run
never makes or replaces it.

One file is the operator's (1Password, `0640`, `root:paranoid-registry`),
read by the unit at its next start and never written by the installer:
`provider.env` with `PARANOID_REGISTRY_PROVIDER`, the project's provider (the
URL holds an access key). Without it the service follows only the public
endpoints, two of them agreeing.

If ufw is active and does not allow the service's ports, a run with
`--start`, which checks that no other program holds them, allows them with
the comment `paranoid registry`. A rule is the installer's only when ufw
shows it with that comment: a `--start` run removes such a rule of a port the
service no longer uses (`--port` changed, or `--standard-port` left out), and
a start that fails removes the rules its run added. No other rule is touched.

## The certificate

One self-signed certificate over the kept key names `IP:<ipv4>` and
`DNS:<name>`, since the apps check the name as well as the pinned key. It
lasts 825 days. Every run and every renewal checks the key and the
certificate against the kept pin (`tls/pin`). The installer and the weekly
timer make it anew when it has less than 60 days left, names other addresses
(kept in `tls/addresses`) or carries another key; the timer then has a
running service load it with `systemctl reload` (`SIGHUP`), without a
restart, and the load counts once the service is seen serving it.

## Starting, updating and checking

The service holds nothing that cannot be read again from Solana. Without
`--start` it is left stopped and disabled, and a running one is left alone.
With `--start`, a run that finds another program on one of the ports stops
before anything changes; otherwise a running service is stopped, its files
are changed, and it is started again; the other instance answers meanwhile. After a start
the installer checks every address over the pinned certificate (`GET
/health` answers `200` once the copy is fresh, `503` until then) and that the
ports are the service's own; a service that fails is stopped and disabled. It
prints the addresses, the pin and the health. From outside:

```sh
curl -sS --cacert server.crt https://<name>.paranoid.global:38445/health
```

The name has an `A` record of the host's IPv4 address and no `AAAA` record. It
is not proxied (Cloudflare "DNS only"): the service terminates TLS itself with
the pinned key, and its per-address limits must see the client.

## The provider and the public endpoints

The provider must not be the operator of any of the network's public
endpoints (ADR-0053, decision 1): the service refuses to start with a
provider whose host is one of theirs. When one of those endpoints is found to
be served by the provider, `provider.env` is removed on both hosts and both
services are restarted at once: a restart reads the whole copy anew, from the
public endpoints alone, and answers nothing until then.
