# Installing a registrar relay

`install.sh` sets up `paranoid-registrar-relay`
([server API](../../../docs/api/server.md#paranoid-registrar-relay),
ADR-0093)
on a Debian or Ubuntu host whose public IPv4 is on a local interface. Run it
as root:

```sh
install.sh --binary ./paranoid-registrar-relay --pin <hex> [--ip <ipv4>] [--start]
```

## What it sets up

| Item | Where |
| --- | --- |
| System user | `paranoid-registrar-relay` |
| Binary | `/opt/paranoid-registrar-relay/bin/paranoid-registrar-relay` |
| Mark of the installation | `/opt/paranoid-registrar-relay/install-started` |
| Configuration | `/etc/paranoid-registrar-relay/relay.env`, written whole by every run |
| Service | `paranoid-registrar-relay.service`, on `<ipv4>:38444` |

The first run makes the mark before the account. A host that has the account
but not the mark was not set up by this installer, and the installer changes
nothing there: the relay would run as an account somebody else made.

A relay holds no key, no certificate and no data, so there is nothing to
bring from 1Password and nothing to back up. `--pin` is the pin the apps
carry for the registrar, a public value: the installer uses it only to check
that the registrar answers this host directly before anything changes, and
through the relay after a start. Both checks are the relay's own
(`paranoid-registrar-relay check`), which takes the registrar's key and
certificate as the apps do. A host the registrar does not answer is not
given a relay.

The installer neither reads nor changes the host's firewall, and its checks
run on the host itself: they do not show that phones can reach the relay.
Open `38444/tcp` to everybody in the host's firewall and its provider's, and
check from another host (below) before the address goes into the name's
records.

## Starting, updating and checking

Without `--start`, the relay is left stopped and disabled, and a running one
is not touched. With `--start` it starts only if no other program holds port
38444, and is enabled only once the registrar answers through it; a relay that fails is stopped and disabled. An update is the same run
with the new binary: the running relay is stopped, which gives the
connections in progress 15 seconds to end, and started anew.

From another host, the same check the installer makes says whether the
registrar answers through the relay as an app would see it (exit code 0):

```sh
paranoid-registrar-relay check <hex> <ipv4>:38444
```

## Adding, moving and removing a relay

By ADR-0093 (decision 2) phones find relays by the records of
`registrar-relay.paranoid.global`, one IPv4 address (A record) or two and
no IPv6 address: a relay listens on IPv4 alone. Builds with that
decision look the name up when they cannot reach the registrar directly;
earlier builds do not know it, and its records change nothing for them.

- **Adding or moving:** install and start the relay on the new host, then
  put its address into the name's records. When moving, take the old address
  out of the records, wait for the record's lifetime, and remove the old
  relay.
- **Removing:** take the address out of the records, wait for the record's
  lifetime, then on the host:

  ```sh
  systemctl disable --now paranoid-registrar-relay.service
  rm -r /etc/systemd/system/paranoid-registrar-relay.service \
    /etc/paranoid-registrar-relay /opt/paranoid-registrar-relay
  systemctl daemon-reload
  userdel paranoid-registrar-relay
  ```

  and remove the firewall rule of `38444/tcp` that was added for it.

Nothing on the registrar changes for any of these.
