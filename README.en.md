# ParanoID: server

[Русский](README.md)

ParanoID is a messenger where anyone can run their own server with one
button. A family uses such a server instead of a group in a public messenger,
and a team keeps its work conversations on a server it owns. People join a
server only by an invitation from its administrator.

This repository opens the source code of the **server part**, so that anyone
can see what happens on a server: what it stores, what it sees and what it
does not. The Android and iPhone apps are not part of it.

## What is inside

| Path | Contents |
| --- | --- |
| `server/` | The ParanoID server: Rust (axum, sqlx, rustls) over PostgreSQL 16 |
| `crates/key-protocol/` | Protocol code shared with the apps: keys, signatures, message formats |
| `deploy/one-touch/install.sh` | The installer the app runs on a new server at the press of a button |
| `docs/api/server.md` | The server's API and configuration |
| `docs/protocol/` | Protocol specifications and test vectors |

Messages and calls are end-to-end encrypted on the devices: the server stores
and forwards conversations encrypted and cannot read them. It does see
metadata: who its members are, who writes to whom and when. Reports are the
exception: when a member reports messages, the messages they chose reach the
administrator as plain text and are kept for 90 days.

## Install the app (Android)

1. Open [Releases](https://github.com/GOTD-GLOBAL/paranoid-server/releases) and download `paranoid-<version>.apk`
   from the latest release.
2. Check its SHA-256, given in the release notes:
   `sha256sum paranoid-<version>.apk` (macOS: `shasum -a 256`).
3. Open the file on the phone. Android asks to allow installs from this
   source: allow it for the browser or file manager that opened the APK.
4. Start ParanoID and create an account. The app offers its own updates
   from then on.

Requires Android 8.0 or later on a 64-bit (arm64) phone.

## Your own server with one button

You need a clean x86-64 VPS (not ARM) with Ubuntu 24.04 or Debian 13 and its
own public IPv4 address. A home computer behind a router does not work.

1. In the app, tap "Start my own server" and enter the server's IP address,
   login and password from your hosting provider.
2. The app connects over SSH, runs `deploy/one-touch/install.sh` and installs
   PostgreSQL, the ParanoID server, a voice relay (coturn) and a firewall.
3. When it finishes you are the server's administrator and can invite
   people, one by one or with a group link.

A server installed from the app is closed: its administrator is set during
the installation. The installer can also be run by hand; its options are
described at the top of the file. A new server installed without `--admin`
or `--admin-if-none` is **open**: anyone who knows its address can join it.
A later run without them keeps the administrator set before.

## Build the server from source

```sh
cd server
cargo build --release --locked
```

Requires Rust 1.98, and PostgreSQL 16 to run. Configuration is described in
[docs/api/server.md](https://github.com/GOTD-GLOBAL/paranoid-server/blob/main/docs/api/server.md).

## Status

ParanoID is a late alpha. It has had no independent security audit, so do
not use it for truly sensitive communication.

This repository is updated automatically from the main (private) repository
after every change. Pull requests are not accepted here; report bugs in
[Issues](https://github.com/GOTD-GLOBAL/paranoid-server/issues). Do not report vulnerabilities in Issues: use
[Security → Report a vulnerability](https://github.com/GOTD-GLOBAL/paranoid-server/security/advisories/new).

## License

[GNU AGPL-3.0](https://github.com/GOTD-GLOBAL/paranoid-server/blob/main/LICENSE). Whoever changes this server and runs it as a
service for other people must publish their changes.
