# ParanoID: server

[Русский](README.ru.md)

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

Install ParanoID from [Google Play](https://play.google.com/store/apps/details?id=global.paranoid.messenger) and create an account; updates come
through Google Play.

If your phone has no Google Play or the app is not available in your country,
install the APK:

1. Open [Releases](https://github.com/GOTD-GLOBAL/paranoid-server/releases) and download `paranoid-<version>.apk`
   from the latest release.
2. Check its SHA-256, given in the release notes:
   `sha256sum paranoid-<version>.apk` (macOS: `shasum -a 256`).
3. Open the file on the phone. Android asks to allow installs from this
   source: allow it for the browser or file manager that opened the APK.
4. Start ParanoID and create an account. The app offers its own updates
   from then on.

Already have the app? Keep the build you have: the ones from Google Play and
from Releases are signed with different keys and do not install over each
other. Removing the app erases its keys, chats and list of servers, and the
recovery words bring back only the nickname
([how to switch](https://paranoid.global/en/help/android/#migrate)).

The APK requires Android 8.0 or later on a 64-bit (arm64) phone.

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

## Help us test

I would be very grateful for your help with testing.

- **Android.** The app is in Google Play, and the APK is in Releases: [how to install](#install-the-app-android).
- **iPhone.** Testing in TestFlight is invite-only for now. You can leave a request at [paranoid.global](https://paranoid.global/en/#signup).
- **Server.** You need a clean x86-64 VPS with Debian 13 or Ubuntu 24.04 and a public IPv4 address (more in the section on your own server above). The app installs the server on it by itself, with one button. Or join our test server in Germany: open this [invitation](https://paranoid.global/j#1/77.216.209.62:38444/a5c9c49df82401407105815b4eb29da06ccc7c0835be1cdecd78d72cfade487a/a19475a46e475c421494e3d87789617a) on a phone with the app. You can find me there under the nickname @advixer.

If you have a team of 20-30 people, try discussing one ordinary work task in ParanoID for a week. Start with something that has no confidential data. And if on the second day everyone goes back to their usual messenger, tell us in [Issues](https://github.com/GOTD-GLOBAL/paranoid-server/issues) what you were trying to do in ParanoID at that moment. That helps me a lot.

Found a bug, or something is missing - write there too. Please do not report vulnerabilities in Issues: use [Security → Report a vulnerability](https://github.com/GOTD-GLOBAL/paranoid-server/security/advisories/new).

## Status

ParanoID has had no independent security audit yet, so do
not use it for truly sensitive communication.

Development happens in the main (private) repository: changes of the
server arrive here after every merge, normally each as a commit of its own
with its description. Pull
requests are welcome: we carry an accepted change over, crediting its author,
and it comes back here in the next commit. Report bugs in
[Issues](https://github.com/GOTD-GLOBAL/paranoid-server/issues). Do not report vulnerabilities in Issues: use
[Security → Report a vulnerability](https://github.com/GOTD-GLOBAL/paranoid-server/security/advisories/new).

## License

[GNU AGPL-3.0](https://github.com/GOTD-GLOBAL/paranoid-server/blob/main/LICENSE). Whoever changes this server and runs it as a
service for other people must publish their changes.
