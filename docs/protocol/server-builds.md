# Server builds

How a build of the server is described and signed when it is published apart from the apps
(ADR-0096). The
release command writes these files (release). No
app reads them yet: an app installs the build it carries.

## The files

A build has a number, the one in `server/RELEASE`, and two files:

- `paranoid-server-<N>.tgz`, the payload: a gzip tar archive of `install.sh` and
  `paranoid-server` for x86-64 Linux, at most 32 MiB, the same an app carries;
- `paranoid-server-<N>.json`, its description.

Each place that serves builds also serves `server.json`, a copy of the description of the
newest build it has:

- `https://github.com/GOTD-GLOBAL/paranoid-server/releases/download/server-newest/server.json`,
  with the build's files under `.../releases/download/server-<N>/`;
- `https://paranoid.global/updates/server/server.json`, with the build's files beside it.

A place never replaces `server.json` with the description of an earlier build, or with
another description of the same number.

## The description

At most 256 KiB of UTF-8 JSON: an object with exactly these names, none written twice.

| Name | Value |
| --- | --- |
| `schema` | the number 1 |
| `signed` | a text: the signed fields, themselves JSON (below) |
| `signature` | 128 lower-case hexadecimal digits: the Ed25519 signature |

The text of `signed` is a JSON object with exactly these names, none written twice:

| Name | Value |
| --- | --- |
| `build` | the build's number, a positive whole number |
| `payload_size` | the payload's size in bytes, at most 32 MiB |
| `payload_sha256` | the payload's SHA-256, 64 lower-case hexadecimal digits |
| `installer` | the number of the agreement between the engine and `install.sh` (`server/INSTALLER`): the steps the installer logs, the host checks they share and the arguments it is started with |
| `app` | the lowest release of the app that the build serves in full (`server/APP`) |
| `news` | the entries of `server/NEWS.json`, at least one, the last one this build's: each an object of exactly `release` (a number), `new` and `breaks`, and each of those two an object of exactly `en` and `ru`, lists of texts |

Every number is a whole number from 1 to 999999999.

## The signature

The project's update key
(ADR-0087, point 5) signs
the bytes

```text
"ParanoID server build" || 0x0A || the UTF-8 bytes of `signed`
```

where the bytes of `signed` are the text as the description gives it, after JSON's own
escapes are undone and with nothing else changed. A reader checks the signature over those
bytes first and reads the fields only then, so no canonical form of JSON is needed. The
first line keeps the signature from being one of anything else the key signs.

A description is used only with a valid signature, and a payload only when its size and
SHA-256 are the described ones; where either came from does not matter.
