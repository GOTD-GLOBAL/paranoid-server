# App builds

How an app learns that a newer build of it is out, and that it must be updated
(ADR-0087). The
release commands write the file (release);
the engine reads it (`AppUpdates`, `crates/engine/src/app_updates.rs`). The iPhone app
opens `AppUpdates` (iOS); the Android app does not yet.

## The file

`https://paranoid.global/updates/apps.json` is at most 8 KiB of UTF-8 JSON, the same
for every app: an object with `schema` (1) and, for each place a build of the app is
installed from, up to three names.

| Name | Value |
| --- | --- |
| `<place>` | the newest build the place serves to everyone it serves |
| `<place>_required` | the lowest build the place still allows |
| `<place>_required_signature` | 128 lower-case hexadecimal digits: the Ed25519 signature of that requirement |

`<place>` is `play`, `appgallery`, `testflight`, `appstore` or `site`. A build is its
release's number, a whole number from 1 to 999999999. A reader passes over every name
it does not know. A file that is larger, is no such object, has another `schema`, or
gives a place a number of another form is not used at all, nor is one that writes one of its own names twice.

## The signature

The project's update key signs the bytes

```text
"ParanoID required build <place> <number>"
```

in ASCII, the number in decimal without leading zeros, nothing after it. The engine
carries the public half (`crates/engine/update-key.pem`). A required number without a
valid signature for its own place is passed over, and the rest of the file counts. The
text begins unlike any other the key signs ([server builds](server-builds.md#the-signature)).

## Reading it

- The request goes straight to the site over HTTPS with the public certificate
  authorities, without redirects. It carries no cookie, identifier, account, build
  number or place.
- The site is asked again after 12 hours at the earliest, whatever came of the request;
  only when its name was not found or nobody took the connection, after an hour. The time is saved before the
  request goes out, so a restart of the app does not shorten it; while it cannot be saved,
  nothing is asked. A failure is silent. The
  engine has no timer of its own: the app calls `check` at its start, when it comes to the
  foreground and when the phone runs it in the background.
- The newest builds are those of the last file that was read, so a place that is no
  longer named has no newer build. Of each place's required numbers the highest one
  seen stays, whatever a later file says.
- What is kept is in the app's sealed storage. While that cannot be opened, nothing is
  asked and nothing is said.

## What the app shows

`AppUpdate` says it for the app's own place and build; a number is there only while it
is above the app's own.

| Field | The app |
| --- | --- |
| `known` | false while the storage cannot be opened: leaves what it shows as it is |
| `required` | shows a page that cannot be closed instead of every other page; its one button opens the place |
| `newest`, `card` | shows the card «An update is out» with «Update» and «Later» (`later` hides it for a day) |
| `notify` | posts one local notification, then calls `told`: once for each newer build, and for a required one at once and then each day |

`notify` stays until `told`, so the app reads it, posts and calls `told` on one thread at a
time, or two of its checks would post the same notification. With `known` true and `newest` and
`required` both absent the app takes down the card and the
notification.
