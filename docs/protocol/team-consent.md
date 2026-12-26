# ParanoID Team consent (`team_consent`)

A `team_consent` is a [PlainV1](messaging.md#plaintext-plainv1) message
kind that carries ParanoID Team's question whether a person's messages may
go to OpenAI for sorting, and the person's taps on its «Yes» and «No»
buttons
(ADR-0035, The bot
7). Code: `crates/core/src/team_consent_v1.rs`,
`crates/engine/src/team_consent.rs`.

## Body

One of:

- a **request**, from a phone: `{openai: true|false}`, a tap; `{}`, a
  question for the state; or `{ask: true}`, a question that also has the
  team ask again. A tap never asks;
- an **answer**, from the team: `{openai: true|false|null, applied:
  <ID>|null, ask?: <ID>}`, the state the team holds for the sender's
  account (`null` for none), the ID of the last tap it stored from that
  account, and the ID of its own text that asks.

IDs are canonical version 4 UUIDs. Any other shape is
`invalid_team_consent`; an unknown field, `ask: null` or a body that is
not an object (a list) is `invalid_plaintext`, or `unsupported_message`
where it reads as the body of another kind. The core takes either from any contact this phone has
a channel with (`unknown_team_consent_peer` otherwise) and does not know
which contact is the team: the engine does, and shows nothing of any
other.

Like a [`signal_key`](messaging.md#signal-key), a `team_consent` is not a
history entry, gets no receipt, keeps no row in the replay ledger, makes no
conversation and asks for no push wake (`wake: none`); from a blocked
contact it is refused. An app version without it refuses it as
`invalid_plaintext`.

## Client state

Each conversation keeps, in the view's dialog as `team_consent` (null
until either side sent one):

- `tap`: the person's last tap sent there, `{id, openai, serial}`, with
  the serial the engine gave that choice;
- `asking`: this phone's question that waits for its answer, `{id,
  at_ms}`;
- `answer`: the contact's newest answer, `{openai, applied}`, which
  replaces the one before;
- `asks`: the IDs of the contact's texts that ask, as its answers named
  them, the newest last, at most 16: an answer without `ask` keeps them,
  and one with `ask` first drops those no longer shown here (deleted, its
  deletion taken by the server, or never had);
- `heard`: the contact sent a request at least once;
- `their_taps`: the contact's taps not taken yet, oldest first, each `{id,
  openai, after}`, where `after` is the ID of the contact's newest message
  in the history when the tap came (absent if none; a message deleted here
  keeps its place as a tombstone), so the team knows which messages came
  before the tap. At most 32 are kept: when full, the oldest «yes» goes,
  or with none the oldest «no», so a withdrawal not taken yet is never
  lost;
- `question`: the contact's questions not taken yet, as one, `{id, ask}`:
  the newest ID, and whether any of them asked again.

The dialog's `wrote` says that the person wrote a text or an attachment
there (one deleted since counts): only then does the contact know this
phone's account.

## Operations

- `team_consent_tap_v1 {account, openai, serial}` queues a tap;
- `team_consent_ask_v1 {account, again, now_ms}` queues `{ask: true}` with
  `again` and `{}` otherwise, unless a question waits (below);
- `team_consent_answer_v1 {account, openai, applied, ask}` queues an
  answer, only to a contact that sent a request (`team_consent_unheard`
  otherwise): an app version without `team_consent` would refuse it;
- `team_consent_taken_v1 {account, ids}` drops the kept taps and question
  whose IDs it names, so newer ones stay.

A `team_consent` reaches the contact in the order in which the person wrote
and tapped, also where the messages go to several devices
([devices](devices.md#sending)): written while a message waits for the
contact's devices, it waits its turn behind that message, and a message
written after a tap goes after the tap. So the `after` of a tap names the
messages the person had written by then, and no later one, with one
exception: a file queued after a tap that still waits its turn goes before
it where more than 32 envelopes would wait for the tap, or the tap would
stand more than 32 positions past the oldest of them, since the contact's
phone keeps 40 keys of messages it has not had.

At most one question per conversation waits: while `asking` is set,
`team_consent_ask_v1` queues nothing, until the contact's answer comes,
the server refuses the question (`refused_v2`) or ten minutes of the
client's clock passed since it was queued (a clock that went back ends the
wait too; without a clock on either side only the answer or a refusal
does).

## The engine

The engine's team is the conversation linked to the nickname
`paranoidteam` and proved with its latest key and record
(`Servers::is_team`). It sends only on live routes through which the
person wrote to the team, since only there does the team know the account,
each through the membership its state was read from; a route that fails
does not stop the others.

- `Servers::team_consent_tap` keeps the choice as the person's newest, with
  a serial one above the last, in the slot `team_consent`
  (`{"version":1,"serial":n,"openai":b}`), and sends it as a tap on each
  such route.
- `Servers::team_consent_ask` sends a question on each: `{ask: true}`
  where no asking text is left (none named, or each named one deleted or
  not in the conversation) and `{}` elsewhere, or with `only_again`, after
  a message to the team, `{ask: true}` only. When the newest choice is
  «No», a route whose last tap carried a lower serial, or carried this
  «No» but no answer named it in `applied` yet, gets that «No» as a tap
  instead, with its serial, whose answer carries the state: so a route
  the person writes through after withdrawing learns it, and a «No» the
  team refused (a snapshot full there) goes again; one still in the outbox
  is not queued twice. A question after a message to the team counts that
  route only once the message is queued: a text at once, an attachment
  when its upload finished, since `wrote` comes only then. A «Yes» is never
  handed on: consent is given on each server by a tap there, and a choice
  that could not be kept never lets an earlier «Yes» out. Taps and
  questions go one at a time, so a question never hands a route an older
  choice after a newer tap; an unreadable slot sends nothing.
- `Servers::team_consent` gives each conversation with the team its state:
  the last answered state, the last tap and whether the answer's `applied`
  names it, and the asking texts left that the buttons go under.

The bot takes requests with `Engine::team_consent_requests` (each
account's taps in order with their `after`, and its question) and
`team_consent_heard`; `team_message_order` gives the IDs of the account's
messages in the order they came, those deleted on the bot included (not
the tombstone of one that never came, which `after` never names either),
to place each `after` among them. It answers with `answer_team_consent` and
drops what it answered with `take_team_consent`.

The apps follow this (Android client, iOS client).

## The bot

The bot (`crates/engine/src/bin/team-bot/`, `serve::take_requests`) reads
the requests after it listed the messages of a pass and again right before
it hands reports to the model, and at start before it writes the state
(the engine drops what was answered on the first pass). The withdrawals of
every new «no» are published first; then per account, in the order the
taps came:

- the last «no» is stored as the account's state (also stopping what was
  queued for the model); the taps before it are never applied and are
  dropped from the engine together with it;
- the «yes» taps after it wait until every message of the account up to
  the first one's `after` (every message listed, when `after` is not among
  them) was dealt with, looked for in the pass's list and in one read after
  the requests; then the last one is stored: a report dealt with while a
  «yes» waited stays unread;
- each stored tap is confirmed with a text in the account's language
  (`consent_yes` or `consent_no`, under which the buttons go), followed by
  an answer naming the tap in `applied` and the text in `ask`; a «no» is
  confirmed, by its text or any answer that says «no», once nothing of
  the account is being read;
- a question is answered with the state stored, and one that asks again
  with the question alone as a text, which its answer names; while a «yes»
  waits, the question waits with it.

Texts go in the language the account's texts in that pass told last, else
the one kept for it.

The acknowledgement of a report asks while the account's state is not
«yes», and then an answer naming it follows. Every answer goes after its
text, to an account `team_consent_heard` names only; an answer the engine
did not take is tried again without sending the text twice. While reading
by the model is off (`MODEL_READING`), the bot stores no tap and asks
nobody: the requests an account has waiting get one answer `{openai:
null, applied: null}` together.
