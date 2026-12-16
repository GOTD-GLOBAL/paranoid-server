# Call groups

A call group (ADR-0046) is a
group that exists for one call. Its state ([groups](groups.md#state)) has
the field `call: true`, absent from the state of any other group; the
transcript of a change of a call group ends the state with `|call`, so the
flag is signed with every change. A call group hides its history and has
at most 16 members. No change makes a group a call group or the other way
round, and a call group takes only `add` and `remove` by its administrator
and a member's own `leave`.

## On the server

A server that holds group calls holds call groups
and announces `"call_groups":"call-group-v1"` in `GET /health`; any other
announces `"call_groups":"off"` and answers a `create` of a call group
with `409 group_calls_off`. The routes are those of any group
([transport](transport.md#groups)), with these differences:

- Every member a `create` or `add` names must, besides the rules of any group,
  have a phone whose app sent `call_capable` and `call_group_capable`
  (`409 member_unsupported`) and be in fewer than 4 call groups
  (`409 group_limit`). Call groups do not count toward the 32 groups of
  an account, nor ordinary groups toward the 4. An `add` also needs every
  member who stays to have a working phone here that sent both
  (`409 member_unsupported`), and the administrator's phone to be in the
  group's open call (`409 group_change_refused` otherwise, also when no
  call is open).
- Creating a call group counts as a start of a group call toward its
  creator's 20 in an hour (`429 call_rate`); the call it then holds is
  not counted again. The server keeps the record of a creation (group ID,
  creator, time) for 24 hours, also after the group is gone: a `create`
  of a call group it holds a record of and no longer knows is
  `404 group_unknown`.
- A change whose state is not a call group's (history shown, more than 16
  members) is `400`; any other change that does not follow the rules
  above is `409 group_change_refused`.
- `send` takes only the message by which the administrator starts its
  call, and only while the group has had no call, open, over or cancelled
  (`409 call_group_refused`).
  With at most 16 members, the members are woken as for a call.
- Only the administrator cancels with `call_end` a call that has not
  started, and only while the group has had no call (`409 call_refused`
  otherwise); that is no start of its own toward the limit.
- `list` does not name a call group to a phone whose app has not sent
  `call_group_capable` (a member's replacement phone), and the message
  that starts its call reaches only phones whose app sent it.
- When its call is over or cancelled, or 2 minutes after its creation if no
  call opened in it, the server deletes the group: its chain, members,
  welcomes, stored messages with what waits for them in an inbox, their
  acceptance records and its call's row. Whatever looks at the group's
  call finds that out, and the server looks every 10 seconds; from then on
  the group is `404 group_unknown` and `list` no longer names it; `list`,
`get`, `add` and the `call_` operations look at the call of a call group
themselves and keep what they found, also when they answer with a
refusal. A call
  group whose call the server has found over or cancelled, or whose 2
  minutes have passed without a call, is unknown at once, before it is
  deleted.

`call_group_capable` is answered also on a server without group calls.

## On the phones

The core (`crates/core/src/clean_service/groups/call_group.rs`) keeps a
call group like any group, with these differences:

- `call_group_create_v1 {members, partner, verified}` signs the create
  change of a call group: this phone's nickname as its administrator, the
  directory entries of the other person of the 1:1 call (`partner`, its
  transport account, which must be among them) and of at least one more,
  at most 16 members with this phone. It has no name or picture (the
  profile `{version: 1, name: ""}`), hides its history, and is refused
  (`group_limit`) while the phone is in 4 call groups; ordinary groups
  count toward their 32 without it.
- The administrator welcomes the other person of the 1:1 call as soon as
  the server took the group. Everyone else is welcomed only after
  `call_group_ring_v1 {group, call}` named the group's call (once the 1:1
  call moved, or for someone added later): that welcome carries
  `call: {call, sent_ms, ring_end_ms}`, a ring of 45 seconds from when it
  was queued, and its envelope the wake `call`.
- A phone takes a welcome to a call group only from a contact it has a
  chat with and has not blocked; any other is dropped, and blocking the
  contact drops those it kept. The welcome's ring
  stays with the group in the view (`invite`, with `from`, the sender's
  account) until the phone asked once whether it rings. The view marks a call group with `call_group: true`; the
  engine leaves it out of every list it gives the app.
- Nothing is written in a call group: a text, reaction, edit, deletion or
  new name is refused (`call_group_refused`), and the chain allows only
  `add`, `remove` and `leave`. A call group the server no longer lists is
  forgotten whole, with what was kept for it but a welcome (it may be for
  a next membership), also one left before a restart or read anew from
  its start since (it stays known as a call group), but for the number of
  this phone's last call key, kept for the latest 16 so that a phone added
  back to the same call goes on from it; so is a group listed and never
  read that holds nothing. When its call is over, the welcomes
  that would ring for it and have not left are taken back. The other person of the 1:1 call removed
  and added back is rung like anyone added.
- The engine gives the app no group of which nothing is read or kept yet
  (no message, no call line; it may be a call group), and rings for no call of a call group by its `call`
  message.
- A phone creates no group, of either kind, while it holds 36, read or
  not (`group_limit`).

## Moving a call

A `move`, `joined` or `stay` is a control of the 1:1 call
([calls](calls.md#control-message-call-v2)) after its offer, with
`video` false. `move` carries `server` (the realm of the call group's
server, `https://...`, at most 512 bytes), `group` (its ID),
`group_call` (the ID of its call) and `attempt` (a version 4 UUID);
`joined` and `stay` carry the `attempt` they answer and none of the
others; no other control carries any of the four. The phone that moved
ends the 1:1 call with `end` and the reason `moved`.

The engine's call machine (`crates/engine/src/calls.rs`) sends and takes
these controls in a call that is connecting or connected, a `move` only
in a connected call with the camera off on both sides, and ends the call
with `moved` on either side without counting it as lost. While the call
moves it lets the group call of the move, and no other call, take the
application's one call beside it; when the 1:1 call ends, that group
call holds it alone if it took it. A control of a move that cannot be
queued fails the move, not the call. The decisions of a move are in
`crates/engine/src/call_move.rs`, as the ADR gives them: only the phone
that pressed «Add» decides, once `joined` of its own attempt came and its
own group media is connected, within 45 seconds; otherwise it sends
`stay` and leaves the group call. The other phone joins only after the
welcome to a call group of this server was checked (also before the
`move` came, in the same 1:1 call), answers `joined` once its group media is connected, leaves
on `stay`, on any other end of the 1:1 call or by itself 45 seconds after
the `move` came, and joins again on a late end `moved` if it had been let
in and the group call has not closed meanwhile. Such a rejoin is told as
`Rejoining` before the app hears of the 1:1 call's end, and lasts until
the group call's media is connected (`Moved`) or not: the group call
closed or refused the join, 20 seconds passed, the user pressed «End» of
that 1:1 call (`call_hangup` with its ID, which also leaves the group call
if it was just joined again) or another 1:1 or group call began on the
server (`Idle` with `rejoin_failed` or `rejoin_cancelled`). Until `Moved`
the app keeps that group call aside, as during a move: a rejoin given up
leaves it, also one whose media connected just then. An app ends the last
1:1 call so when a call of another server begins. When both press «Add», the attempt of the phone that started the 1:1
call wins and the other phone sends `stay` for its own.

`crates/engine/src/call_moves.rs` carries these decisions out, one task
per server taking every input of a move in order. «Add» (`call_add`, in
an app that said it takes call groups, in a connected audio call) names
the people chosen by their directory entries, each a contact with whom
both sides wrote in the 1:1 chat on this server; the engine reads the
other person's entry from the directory, signs the call group
(`call_group_create_v1`), waits until the server took it, lets its call
take the application's one call beside the 1:1 call and starts it. A
creation the attempt no longer needs stops before it signs anything; one
already signed is left to the server, which deletes the group two
minutes after it took it. Once the server took the start of its call,
the `move` goes; the phone that follows (only in an app that takes call
groups) looks at the call groups it holds whose administrator is the
other phone of the 1:1 call, and the one the `move` names is joined the
same way. Only once the 1:1 call is ended `moved` are the welcomes of the
people chosen queued (`call_group_ring_v1`). While a move is under way the group
call's microphone follows the 1:1 call's switch; the ended view of a 1:1
call carries its switch as it was at the end, which the part of the
group call the move went on in takes once the move's task handled that
end; an app that lets that group call's sound out on the end sets its
microphone from that view. After the end, `call_hangup` and `call_mute`
with the 1:1 call's ID (its generation or the ended view's) leave that
part or set its microphone; one the 1:1 call still took before its end
is not taken again. A setting of a
group call's microphone that is older than the press that set it last
(of either call) changes nothing. A phone that joins
again on a late `moved` keeps the switch as it was, or as `call_mute` of
that 1:1 call set it meanwhile; lost group media that
may come back does not count as connected. The move's view
(`set_call_move_listener`: `Adding`, `Following`, `Rejoining`, `Moved`,
`Failed` with `add_failed` or `other_adding`, with the 1:1 call's ID while
it is `Adding`, `Following` or `Rejoining`) tells the app to show and play
only the 1:1 call until it ended. Both apps offer «Add»
(Android client, iOS client).

## Ringing the people added

The phone of a person added rings by its welcome, not by the group's
`call` message. The engine (`group_call_rings` in
`crates/engine/src/groups.rs`) treats the welcome's ring like a start:
once the phone joined the group by it, it asks the server whether the
group's call is open, and the core once (`group_call_ring_v1`, which in a
call group answers only for the welcome's call). The core lets it ring
only for the call the welcome named, open and started by the group's
administrator, while the welcome's sender is the administrator's checked
phone and a contact this phone has a chat with and has not blocked, and
within the welcome's own ring (its end, with the tolerance of the
clocks); whatever the answer, the welcome rings nothing afterwards, and
the end of the call takes it back. The phone then rings as for a group
call until the welcome's ring ends, with the limits of any ring (none in
a call, none without the app listening); declining leaves the call to the
others. The app finds what to show by `call_group`: the members, its
administrator being the contact who rang (a call group is in no list).

During the call only the administrator adds more people, from the group
call screen (`call_group_add`): once the 1:1 call moved into the group,
while its phone is in the group's call, with contacts chosen as for
«Add» and not yet in the group (`call_group_member_refused`), otherwise
`group_change_refused`. Each one added is rung by its own welcome the
same way. `group_add` refuses a call group (`call_group_refused`). A
phone in the call that finds a participant it does not hold as a
member's phone (one added since it read the group) reads the group again
at once, and once it knows that phone asks it for its key, which it
dropped before. The administrator's change is signed only while its
phone is still in that call.

A phone woken for a call looks until no welcome to a call group that may
still ring waits to be taken: it rings only once the server has its
welcome acknowledged, and only in an app that takes call groups.
