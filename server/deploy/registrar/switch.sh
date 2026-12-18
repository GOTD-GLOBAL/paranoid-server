#!/usr/bin/env bash
# Moves the nickname registrar out of the chat server on the same host into the
# installed, stopped `paranoid-registrar` and retires that chat server (ADR-0049,
# decision 6). Run as root on the host, one phase at a time:
#
#   switch.sh check      read only: everything the window needs is in place
#   switch.sh switch     the window: drain, retire the chat server, copy the ledger
#                        with a row check, start the registrar and check it
#   switch.sh rollback   before `delete` only: stop the registrar, copy back what it
#                        signed, bring the chat server back and check it
#   switch.sh delete     after the registrar is checked from outside: delete the
#                        chat server's data and its relay; no copy is kept
#   switch.sh firewall   remove the chat server's and relay's ufw openings; 38444 stays
#
# Exactly one registrar signs at a time: `switch` drains the chat server's registrar
# (SIGUSR1, then `registrar drained` in its journal) and stops it before the ledger is
# copied and `paranoid-registrar` starts. Nicknames, recovery-word changes and profile
# photos wait during the window (apps show an error and the user tries again);
# messages and calls on other servers do not. The window runs no package manager:
# the registrar was installed beforehand without `--start`.
set -euo pipefail
export LC_ALL=C

CHAT=paranoid-server.service
CHAT_PG=paranoid-postgres.service
# The chat server's units, installed as files in /etc/systemd/system: they are retired
# by moving them (and their drop-ins) aside, which `rollback` undoes.
CHAT_UNITS=(paranoid-server.service paranoid-certificate.timer paranoid-certificate.service
            paranoid-turn.service)
REG=paranoid-registrar.service
UNITS=/etc/systemd/system
CHAT_ENV=/etc/paranoid/identity.env
CHAT_CERT=/etc/paranoid/tls/server.crt
REG_ENV=/etc/paranoid-registrar/registrar.env
REG_CERT=/etc/paranoid-registrar/tls/server.crt
RPC_ENV=/etc/paranoid/rpc.env
CHAT_DATA=/var/lib/paranoid
NAME=registrar.paranoid.global
PROGRAM=4BQETct7DY1b7NYdBtpdEFQfVXXgdKtn6RVF31SZQzFK
TABLES=(registrar_signed registrar_profile_signed)
# Root's own state, outside every service's tree: it holds the retired unit files.
STATE=/var/lib/paranoid-switch
RETIRED=$STATE/units
log() { printf '%s %s\n' "$(date -u +%H:%M:%S)" "$*"; }
die() { log "STOP: $*"; exit 1; }
[ "$(id -u)" = 0 ] || die "run as root"
# own_dir DIR: DIR exists as a real directory of root's that only root can write.
own_dir() {
  install -d -m 0700 -o root -g root "$1"
  [ ! -L "$1" ] && [ "$(stat -c '%u %a' "$1")" = "0 700" ] || die "$1 is not root's own directory"
}

envval() { grep -m1 "^$2=" "$1" | cut -d= -f2-; }
chat_sql() { sudo -u paranoid psql "$(envval "$CHAT_ENV" PARANOID_DATABASE_URL)" -v ON_ERROR_STOP=1 -Atq "$@"; }
reg_sql() { sudo -u paranoid-registrar psql "$(envval "$REG_ENV" PARANOID_DATABASE_URL)" -v ON_ERROR_STOP=1 -Atq "$@"; }
count() { "$1" -c "SELECT count(*) FROM public.$2"; }
# The registrar's address is the one it was installed with, which must be the chat
# server's: installed builds reach the registrar there (ADR-0049, decision 4).
BIND=$(envval "$REG_ENV" PARANOID_BIND)
IP=${BIND%:*} PORT=${BIND##*:}
[ -n "$IP" ] && [ -n "$PORT" ] || die "no PARANOID_BIND in $REG_ENV"

prop() { systemctl show -p "$2" --value "$1"; }
invocation() {
  local id; id=$(prop "$1" InvocationID)
  [ -n "$id" ] || die "$1 has no running instance"
  printf '%s' "$id"
}
mainpid() {
  local pid; pid=$(prop "$1" MainPID)
  [ -n "$pid" ] && [ "$pid" != 0 ] || die "$1 has no main process"
  printf '%s' "$pid"
}
# logged INVOCATION PATTERN: that run of a unit has logged a line matching.
logged() {
  local out
  out=$(journalctl _SYSTEMD_INVOCATION_ID="$1" -o cat --no-pager) || return 1
  grep -q -- "$2" <<<"$out"
}
# drained INVOCATION: waits up to 300 s for `registrar drained`, said only after SIGUSR1.
drained() {
  for _ in $(seq 1 300); do
    logged "$1" '^registrar drained' && return 0
    sleep 1
  done
  return 1
}
# stopped UNIT: not running and not enabled, or not installed at all.
stopped() {
  local state file
  state=$(prop "$1" ActiveState) && file=$(prop "$1" UnitFileState) || return 1
  case "$state" in inactive|failed) ;; *) return 1 ;; esac
  case "$file" in disabled|static|"") ;; *) return 1 ;; esac
}
# answers CERT HOST: a GET of a registrar route over the pinned certificate is 405.
answers() {
  local code=000
  for _ in $(seq 1 50); do
    code=$(curl --noproxy '*' -sS -o /dev/null -w '%{http_code}' --max-time 3 --cacert "$1" \
      --resolve "$NAME:$PORT:$IP" "https://$2:$PORT/v4/registrar/prepare" 2>/dev/null || true)
    [ "$code" = 405 ] && return 0
    sleep 0.2
  done
  return 1
}
crt_pin() { openssl x509 -in "$1" -pubkey -noout | openssl pkey -pubin -outform DER | sha256sum | cut -d' ' -f1; }
# owns_port UNIT: the unit's main process listens on the registrar's address.
owns_port() {
  local listening; listening=$(ss -Htlnp "src $IP:$PORT")
  grep -q "pid=$(mainpid "$1")," <<<"$listening"
}
retire() {
  own_dir "$STATE"; own_dir "$RETIRED"
  local u
  for u in "$@"; do
    [ -e "$UNITS/$u" ] || continue
    systemctl disable --now "$u" >/dev/null 2>&1 || true
    stopped "$u" || die "$u could not be confirmed stopped and disabled"
    mv "$UNITS/$u" "$RETIRED/"
    [ ! -d "$UNITS/$u.d" ] || mv "$UNITS/$u.d" "$RETIRED/"
  done
  systemctl daemon-reload
  for u in "$@"; do
    [ "$(prop "$u" LoadState)" = not-found ] || die "$u is still known to systemd"
  done
}
unretire() {
  local u
  for u in "$@"; do
    [ ! -e "$RETIRED/$u" ] || mv "$RETIRED/$u" "$UNITS/"
    [ ! -d "$RETIRED/$u.d" ] || mv "$RETIRED/$u.d" "$UNITS/"
  done
  systemctl daemon-reload
}

# Recovery-word changes requested on chain and not finished: a pending request whose
# owner could not cancel or finish it while no registrar answers.
pending_words() {
  python3 -I - "$RPC_ENV" "$PROGRAM" <<'PY'
import base64, json, struct, sys, time, urllib.request
env, program = sys.argv[1], sys.argv[2]
line = next(l for l in open(env) if l.startswith("PARANOID_REGISTRY_RPC="))
url = line.split("=", 1)[1].strip().strip('"').split(",")[0]
body = {"jsonrpc": "2.0", "id": 1, "method": "getProgramAccounts", "params": [program,
        {"encoding": "base64", "commitment": "confirmed", "filters": [{"dataSize": 160}],
         "dataSlice": {"offset": 107, "length": 40}}]}
req = urllib.request.Request(url, json.dumps(body).encode(), {"Content-Type": "application/json"})
answer = json.load(urllib.request.urlopen(req, timeout=60))
if "error" in answer or not isinstance(answer.get("result"), list):
    sys.exit("the RPC did not list the name records")
pending = 0
for record in answer["result"]:
    data = base64.b64decode(record["account"]["data"][0])
    if any(data[:32]):
        since = struct.unpack("<q", data[32:40])[0]
        print("pending words change", record["pubkey"], "requested",
              time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(since)))
        pending += 1
print(len(answer["result"]), "name records,", pending, "pending words changes")
sys.exit(1 if pending else 0)
PY
}

check() {
  systemctl is-active -q "$CHAT" || die "$CHAT is not running"
  logged "$(invocation "$CHAT")" 'registrar drains on SIGUSR1' \
    || die "the running chat server does not drain on SIGUSR1"
  owns_port "$CHAT" || die "the chat server does not listen on $IP:$PORT, the registrar's address"
  [ "$(prop "$REG" LoadState)" = loaded ] || die "$REG is not installed"
  stopped "$REG" || die "$REG is running or enabled"
  # The registrar serves the key the apps pin, the chat server's.
  local pin; pin=$(cat /etc/paranoid-registrar/tls/pin)
  [ "$(crt_pin "$REG_CERT")" = "$pin" ] || die "the registrar's certificate is not over the kept pin"
  [ "$(crt_pin "$CHAT_CERT")" = "$pin" ] || die "the chat server's key is not the registrar's pin"
  [ -f /etc/paranoid-registrar/ledger-created ] || die "the registrar's ledger is not created"
  [ -x /opt/paranoid-registrar/bin/paranoid-registrar ] || die "paranoid-registrar is not installed"
  local t columns
  for t in "${TABLES[@]}"; do
    columns="SELECT string_agg(column_name||':'||data_type, ',' ORDER BY ordinal_position)
             FROM information_schema.columns WHERE table_schema='public' AND table_name='$t'"
    [ "$(chat_sql -c "$columns")" = "$(reg_sql -c "$columns")" ] || die "$t differs between the two databases"
    [ "$(count reg_sql "$t")" = 0 ] || die "$t in the registrar's database is not empty"
    log "$t: $(count chat_sql "$t") rows to copy"
  done
  pending_words || die "a recovery-word change is pending on chain: wait until it is finished or cancelled"
  log "ready for the switch"
}

# drain_registrar: a running `paranoid-registrar` honours the blockhashes it handed
# out before it is stopped (bounded wait); never signals a PID it cannot name.
drain_registrar() {
  local inv pid
  systemctl is-active -q "$REG" || return 0
  if inv=$(prop "$REG" InvocationID) && pid=$(prop "$REG" MainPID) && [ -n "$inv" ] \
      && [ -n "$pid" ] && [ "$pid" != 0 ] && logged "$inv" 'registrar drains on SIGUSR1' \
      && kill -USR1 "$pid" 2>/dev/null && drained "$inv"; then
    return 0
  fi
  # Stopping it now could break requests holding its blockhashes: only on the word.
  [ "${STOP_UNDRAINED:-}" = yes ] && { log "the registrar is not drained; stopping it (STOP_UNDRAINED)"; return 0; }
  return 1
}
# A registrar that has not passed its checks does not keep running, also when this
# script is interrupted (Restart=always would keep it up).
unchecked() {
  trap - EXIT INT TERM HUP
  # Blockhashes it may have handed out are honoured first, as at any stop.
  drain_registrar || log "the registrar could not be drained; stopping it anyway"
  systemctl disable --now "$REG" >/dev/null 2>&1 || true
  stopped "$REG" || die "the registrar failed its checks and could NOT be confirmed stopped"
  die "the registrar failed its checks or the script was interrupted; it is stopped: run rollback"
}
start_registrar() {
  trap unchecked EXIT INT TERM HUP
  systemctl start "$REG" || true
  if ! { answers "$REG_CERT" "$IP" && answers "$REG_CERT" "$NAME" && systemctl is-active -q "$REG" \
      && owns_port "$REG" && systemctl enable "$REG" >/dev/null; }; then
    unchecked
  fi
  trap - EXIT INT TERM HUP
}

switch() {
  local inv pid t
  inv=$(invocation "$CHAT")
  check
  [ "$(invocation "$CHAT")" = "$inv" ] || die "the chat server restarted during the check"
  pid=$(mainpid "$CHAT")
  own_dir "$STATE"
  log "draining the chat server's registrar (pid $pid)"
  kill -USR1 "$pid"
  drained "$inv" || die "no 'registrar drained' within 300 s: run rollback, which restarts the chat server"
  [ "$(invocation "$CHAT")" = "$inv" ] || die "the chat server restarted while draining: run rollback"
  # Its last answers may still be in the socket's buffer: it has no graceful stop.
  sleep 10
  # A words change signed with a blockhash handed out before the drain may have landed.
  if ! pending_words; then
    systemctl restart "$CHAT"
    die "a recovery-word change became pending; the chat server is restarted and serves again"
  fi
  [ "$(invocation "$CHAT")" = "$inv" ] || die "the chat server restarted after the drain: run rollback"
  log "retiring the chat server, its certificate renewal and its relay"
  retire "${CHAT_UNITS[@]}"
  # From here on the registrar's tables hold only what this switch copied (check found
  # them empty), so rollback may empty them again.
  touch "$STATE/copying"
  for t in "${TABLES[@]}"; do
    count chat_sql "$t" >"$STATE/$t.rows"
    sudo -u paranoid pg_dump -d "$(envval "$CHAT_ENV" PARANOID_DATABASE_URL)" --data-only \
      --table="public.$t" | reg_sql --single-transaction -f -
    [ "$(count reg_sql "$t")" = "$(cat "$STATE/$t.rows")" ] \
      || die "$t: $(count reg_sql "$t") rows copied of $(cat "$STATE/$t.rows"): run rollback"
    log "$t: $(cat "$STATE/$t.rows") rows copied and counted"
  done
  # From here on the registrar may sign: rollback copies back what it signed.
  touch "$STATE/started"
  start_registrar
  touch "$STATE/switched"
  log "switched: the registrar answers at https://$IP:$PORT and https://$NAME:$PORT;"
  log "check both from outside, have a phone's request signed (set a profile photo),"
  log "then: SIGNED_FROM_PHONE=yes $0 delete"
}

rollback() {
  [ ! -f "$STATE/deleting" ] || die "the chat server's data is (being) deleted; there is nothing to go back to"
  local t
  drain_registrar || die "the registrar could not be confirmed drained; STOP_UNDRAINED=yes stops it anyway"
  systemctl disable --now "$REG" >/dev/null 2>&1 || true
  stopped "$REG" || die "$REG could not be confirmed stopped and disabled"
  unretire "${CHAT_UNITS[@]}"
  systemctl start "$CHAT_PG"
  # Before the registrar was started it signed nothing: its database is not needed,
  # and may be the very thing that failed.
  if [ -f "$STATE/started" ]; then
    for t in "${TABLES[@]}"; do
      # What the registrar signed meanwhile goes back; rows both have are kept as they are.
      reg_sql -c "COPY public.$t TO STDOUT" \
        | chat_sql --single-transaction -c "CREATE TEMP TABLE back (LIKE public.$t)" \
            -c "COPY back FROM STDIN" \
            -c "INSERT INTO public.$t SELECT * FROM back ON CONFLICT (digest) DO NOTHING" >/dev/null
      reg_sql -c "COPY (SELECT digest FROM public.$t) TO STDOUT" \
        | chat_sql -c "CREATE TEMP TABLE back (digest TEXT)" -c "COPY back FROM STDIN" \
            -c "SELECT count(*) FROM back b WHERE NOT EXISTS
                  (SELECT 1 FROM public.$t t WHERE t.digest = b.digest)" >"$STATE/$t.missing"
      [ "$(tail -1 "$STATE/$t.missing")" = 0 ] || die "$t: rows of the registrar are missing in the chat server"
      log "$t: $(count chat_sql "$t") rows in the chat server"
    done
  fi
  # A restart, not a start: a chat server left drained by a broken switch serves again.
  # Its relay and certificate renewal come back after it and do not hold it up.
  systemctl enable "$CHAT" >/dev/null
  systemctl restart "$CHAT"
  answers "$CHAT_CERT" "$IP" || die "the chat server does not answer at https://$IP:$PORT"
  logged "$(invocation "$CHAT")" 'registrar enabled' || die "the chat server runs without its registrar"
  local u
  for u in paranoid-turn.service paranoid-certificate.timer; do
    case "$(prop "$u" LoadState)" in
      loaded) ;;
      not-found) continue ;;
      *) log "$u does not load: restore it by hand"; continue ;;
    esac
    systemctl enable --now "$u" >/dev/null || log "could not start $u: start it by hand"
  done
  # Only now, with every row back and the chat server serving, is the registrar's
  # copy emptied, both tables at once, ready for the next switch.
  if [ -f "$STATE/copying" ]; then
    reg_sql --single-transaction -c "TRUNCATE public.registrar_signed, public.registrar_profile_signed" \
      || log "could not empty the registrar's ledger: empty both tables before the next switch"
  fi
  rm -f "$STATE/started" "$STATE/copying"
  rm -f "$STATE/switched"
  log "rolled back: the chat server serves the registrar again"
}

delete() {
  [ -f "$STATE/switched" ] || die "run switch first"
  { systemctl is-active -q "$REG" && systemctl is-enabled -q "$REG"; } || die "$REG is not running and enabled"
  [ "$(prop "$CHAT" LoadState)" = not-found ] || die "$CHAT is still installed"
  # The GETs of `switch` show the entrance, not that signing works: a real request
  # from a phone (a profile photo, a nickname) must have succeeded through it first.
  [ "${SIGNED_FROM_PHONE:-}" = yes ] || die "set SIGNED_FROM_PHONE=yes once a phone's request was signed"
  log "deleting the chat server's data and relay"
  touch "$STATE/deleting"
  retire "$CHAT_PG"
  touch "$STATE/deleted"
  rm -rf --one-file-system "${CHAT_DATA:?}/pgdata" "${CHAT_DATA:?}/paranoid-run"
  rm -rf /etc/paranoid-turn /etc/paranoid/turn.secret
  log "deleted: $CHAT_DATA/pgdata, $CHAT_DATA/paranoid-run, the relay's secrets"
}

firewall() {
  [ -f "$STATE/deleted" ] || die "run delete first"
  # The chat server's and the relay's openings, by their comments; the registrar's stays.
  local n status
  while :; do
    status=$(ufw status numbered)
    n=$(grep -v " $PORT/tcp" <<<"$status" \
      | sed -nE '/# (paranoid-single-host-v1:|paranoid voice relay|ParanoID authorized private alpha)/{s/^\[ *([0-9]+)\].*/\1/p}' \
      | sed -n 1p)
    [ -n "$n" ] || break
    ufw --force delete "$n" >/dev/null
  done
  grep -qE "^$PORT/tcp +ALLOW +Anywhere" <<<"$(ufw status)" || die "the opening of $PORT/tcp is gone"
  ufw status verbose
}

case "${1:-}" in
  check|switch|rollback|delete|firewall) "$1" ;;
  *) echo "usage: $0 check|switch|rollback|delete|firewall" >&2; exit 2 ;;
esac
