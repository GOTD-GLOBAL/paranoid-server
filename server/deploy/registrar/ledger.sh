#!/usr/bin/env bash
# Copies of the nickname registrar's ledger (ADR-0049): backups off the host, and the
# copy a move carries from the old host to the new one. Run as root on a host installed
# by install.sh in this directory (README.md):
#
#   ledger.sh setup --offsite <user>@<host> --known-host '<known_hosts line>'
#                   --recipient <age1...> [--port 23] [--keep-days 7]
#                   the backup's configuration and SSH key; prints the public key the
#                   storage must accept. Backups do not start yet
#   ledger.sh enable        installs and starts the backup timer (every 30 minutes)
#   ledger.sh backup        (the timer) a copy of the ledger as it is, checked in a
#                   throwaway cluster, encrypted to the recipient and sent off the host;
#                   copies older than --keep-days are deleted there
#   ledger.sh list          the copies off the host, oldest first
#   ledger.sh fetch <name> <out>   one copy off the host, still encrypted
#   ledger.sh leave <out>   a move, on the old host: drains the registrar, stops and
#                   disables it and its backups, then writes the checked ledger to <out>
#   ledger.sh restore <copy> [--identity <age identity file>]
#                   on a host installed without --start: loads a copy into the empty
#                   ledger, in one transaction that checks the rows; the registrar
#                   stays stopped
#
# A move to another host, exactly one registrar signing at any time:
#   1. new host: install.sh without --start (key, pin and keypair from 1Password, the
#      operator's rpc.env and limits.env);
#   2. old host: ledger.sh leave <file>; nothing signs from here until step 4. To go
#      back instead: systemctl enable --now paranoid-registrar and, if it had backups,
#      paranoid-registrar-backup.timer (the ledger is untouched);
#   3. new host: ledger.sh restore <file> (copied over, e.g. with scp);
#   4. new host: install.sh --start; the DNS record of the name; both addresses checked
#      from outside (README.md). While builds that know only the IP address are in use,
#      the address moves along or the move waits (ADR-0049, decision 4);
#   5. new host: ledger.sh setup (the storage accepts its new key), then enable.
# A lost host: first make sure the old registrar cannot answer any more (the host is off
# at its provider). Then step 1; setup; list; fetch <newest> <file>; restore <file>
# --identity <age identity from 1Password>; step 4; enable. Backups are enabled only
# after the restore: a copy of the new, empty ledger would pass for the newest. What
# the lost registrar signed after the newest copy (at most about 40 minutes when every
# backup ran: `last-backup` says when the last one was sent) is missing from the ledger
# and counts again against the day's limits. A profile change it signed in that time
# may then be signed again for the same serial while the first one's blockhash is still
# valid: the profile program takes only the record's serial plus one, so at most one
# lands and the other costs a failed transaction's fee. This is the one exception to
# signing once per serial (docs/protocol/profile.md), accepted for a lost host only.
#
# A copy is a tar of `registrar_signed.csv` and `registrar_profile_signed.csv` (both
# tables of one snapshot, as CSV, which any PostgreSQL version reads), `rows` (each
# table's row count, counted after loading them into a throwaway cluster) and `taken`
# (seconds since 1970, UTC). It holds public keys, digests and times, nothing secret; a
# backup is still encrypted, and only the age identity kept in 1Password reads it.
set -euo pipefail
umask 077
export LC_ALL=C

# Under a scratch root, run by its own user, in server/tests/registrar_ledger.rs.
ROOT=${PARANOID_LEDGER_TEST_ROOT:-}
USER_NAME=paranoid-registrar
ETC=$ROOT/etc/paranoid-registrar
BASE=$ROOT/var/lib/paranoid-registrar
SOCK=$BASE/paranoid-run/socket
CONF_DIR=$ETC/backup
CONF=$CONF_DIR/backup.env
KEY=$CONF_DIR/offsite_key
KNOWN=$CONF_DIR/known_hosts
WORK=$ROOT/var/lib/paranoid-registrar-backup
UNITS=$ROOT/etc/systemd/system
SELF=$ROOT/usr/local/sbin/paranoid-registrar-ledger
# The installer's lock: no install.sh (and so no --start) runs while a copy is loaded.
INSTALL_LOCK=$ROOT/run/lock/paranoid-registrar-install.lock
REG=paranoid-registrar.service
TIMER=paranoid-registrar-backup.timer
TABLES=(registrar_signed registrar_profile_signed)
declare -A COLUMNS=(
  [registrar_signed]="digest,master,at"
  [registrar_profile_signed]="digest,record,serial,photo,at,last_valid"
)
COPY_RE='^registrar-[0-9]{8}T[0-9]{6}Z\.tar\.age$'
PART_RE='^registrar-[0-9]{8}T[0-9]{6}Z\.tar\.age\.part$'
log() { printf '%s %s\n' "$(date -u +%H:%M:%S)" "$*" >&2; }
die() { log "STOP: $*"; exit 1; }
[ -n "$ROOT" ] || [ "$(id -u)" = 0 ] || die "run as root"

# as_reg CMD...: as the registrar's user, the only one its database lets in (in the
# test, the user running it).
as_reg() {
  if [ -n "$ROOT" ]; then "$@"; else runuser -u "$USER_NAME" -- "$@"; fi
}
PGBIN=""
pgbin() {
  if [ -z "$PGBIN" ]; then
    local v; v=$(cat "$BASE/pgdata/PG_VERSION" 2>/dev/null) || die "no ledger cluster in $BASE/pgdata"
    PGBIN=${PARANOID_LEDGER_TEST_PGBIN:-/usr/lib/postgresql/$v/bin}
  fi
  printf '%s' "$PGBIN"
}
# psql_on SOCKETDIR ARGS...: psql on the database `registrar` behind SOCKETDIR; the
# throwaway cluster's own superuser `ledger` is let in by its socket alone, which only
# the registrar's user reaches.
psql_on() {
  local sock=$1 who=(); shift
  [ "$sock" != "${TMP:-}/sock" ] || who=(-U ledger)
  as_reg "$(pgbin)/psql" -h "$sock" "${who[@]}" -d registrar -X -v ON_ERROR_STOP=1 -Atq "$@"
}
# rows_of SOCKETDIR: each table's name and row count, or the script stops.
rows_of() {
  local t n
  for t in "${TABLES[@]}"; do
    n=$(psql_on "$1" -c "SELECT count(*) FROM public.$t") || die "cannot count $t"
    [[ "$n" =~ ^[0-9]+$ ]] || die "no count of $t"
    printf '%s %s\n' "$t" "$n"
  done
}
ledger_up() {
  [ -S "$SOCK/.s.PGSQL.5432" ] || die "the ledger's PostgreSQL is not running"
  local t has
  for t in "${TABLES[@]}"; do
    has=$(psql_on "$SOCK" -c "SELECT to_regclass('public.$t') IS NOT NULL") || die "cannot read the ledger"
    [ "$has" = t ] || die "the ledger has no table $t"
  done
}
prop() { systemctl show -p "$2" --value "$1"; }
# stopped: the registrar is confirmed not running and not enabled.
stopped() {
  local state file
  state=$(prop "$REG" ActiveState) && file=$(prop "$REG" UnitFileState) || return 1
  case "$state" in inactive|failed) ;; *) return 1 ;; esac
  case "$file" in disabled|"") ;; *) return 1 ;; esac
}
install_lock() {
  # /run/lock is the system's; only the test's scratch root needs it made.
  [ -z "$ROOT" ] || mkdir -p "$(dirname "$INSTALL_LOCK")"
  exec 8>>"$INSTALL_LOCK"
  flock -n 8 || die "the installer or another ledger.sh is running"
}

# Everything temporary lives in one directory of root's, removed when the script ends,
# with a throwaway cluster in it that only the registrar's user reaches.
TMP="" OWN="" DRAINING=0
cleanup() {
  [ -z "$OWN" ] || rm -rf "$OWN"
  drop_tmp
  # A drain cannot be taken back: a registrar left drained and running signs nothing
  # new, so one that `leave` signalled and did not stop is restarted.
  if [ "$DRAINING" = 1 ]; then
    log "the move did not get past the drain; restarting the registrar so that it serves again"
    systemctl restart "$REG" || log "the restart failed: systemctl restart $REG"
  fi
}
drop_tmp() {
  [ -n "$TMP" ] || return 0
  if [ -f "$TMP/pg/postmaster.pid" ]; then
    as_reg "$(pgbin)/pg_ctl" -D "$TMP/pg" -m immediate -s stop >/dev/null 2>&1 || true
  fi
  rm -rf "$TMP"
  TMP=""
}
trap cleanup EXIT
trap 'exit 130' INT TERM HUP
workdir() {
  install -d -m 0711 "$WORK"
  TMP=$(mktemp -d "$WORK/run.XXXXXX")
  chmod 0711 "$TMP"
}
# A directory the registrar's user writes (psql's output files) and root reads.
reg_dir() {
  install -d -m 0700 "$1"
  [ -n "$ROOT" ] || chown "$USER_NAME:$USER_NAME" "$1"
}
throwaway() {
  reg_dir "$TMP/pg"; reg_dir "$TMP/sock"
  as_reg "$(pgbin)/initdb" -D "$TMP/pg" -U ledger --auth-local=trust --auth-host=reject --no-locale -E UTF8 >/dev/null
  as_reg "$(pgbin)/pg_ctl" -D "$TMP/pg" -w -s -l "$TMP/sock/log" \
    -o "-k $TMP/sock -c listen_addresses= -c unix_socket_permissions=0700 -c fsync=off" start >/dev/null
  as_reg "$(pgbin)/createdb" -h "$TMP/sock" -U ledger registrar
}
# load_sql DIR CHECKED: SQL that loads the tables' CSV files from DIR in one transaction
# and, when CHECKED, fails it unless each table then holds the rows of DIR/rows.
load_sql() {
  local dir=$1 checked=$2 t n
  echo "BEGIN;"
  for t in "${TABLES[@]}"; do
    printf "\\\\copy public.%s(%s) FROM '%s/%s.csv' WITH (FORMAT csv)\n" "$t" "${COLUMNS[$t]}" "$dir" "$t"
  done
  if [ "$checked" = 1 ]; then
    # Exactly one count for each table, or nothing is committed.
    local -A want=()
    while read -r t n || [ -n "$t" ]; do
      if ! [[ "$n" =~ ^[0-9]+$ ]] || [ -z "${COLUMNS[$t]:-}" ] || [ -n "${want[$t]:-}" ]; then
        die "the copy's rows file is damaged"
      fi
      want[$t]=$n
    done <"$dir/rows"
    for t in "${TABLES[@]}"; do
      [ -n "${want[$t]:-}" ] || die "the copy's rows file has no count of $t"
      printf "DO \$\$BEGIN IF (SELECT count(*) FROM public.%s) <> %s THEN RAISE EXCEPTION 'rows of %s differ from the copy'; END IF; END\$\$;\n" "$t" "${want[$t]}" "$t"
    done
  fi
  echo "COMMIT;"
}

# take OUT: a copy of the ledger as it is now, checked in a throwaway cluster.
take() {
  local out=$1 t
  ledger_up
  workdir
  reg_dir "$TMP/copy"
  # Both tables of one snapshot, written by psql as the registrar's user.
  {
    echo "BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY;"
    for t in "${TABLES[@]}"; do
      printf "\\\\copy (SELECT %s FROM public.%s ORDER BY digest) TO '%s/%s.csv' WITH (FORMAT csv)\n" \
        "${COLUMNS[$t]}" "$t" "$TMP/copy" "$t"
    done
    echo "COMMIT;"
  } | psql_on "$SOCK" -f - || die "cannot read the ledger"
  date -u +%s >"$TMP/copy/taken"
  # The check: the ledger's own table definitions, the files loaded, the rows counted.
  as_reg "$(pgbin)/pg_dump" -h "$SOCK" -d registrar --schema-only --no-owner --no-privileges \
    --table=public.registrar_signed --table=public.registrar_profile_signed >"$TMP/schema.sql" \
    || die "cannot read the ledger's tables"
  throwaway
  psql_on "$TMP/sock" -f - <"$TMP/schema.sql" >/dev/null || die "the check could not lay out the tables"
  load_sql "$TMP/copy" 0 | psql_on "$TMP/sock" -f - || die "the copy does not load"
  rows_of "$TMP/sock" >"$TMP/copy/rows"
  tar -C "$TMP/copy" -cf "$out.part" registrar_signed.csv registrar_profile_signed.csv rows taken
  mv -f "$out.part" "$out"
  log "copy checked: $(tr '\n' ' ' <"$TMP/copy/rows")"
  drop_tmp
}

# sftp_batch: runs the sftp commands on stdin against the off-site storage.
sftp_batch() {
  sftp -q -b - -i "$KEY" -P "$PORT" -o BatchMode=yes -o IdentitiesOnly=yes \
    -o StrictHostKeyChecking=yes -o "UserKnownHostsFile=$KNOWN" -o ConnectTimeout=30 "$OFFSITE"
}
load_conf() {
  [ -f "$CONF" ] || die "no backup configuration: run ledger.sh setup"
  # shellcheck disable=SC1090
  . "$CONF"
  if [ -z "${OFFSITE:-}" ] || [ -z "${PORT:-}" ] || [ -z "${RECIPIENT:-}" ] || [ -z "${KEEP_DAYS:-}" ]; then
    die "$CONF is incomplete"
  fi
}
# remote_files: every name in the storage's folder; the script stops when it cannot list.
remote_files() {
  local listing
  listing=$(printf 'ls -1\n' | sftp_batch) || die "cannot list the off-site storage"
  sed 's#.*/##' <<<"$listing" | sort
}
remote_copies() {
  local names; names=$(remote_files)
  grep -E "$COPY_RE" <<<"$names" || true
}

backup() {
  load_conf
  install -d -m 0700 "$CONF_DIR"
  exec 9>>"$CONF_DIR/lock"
  flock -n 9 || die "another backup is running"
  local name names cutoff old=() file
  name=registrar-$(date -u +%Y%m%dT%H%M%SZ).tar.age
  workdir; OWN=$TMP; TMP=""
  take "$OWN/ledger.tar"
  age -r "$RECIPIENT" -o "$OWN/$name" "$OWN/ledger.tar"
  printf 'put %s %s.part\nrename %s.part %s\n' "$OWN/$name" "$name" "$name" "$name" | sftp_batch >/dev/null \
    || die "the copy could not be sent"
  rm -rf "$OWN"; OWN=""
  date -u +%s >"$WORK/last-backup"
  log "backup $name sent"
  # Copies, and uploads that never finished, are named by their UTC time: the ones
  # older than KEEP_DAYS go.
  cutoff=registrar-$(date -u -d "-$KEEP_DAYS days" +%Y%m%dT%H%M%SZ)
  names=$(remote_files)
  while read -r file; do
    [ -n "$file" ] || continue
    if [[ "$file" =~ $COPY_RE || "$file" =~ $PART_RE ]] && [[ "$file" < "$cutoff" ]]; then
      old+=("$file")
    fi
  done <<<"$names"
  if [ "${#old[@]}" -gt 0 ]; then
    printf 'rm %s\n' "${old[@]}" | sftp_batch >/dev/null || die "old copies could not be deleted"
    log "deleted ${#old[@]} copies older than $KEEP_DAYS days"
  fi
}

list() { load_conf; remote_copies; }
fetch() {
  [ $# = 2 ] || die "fetch <name> <out>"
  [[ "$1" =~ $COPY_RE ]] || die "not a copy's name: $1"
  load_conf
  workdir
  printf 'get %s %s\n' "$1" "$TMP/$1" | sftp_batch >/dev/null || die "cannot fetch $1"
  mv -- "$TMP/$1" "$2"
  log "fetched $1 to $2"
}

# drain: a running registrar first stops handing out blockhashes and honours the ones
# it handed out (`registrar drained`), as at every planned stop (README).
drain() {
  local inv pid
  inv=$(prop "$REG" InvocationID) || die "cannot read $REG"
  pid=$(prop "$REG" MainPID) || die "cannot read $REG"
  if [ -z "$inv" ] || [ -z "$pid" ] || [ "$pid" = 0 ]; then die "$REG has no running instance"; fi
  journalctl _SYSTEMD_INVOCATION_ID="$inv" -o cat --no-pager | grep -q '^registrar drains on SIGUSR1' \
    || die "the running registrar has not said that it drains on SIGUSR1"
  log "draining the registrar (pid $pid)"
  DRAINING=1
  kill -USR1 "$pid"
  for _ in $(seq 1 300); do
    if journalctl _SYSTEMD_INVOCATION_ID="$inv" -o cat --no-pager | grep -q '^registrar drained'; then
      [ "$(prop "$REG" InvocationID)" = "$inv" ] || die "the registrar restarted while draining"
      return 0
    fi
    sleep 1
  done
  die "no 'registrar drained' within 300 s; the registrar is still running"
}
leave() {
  [ $# = 1 ] || die "leave <out>"
  install_lock
  local state; state=$(prop "$REG" ActiveState) || die "cannot read $REG"
  case "$state" in
    inactive|failed) ;;
    active) drain ;;
    *) die "the registrar is $state" ;;
  esac
  systemctl disable --now "$REG" >/dev/null || true
  stopped || die "the registrar could not be confirmed stopped and disabled"
  DRAINING=0
  # Copies of a ledger that no longer signs must not pass for the newest: the timer
  # goes, and a backup it already started is stopped.
  if [ -f "$UNITS/$TIMER" ]; then
    systemctl disable --now "$TIMER" >/dev/null
    systemctl stop paranoid-registrar-backup.service >/dev/null
    case "$(prop paranoid-registrar-backup.service ActiveState)" in
      inactive|failed) ;;
      *) die "a backup of this host is still running" ;;
    esac
  fi
  log "the registrar and its backups are stopped and disabled; nothing signs on this host"
  take "$1"
  log "the copy for the new host is $1; to return here instead: systemctl enable --now $REG"
}

restore() {
  local copy="" identity=""
  while [ $# -gt 0 ]; do
    case "$1" in
      --identity) [ $# -ge 2 ] || die "--identity <file>"; identity=$2; shift 2 ;;
      *) [ -z "$copy" ] || die "restore <copy> [--identity <file>]"; copy=$1; shift ;;
    esac
  done
  if [ -z "$copy" ] || [ ! -f "$copy" ]; then die "restore <copy> [--identity <file>]"; fi
  install_lock
  stopped || die "the registrar must be installed stopped and disabled (install.sh without --start)"
  ledger_up
  local t n
  for t in "${TABLES[@]}"; do
    n=$(psql_on "$SOCK" -c "SELECT count(*) FROM public.$t") || die "cannot read $t"
    [ "$n" = 0 ] || die "$t is not empty: a copy is loaded only into the empty ledger of a new installation"
  done
  workdir
  reg_dir "$TMP/copy"
  local encrypted=0
  [ "$(head -c 21 "$copy")" != "age-encryption.org/v1" ] || encrypted=1
  if [ "$encrypted" = 1 ]; then
    [ -n "$identity" ] || die "an encrypted backup needs --identity (1Password)"
    age -d -i "$identity" -o "$TMP/copy.tar" "$copy" || die "cannot decrypt the copy"
  else
    [ -z "$identity" ] || die "--identity given, but the copy is not encrypted"
    cp "$copy" "$TMP/copy.tar"
  fi
  tar -C "$TMP/copy" -xf "$TMP/copy.tar" registrar_signed.csv registrar_profile_signed.csv rows taken \
    || die "not a copy of the ledger"
  [ -n "$ROOT" ] || chown -R "$USER_NAME:$USER_NAME" "$TMP/copy"
  local taken age_h
  taken=$(cat "$TMP/copy/taken")
  [[ "$taken" =~ ^[0-9]+$ ]] || die "the copy has no time"
  age_h=$(( ($(date -u +%s) - taken) / 3600 ))
  log "the copy was taken $(date -u -d "@$taken" '+%Y-%m-%d %H:%M UTC'), $age_h h ago"
  # Loaded and checked in one transaction: on any difference the ledger stays empty.
  load_sql "$TMP/copy" 1 | psql_on "$SOCK" -f - || die "the copy was not loaded; the ledger is unchanged"
  log "restored and checked: $(rows_of "$SOCK" | tr '\n' ' ')"
  [ "$age_h" -lt 24 ] || log "the copy is older than a day: it holds none of the last day's limits"
  log "the registrar is still stopped: start it with install.sh --start"
}

setup() {
  local offsite="" known="" recipient="" port=23 keep=7
  while [ $# -gt 0 ]; do
    [ $# -ge 2 ] || die "argument without a value: $1"
    case "$1" in
      --offsite) offsite=$2 ;;
      --known-host) known=$2 ;;
      --recipient) recipient=$2 ;;
      --port) port=$2 ;;
      --keep-days) keep=$2 ;;
      *) die "unknown argument: $1" ;;
    esac
    shift 2
  done
  [[ "$offsite" =~ ^[a-z0-9_-]+@[a-z0-9.-]+$ ]] || die "--offsite <user>@<host>"
  [[ "$recipient" =~ ^age1[02-9ac-hj-np-z]{58}$ ]] || die "--recipient takes an age public key"
  [[ "$port" =~ ^[0-9]{1,5}$ ]] || die "--port is not a number"
  [[ "$keep" =~ ^[1-9][0-9]?$ ]] || die "--keep-days is not a number of days"
  [[ "$known" =~ ^[^#[:space:]]+\ (ssh-ed25519|ecdsa-sha2-nistp256|ssh-rsa)\ [A-Za-z0-9+/=]+$ ]] \
    || die "--known-host takes one known_hosts line (ssh-keyscan) of the storage"
  [ -f "$ETC/ledger-created" ] || die "the registrar is not installed here (install.sh)"
  if ! command -v age >/dev/null || ! command -v sftp >/dev/null; then
    apt-get -o DPkg::Lock::Timeout=900 install -y -qq age openssh-client >/dev/null
  fi
  # age itself checks the key, its checksum included, before anything is written.
  age -r "$recipient" -o /dev/null </dev/null 2>/dev/null || die "--recipient is not a valid age public key"
  install -d -m 0700 "$CONF_DIR"
  printf 'OFFSITE=%s\nPORT=%s\nRECIPIENT=%s\nKEEP_DAYS=%s\n' "$offsite" "$port" "$recipient" "$keep" >"$CONF"
  printf '%s\n' "$known" >"$KNOWN"
  [ -f "$KEY" ] || ssh-keygen -q -t ed25519 -N '' -C "paranoid-registrar-backup" -f "$KEY"
  log "the storage must accept this key (the subaccount's .ssh/authorized_keys):"
  cat "$KEY.pub"
  log "then, once the ledger is the one to keep: ledger.sh enable"
}

enable() {
  load_conf
  install -D -m 0755 "${BASH_SOURCE[0]}" "$SELF"
  cat >"$UNITS/paranoid-registrar-backup.service" <<EOF
[Unit]
Description=ParanoID registrar ledger backup off the host
After=paranoid-registrar-postgres.service network-online.target
Wants=network-online.target
[Service]
Type=oneshot
ExecStart=$SELF backup
TimeoutStartSec=15min
EOF
  # Every 30 minutes, at most 5 minutes late: two copies are at most 35 minutes apart.
  cat >"$UNITS/$TIMER" <<EOF
[Unit]
Description=Backup of the ParanoID registrar ledger every 30 minutes
[Timer]
OnCalendar=*:00/30
RandomizedDelaySec=5min
Persistent=true
[Install]
WantedBy=timers.target
EOF
  systemctl daemon-reload
  systemctl enable --now "$TIMER" >/dev/null
  log "backups enabled; the first now: systemctl start paranoid-registrar-backup.service"
}

[ $# -ge 1 ] || die "usage: ledger.sh setup|enable|backup|list|fetch|leave|restore (see the head of this file)"
command=$1; shift
case "$command" in
  setup) setup "$@" ;;
  enable) [ $# = 0 ] || die "enable takes no arguments"; enable ;;
  backup) [ $# = 0 ] || die "backup takes no arguments"; backup ;;
  list) list ;;
  fetch) fetch "$@" ;;
  leave) leave "$@" ;;
  restore) restore "$@" ;;
  *) die "unknown command: $command" ;;
esac
