#!/usr/bin/env bash
# ParanoID one-touch server installer (RFC-0027 identity-v3, private Devnet test scope).
#
# Run as root on a fresh Ubuntu 24.04+/Debian 13+ host whose public IPv4 is assigned to
# a local interface. Installs PostgreSQL (private Unix socket only), the ParanoID server,
# a coturn voice relay, a ufw firewall and a limit on SSH password guessing (fail2ban); the
# server, the database and the relay run as dedicated system users.
#
#   install.sh --binary ./paranoid-server [--ip 203.0.113.10] [--registrar-keypair ./registrar.json]
#
# --registrar-keypair installs the Solana keypair of the nickname registrar (ADR-0026): the
# server then approves and pays for nickname registrations. Only the project's own server
# has that key. It is kept across runs like the TLS key.
#
# Idempotent and non-destructive: a second run upgrades the binary and restarts services,
# but NEVER re-initializes the database, regenerates the TLS key (the app pins it) or the
# TURN secret. It never deletes data. Prints the public connection descriptor last.
set -euo pipefail
umask 077

# >>> arguments (crates/engine/tests/install.rs runs this block with a stand-in server binary)
# ADMIN_MODE: empty (no administrator option), "set" (--admin) or "if-none" (--admin-if-none).
# ADMIN_KEY: the public administration key of that administrator (--admin-key, ADR-0028).
# TRIAL: until when a trial server admits new members, in Unix seconds (--trial-until, #439).
# DATABASE: the database of a server moved here (--database, a pg_dump of move.sh).
BINARY="" IP="" REGISTRAR="" ADMIN="" ADMIN_MODE="" ADMIN_KEY="" TRIAL="" TRIAL_SET="" DATABASE=""
while [ $# -gt 0 ]; do
  [ $# -ge 2 ] || { echo "argument without a value: $1" >&2; exit 2; }
  case "$1" in
    --binary) BINARY="$2"; shift 2 ;;
    --ip) IP="$2"; shift 2 ;;
    --registrar-keypair) REGISTRAR="$2"; shift 2 ;;
    --admin) ADMIN="$2"; ADMIN_MODE=set; shift 2 ;;
    --admin-if-none) ADMIN="$2"; ADMIN_MODE=if-none; shift 2 ;;
    --admin-key) ADMIN_KEY="$2"; shift 2 ;;
    --trial-until) TRIAL="$2"; TRIAL_SET=1; shift 2 ;;
    --database) [ -n "$2" ] || { echo "--database names no file" >&2; exit 2; }; DATABASE="$2"; shift 2 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done
[ -n "$BINARY" ] && [ -f "$BINARY" ] || { echo "--binary <paranoid-server> required" >&2; exit 2; }
[ -z "$DATABASE" ] || [ -f "$DATABASE" ] || { echo "--database names no file" >&2; exit 2; }
# Seconds the server reads as a positive 64-bit number: at most 18 digits, no leading zero.
# `off` is the operator's word that the trial is over (release 25 or later).
if [ -n "$TRIAL_SET" ] && ! [[ "$TRIAL" =~ ^([1-9][0-9]{0,17}|off)$ ]]; then
  echo "--trial-until takes Unix seconds or off" >&2; exit 2
fi
# The administration key signs the administrator's commands to the root helper: 64
# lowercase hex digits, and only together with the administrator it belongs to.
if [ -n "$ADMIN_KEY" ]; then
  case "$ADMIN_KEY" in *[!0-9a-f]*) echo "--admin-key takes 64 lowercase hex digits" >&2; exit 2 ;; esac
  [ "${#ADMIN_KEY}" = 64 ] || { echo "--admin-key takes 64 lowercase hex digits" >&2; exit 2; }
  [ -n "$ADMIN_MODE" ] || { echo "--admin-key needs --admin or --admin-if-none" >&2; exit 2; }
fi
# The file itself, also when it is named without a directory: never a program of the
# same name on PATH.
case "$BINARY" in /*) ;; *) BINARY="$PWD/$BINARY" ;; esac
if [ -n "$ADMIN_MODE" ]; then
  # The same check the server makes when it starts: a canonical owner address of 32 bytes.
  # Made here, before anything on the host changes; an empty value is not an omission.
  # A binary that is not executable (the app's payload is packed without that bit) is run
  # from a private copy and stays as it is. The copy lies beside the binary, in the
  # directory the payload was unpacked to, not in the temporary directory, which a host
  # may mount noexec.
  CHECKER="$BINARY"
  if [ ! -x "$BINARY" ]; then
    CHECKER=$(mktemp -p "$(dirname "$BINARY")" .paranoid-server-check.XXXXXX)
    cp "$BINARY" "$CHECKER"
    chmod 0700 "$CHECKER"
  fi
  # A binary that does not run here is another failure than a bad address.
  ADMIN_OK=unknown
  if "$CHECKER" voice-turn-capabilities >/dev/null 2>&1; then
    ADMIN_OK=no
    if [ -n "$ADMIN" ] && "$CHECKER" check-administrator "$ADMIN" >/dev/null 2>&1; then ADMIN_OK=yes; fi
  fi
  if [ "$CHECKER" != "$BINARY" ]; then rm -f "$CHECKER"; fi
  [ "$ADMIN_OK" != unknown ] || { echo "the server binary does not run on this host" >&2; exit 3; }
  [ "$ADMIN_OK" = yes ] || { echo "an administrator option takes an owner address" >&2; exit 2; }
  # A closed server is somebody's own; the registrar is the project's open server.
  [ -z "$REGISTRAR" ] || { echo "an administrator and --registrar-keypair exclude each other" >&2; exit 2; }
fi
# <<< arguments
[ "$(id -u)" = 0 ] || { echo "run as root" >&2; exit 2; }
# Whoever started the run (the helper's update) may name a file that tells it whether the
# run came to change the server: `unchanged` from here, `changed` from the line below
# that replaces the binary. A starter that reads neither word takes the server for changed.
[ -z "${PARANOID_INSTALL_CHANGES:-}" ] || echo unchanged > "$PARANOID_INSTALL_CHANGES"
PORT=38444
BASE=/var/lib/paranoid
RUN="$BASE/paranoid-run"      # name must start with "paranoid-" (server guard)
SOCK="$RUN/socket"
ETC=/etc/paranoid
# One run at a time reads the server's configuration and changes the server, whoever
# started it (the app's installer job, the helper's update or an operator at a shell): an
# installed server's lock is taken before its addresses are read and held to the end of
# the run, so that no run writes back an older choice over another's. A first installation
# has nothing to read; its configuration block takes the lock itself.
# The lock of a move (move.sh) comes first on every path, here as there: move.sh holds it
# for the run it starts and says so.
if [ -z "${PARANOID_MOVE_LOCKED:-}" ]; then
  exec 8>>/var/lib/paranoid-move.lock
  flock 8
fi
IDENTITY_LOCKED=""
if [ -d "$ETC" ]; then
  exec 7>>"$ETC/identity.lock"
  flock 7
  IDENTITY_LOCKED=1
fi
# >>> one line (crates/engine/tests/install.rs runs this block)
# The configuration is kept line by line (below), so each setting stands on one line: a
# value that goes on after a backslash or inside quotes to the next line, as systemd
# would read it, stops the run here, before anything of the server changes.
if [ -f "$ETC/identity.env" ] && awk '
    /\\[ \t]*$/ { bad = 1 }
    match($0, /^[ \t]*[A-Za-z_][A-Za-z0-9_]*[ \t]*=[ \t]*/) {
      value = substr($0, RSTART + RLENGTH); sub(/[ \t]+$/, "", value); quote = substr(value, 1, 1)
      if ((quote == "\"" || quote == "\047") && (length(value) < 2 || substr(value, length(value)) != quote \
          || substr(value, length(value) - 1, 1) == "\\")) bad = 1
    }
    END { exit !bad }' "$ETC/identity.env"; then
  echo "a setting in $ETC/identity.env goes on to a next line; write each on one line" >&2; exit 2
fi
# <<< one line
MOVE=/var/lib/paranoid-move
# >>> move state (crates/engine/tests/install.rs runs this block)
# A server that moved to another machine (move.sh pack) never starts here again by an
# update or a repair: two machines answering under one name would each take messages
# the other never sees. Only `move.sh back` lifts the mark.
if [ -e "$ETC/moved" ]; then
  echo "this server moved to another machine; it is not started here (move.sh back undoes the move)" >&2; exit 2
fi
# A machine that a move reached (move.sh unpack) goes by the move's state, read under the
# move's lock taken above: the server is started there only
# after `move.sh start` recorded that, and a database is restored only while a move
# prepares the machine. A state that cannot be read, or is none of a move's, stops the
# run.
MOVE_STATE=none
if [ -e "$MOVE" ]; then
  MOVE_STATE=$(sed -n 1p "$MOVE") || MOVE_STATE=""
  case "$MOVE_STATE" in
    preparing|prepared|started|cancelled) ;;
    *) echo "$MOVE names no state of a move; nothing was changed" >&2; exit 2 ;;
  esac
fi
if [ -n "$DATABASE" ]; then
  [ "$MOVE_STATE" = preparing ] \
    || { echo "--database is for a machine a move prepares (move.sh unpack); this one's state is $MOVE_STATE" >&2; exit 2; }
elif [ "$MOVE_STATE" != none ] && [ "$MOVE_STATE" != started ]; then
  echo "a move left this machine $MOVE_STATE: the server is started here by move.sh start only" >&2; exit 2
fi
# <<< move state
# >>> addresses (crates/engine/tests/install.rs runs this block with a stand-in ip)
# Two addresses (ADR-0057 point 3). The realm's, REALM_IP, is the server's name: phones
# pin it with the key, the certificate names it and so does the voice relay's answer. The
# machine's, IP, is where the server and the relay listen. They differ on a server moved
# to another machine under its name. A server installed here before keeps the realm its
# configuration names, whatever address this run is given: the name never changes. The
# machine's address is --ip, else the one the configuration binds to, else the address
# of the default route; it must be on a local interface, never only the realm's.
REALM_IP="" KEPT_REALM="" KEPT_BIND=""
IPV4='(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])(\.(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])){3}'
# An installed server's configuration names its realm, or the run stops before anything
# changes: a realm made up from this machine's address would rename the server.
if [ -f "$ETC/identity.env" ]; then
  KEPT_REALM=$(sed -n 's/^PARANOID_KEY_REALM=//p' "$ETC/identity.env" | tail -n 1)
  KEPT_BIND=$(sed -n 's/^PARANOID_BIND=//p' "$ETC/identity.env" | tail -n 1)
  # A bind address that is named must be one; only a configuration that names none
  # leaves the choice to --ip or the default route.
  if [ -z "$IP" ] && [ -z "$KEPT_BIND" ] && grep -q '^PARANOID_BIND=' "$ETC/identity.env"; then
    echo "PARANOID_BIND in $ETC/identity.env is empty; pass --ip or fix it" >&2; exit 2
  fi
  [[ "$KEPT_REALM" =~ ^https://($IPV4):$PORT$ ]] \
    || { echo "PARANOID_KEY_REALM in $ETC/identity.env is not https://<IPv4>:$PORT" >&2; exit 2; }
  REALM_IP=${KEPT_REALM#https://}; REALM_IP=${REALM_IP%:$PORT}
fi
if [ -z "$IP" ] && [ -n "$KEPT_BIND" ]; then
  [[ "$KEPT_BIND" =~ ^($IPV4):$PORT$ ]] \
    || { echo "PARANOID_BIND in $ETC/identity.env is not <IPv4>:$PORT; pass --ip" >&2; exit 2; }
  IP=${KEPT_BIND%:$PORT}
fi
if [ -z "$IP" ]; then
  ROUTE=$(ip -4 route get 1.1.1.1)
  IP=$(awk '{for(i=1;i<NF;i++) if($i=="src"){print $(i+1); exit}}' <<<"$ROUTE")
fi
[[ "$IP" =~ ^$IPV4$ ]] || { echo "cannot determine public IPv4; pass --ip" >&2; exit 2; }
REALM_IP=${REALM_IP:-$IP}
# Capture first: `cmd | grep -q` under pipefail fails with SIGPIPE when grep exits early.
ADDRS=$(ip -4 -o addr show)
grep -q " $IP/" <<<"$ADDRS" || { echo "$IP is not assigned to a local interface (NAT is unsupported)" >&2; exit 2; }
# The addresses the server takes for the voice relay's (public_address in
# server/src/voice_turn.rs): the run stops here, not the server after it.
for address in "$IP" "$REALM_IP"; do
  case "$address" in 0.*|10.*|127.*|169.254.*|172.1[6-9].*|172.2?.*|172.3[01].*|192.168.*|100.6[4-9].*|100.[7-9]?.*|100.1[01]?.*|100.12[0-7].*|\
      22[4-9].*|23[0-9].*|24[0-9].*|25[0-5].*|192.0.0.*|192.0.2.*|192.88.99.*|198.1[89].*|198.51.100.*|203.0.113.*)
    echo "$address is not a public address" >&2; exit 2 ;; esac
done
# <<< addresses
OPT=/opt/paranoid
PGETC=/etc/postgresql
PGLIB=/usr/lib/postgresql
# A trial (#439), named now or kept in the configuration from an earlier run, needs a
# server that knows it (release 21 or later): an older one would go on admitting new
# members after the end. A kept end that is not Unix seconds stops the run here, before
# anything changes: a rewrite would drop it and open the server.
if [ -z "$TRIAL" ] && grep -q '^PARANOID_TRIAL_UNTIL=' "$ETC/identity.env" 2>/dev/null; then
  KEPT_END=$(sed -n 's/^PARANOID_TRIAL_UNTIL=//p' "$ETC/identity.env" | tail -n 1)
  [[ "$KEPT_END" =~ ^([1-9][0-9]{0,17}|off)$ ]] \
    || { echo "PARANOID_TRIAL_UNTIL in $ETC/identity.env is not Unix seconds; pass --trial-until" >&2; exit 2; }
fi
if [ -n "$TRIAL" ] || grep -q '^PARANOID_TRIAL_UNTIL=' "$ETC/identity.env" 2>/dev/null; then
  TRIAL_CHECK="$BINARY"
  if [ ! -x "$BINARY" ]; then
    TRIAL_CHECK=$(mktemp -p "$(dirname "$BINARY")" .paranoid-server-check.XXXXXX)
    cp "$BINARY" "$TRIAL_CHECK"; chmod 0700 "$TRIAL_CHECK"
  fi
  TRIAL_RELEASE=$("$TRIAL_CHECK" release 2>/dev/null || true)
  if [ "$TRIAL_CHECK" != "$BINARY" ]; then rm -f "$TRIAL_CHECK"; fi
  NEEDED=21
  # `off` is understood from release 25 on: the end named now, else the kept one.
  if [ "${TRIAL:-${KEPT_END:-}}" = off ]; then NEEDED=25; fi
  [[ "$TRIAL_RELEASE" =~ ^[0-9]{1,9}$ ]] && [ "$TRIAL_RELEASE" -ge "$NEEDED" ] \
    || { echo "a trial server needs server release $NEEDED or later" >&2; exit 2; }
fi
# A machine whose address is not the realm's needs a server that tells the two apart
# (release 38 or later): an older one would hold its voice relay's port on the realm's.
if [ "$IP" != "$REALM_IP" ]; then
  MOVE_CHECK="$BINARY"
  if [ ! -x "$BINARY" ]; then
    MOVE_CHECK=$(mktemp -p "$(dirname "$BINARY")" .paranoid-server-check.XXXXXX)
    cp "$BINARY" "$MOVE_CHECK"; chmod 0700 "$MOVE_CHECK"
  fi
  MOVE_RELEASE=$("$MOVE_CHECK" release 2>/dev/null || true)
  if [ "$MOVE_CHECK" != "$BINARY" ]; then rm -f "$MOVE_CHECK"; fi
  [[ "$MOVE_RELEASE" =~ ^[0-9]{1,9}$ ]] && [ "$MOVE_RELEASE" -ge 38 ] \
    || { echo "a server on a machine whose address is not its realm's needs server release 38 or later" >&2; exit 2; }
fi
SSHD=$(sshd -T 2>/dev/null || true); SSH_PORT=$(awk '/^port /{print $2; exit}' <<<"$SSHD"); SSH_PORT=${SSH_PORT:-22}
log(){ printf '[paranoid] %s\n' "$*" >&2; }

log "packages"
export DEBIAN_FRONTEND=noninteractive
# >>> package setup (crates/engine/tests/install.rs runs this block with stand-in tools)
# The distribution starts its own PostgreSQL and coturn services when their
# packages are installed; ParanoID does not use them and switches them off.
# That is done only for a package this installer brings in, and only until
# its setup is finished: $PENDING names such a package from before it is
# installed until its service is disabled and confirmed off, so a run that
# was interrupted or could not stop or disable the service is completed by
# the next one. Then the
# package moves to $DONE, and this installer never stops or disables the
# distribution's service again: one that is active later was enabled by the
# host's owner. A PostgreSQL or coturn that was on the host before ParanoID
# is never touched either.
DONE="$OPT/installed-packages"
PENDING="$OPT/packages-pending"
pending() { grep -qx "$1" "$PENDING" 2>/dev/null; }
# Whether a distribution service of package $1 is active. "Yes" when that
# cannot be told, so that nothing is recorded as done unconfirmed.
distribution_active() {
  local units
  units=$(systemctl list-units --type=service --all --plain --no-legend "$1*" 2>/dev/null) || return 0
  awk '$3 == "active" || $3 == "activating" {found = 1} END {exit !found}' <<<"$units"
}
# The server and the relay run as `paranoid` and `paranoid-turn`. On a host
# with no trace of a ParanoID installation those accounts must not exist yet:
# whoever made them would be given the database, the keys and the relay.
if [ ! -f "$ETC/identity.env" ] && [ ! -s "$DONE" ] && [ ! -s "$PENDING" ]; then
  for account in paranoid paranoid-turn; do
    if getent passwd "$account" >/dev/null; then
      log "the account $account exists on a host without ParanoID; nothing was changed"
      exit 1
    fi
  done
fi
# The version that made the server's database, empty when there is none yet. Read before any
# record of packages below: a run that stops here leaves none.
DB_MAJOR=""
if [ -e "$BASE/pgdata/PG_VERSION" ]; then
  DB_MAJOR=$(cat "$BASE/pgdata/PG_VERSION")
  [[ "$DB_MAJOR" =~ ^[1-9][0-9]*$ ]] \
    || { log "$BASE/pgdata/PG_VERSION does not name a PostgreSQL version; the server was not changed"; exit 1; }
fi
install -d -m 0755 "$OPT"
DPKG=$(dpkg-query -W -f='${Package} ${db:Status-Status}\n') \
  || { log "cannot list the installed packages; nothing was changed"; exit 1; }
# An installation older than these records brought both packages in itself
# and finished their setup long ago.
if [ ! -f "$DONE" ] && [ -f "$ETC/identity.env" ]; then
  printf 'postgresql\ncoturn\n' > "$DONE.new"
  mv -f "$DONE.new" "$DONE"
fi
# $PENDING exists only while it names a package.
if ! pending postgresql && ! grep -Eq '^postgresql(-[0-9]+)? installed$' <<<"$DPKG" \
    && ! compgen -G "$PGETC/*/*" >/dev/null; then
  echo postgresql >> "$PENDING"
fi
if ! pending coturn && ! grep -q '^coturn installed$' <<<"$DPKG"; then
  echo coturn >> "$PENDING"
fi
# A database is opened only by the major version of PostgreSQL that made it. An installed
# server needs that version's own package; `postgresql`, which stands for the newest
# version, would bring a second one beside it. Only a new database takes the newest.
TOOLS=(coturn ufw openssl curl iproute2 unattended-upgrades bind9-dnsutils)
if [ -n "$DB_MAJOR" ]; then
  # The client's programs are a package of their own, and this script needs them too.
  PG_PACKAGES=("postgresql-$DB_MAJOR" "postgresql-client-$DB_MAJOR")
else
  PG_PACKAGES=(postgresql)
fi
MISSING=()
for package in "${PG_PACKAGES[@]}" "${TOOLS[@]}"; do
  grep -qxF "$package installed" <<<"$DPKG" || MISSING+=("$package")
done
# With everything installed the package manager is not asked: an update of the server does
# not depend on it or on a mirror. Newer builds of these packages are the host's own
# updates' to bring.
if [ "${#MISSING[@]}" -gt 0 ]; then
  # A fresh VPS often runs unattended upgrades right after boot; wait for its dpkg lock.
  APT=(apt-get -o DPkg::Lock::Timeout=900)
  # `update` takes the lists lock, which the timeout above may not cover: retry.
  for attempt in $(seq 1 60); do
    "${APT[@]}" update -qq && break
    [ "$attempt" = 60 ] && { log "apt-get update keeps failing; not installed: ${MISSING[*]}"; exit 1; }
    sleep 10
  done
  "${APT[@]}" install -y -qq "${MISSING[@]}" >/dev/null \
    || { log "cannot install: ${MISSING[*]}; the server was not changed"; exit 1; }
fi
STUCK=""
for package in postgresql coturn; do
  pending "$package" || continue
  # Done only once the service is disabled at boot and seen to be off. A
  # stopped service that could not be disabled would come back after a
  # reboot, so a failed command keeps the package pending too.
  if ! systemctl disable --now "$package.service" >/dev/null 2>&1 || distribution_active "$package"; then
    STUCK="$STUCK $package"
    continue
  fi
  grep -qx "$package" "$DONE" 2>/dev/null || echo "$package" >> "$DONE"
  { grep -vx "$package" "$PENDING" || true; } > "$PENDING.new"
  mv -f "$PENDING.new" "$PENDING"
done
[ -s "$PENDING" ] || rm -f "$PENDING"
[ -z "$STUCK" ] || { log "cannot switch off the distribution's service of:$STUCK; run the installer again"; exit 1; }
# <<< package setup
# What the limit on SSH password guessing needs (the end of this run) is fetched here,
# before anything of the server is replaced: waiting for a package then delays no check
# of the new server and no way back from it. The server does not need these packages:
# failing to get them ends no run.
#
# The limit is set up only with a fail2ban that this installer brought, and once. A host
# that had one before (its program, its configuration or its service) keeps it untouched:
# what its owner made of it is not for this run to judge, replace or restart. On a host
# without one the mark is written before the package comes, and stays only where the
# package then is there: a run that brought nothing owns nothing, and the next one looks
# at the host anew. When fail2ban is seen to run with this installer's file the mark says
# `done`, and from then on a run fetches nothing for it and tells it nothing: it is its
# owner's to change.
#
# A fail2ban that is new to the host is kept from starting by its package (a mask until
# the next boot, taken off again): its first start is this run's, with this run's file.
# Where the mask cannot be made, or one is there already (somebody's), the package is
# not installed. The mark says `installing` and names the boot while the mask is on, so
# that a run that was cut short has its own mask taken off by the next one. After another
# boot that mask is gone by itself: no other mask is ever taken off.
LIMIT_MARK=/var/lib/paranoid-guessing-limit LIMIT="" LIMIT_TOOLS=yes LIMIT_MISSING=() LIMIT_MASK="" LIMIT_LOOK=""
LIMIT_WHY="the start of a new fail2ban could not be held back, or let go again (systemctl mask --runtime fail2ban.service)"
LIMIT_BOOT=$(cat /proc/sys/kernel/random/boot_id 2>/dev/null || true)
# The state of a package: dpkg's word for it, `absent` where dpkg does not know it, and
# `unknown` where dpkg could not be asked, which proves nothing.
limit_package() {
  local state code=0
  state=$(dpkg-query -W -f='${db:Status-Status}' "$1" 2>/dev/null) || code=$?
  case $code in 0) echo "${state:-unknown}" ;; 1) echo absent ;; *) echo unknown ;; esac
}
# The mark after the package step: gone where the package is not there, else the
# installer's. While the service is still masked it stays as it is, for the next run.
# A mark that cannot be changed ends the step, not the run.
limit_settle() {
  case "$(systemctl is-enabled fail2ban.service 2>/dev/null || true)" in masked*) LIMIT_TOOLS=""; return 0 ;; esac
  case "$(limit_package fail2ban)" in
    absent|not-installed) rm -f "$LIMIT_MARK" 2>/dev/null || LIMIT_TOOLS="" ;;
    *) : 2>/dev/null > "$LIMIT_MARK" || LIMIT_TOOLS="" ;;
  esac
}
# What a run that was cut short left: its mask, if this is still that boot, and its mark
# only where the package came.
case "$(cat "$LIMIT_MARK" 2>/dev/null || true)" in installing*)
  if [ -n "$LIMIT_BOOT" ] && [ "$(cat "$LIMIT_MARK" 2>/dev/null)" = "installing $LIMIT_BOOT" ]; then
    systemctl unmask --runtime fail2ban.service >/dev/null 2>&1 || LIMIT_TOOLS=""
  fi
  [ -z "$LIMIT_TOOLS" ] || limit_settle ;;
esac
if [ -e "$LIMIT_MARK" ]; then
  if [ "$(cat "$LIMIT_MARK" 2>/dev/null)" = done ]; then LIMIT=done; else LIMIT=ours; fi
elif ! command -v fail2ban-client >/dev/null 2>&1 && [ ! -e /etc/fail2ban ] && [ ! -L /etc/fail2ban ] \
    && ! systemctl cat fail2ban.service >/dev/null 2>&1; then
  LIMIT=ours
fi
if [ "$LIMIT" = ours ]; then
  for package in fail2ban nftables; do
    [ "$(limit_package "$package")" = installed ] || LIMIT_MISSING+=("$package")
  done
  if [ -n "$LIMIT_TOOLS" ] && [ "${#LIMIT_MISSING[@]}" -gt 0 ]; then
    case " ${LIMIT_MISSING[*]} " in *" fail2ban "*)
      case "$(systemctl is-enabled fail2ban.service 2>/dev/null || true)" in
        masked*) LIMIT_TOOLS=""; LIMIT_WHY="fail2ban.service is masked on this host, which is not this installer's doing" ;;
        *) if [ -n "$LIMIT_BOOT" ] && echo "installing $LIMIT_BOOT" 2>/dev/null > "$LIMIT_MARK" \
              && systemctl mask --runtime fail2ban.service >/dev/null 2>&1; then LIMIT_MASK=yes
           else
             # A mask that failed half made is taken back at once, as far as it goes.
             [ "$(cat "$LIMIT_MARK" 2>/dev/null || true)" != "installing $LIMIT_BOOT" ] || systemctl unmask --runtime fail2ban.service >/dev/null 2>&1 || true
             LIMIT_TOOLS=""
           fi ;;
      esac ;;
    esac
    if [ -n "$LIMIT_TOOLS" ]; then
      LIMIT_APT=(apt-get -o DPkg::Lock::Timeout=300 -o Acquire::http::Timeout=30 -o Acquire::https::Timeout=30 -o Acquire::Retries=1)
      { "${LIMIT_APT[@]}" update -qq && "${LIMIT_APT[@]}" install -y -qq "${LIMIT_MISSING[@]}"; } >/dev/null 2>&1 \
        || { LIMIT_TOOLS=""; LIMIT_WHY="it needs packages that could not be installed (apt-get install ${LIMIT_MISSING[*]})"; }
    fi
    if [ -n "$LIMIT_MASK" ] && ! systemctl unmask --runtime fail2ban.service >/dev/null 2>&1; then
      LIMIT_TOOLS=""
    elif [ "$(cat "$LIMIT_MARK" 2>/dev/null || true)" = "installing $LIMIT_BOOT" ]; then
      limit_settle
    fi
  fi
  # Without the mark nothing here is the installer's, whatever is on the host by now.
  [ -e "$LIMIT_MARK" ] || LIMIT_TOOLS=""
  [ -z "$LIMIT_TOOLS" ] || apt-mark manual fail2ban nftables >/dev/null 2>&1 || true
fi
# >>> kept key (crates/engine/tests/install.rs runs this block with a real openssl)
# The server keeps its key. An installed server whose configuration names no pin, whose key
# or certificate is missing, whose key is not its certificate's, whose certificate is
# not the key the pin names (a move that brought the configuration without the keys) or
# does not name the realm's address
# stops here, before the server or its configuration changes: a new key would answer
# under the server's name and every phone would refuse it. After the packages, which
# bring openssl to a new machine.
if [ -n "$KEPT_REALM" ]; then
  KEPT_PIN=$(sed -n 's/^PARANOID_KEY_PIN=//p' "$ETC/identity.env" | tail -n 1)
  [[ "$KEPT_PIN" =~ ^[0-9a-f]{64}$ ]] \
    || { log "PARANOID_KEY_PIN in $ETC/identity.env is not a pin"; exit 2; }
  { [ -f "$ETC/tls/server.key" ] && [ -f "$ETC/tls/server.crt" ]; } \
    || { log "$ETC/tls/server.key or server.crt is missing: the server's key moves with it"; exit 2; }
  CERT_PIN=$(openssl x509 -in "$ETC/tls/server.crt" -pubkey -noout | openssl pkey -pubin -outform DER | sha256sum | cut -d' ' -f1) \
    || CERT_PIN=""
  KEY_PIN=$(openssl pkey -in "$ETC/tls/server.key" -pubout -outform DER | sha256sum | cut -d' ' -f1) \
    || KEY_PIN=""
  [ "$CERT_PIN" = "$KEPT_PIN" ] && [ "$KEY_PIN" = "$KEPT_PIN" ] \
    || { log "$ETC/tls/server.key and server.crt are not the key PARANOID_KEY_PIN names"; exit 2; }
  # The certificate names the realm's address, as the one made here does: one issued for
  # this machine's address would pass every check until phones, and this run's health
  # check, refuse it under the server's name, with the server already changed.
  KEPT_IP=${KEPT_REALM#https://}; KEPT_IP=${KEPT_IP%:*}
  NAMED=$(openssl x509 -in "$ETC/tls/server.crt" -noout -checkip "$KEPT_IP" 2>/dev/null) || NAMED=""
  [[ "$NAMED" == *"does match certificate"* ]] \
    || { log "$ETC/tls/server.crt does not name the realm's address $KEPT_IP"; exit 2; }
fi
# <<< kept key
# >>> database version (crates/engine/tests/install.rs runs this block with stand-in tools)
# The programs of the database's own version, or of the newest server on the host for a
# new database (a directory with only the client's programs is no server). Without them the
# run stops here, before the server changes: another version's would not start on this data.
if [ -z "$DB_MAJOR" ]; then
  SERVERS=$(compgen -G "$PGLIB/*/bin/postgres" || true)
  DB_MAJOR=$(sed -E 's|.*/([^/]+)/bin/postgres$|\1|' <<<"$SERVERS" | sort -V | tail -n 1)
fi
PGBIN="$PGLIB/$DB_MAJOR/bin"
for program in postgres initdb createdb psql pg_isready; do
  [ -n "$DB_MAJOR" ] && [ -x "$PGBIN/$program" ] \
    || { log "PostgreSQL ${DB_MAJOR:-server} ($program) is not in $PGLIB: the database needs that version; the server was not changed"; exit 1; }
done
# The package manager does not know that a database of ours needs this version, and takes
# it for unused once the distribution moves to a newer one: `apt-get autoremove` would
# delete it. The same goes for a tool that was here before as another package's dependency.
# A host where the mark cannot be made is still updated.
apt-mark manual "postgresql-$DB_MAJOR" "${TOOLS[@]}" >/dev/null 2>&1 \
  || log "cannot mark as needed, keep installed: postgresql-$DB_MAJOR ${TOOLS[*]}"
# <<< database version

# A server a move started here (move.sh start) runs on the database that move restored,
# known by the mark move.sh left on it, and on no earlier copy of it: an update does not
# start what a repeated move.sh start refuses. Answers 0 for that database, 1 when it
# cannot be read and 2 for another one or none.
moved_database() {
  local at mark held
  # Without the record of what the move restored nothing is started on a guess.
  [ -s "$MOVE.database" ] \
    || { log "$MOVE.database, the record of the database the move restored, is missing: the server is not started on a database that cannot be told from an earlier copy (deploy/one-touch/README.md)"; return 2; }
  read -r _ _ at mark < "$MOVE.database" || true
  held=$(runuser -u paranoid -- "$PGBIN/psql" -h "$SOCK" -d paranoid -v ON_ERROR_STOP=1 -Atqc \
    "SELECT sequence || ' ' || coalesce(shobj_description(d.oid, 'pg_database'), '') FROM ss_meta, pg_database d WHERE id=1 AND d.datname='paranoid'" 2>/dev/null) \
    || { log "cannot read the mark of the move in the database; the server was not changed"; return 1; }
  [ -n "$mark" ] && [ "${held#* }" = "$mark" ] && [[ "$at" =~ ^[0-9]+$ ]] \
    && [[ "${held%% *}" =~ ^[0-9]+$ ]] && [ "${held%% *}" -ge "$at" ] \
    || { log "the database here is not the one the move restored, or an earlier copy of it: put the moved database back before this run (deploy/one-touch/README.md)"; return 2; }
}
# Asked before the run changes anything, where the database answers (it does while the
# server runs): a refusal leaves the running server and its programs as they were, and
# whoever started the run (the helper's update) has nothing to put back or restart.
if [ "$MOVE_STATE" = started ] && runuser -u paranoid -- "$PGBIN/pg_isready" -h "$SOCK" -q 2>/dev/null; then
  moved_database || exit $?
fi

log "users and directories"
id paranoid >/dev/null 2>&1 || useradd --system --home-dir "$BASE" --shell /usr/sbin/nologin paranoid
id paranoid-turn >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin paranoid-turn
install -d -m 0700 -o paranoid -g paranoid "$BASE" "$RUN" "$SOCK"
install -d -m 0750 -o root -g paranoid "$ETC"
install -d -m 0755 /opt/paranoid /opt/paranoid/bin

# From here the run changes the server: the file named by whoever started it (the helper's
# update) says so from this line on. A run refused above left the running server as it
# was, and nothing has to be put back or restarted.
[ -z "${PARANOID_INSTALL_CHANGES:-}" ] || echo changed > "$PARANOID_INSTALL_CHANGES"
log "server binary"
install -m 0755 -o root -g root "$BINARY" /opt/paranoid/bin/paranoid-server.new
mv -f /opt/paranoid/bin/paranoid-server.new /opt/paranoid/bin/paranoid-server
# The root helper (ADR-0028) runs from a copy of its own. Only this installer, run as root
# by the host's owner, replaces it: an automatic deployment (receive.sh) replaces the
# server binary alone, so whatever it brings never runs as root.
install -m 0755 -o root -g root "$BINARY" /opt/paranoid/bin/paranoid-helper.new
mv -f /opt/paranoid/bin/paranoid-helper.new /opt/paranoid/bin/paranoid-helper

log "TLS identity (kept across runs; the app pins its public key)"
if [ ! -f "$ETC/tls/server.key" ]; then
  install -d -m 0750 -o root -g paranoid "$ETC/tls"
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -sha256 -days 825 \
    -subj "/CN=ParanoID server" -addext "subjectAltName=IP:$REALM_IP" -addext "basicConstraints=critical,CA:FALSE" \
    -addext "keyUsage=critical,digitalSignature" -addext "extendedKeyUsage=serverAuth" \
    -keyout "$ETC/tls/server.key" -out "$ETC/tls/server.crt" >/dev/null 2>&1
fi
# Kept files get the same owner and modes as new ones: a key and certificate brought from
# another machine may carry its owners or root's alone, which the server cannot read.
chown root:paranoid "$ETC/tls" "$ETC/tls/server.key" "$ETC/tls/server.crt"
chmod 0750 "$ETC/tls"; chmod 0640 "$ETC/tls/server.key" "$ETC/tls/server.crt"
# >>> certificate (crates/engine/tests/install.rs runs this block with a real openssl)
# The certificate lasts 825 days and the apps check its dates, so it is renewed before it
# ends: a new certificate for the same key, which is what the apps pin, so nobody has to do
# or accept anything. This run renews one that has less than 60 days left; a weekly timer
# (below) does the same from then on and restarts the server to load it.
RENEW="$OPT/bin/renew-certificate"
cat > "$RENEW.new" <<'EOF'
#!/bin/sh
# Renew the ParanoID server certificate when it has less than 60 days left: the same key,
# the same name and the realm's address, also on a machine with another one, 825 days more. Written by install.sh.
#   renew-certificate ETC REALM-IP [restart]
# With `restart` the server is restarted to load a renewed certificate. Until a restart
# has succeeded it is owed: the mark below stays, and the next run with `restart` pays it,
# whether the restart failed or the run that renewed (the installer's) never came to it.
set -eu
umask 077
ETC=$1 IP=$2
KEY="$ETC/tls/server.key" CRT="$ETC/tls/server.crt" OWED="$ETC/tls/restart-owed"
[ -f "$KEY" ] && [ -f "$CRT" ] || exit 0
if ! openssl x509 -in "$CRT" -noout -checkend 5184000 >/dev/null 2>&1; then
  openssl req -x509 -new -key "$KEY" -sha256 -days 825 \
    -subj "/CN=ParanoID server" -addext "subjectAltName=IP:$IP" -addext "basicConstraints=critical,CA:FALSE" \
    -addext "keyUsage=critical,digitalSignature" -addext "extendedKeyUsage=serverAuth" \
    -out "$CRT.new" >/dev/null 2>&1 || { rm -f "$CRT.new"; exit 1; }
  # The new certificate carries the key the apps pin, or it is not used.
  spki() { openssl x509 -in "$1" -pubkey -noout | openssl pkey -pubin -outform DER | sha256sum; }
  [ "$(spki "$CRT")" = "$(spki "$CRT.new")" ] || { rm -f "$CRT.new"; exit 1; }
  chown root:paranoid "$CRT.new"
  chmod 0640 "$CRT.new"
  # Marked before the certificate is in place, whoever runs this: from here on the server
  # owes a restart. The installer pays it with its own restart of the server further down;
  # if that run stops before it gets there, the weekly run finds the mark and restarts.
  : > "$OWED"
  mv -f "$CRT.new" "$CRT"
fi
if [ "${3:-}" = restart ] && [ -e "$OWED" ]; then
  systemctl restart paranoid-server.service
  rm -f "$OWED"
fi
EOF
chmod 0755 "$RENEW.new"
mv -f "$RENEW.new" "$RENEW"
# The realm's address: the certificate names the server, not the machine it runs on.
"$RENEW" "$ETC" "$REALM_IP"
# <<< certificate
PIN=$(openssl x509 -in "$ETC/tls/server.crt" -pubkey -noout | openssl pkey -pubin -outform DER | sha256sum | cut -d' ' -f1)
REALM="https://$REALM_IP:$PORT"

log "TURN secret (kept across runs)"
if [ ! -f "$ETC/turn.secret" ]; then
  openssl rand -hex 32 | tr -d '\n' > "$ETC/turn.secret"
fi
chown paranoid:paranoid "$ETC/turn.secret"; chmod 0400 "$ETC/turn.secret"

if [ -n "$REGISTRAR" ]; then
  log "nickname registrar keypair"
  install -m 0400 -o paranoid -g paranoid "$REGISTRAR" "$ETC/registrar.json"
fi

log "PostgreSQL (private socket, no TCP)"
if [ ! -f "$BASE/pgdata/PG_VERSION" ]; then
  runuser -u paranoid -- "$PGBIN/initdb" -D "$BASE/pgdata" --auth-local=peer --auth-host=reject --no-locale -E UTF8 >/dev/null
fi
cat > /etc/systemd/system/paranoid-postgres.service <<EOF
[Unit]
Description=ParanoID private PostgreSQL
After=network.target
[Service]
Type=simple
User=paranoid
ExecStart=$PGBIN/postgres -D $BASE/pgdata -k $SOCK -c listen_addresses= -c unix_socket_permissions=0700 -c max_connections=40 -c log_statement=none -c log_min_error_statement=panic
KillMode=mixed
KillSignal=SIGINT
TimeoutStopSec=60
Restart=on-failure
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
ReadWritePaths=$BASE
[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
# A database that would not start under the earlier unit (another version's programs) took
# the server down with it, over and over. systemd counts those starts and refuses the next
# ones for a while; what this run starts is not to pay for them.
systemctl reset-failed paranoid-postgres.service paranoid-server.service 2>/dev/null || true
systemctl enable --now paranoid-postgres.service >/dev/null
for _ in $(seq 1 100); do runuser -u paranoid -- "$PGBIN/pg_isready" -h "$SOCK" -q && break; sleep 0.1; done
runuser -u paranoid -- "$PGBIN/pg_isready" -h "$SOCK" -q || { log "PostgreSQL did not start"; exit 1; }
DB_URL="postgresql://paranoid@localhost/paranoid?host=$SOCK"
if [ "$(runuser -u paranoid -- "$PGBIN/psql" -h "$SOCK" -d postgres -Atqc "SELECT 1 FROM pg_database WHERE datname='paranoid'")" != 1 ]; then
  runuser -u paranoid -- "$PGBIN/createdb" -h "$SOCK" paranoid
fi
# The database of a server moved here (move.sh unpack), only into a database that holds
# nothing, in one transaction. A database that already holds tables is not the moved
# server's, whatever name it carries (an installer run meanwhile may have made an empty
# one under that name): the run stops, and the machine is not prepared.
if [ -n "$DATABASE" ]; then
  TABLES=$(runuser -u paranoid -- "$PGBIN/psql" -h "$SOCK" -d paranoid -v ON_ERROR_STOP=1 -Atqc \
    "SELECT count(*) FROM pg_tables WHERE schemaname='public'") \
    || { log "cannot read the database; nothing was restored"; exit 1; }
  [ "$TABLES" = 0 ] || { log "the database here already holds tables; the moved server's was not restored"; exit 1; }
  log "database of the moved server"
  # It takes no writes from the moment it holds anything (a session opened before is
  # ended), but the restoring itself, until
  # move.sh start has recorded its decision: what a command of the server's own wrote
  # here meanwhile would be lost with a move called off.
  runuser -u paranoid -- "$PGBIN/psql" -h "$SOCK" -d paranoid -v ON_ERROR_STOP=1 -qc \
    "ALTER DATABASE paranoid SET default_transaction_read_only = on; SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = 'paranoid' AND pid <> pg_backend_pid()" >/dev/null \
    || { log "cannot close the database to writes; nothing was restored"; exit 1; }
  runuser -u paranoid -- env PGOPTIONS=-cdefault_transaction_read_only=off "$PGBIN/pg_restore" -h "$SOCK" -d paranoid --single-transaction --exit-on-error --no-owner < "$DATABASE" \
    || { log "the database was not restored; the server was not started"; exit 1; }
fi

# A server on a machine whose address is not its realm's, or whose configuration listened
# on another address (also one moved back to its realm's), or that a move started here
# (also one that kept its address), was moved here: its database
# comes with it, holding the same realm and pin. Without it the run stops before the
# configuration or a schema is written, rather than start an empty server under the name.
if [ -n "$DATABASE" ] || [ "$MOVE_STATE" = started ] || [ "$IP" != "$REALM_IP" ] || { [ -n "$KEPT_BIND" ] && [ "$KEPT_BIND" != "$IP:$PORT" ]; }; then
  # A failed question is told apart from an answer: a database that cannot be read here
  # is not one that is missing.
  held() { runuser -u paranoid -- "$PGBIN/psql" -h "$SOCK" -d paranoid -v ON_ERROR_STOP=1 -Atqc "$1"; }
  HELD_TABLE=$(held "SELECT to_regclass('public.ss_meta') IS NOT NULL") \
    || { log "cannot read the database of the server $REALM; its configuration and schema were not written"; exit 1; }
  [ "$HELD_TABLE" = t ] \
    || { log "the database of the server $REALM is not here: restore it before this run"; exit 2; }
  HELD_NAME=$(held "SELECT realm || ' ' || pin FROM ss_meta WHERE id=1") \
    || { log "cannot read the server's name in its database; its configuration and schema were not written"; exit 1; }
  [ -n "$HELD_NAME" ] \
    || { log "the database here holds no server: restore the database of $REALM before this run"; exit 2; }
  [ "$HELD_NAME" = "$REALM $PIN" ] \
    || { log "the database here is another server's, not $REALM with this key"; exit 2; }
  # A server a move started here runs on the database that move restored and on no
  # earlier copy of it; asked again here, with the database surely running.
  if [ "$MOVE_STATE" = started ]; then
    moved_database || exit $?
  fi
fi
# A run with --database prepares the machine and ends here, before anything exists that
# could start the server (its unit, the helper, the administrator's SSH login): the move
# can still be called off. The next run, without --database, starts it.
if [ -n "$DATABASE" ]; then
  log "prepared: the database of $REALM is here; the server is not started"
  exit 0
fi
# >>> configuration (crates/engine/tests/install.rs runs this block)
# The administrator of a closed server (ADR-0018). --admin names one, also in place of
# another. --admin-if-none names one only for a server that has none, so an update from
# the app never takes a server from its administrator. A run with neither keeps the one
# an earlier run set: a server never opens by being updated.
#
# One run at a time reads the administrator and replaces the file, whoever started it
# (the app's installer job or an operator at a shell): otherwise an update that read the
# old administrator could write it back over a handover that finished meanwhile.
if [ -z "${IDENTITY_LOCKED:-}" ]; then
  exec 7>>"$ETC/identity.lock"
  flock 7
fi
KEPT="" KEPT_KEY="" ADMIN_KEY="${ADMIN_KEY:-}"
# The administrator this run names, before the server's own is read.
NAMED="$ADMIN"
# The operator's push relay choice (ADR-0023) survives a reinstall too.
PUSH_RELAY=""
# A trial server stays one when it is updated without --trial-until (#439).
KEPT_TRIAL=""
# The operator's limit for profile photos (ADR-0034), 0 for none, survives too.
AVATAR_MB=""
# So does the operator's word that logins leave the registry service out (ADR-0053).
REGISTRY_SERVICE=""
if [ -f "$ETC/identity.env" ]; then
  KEPT=$(sed -n 's/^PARANOID_ADMIN_OWNER=//p' "$ETC/identity.env" | head -n 1)
  PUSH_RELAY=$(sed -n 's/^PARANOID_PUSH_RELAY=//p' "$ETC/identity.env" | tail -n 1)
  KEPT_KEY=$(sed -n 's/^PARANOID_ADMIN_KEY=//p' "$ETC/identity.env" | head -n 1)
  KEPT_TRIAL=$(sed -n 's/^PARANOID_TRIAL_UNTIL=//p' "$ETC/identity.env" | tail -n 1)
  AVATAR_MB=$(sed -n 's/^PARANOID_AVATAR_SERVER_MB=\([0-9]\{1,8\}\)$/\1/p' "$ETC/identity.env" | tail -n 1)
  # As systemd reads the line: `off` plain or in matching quotes, blanks around it.
  REGISTRY_SERVICE=$(sed -nE "s/^[[:space:]]*PARANOID_REGISTRY_SERVICE=[[:space:]]*(off|\"off\"|'off')[[:space:]]*$/off/p" "$ETC/identity.env" | tail -n 1)
fi
TRIAL="${TRIAL:-$KEPT_TRIAL}"
case "$ADMIN_MODE" in
  set) ;;
  if-none) [ -z "$KEPT" ] || ADMIN="$KEPT" ;;
  *) ADMIN="$KEPT" ;;
esac
# The administration key (ADR-0028) is its administrator's. A run that names the
# administrator the server has, or gets, sets the key it brings; an update from another
# person's phone changes neither. A new administrator without a key leaves none: the
# former one's key commands nothing any more.
if [ -n "$ADMIN_KEY" ] && [ "$NAMED" = "$ADMIN" ]; then
  :
elif [ "$ADMIN" = "$KEPT" ]; then
  ADMIN_KEY="$KEPT_KEY"
else
  ADMIN_KEY=""
fi
# Written whole beside the old file and moved over it in one step: a run that stops
# here leaves the old configuration, administrator included.
# The names this installer writes or leaves out by its own rules.
WRITTEN='PARANOID_MODE|PARANOID_DATABASE_URL|PARANOID_KEY_REALM|PARANOID_KEY_PIN|PARANOID_BIND'
WRITTEN+='|PARANOID_REVIEWED_IDENTITY_V3_IP|PARANOID_TLS_CERT|PARANOID_TLS_KEY|PARANOID_TURN_SECRET_FILE'
WRITTEN+='|PARANOID_TURN_RELAY_IP|PARANOID_TURN_MACHINE_IP|PARANOID_ADMIN_OWNER|PARANOID_REGISTRAR_KEYPAIR_FILE'
WRITTEN+='|PARANOID_PUSH_RELAY|PARANOID_TRIAL_UNTIL|PARANOID_AVATAR_SERVER_MB|PARANOID_REGISTRY_SERVICE'
WRITTEN+='|PARANOID_ADMIN_KEY|PARANOID_HELPER_SOCKET'
{
cat <<EOF
PARANOID_MODE=identity-v3
PARANOID_DATABASE_URL=$DB_URL
PARANOID_KEY_REALM=$REALM
PARANOID_KEY_PIN=$PIN
PARANOID_BIND=$IP:$PORT
PARANOID_REVIEWED_IDENTITY_V3_IP=$IP
PARANOID_TLS_CERT=$ETC/tls/server.crt
PARANOID_TLS_KEY=$ETC/tls/server.key
PARANOID_TURN_SECRET_FILE=$ETC/turn.secret
PARANOID_TURN_RELAY_IP=$REALM_IP
EOF
# On a machine whose address is not the realm's, the voice relay runs on the machine's
# and its credentials still name the realm's (ADR-0057 points 3 and 4).
if [ "$IP" != "$REALM_IP" ]; then echo "PARANOID_TURN_MACHINE_IP=$IP"; fi
# A closed server is no registrar: a registrar key left by an earlier
# installation stays on the disk unused.
if [ -n "$ADMIN" ]; then
  echo "PARANOID_ADMIN_OWNER=$ADMIN"
elif [ -f "$ETC/registrar.json" ]; then
  echo "PARANOID_REGISTRAR_KEYPAIR_FILE=$ETC/registrar.json"
fi
if [ -n "$PUSH_RELAY" ]; then echo "PARANOID_PUSH_RELAY=$PUSH_RELAY"; fi
if [ -n "$TRIAL" ]; then echo "PARANOID_TRIAL_UNTIL=$TRIAL"; fi
if [ -n "$AVATAR_MB" ]; then echo "PARANOID_AVATAR_SERVER_MB=$AVATAR_MB"; fi
if [ -n "$REGISTRY_SERVICE" ]; then echo "PARANOID_REGISTRY_SERVICE=$REGISTRY_SERVICE"; fi
# With an administration key the server hands the administrator's signed commands to
# the root helper below; without one it has no helper.
if [ -n "$ADMIN" ] && [ -n "$ADMIN_KEY" ]; then
  echo "PARANOID_ADMIN_KEY=$ADMIN_KEY"
  echo "PARANOID_HELPER_SOCKET=/run/paranoid-helper/socket"
fi
# The operator's own settings (docs/api/server.md: the limits of attachments, the number
# of people, an RPC of their own and the like) survive too: every line of the file that
# sets a name this installer does not write itself, as it stands, blanks before the name
# and before the equals sign included, as systemd reads it.
if [ -f "$ETC/identity.env" ]; then
  awk -v written="^($WRITTEN)\$" 'match($0, /^[ \t]*[A-Za-z_][A-Za-z0-9_]*[ \t]*=/) {
    name = substr($0, RSTART, RLENGTH - 1); gsub(/[ \t]/, "", name)
    if (name !~ written) print
  }' "$ETC/identity.env"
fi
} > "$ETC/identity.env.new"
chown root:paranoid "$ETC/identity.env.new"; chmod 0640 "$ETC/identity.env.new"
mv -f "$ETC/identity.env.new" "$ETC/identity.env"
if [ -z "${IDENTITY_LOCKED:-}" ]; then
  flock -u 7
  exec 7>&-
fi
# <<< configuration

INITIALIZED=$(runuser -u paranoid -- "$PGBIN/psql" -h "$SOCK" -d paranoid -Atqc "SELECT to_regclass('public.id_meta') IS NOT NULL")
if [ "$INITIALIZED" != t ]; then
  log "database schema (first run only, empty database)"
  runuser -u paranoid -- env "PARANOID_DATABASE_URL=$DB_URL" "PARANOID_KEY_REALM=$REALM" "PARANOID_KEY_PIN=$PIN" \
    /opt/paranoid/bin/paranoid-server identity-v3-init
fi

log "voice relay (coturn)"
TURNETC=/etc/paranoid-turn   # separate from $ETC: the relay user must not reach server secrets
# Clients relay every call (about four allocations per call: two clients, UDP and TCP URLs).
# 1000 relay ports and 800 allocations give about 200 simultaneous calls; max-bps (bytes/s,
# each direction) lets one allocation carry 3 Mbit/s, above a 640x480 video call. There is no
# bps-capacity: coturn reserves max-bps per allocation from it and refuses calls once it is
# used up. `make turn-load-test` checks these values.
install -d -m 0750 -o root -g paranoid-turn "$TURNETC"
{
  cat <<EOF
listening-ip=$IP
relay-ip=$IP
listening-port=34781
min-port=40000
max-port=40999
realm=paranoid-voice-v1
fingerprint
use-auth-secret
static-auth-secret=$(cat "$ETC/turn.secret")
user-quota=4
total-quota=800
max-bps=375000
max-allocate-lifetime=60
stale-nonce=60
cli=0
no-tls
no-dtls
no-stun
no-tcp-relay
no-multicast-peers
no-software-attribute
no-stdout-log
simple-log
log-file=/dev/null
syslog=0
pidfile=/run/paranoid-turn/turnserver.pid
EOF
  for range in 0.0.0.0-0.255.255.255 10.0.0.0-10.255.255.255 100.64.0.0-100.127.255.255 127.0.0.0-127.255.255.255 \
      169.254.0.0-169.254.255.255 172.16.0.0-172.31.255.255 192.0.0.0-192.0.0.255 192.0.2.0-192.0.2.255 \
      192.168.0.0-192.168.255.255 198.18.0.0-198.19.255.255 198.51.100.0-198.51.100.255 203.0.113.0-203.0.113.255 \
      224.0.0.0-255.255.255.255; do echo "denied-peer-ip=$range"; done
  echo "allowed-peer-ip=$IP"
} > "$TURNETC/turnserver.conf"
chown root:paranoid-turn "$TURNETC/turnserver.conf"; chmod 0640 "$TURNETC/turnserver.conf"
rm -rf "${ETC:?}/turn"   # earlier layout (config only; the secret stays in $ETC)
cat > /etc/systemd/system/paranoid-turn.service <<EOF
[Unit]
Description=ParanoID voice relay (coturn)
After=network-online.target
Wants=network-online.target
[Service]
User=paranoid-turn
Group=paranoid-turn
RuntimeDirectory=paranoid-turn
ExecStart=/usr/bin/turnserver -c $TURNETC/turnserver.conf
Restart=on-failure
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
[Install]
WantedBy=multi-user.target
EOF

# ADR-0028. The server stays unprivileged. systemd listens on a socket only root and
# the server's group can reach and starts one helper per connection, as root, with the
# connection as its input and output. The helper checks the administrator's signature
# itself and runs one of a fixed list of actions; it takes no arguments from the request.
# A server without an administration key has no helper: its units are removed.
if [ -n "$ADMIN" ] && [ -n "$ADMIN_KEY" ]; then
  log "root helper (restart, reboot and cleanup for the administrator)"
  cat > /etc/systemd/system/paranoid-helper.socket <<EOF
[Unit]
Description=ParanoID root helper socket
[Socket]
ListenStream=/run/paranoid-helper/socket
SocketUser=root
SocketGroup=paranoid
SocketMode=0660
DirectoryMode=0755
Accept=yes
MaxConnections=4
[Install]
WantedBy=sockets.target
EOF
  cat > /etc/systemd/system/paranoid-helper@.service <<EOF
[Unit]
Description=ParanoID root helper
CollectMode=inactive-or-failed
[Service]
User=root
EnvironmentFile=$ETC/identity.env
ExecStart=/opt/paranoid/bin/paranoid-helper maintain
StandardInput=socket
StandardOutput=socket
StandardError=journal
StateDirectory=paranoid-helper
StateDirectoryMode=0755
TimeoutStartSec=600
ProtectHome=yes
PrivateTmp=yes
EOF
  HELPER=on
else
  systemctl disable --now paranoid-helper.socket >/dev/null 2>&1 || true
  rm -f /etc/systemd/system/paranoid-helper.socket /etc/systemd/system/paranoid-helper@.service
  HELPER=""
fi

# ADR-0028. When the server does not answer, the administrator's phone reaches the
# helper over SSH instead of through the server: root's authorized_keys gets one line
# for the administration key, which lets its holder start `paranoid-helper repair`
# and nothing else: no shell, no terminal, no forwarding. The helper still wants every
# request signed by that key. `paranoid-helper administrator-login` makes the file
# agree with the configuration written above: the line follows the key, a server
# without one has none, every other line stays, and a failure leaves the file as it
# was and stops this run. It runs as a unit of its own, not from here: an update from
# the app runs this installer inside the helper's unit, where root's home is out of
# reach (ProtectHome).
cat > /etc/systemd/system/paranoid-administrator-login.service <<EOF
[Unit]
Description=ParanoID administrator login over SSH
[Service]
Type=oneshot
ExecStart=/opt/paranoid/bin/paranoid-helper administrator-login
EOF
systemctl daemon-reload
log "administrator login over SSH (the helper alone, for a server that does not answer)"
systemctl start paranoid-administrator-login.service

log "name servers"
RESOLV_CONF=/etc/resolv.conf
# >>> resolvers (crates/engine/tests/install.rs runs this block with a stand-in dig)
# Some networks lose part of the questions to some public name servers (seen from hosts
# in Russia with Google's and Cloudflare's), and every lost one cost the server a
# request the resolver's whole wait. So each of the host's name servers is asked ten
# times for the push relay's public name. When every one answered every time, nothing of
# ParanoID's is written. Otherwise the server alone is given, in $ETC/resolv.conf, the
# host's name servers first and in their order, with its search domains, followed by
# those of a fixed public list that answered every time with an address, fastest first,
# up to the three name servers the resolver reads. A host server "answers" with any
# reply the resolver accepts as final (an address, or "no such name"); no reply, or
# SERVFAIL or REFUSED, sends the resolver to the next server, and so counts as a miss.
# The host's own configuration is never changed. Each run decides anew: a host that
# answers again loses ParanoID's file. Left as it is:
# - a host with a local resolver (a 127.x or ::1 name server, or `resolve` ahead of `dns`
#   in nsswitch.conf): its cache would answer the test, and the server reads it, not
#   a file;
# - a server configured with its own RPC or push relay: their names may live in a
#   private zone, which a public server would answer "no such name" after one lost
#   question
#   (the check sees the two files the installer knows; a URL set elsewhere, or set after
#   this run, needs the installer run again);
# - a host whose resolv.conf names no server: the resolver asks the host itself.
# A resolv.conf that cannot be read leaves ParanoID's file, if any, as the last run left it.
DNS_NAME=push.paranoid.global.
DNS_FIXED="77.88.8.8 77.88.8.1 9.9.9.9 149.112.112.112 1.1.1.1 8.8.8.8"
# Milliseconds that ten questions to name server $1 took, each answered; fails otherwise.
# With $2 = address, an answer must carry an address. Losses come and go, so a few
# questions would pass one that loses some. `-r`: no ~/.digrc (no search list).
dns_probe() {
  local total=0 start end reply
  for _ in 1 2 3 4 5 6 7 8 9 10; do
    start=${EPOCHREALTIME//[!0-9]/}
    reply=$(dig -r +tries=1 +time=1 "@$1" "$DNS_NAME" A +noall +comments +answer 2>/dev/null) || return 1
    end=${EPOCHREALTIME//[!0-9]/}
    if [ "${2:-}" = address ]; then
      grep -Eq '[[:space:]]IN[[:space:]]+A[[:space:]]+[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$' <<<"$reply" || return 1
    else
      grep -Eq 'status: (NOERROR|NXDOMAIN)' <<<"$reply" || return 1
    fi
    total=$(( total + (end - start) / 1000 ))
  done
  echo "$total"
}
DNS_DECIDE=yes
if ! DNS_HOST=$(awk '$1 == "nameserver" {print $2}' "$RESOLV_CONF" 2>/dev/null); then
  DNS_DECIDE=""
  log "the host's resolv.conf cannot be read; ParanoID's name servers stay as they were"
fi
DNS_HOST=$(head -n 3 <<<"$DNS_HOST")
# No name server at all: the resolver asks one on the host itself, a local resolver.
if [ -z "$DNS_DECIDE" ]; then
  DNS_ROOM=0
elif [ -z "$DNS_HOST" ] || grep -Eq '^127\.|^::1$' <<<"$DNS_HOST" \
    || sed -n 's/^[[:space:]]*hosts:[[:space:]]*//p' "${NSSWITCH:-/etc/nsswitch.conf}" 2>/dev/null \
         | awk '{for (i = 1; i <= NF; i++) { if ($i == "dns") break; if ($i == "resolve") { found = 1; break } }} END {exit !found}' \
    || grep -Eq '^[[:space:]]*PARANOID_REGISTRY_RPC[[:space:]]*=|^[[:space:]]*PARANOID_PUSH_RELAY[[:space:]]*=.*://' "$ETC/identity.env" "$ETC/rpc.env" 2>/dev/null; then
  DNS_ROOM=0
else
  DNS_ROOM=$(( 3 - $(grep -c . <<<"$DNS_HOST") ))
fi
DNS_ADD=""
if [ -n "$DNS_DECIDE" ] && [ "$DNS_ROOM" -gt 0 ]; then
  DNS_MISS=""
  for server in $DNS_HOST; do dns_probe "$server" >/dev/null || DNS_MISS=yes; done
  if [ -n "$DNS_MISS" ]; then
    DNS_ADD=$(for server in $DNS_FIXED; do
      grep -qx "$server" <<<"$DNS_HOST" && continue
      if took=$(dns_probe "$server" address); then echo "$took $server"; fi
    done | sort -n | head -n "$DNS_ROOM" | awk '{print $2}')
  fi
fi
if [ -z "$DNS_DECIDE" ]; then
  :
elif [ -n "$DNS_ADD" ]; then
  { echo '# ParanoID: the host'"'"'s name servers, then public ones that answered from this host (install.sh).'
    awk '$1 == "search" || $1 == "domain"' "$RESOLV_CONF" 2>/dev/null || true
    for server in $DNS_HOST $DNS_ADD; do echo "nameserver $server"; done
    echo 'options timeout:1 attempts:3 single-request-reopen'
  } > "$ETC/resolv.conf.new"
  chmod 0644 "$ETC/resolv.conf.new"
  mv -f "$ETC/resolv.conf.new" "$ETC/resolv.conf"
  log "the server also asks:" $DNS_ADD
else
  rm -f "$ETC/resolv.conf"
  log "the server uses the host's name servers"
fi
# <<< resolvers

log "ParanoID server service"
cat > /etc/systemd/system/paranoid-server.service <<EOF
[Unit]
Description=ParanoID server (identity-v3, private Devnet test)
After=paranoid-postgres.service network-online.target
Requires=paranoid-postgres.service
Wants=network-online.target
[Service]
User=paranoid
Group=paranoid
EnvironmentFile=$ETC/identity.env
# Some hosters' networks drop one of the two name lookups (A and AAAA) that
# glibc sends from one socket; every new connection then waits 5 seconds,
# which is most of what a registry request is given. A question that gets no
# answer is asked again after one second, not five.
Environment="RES_OPTIONS=single-request-reopen timeout:1 attempts:3"
# The name servers chosen above, when the host's own ones did not answer
# every time; the server alone sees them (the "-" lets a host without the
# file keep its own).
BindReadOnlyPaths=-$ETC/resolv.conf:/etc/resolv.conf
# Every connected phone holds sockets; the server sizes its limits to the
# open files it may hold and raises its own soft limit to the hard one.
LimitNOFILE=65536
ExecStart=/opt/paranoid/bin/paranoid-server
Restart=on-failure
RestartSec=3
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
ReadWritePaths=$RUN
[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable paranoid-turn.service paranoid-server.service >/dev/null
[ -z "$HELPER" ] || systemctl enable --now paranoid-helper.socket >/dev/null
systemctl restart paranoid-turn.service paranoid-server.service
# This run has just restarted the server: the restart that a renewal owed, this run's or an
# earlier one's, is paid.
rm -f "$ETC/tls/restart-owed"

log "the host's own care (certificate renewal, journal cap, security updates)"
cat > /etc/systemd/system/paranoid-certificate.service <<EOF
[Unit]
Description=ParanoID server certificate renewal
[Service]
Type=oneshot
ExecStart=$RENEW $ETC $REALM_IP restart
EOF
cat > /etc/systemd/system/paranoid-certificate.timer <<EOF
[Unit]
Description=ParanoID server certificate renewal, weekly
[Timer]
OnCalendar=weekly
RandomizedDelaySec=1h
Persistent=true
[Install]
WantedBy=timers.target
EOF
systemctl daemon-reload
systemctl enable --now paranoid-certificate.timer >/dev/null
JOURNALD=/etc/systemd/journald.conf.d
APTCONF=/etc/apt/apt.conf.d
# >>> self-care (crates/engine/tests/install.rs runs this block)
# The administrator is not somebody who watches a host. Two files of ParanoID's own keep
# it from filling up and from going stale; a file of the owner's with a later name
# overrides either. The journal keeps at most 200 MB, on disk or, on a host that keeps it
# in memory only, there. The distribution's security updates
# are installed by themselves; a reboot they ask for is the administrator's to give, so an
# automatic reboot that an earlier file turned on is turned off here.
install -d -m 0755 "$JOURNALD"
printf '%s\n' '# ParanoID: the system journal keeps at most this much.' '[Journal]' 'SystemMaxUse=200M' 'RuntimeMaxUse=200M' \
  > "$JOURNALD/50-paranoid.conf.new"
chmod 0644 "$JOURNALD/50-paranoid.conf.new"
mv -f "$JOURNALD/50-paranoid.conf.new" "$JOURNALD/50-paranoid.conf"
printf '%s\n' '// ParanoID: security updates of the distribution install themselves.' \
  'APT::Periodic::Update-Package-Lists "1";' 'APT::Periodic::Unattended-Upgrade "1";' \
  '// A reboot an update asks for is left to the administrator, whatever an earlier file says.' \
  'Unattended-Upgrade::Automatic-Reboot "false";' \
  > "$APTCONF/52paranoid-auto-upgrades.new"
chmod 0644 "$APTCONF/52paranoid-auto-upgrades.new"
mv -f "$APTCONF/52paranoid-auto-upgrades.new" "$APTCONF/52paranoid-auto-upgrades"
# <<< self-care
systemctl restart systemd-journald.service

log "firewall: SSH $SSH_PORT, server $PORT, relay 34781 + 40000-40999/udp"
ufw allow "$SSH_PORT/tcp" comment 'ssh' >/dev/null
ufw allow "$PORT/tcp" comment 'paranoid server' >/dev/null
ufw allow 34781 comment 'paranoid voice relay' >/dev/null
ufw allow 40000:40999/udp comment 'paranoid voice relay media' >/dev/null
ufw delete allow 40000:40015/udp >/dev/null 2>&1 || true   # earlier, narrower range
ufw --force enable >/dev/null
log "health check"
# This machine's server, under the realm's name: the realm's address may be another
# machine's.
HERE=(--connect-to "$REALM_IP:$PORT:$IP:$PORT")
for _ in $(seq 1 60); do
  if curl -fsS --max-time 3 "${HERE[@]}" --cacert "$ETC/tls/server.crt" "$REALM/health" >/dev/null 2>&1; then break; fi
  sleep 1
done
curl -fsS --max-time 5 "${HERE[@]}" --cacert "$ETC/tls/server.crt" "$REALM/health" >/dev/null || { log "server did not become healthy"; systemctl --no-pager status paranoid-server.service | tail -5 >&2; exit 1; }
# coturn silently falls back to defaults (port 3478, all interfaces) if it cannot read
# its config, so check the actual listener rather than the unit state.
for _ in $(seq 1 30); do
  LISTEN=$(ss -tlnH "sport = :34781")
  grep -q "$IP:34781" <<<"$LISTEN" && break; sleep 1
done
grep -q "$IP:34781" <<<"$LISTEN" || { log "voice relay is not listening on $IP:34781"; exit 1; }
DEFAULTS=$(ss -tlnH "sport = :3478")
[ -z "$DEFAULTS" ] || { log "voice relay is using default settings; refusing"; systemctl stop paranoid-turn.service; exit 1; }
JAILS=/etc/fail2ban/jail.d
# Whether an OpenSSH server is here at all: without its program there is none, and one
# that does not print its configuration (`sshd -T` fails on a broken file) may still run.
if ! command -v sshd >/dev/null 2>&1; then OPENSSH=none; elif [ -n "$SSHD" ]; then OPENSSH=answers; else OPENSSH=silent; fi
# >>> guessing limit (crates/engine/tests/install.rs runs this block with stand-in tools)
# A host on the internet has its SSH passwords guessed all day, and the password is often
# the one its hoster sent. fail2ban closes the SSH ports to new connections from an address
# that failed to log in five times in ten minutes, for ten minutes. Only the SSH ports:
# whoever shares that address still reaches the server. Only new connections: a jail that
# starts reads the last ten minutes of the journal, and whoever runs this may have
# mistyped the password before getting in, so a ban must not cut the session that waits
# for this run's result (`ct state new`; ufw, which this run turns on, needs the same
# connection tracking). A ban ends by itself, so an owner who mistyped the
# password waits and is not locked out, and a ban does not make the next one come sooner
# or last longer. The file is read after the distribution's own (by its name) and before
# a jail.local and jail.d/*.local, which override it: where such a file of the owner's
# makes the sshd jail another one than this file's, nothing is written or started.
#
# The server does not depend on any of this. So the step is one function, called where a
# failed command ends nothing, and it changes one file in one move or nothing at all: what
# it cannot read for certain, cannot write, or fail2ban would not take leaves the file as
# it was. It sets $JAIL to what the file holds in the end: `on`; `off` where no OpenSSH is
# (Dropbear, say) or every port of it is the server's, which also turns off the jail the
# distribution turns on, as its filter reads OpenSSH's journal only; `kept`, the file as
# it was, for the reason in $WHY. $SHARED are the SSH ports left out of the jail. It is
# called while fail2ban does not run. With $LIMIT_LOOK it writes nothing and asks fail2ban
# nothing: $JAIL is then `differs` where an earlier run's file is not the one this run
# would write (SSH has moved to other ports since, or the owner changed the file).
guessing_limit() {
  local unit state listen sockets="" pid daemons="" listeners environment own ports port want trial new dump plain first actions start chain rule
  JAIL=kept SHARED="" WHY="the host could not be read"
  # The server's own ports: its realm's, the relay's, and a second entrance as the server
  # that has just answered runs with it, whatever unit, drop-in or file named it
  # (docs/api/server.md). A ban closes a port on every address of the host, so a port the
  # server listens on too (SSH on one address, the server on another) is left out.
  WHY="the running server does not show which ports are its own"
  [[ "$SERVER_PID" =~ ^[1-9][0-9]*$ ]] || return 0
  environment=$({ tr '\0' '\n' < "$PROC/$SERVER_PID/environ"; } 2>/dev/null) && [ -n "$environment" ] || return 0
  # The number as the server reads it: a sign and leading zeros are not part of it.
  own=" $PORT 34781 $(sed -n 's/^PARANOID_STANDARD_PORT=+\{0,1\}0*\([0-9]\{1,5\}\)$/\1/p' <<<"$environment" | tail -n 1) " || return 0
  # Every port OpenSSH listens on or may: the `listenaddress` lines of its configuration
  # as `sshd -T` prints it (an address there carries its port; `port` counts only without
  # them, as OpenSSH itself uses it), the ports its running
  # daemon holds now (a changed configuration is not in force before a restart) and the
  # sockets systemd holds for it now. A socket unit that is not active names no listener;
  # one whose state cannot be told decides nothing. The daemon is the main process of its
  # unit: the process of a session is `sshd` too on some hosts, and the ports it holds are
  # ones it forwards, not ones anybody logs in on.
  WHY="systemd does not show its sockets for the SSH server"
  for unit in ssh.socket sshd.socket; do
    state=$(systemctl show -p ActiveState --value "$unit" 2>/dev/null) || return 0
    case $state in
      inactive|failed) ;;
      active)
        listen=$(systemctl show -p Listen --value "$unit" 2>/dev/null) && [ -n "$listen" ] || return 0
        sockets+="$listen"$'\n' ;;
      *) return 0 ;;
    esac
  done
  WHY="systemd does not show the SSH server's process"
  for unit in ssh.service sshd.service; do
    pid=$(systemctl show -p MainPID --value "$unit" 2>/dev/null) && [[ "$pid" =~ ^[0-9]+$ ]] || return 0
    [ "$pid" = 0 ] || daemons+=" $pid"
  done
  WHY="the host does not show what listens on it (ss)"
  listeners=$(ss -H -ltnp 2>/dev/null) || return 0
  listeners=$(for pid in $daemons; do grep -F "users:((\"sshd\",pid=$pid," <<<"$listeners" || true; done)
  WHY="the host could not be read"
  ports=$({ awk '$1 == "port" {p = p $2 "\n"} $1 == "listenaddress" {sub(/.*:/, "", $2); l = l $2 "\n"}
      END {printf "%s", l == "" ? p : l}' <<<"$SSHD" \
    && awk 'NF {sub(/.*:/, "", $4); print $4}' <<<"$listeners" \
    && awk '$2 == "(Stream)" {sub(/.*:/, "", $1); print $1}' <<<"$sockets"; } \
    | awk '/^[0-9]+$/ && $1 >= 1 && $1 <= 65535' | sort -un) || return 0
  SHARED=$(for port in $ports; do case $own in *" $port "*) echo "$port" ;; esac; done | paste -sd, -) || return 0
  ports=$(for port in $ports; do case $own in *" $port "*) ;; *) echo "$port" ;; esac; done | paste -sd, -) || return 0
  # Without OpenSSH nothing writes the journal the jail reads, whatever holds its ports.
  [ "$OPENSSH" != none ] || ports=""
  if [ -n "$ports" ]; then
    # The jail counts failures, and its bans go through nftables: where that does not
    # work, a limit that works some other way is not replaced by one that closes nothing.
    WHY="nftables does not work on this host (nft list tables), so a ban would close nothing"
    timeout 10 nft list tables >/dev/null 2>&1 || return 0
    WHY="the host could not be read"
    want=$(printf '%s\n' '# ParanoID: an address that keeps failing to log in over SSH waits.' '[sshd]' \
      'enabled = true' 'backend = systemd' 'banaction = nftables[blocktype="ct state new reject"]' "port = $ports" \
      'maxretry = 5' 'findtime = 10m' 'bantime = 10m' 'bantime.increment = false') || return 0
  elif [ "$OPENSSH" = none ] || [ -n "$SHARED" ]; then
    want=$(printf '%s\n' '# ParanoID: no OpenSSH port here to keep password guessing from.' '[sshd]' 'enabled = false') || return 0
  else
    WHY="the OpenSSH server here does not name its ports (sshd -T)"
    return 0
  fi
  if [ -n "${LIMIT_LOOK:-}" ]; then
    WHY=""
    [ -f "$JAILS/paranoid.conf" ] && [ ! -L "$JAILS/paranoid.conf" ] || return 0
    IFS= read -r first < "$JAILS/paranoid.conf" 2>/dev/null || first=""
    case "$first" in '# ParanoID: '*) ;; *) return 0 ;; esac
    [ "$(cat "$JAILS/paranoid.conf" 2>/dev/null)" = "$want" ] || JAIL=differs
    return 0
  fi
  # A file that is a link is somebody's arrangement: it is not written through or replaced.
  WHY="its file is a link ($JAILS/paranoid.conf)"
  [ ! -L "$JAILS/paranoid.conf" ] || return 0
  # Nor is a file by this name that an earlier run did not write: it is the owner's.
  if [ -e "$JAILS/paranoid.conf" ]; then
    WHY="its file is not this installer's ($JAILS/paranoid.conf)"
    IFS= read -r first < "$JAILS/paranoid.conf" 2>/dev/null || first=""
    case "$first" in '# ParanoID: '*) ;; *) return 0 ;; esac
  fi
  # fail2ban is asked about the new file in a copy of its configuration, so the file on
  # the disk is only ever one it takes. The copy holds what links point at, not the
  # links: nothing written into it lands outside it.
  WHY="fail2ban's configuration could not be copied for a trial (${JAILS%/*})"
  trial=$(mktemp -d 2>/dev/null) || return 0
  if ! { cp -rL "${JAILS%/*}" "$trial/fail2ban" && install -d -m 0755 "$trial/fail2ban/jail.d" \
      && printf '%s\n' "$want" > "$trial/fail2ban/jail.d/paranoid.conf"; } 2>/dev/null; then
    rm -rf "$trial"; return 0
  fi
  if ! timeout 30 fail2ban-client -c "$trial/fail2ban" -t >/dev/null 2>&1; then
    WHY="fail2ban does not take its configuration with the new file (fail2ban-client -t)"
    rm -rf "$trial"; return 0
  fi
  # What fail2ban would run the jail with: a file of the owner's is read after this one.
  # On: the nftables rule for exactly these ports. Off: no sshd jail at all.
  # The jail's actions are all looked at: one more that bans on every port is another ban.
  # So are the numbers: a ban of the owner's that does not end is not this limit.
  if ! dump=$(timeout 30 fail2ban-client -c "$trial/fail2ban" -d 2>/dev/null) || [ -z "$dump" ]; then
    WHY="fail2ban does not show what it would run with the new file (fail2ban-client -d)"
    rm -rf "$trial"; return 0
  fi
  WHY="a file of the owner's in ${JAILS%/*} sets the sshd jail up otherwise than this run would (its journal, ports, ban, numbers, or on where there is nothing to limit)"
  # Whatever of the jail a `.local` file of the owner's changes (what it reads and from
  # where included), the jail is theirs: without those files fail2ban would run the same.
  if ! { find "$trial/fail2ban" -name '*.local' -exec rm -f {} + && plain=$(timeout 30 fail2ban-client -c "$trial/fail2ban" -d); } 2>/dev/null \
      || [ "$(grep -E "^\['[^']*', 'sshd'[],]" <<<"$dump" || true)" != "$(grep -E "^\['[^']*', 'sshd'[],]" <<<"$plain" || true)" ]; then
    rm -rf "$trial"; return 0
  fi
  rm -rf "$trial"
  if [ -n "$ports" ]; then
    # The rule is the one the action starts with: the same words elsewhere in the action
    # (it also knows how to make its set anew) do not make it this file's.
    actions=$(grep -F "['multi-set', 'sshd', 'action'," <<<"$dump" || true)
    start=$(sed -e "s/^.*\[\['actionstart', //" -e "s/\], \['action.*$//" <<<"$actions") || return 0
    # The chain is on what comes in to the host, and the rule refuses new connections to
    # exactly these ports, as fail2ban 1.0 and 1.1 write them.
    chain='add chain inet f2b-table f2b-chain \\{ type filter hook input priority -1 \\; \\}'
    rule='add rule inet f2b-table f2b-chain $proto dport \\{ $(echo '"'$ports'"' | sed s/:/-/g) \\} <addr_family> saddr @<addr_set> ct state new reject'
    grep -qxF "['add', 'sshd', 'systemd']" <<<"$dump" && [ "$(grep -c . <<<"$actions")" = 1 ] && [ "$(grep -cF "['set', 'sshd', 'addaction'," <<<"$dump")" = 1 ] && grep -qF "'sshd', 'action', 'nftables'," <<<"$actions" \
      && grep -qF -- "$chain" <<<"$start" && grep -qF -- "$rule" <<<"$start" && grep -qF "['protocol', 'tcp']" <<<"$actions" \
      && grep -qxF "['set', 'sshd', 'maxretry', 5]" <<<"$dump" && grep -qxF "['set', 'sshd', 'findtime', '10m']" <<<"$dump" \
      && grep -qxF "['set', 'sshd', 'bantime', '10m']" <<<"$dump" && grep -qxF "['set', 'sshd', 'bantime.increment', False]" <<<"$dump" || return 0
  elif grep -qF "['add', 'sshd'," <<<"$dump"; then
    return 0
  fi
  # The file that is there already stays.
  if [ -f "$JAILS/paranoid.conf" ] && [ "$(cat "$JAILS/paranoid.conf" 2>/dev/null)" = "$want" ]; then
    WHY=""
    if [ -n "$ports" ]; then JAIL=on; else JAIL=off; fi
    return 0
  fi
  # One move puts it in place; a name of its own beside it until then, which fail2ban
  # does not read (it reads `.conf` and `.local`).
  WHY="its file cannot be written ($JAILS/paranoid.conf)"
  [ -d "$JAILS" ] || install -d -m 0755 "$JAILS" 2>/dev/null || return 0
  new=$(mktemp "$JAILS/.paranoid.conf.XXXXXX" 2>/dev/null) || return 0
  if ! { printf '%s\n' "$want" > "$new" && chmod 0644 "$new" && mv -f "$new" "$JAILS/paranoid.conf"; } 2>/dev/null; then
    rm -f "$new"; return 0
  fi
  WHY=""
  if [ -n "$ports" ]; then JAIL=on; else JAIL=off; fi
}
# <<< guessing limit
PROC=/proc
# The server as it runs now.
SERVER_PID=$(systemctl show paranoid-server.service -p MainPID --value 2>/dev/null || true)
# What the run says goes by what fail2ban runs with, not by what the file says. No step
# waits on fail2ban longer than its timeout. The run stops, restarts, reloads or disables
# no fail2ban: it starts one that does not run, with its file, and when that one answers
# the mark says `done`. One that runs already before that (its owner started it) is left as it is,
# and is its owner's from then on. A state of the service that systemd does not tell
# decides nothing: the next run looks again.
NOT_ON="the limit on SSH password guessing is not on"
if [ -z "$LIMIT" ]; then
  log "the limit on SSH password guessing is left to the fail2ban that was on this host before ParanoID"
elif [ "$LIMIT" = done ]; then
  LIMIT_LOOK=yes
  guessing_limit || true
  [ "$JAIL" != differs ] || log "the limit on SSH password guessing is left as it is: its file is not the one this run would write (SSH on other ports since, or a change of the owner's; $JAILS/paranoid.conf)"
elif [ -z "$LIMIT_TOOLS" ]; then
  log "$NOT_ON: $LIMIT_WHY"
else
  case $(timeout 10 systemctl show -p ActiveState --value fail2ban.service 2>/dev/null || true) in
    active)
      echo done 2>/dev/null > "$LIMIT_MARK" || true
      log "the limit on SSH password guessing is left to the fail2ban that runs here already: a running one is told nothing" ;;
    inactive|failed)
      if ! guessing_limit || [ "$JAIL" = kept ]; then
        log "the limit on SSH password guessing was not set up, and fail2ban is left as it is: ${WHY:-the host could not be read}"
      elif ! { timeout 30 systemctl enable fail2ban.service && timeout 60 systemctl start fail2ban.service; } >/dev/null 2>&1; then
        log "$NOT_ON: fail2ban does not start (journalctl -u fail2ban)"
      else
        # A start that systemd reports is not yet a fail2ban that took its configuration:
        # it is asked itself, and only its answer makes the mark say `done`.
        RUNS=""
        for _ in $(seq 1 20); do
          if [ "$JAIL" = on ]; then timeout 5 fail2ban-client status sshd >/dev/null 2>&1 && RUNS=yes
          else timeout 5 fail2ban-client ping >/dev/null 2>&1 && RUNS=yes; fi
          [ -z "$RUNS" ] || break
          sleep 1
        done
        if [ -z "$RUNS" ] || ! echo done 2>/dev/null > "$LIMIT_MARK"; then
          log "$NOT_ON: fail2ban does not answer with this run's file (journalctl -u fail2ban)"
        elif [ "$JAIL" = off ]; then
          if [ -n "$SHARED" ]; then log "$NOT_ON: SSH listens on port $SHARED only, where the server listens too"
          else log "$NOT_ON: there is no OpenSSH server here"; fi
        elif [ -n "$SHARED" ]; then
          log "$NOT_ON for SSH on port $SHARED: the server listens on that port too"
        fi
      fi ;;
    *) log "$NOT_ON: systemd does not tell whether fail2ban runs (systemctl show fail2ban.service)" ;;
  esac
fi
log "installed"
printf '{"server_url":"%s","tls_spki_sha256":"%s"}\n' "$REALM" "$PIN"
