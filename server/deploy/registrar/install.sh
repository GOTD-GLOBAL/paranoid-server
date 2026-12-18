#!/usr/bin/env bash
# Installer of `paranoid-registrar`, the project's nickname registrar (ADR-0049), on a
# Debian or Ubuntu host whose public IPv4 is on a local interface. Run as root:
#
#   install.sh --binary ./paranoid-registrar --name registrar.paranoid.global \
#     [--tls-key ./server.key --pin <hex>] [--registrar-keypair ./registrar.json] [--ip 203.0.113.10] [--start]
#
# The registrar gets a system user, a PostgreSQL of its own on a private Unix socket, a
# systemd unit and a certificate over the TLS key the apps pin, naming both the IP address
# and the name, renewed weekly. The TLS key and the registrar keypair are given on the
# first run (from 1Password) and kept: a later run never makes or replaces either, and
# refuses one that differs. It never deletes data. The registrar is started only with
# --start, never changed while it runs (server/deploy/registrar/README.md).
set -euo pipefail
umask 077

# >>> arguments (server/tests/registrar_install.rs runs this block)
BINARY="" NAME="" TLS_KEY="" PIN_WANTED="" KEYPAIR="" IP="" START=""
while [ $# -gt 0 ]; do
  case "$1" in
    --start) START=1; shift; continue ;;
  esac
  [ $# -ge 2 ] || { echo "argument without a value: $1" >&2; exit 2; }
  case "$1" in
    --binary) BINARY="$2" ;;
    --name) NAME="$2" ;;
    --tls-key) TLS_KEY="$2" ;;
    --pin) PIN_WANTED="$2" ;;
    --registrar-keypair) KEYPAIR="$2" ;;
    --ip) IP="$2" ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
  shift 2
done
[ -n "$BINARY" ] && [ -f "$BINARY" ] || { echo "--binary <paranoid-registrar> required" >&2; exit 2; }
# A DNS name of two labels or more, lowercase: it goes into the certificate as given.
[[ "$NAME" =~ ^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]([a-z0-9-]{0,61}[a-z0-9])?$ ]] && [ "${#NAME}" -le 253 ] \
  || { echo "--name takes a lowercase DNS name" >&2; exit 2; }
for given in "$TLS_KEY" "$KEYPAIR"; do
  [ -z "$given" ] || [ -f "$given" ] || { echo "no such file: $given" >&2; exit 2; }
done
# The pin the apps carry: 64 lowercase hex digits, always checked against the key.
[ -z "$PIN_WANTED" ] || [[ "$PIN_WANTED" =~ ^[0-9a-f]{64}$ ]] \
  || { echo "--pin takes the 64 lowercase hex digits the apps pin" >&2; exit 2; }
[ -z "$TLS_KEY" ] || [ -n "$PIN_WANTED" ] || { echo "--tls-key needs --pin" >&2; exit 2; }
# A Solana keypair file: a JSON array of 64 numbers from 0 to 255, as JSON writes them.
if [ -n "$KEYPAIR" ]; then
  RAW=$(cat "$KEYPAIR")
  NUM='[[:space:]]*(0|[1-9][0-9]?|1[0-9][0-9]|2[0-4][0-9]|25[0-5])[[:space:]]*'
  [[ "$RAW" =~ ^[[:space:]]*\[$NUM(,$NUM){63}\][[:space:]]*$ ]] \
    || { echo "--registrar-keypair is not a Solana keypair file" >&2; exit 2; }
fi
case "$BINARY" in /*) ;; *) BINARY="$PWD/$BINARY" ;; esac
# <<< arguments
[ "$(id -u)" = 0 ] || { echo "run as root" >&2; exit 2; }
# One run at a time, from the first check to the last.
exec 8>>/run/lock/paranoid-registrar-install.lock
flock -n 8 || { echo "another run of this installer is in progress" >&2; exit 1; }

PORT=38444
USER_NAME=paranoid-registrar
BASE=/var/lib/paranoid-registrar
RUN="$BASE/paranoid-run"      # name must start with "paranoid-" (the registrar's database guard)
SOCK="$RUN/socket"
ETC=/etc/paranoid-registrar
OPT=/opt/paranoid-registrar
UNIT=paranoid-registrar.service
# Written once the ledger database exists: from then on a missing cluster or database is
# lost data, never a first run.
LEDGER_MARK="$ETC/ledger-created"
# Written before the account is made: a run that stopped after that continues.
STARTED_MARK="$ETC/install-started"
log(){ printf '[paranoid-registrar] %s\n' "$*" >&2; }
spki() { openssl pkey -in "$1" -pubout -outform DER | sha256sum | cut -d' ' -f1; }

# The checks below need these tools; a host without them gets them first.
export DEBIAN_FRONTEND=noninteractive
APT=(apt-get -o DPkg::Lock::Timeout=900)
apt_update() {
  for _ in $(seq 1 30); do
    "${APT[@]}" update -qq && return 0
    sleep 10
  done
  log "apt-get update keeps failing"; return 1
}
if ! command -v openssl >/dev/null || ! command -v ip >/dev/null || ! command -v ss >/dev/null; then
  log "tools for the checks"
  apt_update; "${APT[@]}" install -y -qq openssl iproute2 >/dev/null
fi

if [ -z "$IP" ]; then
  ROUTE=$(ip -4 route get 1.1.1.1)
  IP=$(awk '{for(i=1;i<NF;i++) if($i=="src"){print $(i+1); exit}}' <<<"$ROUTE")
fi
[[ "$IP" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "cannot determine public IPv4; pass --ip" >&2; exit 2; }
ADDRS=$(ip -4 -o addr show)
grep -q " $IP/" <<<"$ADDRS" || { echo "$IP is not assigned to a local interface (NAT is unsupported)" >&2; exit 2; }
case "$IP" in 10.*|127.*|169.254.*|172.1[6-9].*|172.2?.*|172.3[01].*|192.168.*|100.6[4-9].*|100.[7-9]?.*|100.1[01]?.*|100.12[0-7].*)
  echo "$IP is not a public address" >&2; exit 2 ;; esac

# Everything given is checked before anything else on the host changes.
if [ ! -f "$ETC/tls/server.key" ] && [ -z "$TLS_KEY" ]; then
  echo "--tls-key and --pin required on the first run: the key the apps pin (1Password)" >&2; exit 2
fi
if [ -n "$TLS_KEY" ]; then
  openssl pkey -in "$TLS_KEY" -noout 2>/dev/null || { echo "--tls-key is not a private key" >&2; exit 2; }
  if [ -f "$ETC/tls/server.key" ] && [ "$(spki "$TLS_KEY")" != "$(spki "$ETC/tls/server.key")" ]; then
    echo "--tls-key differs from the installed key, which the apps pin; nothing was changed" >&2; exit 2
  fi
fi
# A key the apps do not pin would make a registrar that no installed app trusts.
if [ -n "$PIN_WANTED" ] && [ "$(spki "${TLS_KEY:-$ETC/tls/server.key}")" != "$PIN_WANTED" ]; then
  echo "the TLS key is not the key of --pin; nothing was changed" >&2; exit 2
fi
# The pin checked at the first run is kept beside the key: the key and every certificate
# are checked against it, at every run and every renewal.
PIN_FILE="$ETC/tls/pin"
if [ -f "$PIN_FILE" ]; then
  KEPT_PIN=$(cat "$PIN_FILE")
  [ -z "$PIN_WANTED" ] || [ "$PIN_WANTED" = "$KEPT_PIN" ] \
    || { echo "--pin differs from the kept pin; nothing was changed" >&2; exit 2; }
  [ ! -f "$ETC/tls/server.key" ] || [ "$(spki "$ETC/tls/server.key")" = "$KEPT_PIN" ] \
    || { echo "the installed TLS key is not the pinned one; restore it; nothing was changed" >&2; exit 2; }
elif [ -z "$PIN_WANTED" ]; then
  echo "--pin required: no pin is kept yet" >&2; exit 2
fi
if [ ! -f "$ETC/registrar.json" ] && [ -z "$KEYPAIR" ]; then
  echo "--registrar-keypair required on the first run (1Password)" >&2; exit 2
fi
if [ -n "$KEYPAIR" ] && [ -f "$ETC/registrar.json" ] && ! cmp -s "$KEYPAIR" "$ETC/registrar.json"; then
  echo "--registrar-keypair differs from the installed one; nothing was changed" >&2; exit 2
fi
# A host with no trace of this installation must not have the account yet: whoever made it
# would be given the keys and the ledger.
if [ ! -f "$STARTED_MARK" ] && getent passwd "$USER_NAME" >/dev/null; then
  log "the account $USER_NAME exists on a host without the registrar; nothing was changed"; exit 1
fi
# The ledger holds the day's numbers and the signatures that can still land: once made, a
# run never makes it anew over a missing one (a volume not mounted, a lost disk).
if [ -f "$LEDGER_MARK" ] && [ ! -f "$BASE/pgdata/PG_VERSION" ]; then
  log "the ledger's cluster $BASE/pgdata is missing; restore it first; nothing was changed"; exit 1
fi

# A running registrar is never changed under it: an update drains and stops it first
# (README), then runs with --start.
STATE=$(systemctl show -p ActiveState --value "$UNIT") || { log "cannot read the state of $UNIT"; exit 1; }
case "$STATE" in
  inactive|failed|"") ;;
  *) log "the registrar is $STATE: drain and stop it first (README); nothing was changed"; exit 1 ;;
esac
# From here on its files change: it comes up at boot again only once a --start has
# passed the checks at the end.
if systemctl is-enabled -q "$UNIT" 2>/dev/null; then
  systemctl disable "$UNIT" >/dev/null || { log "cannot disable $UNIT; nothing was changed"; exit 1; }
fi

log "packages"
install -d -m 0755 "$OPT" "$OPT/bin"
# The distribution's own PostgreSQL service is left as it is: the registrar's cluster has
# its own directory and socket and no TCP, so the two never meet.
apt_update
"${APT[@]}" install -y -qq postgresql openssl curl iproute2 >/dev/null
# The cluster's own PostgreSQL version, or the newest server for a new cluster.
if [ -f "$BASE/pgdata/PG_VERSION" ]; then
  PGBIN="/usr/lib/postgresql/$(cat "$BASE/pgdata/PG_VERSION")/bin"
else
  SERVERS=$(compgen -G "/usr/lib/postgresql/*/bin/postgres" || true)
  PGBIN=$(dirname "$(sort -V <<<"$SERVERS" | tail -n 1)")
fi
[ -x "$PGBIN/postgres" ] || { log "no PostgreSQL server in $PGBIN"; exit 1; }

log "user, directories, binary and keys"
# Made here with no group yet only when new: an existing one keeps the service's access.
[ -d "$ETC" ] || install -d -m 0750 -o root -g root "$ETC"
[ -f "$STARTED_MARK" ] || : > "$STARTED_MARK"
id "$USER_NAME" >/dev/null 2>&1 || useradd --system --home-dir "$BASE" --shell /usr/sbin/nologin "$USER_NAME"
install -d -m 0700 -o "$USER_NAME" -g "$USER_NAME" "$BASE" "$RUN" "$SOCK"
install -d -m 0750 -o root -g "$USER_NAME" "$ETC" "$ETC/tls"
install -m 0755 -o root -g root "$BINARY" "$OPT/bin/paranoid-registrar.new"
mv -f "$OPT/bin/paranoid-registrar.new" "$OPT/bin/paranoid-registrar"
if [ ! -f "$PIN_FILE" ]; then
  printf '%s\n' "$PIN_WANTED" > "$PIN_FILE.new"
  chown root:"$USER_NAME" "$PIN_FILE.new"; chmod 0640 "$PIN_FILE.new"
  mv -f "$PIN_FILE.new" "$PIN_FILE"
fi
if [ ! -f "$ETC/tls/server.key" ]; then
  install -m 0640 -o root -g "$USER_NAME" "$TLS_KEY" "$ETC/tls/server.key.new"
  mv -f "$ETC/tls/server.key.new" "$ETC/tls/server.key"
fi
if [ ! -f "$ETC/registrar.json" ]; then
  install -m 0400 -o "$USER_NAME" -g "$USER_NAME" "$KEYPAIR" "$ETC/registrar.json.new"
  mv -f "$ETC/registrar.json.new" "$ETC/registrar.json"
fi

# >>> certificate (server/tests/registrar_install.rs runs this block with a real openssl)
# One self-signed certificate over the kept key names every address the apps reach the
# registrar at: the IP address and the name. It lasts 825 days; it is made anew when it
# has less than 60 days left, names other addresses or carries another key, and a
# running registrar loads it without a restart.
RENEW="$OPT/bin/renew-certificate"
cat > "$RENEW.new" <<'EOF'
#!/bin/sh
# Renew the registrar's certificate: the pinned key, the IP address and the name, 825 days.
# Written by server/deploy/registrar/install.sh.
#   renew-certificate ETC [IP NAME PORT] [reload]
# The installer names the addresses, which are kept (tls/addresses); the weekly timer
# reads them. With `reload` a running registrar loads a new certificate (SIGHUP, no
# restart). Until it has, the load is owed (tls/reload-owed), and the next run pays it.
# One run at a time.
set -eu
umask 077
ETC=$1
KEY="$ETC/tls/server.key" CRT="$ETC/tls/server.crt" OWED="$ETC/tls/reload-owed"
ADDRESSES="$ETC/tls/addresses"
exec 9>>"$ETC/tls/lock"
flock 9
if [ $# -ge 4 ]; then
  printf '%s %s %s\n' "$2" "$3" "$4" > "$ADDRESSES.new"
  mv -f "$ADDRESSES.new" "$ADDRESSES"
  shift 4
else
  shift 1
fi
[ -f "$KEY" ] && [ -f "$ADDRESSES" ] || exit 0
read -r IP NAME PORT < "$ADDRESSES"
# The key and every certificate must carry the pin the installer checked and kept.
PIN=$(cat "$ETC/tls/pin")
key_pin() { openssl pkey -in "$1" -pubout -outform DER | sha256sum | cut -d' ' -f1; }
crt_pin() { openssl x509 -in "$1" -pubkey -noout | openssl pkey -pubin -outform DER | sha256sum | cut -d' ' -f1; }
[ "$(key_pin "$KEY")" = "$PIN" ] || { echo "the TLS key is not the pinned one" >&2; exit 1; }
WANT="IP Address:$IP, DNS:$NAME"
names() { openssl x509 -in "$1" -noout -ext subjectAltName 2>/dev/null | sed -n '2s/^ *//p'; }
if [ ! -f "$CRT" ] || ! openssl x509 -in "$CRT" -noout -checkend 5184000 >/dev/null 2>&1 \
    || [ "$(names "$CRT")" != "$WANT" ] || [ "$(crt_pin "$CRT" 2>/dev/null)" != "$PIN" ]; then
  openssl req -x509 -new -key "$KEY" -sha256 -days 825 \
    -subj "/CN=ParanoID registrar" -addext "subjectAltName=IP:$IP,DNS:$NAME" \
    -addext "basicConstraints=critical,CA:FALSE" \
    -addext "keyUsage=critical,digitalSignature" -addext "extendedKeyUsage=serverAuth" \
    -out "$CRT.new" >/dev/null 2>&1 || { rm -f "$CRT.new"; exit 1; }
  if [ "$(crt_pin "$CRT.new")" != "$PIN" ] || [ "$(names "$CRT.new")" != "$WANT" ]; then
    rm -f "$CRT.new"; exit 1
  fi
  chown root:paranoid-registrar "$CRT.new"
  chmod 0640 "$CRT.new"
  : > "$OWED"
  mv -f "$CRT.new" "$CRT"
fi
# The load is paid only when the registrar is seen serving the certificate on disk.
served() {
  timeout 5 openssl s_client -connect "$IP:$PORT" -servername "$NAME" </dev/null 2>/dev/null \
    | openssl x509 -outform DER 2>/dev/null | sha256sum | cut -d' ' -f1
}
if [ "${1:-}" = reload ] && [ -e "$OWED" ]; then
  STATE=$(systemctl show -p ActiveState --value paranoid-registrar.service) \
    || { echo "cannot read the registrar's state" >&2; exit 1; }
  case "$STATE" in
    active)
      systemctl reload paranoid-registrar.service 9>&-
      WANT_DER=$(openssl x509 -in "$CRT" -outform DER | sha256sum | cut -d' ' -f1)
      i=0
      while [ "$(served)" != "$WANT_DER" ]; do
        i=$((i + 1))
        [ "$i" -lt 20 ] || { echo "the registrar does not serve the renewed certificate" >&2; exit 1; }
        sleep 0.5
      done ;;
    inactive|failed) ;;  # it loads the certificate when it starts
    *) exit 0 ;;         # starting or stopping: the next run looks again
  esac
  rm -f "$OWED"
fi
EOF
chmod 0755 "$RENEW.new"
mv -f "$RENEW.new" "$RENEW"
"$RENEW" "$ETC" "$IP" "$NAME" "$PORT"
# <<< certificate
PIN=$(openssl x509 -in "$ETC/tls/server.crt" -pubkey -noout | openssl pkey -pubin -outform DER | sha256sum | cut -d' ' -f1)

log "PostgreSQL of its own (private socket, no TCP)"
DB_URL="postgresql://$USER_NAME@localhost/registrar?host=$SOCK"
if [ ! -f "$BASE/pgdata/PG_VERSION" ]; then
  runuser -u "$USER_NAME" -- "$PGBIN/initdb" -D "$BASE/pgdata" --auth-local=peer --auth-host=reject --no-locale -E UTF8 >/dev/null
fi
cat > /etc/systemd/system/paranoid-registrar-postgres.service <<EOF
[Unit]
Description=ParanoID registrar's private PostgreSQL
After=network.target
[Service]
Type=simple
User=$USER_NAME
ExecStart=$PGBIN/postgres -D $BASE/pgdata -k $SOCK -c listen_addresses= -c unix_socket_permissions=0700 -c max_connections=20 -c log_statement=none -c log_min_error_statement=panic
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
systemctl enable --now paranoid-registrar-postgres.service >/dev/null
for _ in $(seq 1 100); do runuser -u "$USER_NAME" -- "$PGBIN/pg_isready" -h "$SOCK" -q && break; sleep 0.1; done
runuser -u "$USER_NAME" -- "$PGBIN/pg_isready" -h "$SOCK" -q || { log "PostgreSQL did not start"; exit 1; }
HAVE=$(runuser -u "$USER_NAME" -- "$PGBIN/psql" -h "$SOCK" -d postgres -Atqc "SELECT count(*) FROM pg_database WHERE datname='registrar'")
if [ "$HAVE" != 1 ]; then
  [ ! -f "$LEDGER_MARK" ] || { log "the ledger database is missing from its cluster; restore it first"; exit 1; }
  runuser -u "$USER_NAME" -- "$PGBIN/createdb" -h "$SOCK" registrar
fi
# The ledger's tables are made once, here; the registrar never makes them at a start,
# so one restored without them does not start with an empty history.
if [ ! -f "$LEDGER_MARK" ]; then
  runuser -u "$USER_NAME" -- env "PARANOID_DATABASE_URL=$DB_URL" "$OPT/bin/paranoid-registrar" create-ledger \
    || { log "cannot lay out the ledger"; exit 1; }
  : > "$LEDGER_MARK"
fi

log "configuration and units"
{
cat <<EOF
PARANOID_MODE=registrar
PARANOID_BIND=$IP:$PORT
PARANOID_REVIEWED_IP=$IP
PARANOID_TLS_CERT=$ETC/tls/server.crt
PARANOID_TLS_KEY=$ETC/tls/server.key
PARANOID_DATABASE_URL=$DB_URL
PARANOID_REGISTRAR_KEYPAIR_FILE=$ETC/registrar.json
EOF
} > "$ETC/registrar.env.new"
chown root:"$USER_NAME" "$ETC/registrar.env.new"; chmod 0640 "$ETC/registrar.env.new"
mv -f "$ETC/registrar.env.new" "$ETC/registrar.env"
# rpc.env (the RPC URL with its access key) and limits.env are the operator's, from
# 1Password; this installer neither writes nor removes them.
cat > /etc/systemd/system/$UNIT <<EOF
[Unit]
Description=ParanoID nickname registrar (ADR-0049)
After=paranoid-registrar-postgres.service network-online.target
Requires=paranoid-registrar-postgres.service
Wants=network-online.target
[Service]
User=$USER_NAME
Group=$USER_NAME
EnvironmentFile=$ETC/registrar.env
EnvironmentFile=-$ETC/rpc.env
EnvironmentFile=-$ETC/limits.env
ExecStart=$OPT/bin/paranoid-registrar
ExecReload=/bin/kill -HUP \$MAINPID
Restart=always
RestartSec=3
TimeoutStopSec=30
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
ReadWritePaths=$SOCK
[Install]
WantedBy=multi-user.target
EOF
cat > /etc/systemd/system/paranoid-registrar-certificate.service <<EOF
[Unit]
Description=ParanoID registrar certificate renewal
[Service]
Type=oneshot
TimeoutStartSec=5min
ExecStart=$RENEW $ETC reload
EOF
cat > /etc/systemd/system/paranoid-registrar-certificate.timer <<EOF
[Unit]
Description=ParanoID registrar certificate renewal, weekly
[Timer]
OnCalendar=weekly
RandomizedDelaySec=6h
Persistent=true
[Install]
WantedBy=timers.target
EOF
systemctl daemon-reload
systemctl enable --now paranoid-registrar-certificate.timer >/dev/null

if command -v ufw >/dev/null; then
  UFW=$(LC_ALL=C ufw status) || { log "cannot read the firewall's state"; exit 1; }
  if grep -q '^Status: active' <<<"$UFW" && ! grep -Eq "^$PORT/tcp +ALLOW +Anywhere" <<<"$UFW"; then
    ufw allow "$PORT/tcp" comment 'paranoid registrar' >/dev/null
  fi
fi

# A registrar that does not pass is stopped and disabled, so that it does not come up
# later by itself (say once the port is free) without the checks below.
failed() {
  trap - EXIT INT TERM HUP
  log "$1"
  systemctl --no-pager status "$UNIT" 2>/dev/null | tail -5 >&2 || true
  local state file
  if systemctl disable --now "$UNIT" >/dev/null 2>&1 \
      && state=$(systemctl show -p ActiveState --value "$UNIT") \
      && file=$(systemctl show -p UnitFileState --value "$UNIT") \
      && { [ "$state" = inactive ] || [ "$state" = failed ]; } && [ "$file" = disabled ]; then
    log "the registrar is stopped and disabled"
  else
    log "the registrar could NOT be confirmed stopped and disabled: check and do it by hand"
  fi
  exit 1
}
# Every listener on the port is the service's own process, or none is there.
port_is_ours() {
  local listening own line
  listening=$(ss -Htlnp "sport = :$PORT") || return 1
  own=$(systemctl show -p MainPID --value "$UNIT") || return 1
  while IFS= read -r line; do
    [ -n "$line" ] || continue
    [ "$own" != 0 ] && [[ "$line" == *"pid=$own,"* ]] || return 1
  done <<<"$listening"
}
CHECK=""
# Exactly one registrar signs, by procedure: the one it replaces has been drained and
# stopped (README). It is not started where another program holds the port.
if [ -n "$START" ]; then
  port_is_ours || { log "port $PORT is taken by another program; the registrar was not started"; exit 1; }
  log "starting the registrar"
  # Until the checks below have passed, any way out of this run stops it again.
  trap 'failed "the run ended before the checks passed"' EXIT INT TERM HUP
  systemctl start "$UNIT" || failed "the start failed"
  CHECK=1
else
  # Prepared, not running: it does not come up by itself at the next boot either.
  systemctl disable "$UNIT" >/dev/null || { log "cannot disable $UNIT"; exit 1; }
  log "installed, not started: start it with --start once port $PORT on $IP is free"
fi
rm -f "$ETC/tls/reload-owed"
if [ -n "$CHECK" ]; then
  # Both addresses answer over the pinned certificate: any HTTP answer shows the TLS
  # entrance works (a GET of a registrar route is 405).
  for url in "https://$IP:$PORT" "https://$NAME:$PORT"; do
    code=000
    for _ in $(seq 1 50); do
      code=$(curl --noproxy '*' -sS -o /dev/null -w '%{http_code}' --max-time 3 --cacert "$ETC/tls/server.crt" \
        --resolve "$NAME:$PORT:$IP" "$url/v4/registrar/prepare" 2>/dev/null || true)
      [ "$code" = 405 ] && break
      sleep 0.2
    done
    [ "$code" = 405 ] || failed "the registrar does not answer at $url"
  done
  # The answers came from this service, not from another program on the port.
  systemctl is-active -q "$UNIT" || failed "the registrar is not running"
  OWN=$(systemctl show -p MainPID --value "$UNIT") || failed "cannot read the registrar's process"
  LISTENING=$(ss -Htlnp "src $IP:$PORT") || failed "cannot list the listeners of port $PORT"
  [ "$OWN" != 0 ] && grep -q "pid=$OWN," <<<"$LISTENING" || failed "port $PORT on $IP is not the registrar's"
  # Enabled only now: what comes up at boot has passed these checks.
  [ -z "$START" ] || systemctl enable "$UNIT" >/dev/null || failed "cannot enable $UNIT"
  trap - EXIT INT TERM HUP
fi
printf 'registrar %s and https://%s:%s pin %s\n' "https://$IP:$PORT" "$NAME" "$PORT" "$PIN"
