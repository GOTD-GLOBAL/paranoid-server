#!/usr/bin/env bash
# Installer of `paranoid-registry`, the registry service of the project's own (ADR-0053),
# on a Debian or Ubuntu host whose public IPv4 is on a local interface. Run as root:
#
#   install.sh --binary ./paranoid-registry --name registry.paranoid.global \
#     [--tls-key ./server.key --pin <hex>] [--ip 203.0.113.10] [--port 38445] \
#     [--standard-port 443] [--start]
#
# The service gets a system user, a systemd unit and a certificate over the TLS key the
# apps pin, naming both the IP address and the name, renewed weekly. The TLS key is given
# on the first run (from 1Password) and kept: a later run never makes or replaces it, and
# refuses one that differs. The service holds no data: everything it answers it reads
# again from Solana. It is started only with --start (server/deploy/registry/README.md).
set -euo pipefail
umask 077

# >>> arguments (server/tests/registry_install.rs runs this block)
BINARY="" NAME="" TLS_KEY="" PIN_WANTED="" IP="" PORT=38445 STANDARD="" START=""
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
    --ip) IP="$2" ;;
    --port) PORT="$2" ;;
    --standard-port) STANDARD="$2" ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
  shift 2
done
[ -n "$BINARY" ] && [ -f "$BINARY" ] || { echo "--binary <paranoid-registry> required" >&2; exit 2; }
# A DNS name of two labels or more, lowercase: it goes into the certificate as given.
[[ "$NAME" =~ ^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]([a-z0-9-]{0,61}[a-z0-9])?$ ]] && [ "${#NAME}" -le 253 ] \
  || { echo "--name takes a lowercase DNS name" >&2; exit 2; }
[ -z "$TLS_KEY" ] || [ -f "$TLS_KEY" ] || { echo "no such file: $TLS_KEY" >&2; exit 2; }
# The pin the apps carry: 64 lowercase hex digits, always checked against the key.
[ -z "$PIN_WANTED" ] || [[ "$PIN_WANTED" =~ ^[0-9a-f]{64}$ ]] \
  || { echo "--pin takes the 64 lowercase hex digits the apps pin" >&2; exit 2; }
[ -z "$TLS_KEY" ] || [ -n "$PIN_WANTED" ] || { echo "--tls-key needs --pin" >&2; exit 2; }
# The service's own port, unprivileged, and the standard HTTPS port as a second entrance
# (ADR-0048), which the unit is given the right to bind.
[[ "$PORT" =~ ^[1-9][0-9]{3,4}$ ]] && [ "$PORT" -ge 1024 ] && [ "$PORT" -le 65535 ] \
  || { echo "--port takes a port from 1024 to 65535" >&2; exit 2; }
[ -z "$STANDARD" ] || [ "$STANDARD" = 443 ] || { echo "--standard-port takes 443 only" >&2; exit 2; }
case "$BINARY" in /*) ;; *) BINARY="$PWD/$BINARY" ;; esac
# <<< arguments
[ "$(id -u)" = 0 ] || { echo "run as root" >&2; exit 2; }
# One run at a time, from the first check to the last.
exec 8>>/run/lock/paranoid-registry-install.lock
flock -n 8 || { echo "another run of this installer is in progress" >&2; exit 1; }

USER_NAME=paranoid-registry
ETC=/etc/paranoid-registry
OPT=/opt/paranoid-registry
UNIT=paranoid-registry.service
# Written before the account is made: a run that stopped after that continues.
STARTED_MARK="$ETC/install-started"
log(){ printf '[paranoid-registry] %s\n' "$*" >&2; }
spki() { openssl pkey -in "$1" -pubout -outform DER | sha256sum | cut -d' ' -f1; }

export DEBIAN_FRONTEND=noninteractive
APT=(apt-get -o DPkg::Lock::Timeout=900)
apt_update() {
  for _ in $(seq 1 30); do
    "${APT[@]}" update -qq && return 0
    sleep 10
  done
  log "apt-get update keeps failing"; return 1
}
if ! command -v openssl >/dev/null || ! command -v ip >/dev/null || ! command -v ss >/dev/null \
    || ! command -v curl >/dev/null; then
  log "tools for the checks"
  apt_update; "${APT[@]}" install -y -qq openssl iproute2 curl >/dev/null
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
if [ -n "$PIN_WANTED" ] && [ "$(spki "${TLS_KEY:-$ETC/tls/server.key}")" != "$PIN_WANTED" ]; then
  echo "the TLS key is not the key of --pin; nothing was changed" >&2; exit 2
fi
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
# A host with no trace of this installation must not have the account yet: whoever made it
# would be given the key.
if [ ! -f "$STARTED_MARK" ] && getent passwd "$USER_NAME" >/dev/null; then
  log "the account $USER_NAME exists on a host without the service; nothing was changed"; exit 1
fi

PORTS="$PORT${STANDARD:+ $STANDARD}"
# Every listener on the ports is the service's own process, or none is there.
ports_are_ours() {
  local listening own line port
  own=$(systemctl show -p MainPID --value "$UNIT") || return 1
  for port in $PORTS; do
    listening=$(ss -Htlnp "sport = :$port") || return 1
    while IFS= read -r line; do
      [ -n "$line" ] || continue
      [ "$own" != 0 ] && [[ "$line" == *"pid=$own,"* ]] || return 1
    done <<<"$listening"
  done
}
# Another program on one of the ports stops the run before the service is touched: an
# update that adds an entrance taken elsewhere leaves the running service as it is.
if [ -n "$START" ] && ! ports_are_ours; then
  log "port(s) $PORTS taken by another program; nothing was changed"; exit 1
fi
# The service holds nothing that cannot be read again, so an update stops it and starts it
# anew; the other instance answers meanwhile. Without --start a running one is left alone.
STATE=$(systemctl show -p ActiveState --value "$UNIT") || { log "cannot read the state of $UNIT"; exit 1; }
case "$STATE" in
  inactive|failed|"") ;;
  *) [ -n "$START" ] || { log "the service is $STATE: run with --start to update it; nothing was changed"; exit 1; }
     log "stopping the running service for the update"
     systemctl stop "$UNIT" || { log "cannot stop $UNIT; nothing was changed"; exit 1; } ;;
esac
if systemctl is-enabled -q "$UNIT" 2>/dev/null; then
  systemctl disable "$UNIT" >/dev/null || { log "cannot disable $UNIT"; exit 1; }
fi

log "user, directories, binary and key"
[ -d "$ETC" ] || install -d -m 0750 -o root -g root "$ETC"
[ -f "$STARTED_MARK" ] || : > "$STARTED_MARK"
id "$USER_NAME" >/dev/null 2>&1 || useradd --system --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin "$USER_NAME"
install -d -m 0755 "$OPT" "$OPT/bin"
install -d -m 0750 -o root -g "$USER_NAME" "$ETC" "$ETC/tls"
install -m 0755 -o root -g root "$BINARY" "$OPT/bin/paranoid-registry.new"
mv -f "$OPT/bin/paranoid-registry.new" "$OPT/bin/paranoid-registry"
if [ ! -f "$PIN_FILE" ]; then
  printf '%s\n' "$PIN_WANTED" > "$PIN_FILE.new"
  chown root:"$USER_NAME" "$PIN_FILE.new"; chmod 0640 "$PIN_FILE.new"
  mv -f "$PIN_FILE.new" "$PIN_FILE"
fi
if [ ! -f "$ETC/tls/server.key" ]; then
  install -m 0640 -o root -g "$USER_NAME" "$TLS_KEY" "$ETC/tls/server.key.new"
  mv -f "$ETC/tls/server.key.new" "$ETC/tls/server.key"
fi

# >>> certificate (server/tests/registry_install.rs runs this block with a real openssl)
# One self-signed certificate over the kept key names every address the apps reach the
# service at: the IP address and the name. It lasts 825 days; it is made anew when it has
# less than 60 days left, names other addresses or carries another key, and a running
# service loads it without a restart.
RENEW="$OPT/bin/renew-certificate"
cat > "$RENEW.new" <<'EOF'
#!/bin/sh
# Renew the registry service's certificate: the pinned key, the IP address and the name,
# 825 days. Written by server/deploy/registry/install.sh.
#   renew-certificate ETC [IP NAME PORT] [reload]
# The installer names the addresses, which are kept (tls/addresses); the weekly timer
# reads them. With `reload` a running service loads a new certificate (SIGHUP, no
# restart). Until it has, the load is owed (tls/reload-owed), and the next run pays it.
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
PIN=$(cat "$ETC/tls/pin")
key_pin() { openssl pkey -in "$1" -pubout -outform DER | sha256sum | cut -d' ' -f1; }
crt_pin() { openssl x509 -in "$1" -pubkey -noout | openssl pkey -pubin -outform DER | sha256sum | cut -d' ' -f1; }
[ "$(key_pin "$KEY")" = "$PIN" ] || { echo "the TLS key is not the pinned one" >&2; exit 1; }
WANT="IP Address:$IP, DNS:$NAME"
names() { openssl x509 -in "$1" -noout -ext subjectAltName 2>/dev/null | sed -n '2s/^ *//p'; }
if [ ! -f "$CRT" ] || ! openssl x509 -in "$CRT" -noout -checkend 5184000 >/dev/null 2>&1 \
    || [ "$(names "$CRT")" != "$WANT" ] || [ "$(crt_pin "$CRT" 2>/dev/null)" != "$PIN" ]; then
  openssl req -x509 -new -key "$KEY" -sha256 -days 825 \
    -subj "/CN=ParanoID registry" -addext "subjectAltName=IP:$IP,DNS:$NAME" \
    -addext "basicConstraints=critical,CA:FALSE" \
    -addext "keyUsage=critical,digitalSignature" -addext "extendedKeyUsage=serverAuth" \
    -out "$CRT.new" >/dev/null 2>&1 || { rm -f "$CRT.new"; exit 1; }
  if [ "$(crt_pin "$CRT.new")" != "$PIN" ] || [ "$(names "$CRT.new")" != "$WANT" ]; then
    rm -f "$CRT.new"; exit 1
  fi
  chown root:paranoid-registry "$CRT.new"
  chmod 0640 "$CRT.new"
  : > "$OWED"
  mv -f "$CRT.new" "$CRT"
fi
served() {
  timeout 5 openssl s_client -connect "$IP:$PORT" -servername "$NAME" </dev/null 2>/dev/null \
    | openssl x509 -outform DER 2>/dev/null | sha256sum | cut -d' ' -f1
}
if [ "${1:-}" = reload ] && [ -e "$OWED" ]; then
  STATE=$(systemctl show -p ActiveState --value paranoid-registry.service) \
    || { echo "cannot read the service's state" >&2; exit 1; }
  case "$STATE" in
    active)
      systemctl reload paranoid-registry.service 9>&-
      WANT_DER=$(openssl x509 -in "$CRT" -outform DER | sha256sum | cut -d' ' -f1)
      i=0
      while [ "$(served)" != "$WANT_DER" ]; do
        i=$((i + 1))
        [ "$i" -lt 20 ] || { echo "the service does not serve the renewed certificate" >&2; exit 1; }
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

log "configuration and units"
{
cat <<EOF
PARANOID_MODE=registry
PARANOID_BIND=$IP:$PORT
PARANOID_REVIEWED_IP=$IP
PARANOID_TLS_CERT=$ETC/tls/server.crt
PARANOID_TLS_KEY=$ETC/tls/server.key
EOF
[ -z "$STANDARD" ] || echo "PARANOID_STANDARD_PORT=$STANDARD"
} > "$ETC/registry.env.new"
chown root:"$USER_NAME" "$ETC/registry.env.new"; chmod 0640 "$ETC/registry.env.new"
mv -f "$ETC/registry.env.new" "$ETC/registry.env"
# provider.env (the provider's URL with its access key) is the operator's, from
# 1Password; this installer neither writes nor removes it.
CAPS=""
[ -z "$STANDARD" ] || CAPS="AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE"
cat > /etc/systemd/system/$UNIT <<EOF
[Unit]
Description=ParanoID registry service (ADR-0053)
After=network-online.target
Wants=network-online.target
[Service]
User=$USER_NAME
Group=$USER_NAME
EnvironmentFile=$ETC/registry.env
EnvironmentFile=-$ETC/provider.env
ExecStart=$OPT/bin/paranoid-registry
ExecReload=/bin/kill -HUP \$MAINPID
# The client sockets, the listeners and the connections to Solana, with room.
LimitNOFILE=65536
Restart=always
RestartSec=3
$CAPS
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
[Install]
WantedBy=multi-user.target
EOF
cat > /etc/systemd/system/paranoid-registry-certificate.service <<EOF
[Unit]
Description=ParanoID registry service certificate renewal
[Service]
Type=oneshot
TimeoutStartSec=5min
ExecStart=$RENEW $ETC reload
EOF
cat > /etc/systemd/system/paranoid-registry-certificate.timer <<EOF
[Unit]
Description=ParanoID registry service certificate renewal, weekly
[Timer]
OnCalendar=weekly
RandomizedDelaySec=6h
Persistent=true
[Install]
WantedBy=timers.target
EOF
systemctl daemon-reload
systemctl enable --now paranoid-registry-certificate.timer >/dev/null

ADDED=""

failed() {
  trap - EXIT INT TERM HUP
  log "$1"
  systemctl --no-pager status "$UNIT" 2>/dev/null | tail -5 >&2 || true
  # The rules this run added go again.
  for port in $ADDED; do
    ufw delete allow "$port/tcp" >/dev/null 2>&1 || log "could not remove the firewall rule of port $port: remove it by hand"
  done
  if systemctl disable --now "$UNIT" >/dev/null 2>&1; then
    log "the service is stopped and disabled"
  else
    log "the service could NOT be confirmed stopped and disabled: check and do it by hand"
  fi
  exit 1
}
rm -f "$ETC/tls/reload-owed"
if [ -z "$START" ]; then
  log "installed, not started: start it with --start"
  printf 'registry %s and https://%s:%s pin %s\n' "https://$IP:$PORT" "$NAME" "$PORT" "$PIN"
  exit 0
fi
ports_are_ours || { log "port(s) $PORTS taken by another program; the service was not started"; exit 1; }
trap 'failed "the run ended before the checks passed"' EXIT INT TERM HUP
# The firewall, once the ports are known to be the service's. A rule is the installer's
# only when ufw shows it with the installer's comment: such a rule of a port the service
# no longer uses (--port changed, --standard-port left out) is removed, and a start that
# fails removes the rules this run added. No other rule is touched.
if command -v ufw >/dev/null; then
  UFW=$(LC_ALL=C ufw status) || failed "cannot read the firewall's state"
  if grep -q '^Status: active' <<<"$UFW"; then
    for port in $(sed -nE 's|^([0-9]+)/tcp +ALLOW +Anywhere +# paranoid registry$|\1|p' <<<"$UFW" | sort -u); do
      case " $PORTS " in
        *" $port "*) ;;
        *) ufw delete allow "$port/tcp" >/dev/null || failed "cannot remove the firewall rule of port $port" ;;
      esac
    done
    for port in $PORTS; do
      if ! grep -Eq "^$port/tcp +ALLOW +Anywhere" <<<"$UFW"; then
        ufw allow "$port/tcp" comment 'paranoid registry' >/dev/null || failed "cannot allow port $port"
        ADDED="$ADDED $port"
      fi
    done
  fi
fi
log "starting the service"
systemctl start "$UNIT" || failed "the start failed"
# Every address answers over the pinned certificate: /health is 200 once the copy is
# fresh, 503 until then; either shows the entrance works.
for port in $PORTS; do
  for url in "https://$IP:$port" "https://$NAME:$port"; do
    code=000
    for _ in $(seq 1 50); do
      code=$(curl --noproxy '*' -sS -o /dev/null -w '%{http_code}' --max-time 3 --cacert "$ETC/tls/server.crt" \
        --resolve "$NAME:$port:$IP" "$url/health" 2>/dev/null || true)
      case "$code" in 200|503) break ;; esac
      sleep 0.2
    done
    case "$code" in 200|503) ;; *) failed "the service does not answer at $url" ;; esac
  done
done
systemctl is-active -q "$UNIT" || failed "the service is not running"
ports_are_ours || failed "port(s) $PORTS on $IP are not the service's"
systemctl enable "$UNIT" >/dev/null || failed "cannot enable $UNIT"
trap - EXIT INT TERM HUP
HEALTH=$(curl --noproxy '*' -sS --max-time 3 --cacert "$ETC/tls/server.crt" "https://$IP:$PORT/health" || true)
printf 'registry %s and https://%s:%s pin %s health %s\n' "https://$IP:$PORT" "$NAME" "$PORT" "$PIN" "$HEALTH"
