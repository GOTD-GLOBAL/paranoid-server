#!/usr/bin/env bash
# Installer of `paranoid-registrar-relay`, a relay on the way to the registrar (ADR-0093),
# on a Debian or Ubuntu host whose public IPv4 is on a local interface. Run as root:
#
#   install.sh --binary ./paranoid-registrar-relay --pin <hex> [--ip 203.0.113.10] [--start]
#
# The relay gets a system user and a systemd unit, and nothing else: it holds no key, no
# certificate and no data. --pin is the pin the apps carry for the registrar; it is used
# only to check, as the apps check, that the registrar answers this host and, after a
# start, through the relay. The relay is started only with --start
# (server/deploy/registrar-relay/README.md).
set -euo pipefail
umask 077

# >>> arguments (server/tests/registrar_relay_install.rs runs this block)
BINARY="" PIN="" IP="" START=""
while [ $# -gt 0 ]; do
  case "$1" in
    --start) START=1; shift; continue ;;
  esac
  [ $# -ge 2 ] || { echo "argument without a value: $1" >&2; exit 2; }
  case "$1" in
    --binary) BINARY="$2" ;;
    --pin) PIN="$2" ;;
    --ip) IP="$2" ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
  shift 2
done
[ -n "$BINARY" ] && [ -f "$BINARY" ] || { echo "--binary <paranoid-registrar-relay> required" >&2; exit 2; }
# The installer runs it for its checks before it installs it.
[ -x "$BINARY" ] || { echo "--binary is not executable" >&2; exit 2; }
[[ "$PIN" =~ ^[0-9a-f]{64}$ ]] \
  || { echo "--pin takes the 64 lowercase hex digits the apps pin for the registrar" >&2; exit 2; }
[ -z "$IP" ] || [[ "$IP" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "--ip takes an IPv4 address" >&2; exit 2; }
case "$BINARY" in /*) ;; *) BINARY="$PWD/$BINARY" ;; esac
# <<< arguments
[ "$(id -u)" = 0 ] || { echo "run as root" >&2; exit 2; }
# One run at a time, from the first check to the last.
exec 8>>/run/lock/paranoid-registrar-relay-install.lock
flock -n 8 || { echo "another run of this installer is in progress" >&2; exit 1; }

USER_NAME=paranoid-registrar-relay
ETC=/etc/paranoid-registrar-relay
OPT=/opt/paranoid-registrar-relay
UNIT=paranoid-registrar-relay.service
PORT=38444
STARTED_MARK="$OPT/install-started"
log(){ printf '[paranoid-registrar-relay] %s\n' "$*" >&2; }

# The registrar must answer this host directly, with the pinned key, or a relay here is
# of no use; checked before anything on the host changes.
# The relay's own check is the apps' check of the registrar's key and certificate.
"$BINARY" check "$PIN" 2>/dev/null \
  || { log "the registrar does not answer this host with the key of --pin; nothing was changed"; exit 1; }

# A host with no trace of this installation must not have the account yet: the relay
# would run as an account somebody else made and may use.
if [ ! -f "$STARTED_MARK" ] && getent passwd "$USER_NAME" >/dev/null; then
  log "the account $USER_NAME exists on a host without the relay; nothing was changed"; exit 1
fi

export DEBIAN_FRONTEND=noninteractive
if ! command -v ip >/dev/null || ! command -v ss >/dev/null; then
  log "tools for the checks"
  APT=(apt-get -o DPkg::Lock::Timeout=900)
  "${APT[@]}" update -qq; "${APT[@]}" install -y -qq iproute2 >/dev/null
fi

if [ -z "$IP" ]; then
  ROUTE=$(ip -4 route get 1.1.1.1)
  IP=$(awk '{for(i=1;i<NF;i++) if($i=="src"){print $(i+1); exit}}' <<<"$ROUTE")
fi
[[ "$IP" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "cannot determine public IPv4; pass --ip" >&2; exit 2; }
# The host's own addresses: the field after `inet`, without the prefix length (a
# point-to-point interface shows its peer's address beside it).
ADDRS=$(ip -4 -o addr show | awk '{for(i=1;i<NF;i++) if($i=="inet"){split($(i+1),a,"/"); print a[1]}}')
grep -qxF "$IP" <<<"$ADDRS" || { echo "$IP is not assigned to a local interface (NAT is unsupported)" >&2; exit 2; }
case "$IP" in 10.*|127.*|169.254.*|172.1[6-9].*|172.2?.*|172.3[01].*|192.168.*|100.6[4-9].*|100.[7-9]?.*|100.1[01]?.*|100.12[0-7].*)
  echo "$IP is not a public address" >&2; exit 2 ;; esac


# The listener on the port is the relay's own process, or none is there.
port_is_ours() {
  local listening own line
  own=$(systemctl show -p MainPID --value "$UNIT") || return 1
  listening=$(ss -Htlnp "sport = :$PORT") || return 1
  while IFS= read -r line; do
    [ -n "$line" ] || continue
    [ "$own" != 0 ] && [[ "$line" == *"pid=$own,"* ]] || return 1
  done <<<"$listening"
}
if [ -n "$START" ] && ! port_is_ours; then
  log "port $PORT taken by another program; nothing was changed"; exit 1
fi
# A relay holds nothing, so an update stops it and starts it anew: connections in
# progress get 15 seconds to end. Without --start a running one is left alone.
STATE=$(systemctl show -p ActiveState --value "$UNIT") || { log "cannot read the state of $UNIT"; exit 1; }
case "$STATE" in
  inactive|failed|"") ;;
  *) [ -n "$START" ] || { log "the relay is $STATE: run with --start to update it; nothing was changed"; exit 1; }
     log "stopping the running relay for the update"
     systemctl stop "$UNIT" || { log "cannot stop $UNIT; nothing was changed"; exit 1; } ;;
esac
if systemctl is-enabled -q "$UNIT" 2>/dev/null; then
  systemctl disable "$UNIT" >/dev/null || { log "cannot disable $UNIT"; exit 1; }
fi

log "user, binary and unit"
install -d -m 0755 "$OPT" "$OPT/bin"
[ -f "$STARTED_MARK" ] || : > "$STARTED_MARK"
id "$USER_NAME" >/dev/null 2>&1 || useradd --system --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin "$USER_NAME"
install -d -m 0750 -o root -g "$USER_NAME" "$ETC"
install -m 0755 -o root -g root "$BINARY" "$OPT/bin/paranoid-registrar-relay.new"
mv -f "$OPT/bin/paranoid-registrar-relay.new" "$OPT/bin/paranoid-registrar-relay"
cat > "$ETC/relay.env.new" <<EOF
PARANOID_MODE=registrar-relay
PARANOID_BIND=$IP:$PORT
PARANOID_REVIEWED_IP=$IP
EOF
chown root:"$USER_NAME" "$ETC/relay.env.new"; chmod 0640 "$ETC/relay.env.new"
mv -f "$ETC/relay.env.new" "$ETC/relay.env"
cat > /etc/systemd/system/$UNIT <<EOF
[Unit]
Description=ParanoID registrar relay (ADR-0093)
After=network-online.target
Wants=network-online.target
[Service]
User=$USER_NAME
Group=$USER_NAME
EnvironmentFile=$ETC/relay.env
ExecStart=$OPT/bin/paranoid-registrar-relay
# A connection that ends in time is not cut by a stop.
TimeoutStopSec=20
LimitNOFILE=4096
Restart=always
RestartSec=3
CapabilityBoundingSet=
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload

failed() {
  trap - EXIT INT TERM HUP
  log "$1"
  systemctl --no-pager status "$UNIT" 2>/dev/null | tail -5 >&2 || true
  if systemctl disable --now "$UNIT" >/dev/null 2>&1; then
    log "the relay is stopped and disabled"
  else
    log "the relay could NOT be confirmed stopped and disabled: check and do it by hand"
  fi
  exit 1
}
if [ -z "$START" ]; then
  log "installed, not started: start it with --start"
  printf 'registrar relay %s:%s\n' "$IP" "$PORT"
  exit 0
fi
port_is_ours || { log "port $PORT taken by another program; the relay was not started"; exit 1; }
trap 'failed "the run ended before the checks passed"' EXIT INT TERM HUP
log "starting the relay"
systemctl start "$UNIT" || failed "the start failed"
# The registrar answers through the relay, by the apps' check. The relay first looks the
# registrar's name up, again every second until it has an address.
PASSED=""
for _ in $(seq 1 30); do
  "$OPT/bin/paranoid-registrar-relay" check "$PIN" "$IP:$PORT" 2>/dev/null && { PASSED=1; break; }
  sleep 1
done
[ -n "$PASSED" ] || failed "the registrar does not answer through the relay with the key of --pin"
# What answered was this relay, it still listens, and no other program took the port on
# another address meanwhile.
systemctl is-active -q "$UNIT" || failed "the relay is not running"
port_is_ours || failed "port $PORT is not the relay's alone"
OWN=$(systemctl show -p MainPID --value "$UNIT") || failed "cannot read the relay's process"
LISTENING=$(ss -Htlnp "src $IP:$PORT") || failed "cannot list the listeners of port $PORT"
[ "$OWN" != 0 ] && grep -q "pid=$OWN," <<<"$LISTENING" || failed "port $PORT on $IP is not the relay's"
systemctl enable "$UNIT" >/dev/null || failed "cannot enable $UNIT"
trap - EXIT INT TERM HUP
printf 'registrar relay %s:%s passes to the registrar, pin %s\n' "$IP" "$PORT" "$PIN"
