#!/usr/bin/env bash
set -Eeuo pipefail

BRIDGE=gw-e2e-br
NS_A=gw-e2e-a
NS_B=gw-e2e-b
HOST_A=gwe2e-ha
HOST_B=gwe2e-hb
NS_IF_A=gwe2e-a0
NS_IF_B=gwe2e-b0
BRIDGE_ALIAS=ghostwire-netns-e2e:bridge
HOST_ALIAS=ghostwire-netns-e2e:host
NS_ALIAS_A=ghostwire-netns-e2e:device-a
NS_ALIAS_B=ghostwire-netns-e2e:device-b
HOST_IP=10.203.0.1
A_IP=10.203.0.2
B_IP=10.203.0.3
NAT_PORT=51820
WG_PORT=51821

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
BACKEND_DIR="$(cd -- "$SCRIPT_DIR/.." && pwd -P)"

usage() {
  cat <<'USAGE'
Usage:
  netns-e2e.sh prepare /path/to/private-demo.env
  sudo netns-e2e.sh setup /path/to/private-demo.env
  sudo netns-e2e.sh start /path/to/private-demo.env
  sudo netns-e2e.sh status /path/to/private-demo.env
  sudo netns-e2e.sh verify /path/to/private-demo.env
  sudo netns-e2e.sh cleanup /path/to/private-demo.env

prepare builds the actual agent and creates two private keys. It does not
require root and makes no networking changes. The other operations require
root because they create/inspect namespaces, veths, and WireGuard interfaces.
The topology uses an isolated host bridge and does not change firewall rules,
IP forwarding, or the host default route.
USAGE
}

fail() { printf 'FAIL: %s\n' "$*" >&2; exit 1; }
need_cmd() { command -v "$1" >/dev/null 2>&1 || fail "required command not found: $1"; }
require_root() { [[ "$(id -u)" -eq 0 ]] || fail "run this subcommand with sudo/root"; }
is_namespace() { ip netns list | awk '{print $1}' | grep -Fxq "$1"; }
is_link() { ip link show dev "$1" >/dev/null 2>&1; }
has_alias() { ip -o link show dev "$1" 2>/dev/null | grep -Fq "alias $2"; }
namespace_has_alias() { ip -n "$1" -o link show dev "$2" 2>/dev/null | grep -Fq "alias $3"; }

[[ $# -ge 1 ]] || { usage; exit 2; }
COMMAND="$1"
if [[ "$COMMAND" == help || "$COMMAND" == -h || "$COMMAND" == --help ]]; then usage; exit 0; fi
[[ $# -eq 2 ]] || { usage; fail "exactly one private config file path is required"; }
CONFIG_INPUT="$2"
[[ -f "$CONFIG_INPUT" ]] || fail "config file does not exist: $CONFIG_INPUT"
CONFIG_FILE="$(realpath -- "$CONFIG_INPUT")"
CONFIG_MODE="$(stat -c '%a' "$CONFIG_FILE")"
(( (8#$CONFIG_MODE & 077) == 0 )) || fail "config file must be mode 600 or stricter: chmod 600 '$CONFIG_FILE'"
# This trusted local file contains bearer tokens. Do not print it or commit it.
# shellcheck disable=SC1090
source "$CONFIG_FILE"

: "${DEVICE_A_ID:?set DEVICE_A_ID in config}"
: "${DEVICE_A_REFRESH_TOKEN:?set DEVICE_A_REFRESH_TOKEN in config}"
: "${DEVICE_A_GW_IP:?set DEVICE_A_GW_IP in config}"
: "${DEVICE_B_ID:?set DEVICE_B_ID in config}"
: "${DEVICE_B_REFRESH_TOKEN:?set DEVICE_B_REFRESH_TOKEN in config}"
: "${DEVICE_B_GW_IP:?set DEVICE_B_GW_IP in config}"
COORDINATION_URL="${COORDINATION_URL:-http://${HOST_IP}:8000}"
STATE_DIR="${CONFIG_FILE}.runtime"
AGENT_BIN="$STATE_DIR/ghostwire-agent"
KEY_A="$STATE_DIR/device-a.key"
KEY_B="$STATE_DIR/device-b.key"
PUB_A="$STATE_DIR/device-a.pub"
PUB_B="$STATE_DIR/device-b.pub"
MARKER="$STATE_DIR/created-by-netns-e2e"
A_TUNNEL="$DEVICE_A_GW_IP"
B_TUNNEL="$DEVICE_B_GW_IP"

check_registered_values() {
  [[ "$DEVICE_A_ID" != "$DEVICE_B_ID" ]] || fail "Device A and B IDs must differ"
  [[ "$DEVICE_A_GW_IP" != "$DEVICE_B_GW_IP" ]] || fail "Device A and B tunnel IPs must differ"
  [[ "$DEVICE_A_REFRESH_TOKEN" != replace-* && "$DEVICE_B_REFRESH_TOKEN" != replace-* ]] || fail "replace example tokens with actual device refresh tokens"
  for address in "$A_TUNNEL" "$B_TUNNEL"; do
    [[ "$address" =~ ^10\.77\.0\.([0-9]{1,3})$ ]] || fail "registered tunnel IP $address must be in 10.77.0.0/24"
    local last_octet="${BASH_REMATCH[1]}"
    (( 10#$last_octet >= 2 && 10#$last_octet <= 254 )) || fail "tunnel IP $address is outside the allocatable host range"
  done
  [[ "$COORDINATION_URL" == "http://${HOST_IP}:8000" ]] || fail "this isolated topology expects COORDINATION_URL=http://${HOST_IP}:8000"
}

prepare() {
  [[ "$(uname -s)" == Linux ]] || fail "network namespace demo requires Linux"
  need_cmd go
  mkdir -p "$STATE_DIR"
  chmod 700 "$STATE_DIR"
  (cd "$BACKEND_DIR" && go build -o "$AGENT_BIN" .)
  chmod 700 "$AGENT_BIN"
  create_or_print_key "$KEY_A" "$PUB_A"
  create_or_print_key "$KEY_B" "$PUB_B"
  printf 'Prepared agent and per-device keys in %s\n' "$STATE_DIR"
  printf 'Device A public key: %s\n' "$(cat "$PUB_A")"
  printf 'Device B public key: %s\n' "$(cat "$PUB_B")"
  printf 'Private keys remain local, mode 600. Register A/B and put returned IDs, refresh tokens, and tunnel IPs in %s.\n' "$CONFIG_FILE"
}

create_or_print_key() {
  local keyfile="$1" pubfile="$2"
  if [[ ! -e "$keyfile" ]]; then
    "$AGENT_BIN" -wg-keygen "$keyfile" > "$pubfile"
  else
    [[ -f "$keyfile" ]] || fail "key path is not a regular file: $keyfile"
    [[ "$(stat -c '%a' "$keyfile")" == 600 ]] || fail "private key must be mode 600: $keyfile"
    "$AGENT_BIN" -wg-public-key "$keyfile" > "$pubfile"
  fi
  chmod 600 "$keyfile" "$pubfile"
}

assert_resources_absent() {
  ! is_namespace "$NS_A" || fail "namespace $NS_A already exists; refusing to reuse it"
  ! is_namespace "$NS_B" || fail "namespace $NS_B already exists; refusing to reuse it"
  ! is_link "$BRIDGE" || fail "bridge $BRIDGE already exists; refusing to reuse it"
  for link in "$HOST_A" "$HOST_B"; do
    ! is_link "$link" || fail "interface $link already exists; refusing to reuse it"
  done
  if ip route show table all | grep -q '10\.203\.0\.' || ip -4 address show | grep -q '10\.203\.0\.'; then
    fail "10.203.0.0/24 already appears in host routes/addresses"
  fi
}

setup() {
  require_root
  need_cmd ip
  need_cmd wg
  [[ -d /sys/module/wireguard ]] || fail "WireGuard kernel module is not loaded/available; load it manually before setup"
  check_registered_values
  [[ ! -e "$MARKER" ]] || fail "ownership marker exists; run cleanup first or inspect $STATE_DIR"
  assert_resources_absent
  mkdir -p "$STATE_DIR"
  chmod 700 "$STATE_DIR"
  printf '%s\n' 'Ghostwire namespace E2E resources v1' > "$MARKER"
  chmod 600 "$MARKER"
  trap rollback_partial_setup ERR

  ip link add name "$BRIDGE" type bridge
  ip link set dev "$BRIDGE" alias "$BRIDGE_ALIAS"
  : > "$STATE_DIR/owned-bridge"
  ip addr add "$HOST_IP/24" dev "$BRIDGE"
  ip link set dev "$BRIDGE" up
  create_namespace_link "$NS_A" "$HOST_A" "$NS_IF_A" "$NS_ALIAS_A" "$A_IP"
  create_namespace_link "$NS_B" "$HOST_B" "$NS_IF_B" "$NS_ALIAS_B" "$B_IP"

  trap - ERR
  printf 'PASS: created bridge %s and namespaces %s/%s at %s/%s\n' "$BRIDGE" "$NS_A" "$NS_B" "$A_IP" "$B_IP"
  printf 'No forwarding, firewall, default-route, or Internet changes were made.\n'
}

create_namespace_link() {
  local ns="$1" hostif="$2" nsif="$3" alias="$4" address="$5"
  ip netns add "$ns"
  : > "$STATE_DIR/owned-$ns"
  ip -n "$ns" link set lo up
  ip link add "$hostif" type veth peer name "$nsif"
  ip link set dev "$hostif" alias "$HOST_ALIAS:$ns"
  : > "$STATE_DIR/owned-$hostif"
  ip link set dev "$hostif" master "$BRIDGE"
  ip link set dev "$hostif" up
  ip link set dev "$nsif" netns "$ns"
  ip -n "$ns" link set dev "$nsif" alias "$alias"
  ip -n "$ns" addr add "$address/24" dev "$nsif"
  ip -n "$ns" link set dev "$nsif" up
}

rollback_partial_setup() {
  local original_status=$?
  trap - ERR
  if [[ -f "$STATE_DIR/owned-$NS_A" ]] && is_namespace "$NS_A"; then ip netns del "$NS_A" || true; fi
  if [[ -f "$STATE_DIR/owned-$NS_B" ]] && is_namespace "$NS_B"; then ip netns del "$NS_B" || true; fi
  for item in "$HOST_A:$NS_A" "$HOST_B:$NS_B"; do
    IFS=: read -r hostif ns <<< "$item"
    if is_link "$hostif"; then
      has_alias "$hostif" "$HOST_ALIAS:$ns" || { printf 'Rollback refused to remove %s: ownership mismatch\n' "$hostif" >&2; return "$original_status"; }
      ip link del "$hostif" || true
    fi
  done
  if [[ -f "$STATE_DIR/owned-bridge" ]] && is_link "$BRIDGE"; then
    has_alias "$BRIDGE" "$BRIDGE_ALIAS" || { printf 'Rollback refused to remove bridge: ownership mismatch\n' >&2; return "$original_status"; }
    ip link del "$BRIDGE" || true
  fi
  rm -f -- "$MARKER" "$STATE_DIR/owned-bridge" "$STATE_DIR/owned-$NS_A" "$STATE_DIR/owned-$NS_B" "$STATE_DIR/owned-$HOST_A" "$STATE_DIR/owned-$HOST_B"
  return "$original_status"
}

verify_owned_topology() {
  [[ -f "$MARKER" && "$(cat "$MARKER")" == 'Ghostwire namespace E2E resources v1' ]] || fail "missing/unknown ownership marker; refusing to touch networking"
  if ! is_namespace "$NS_A" || ! is_namespace "$NS_B"; then
    fail "one or both owned namespaces are missing"
  fi
  if ! is_link "$BRIDGE" || ! has_alias "$BRIDGE" "$BRIDGE_ALIAS"; then
    fail "bridge ownership cannot be verified"
  fi
  namespace_has_alias "$NS_A" "$NS_IF_A" "$NS_ALIAS_A" || fail "Device A veth ownership cannot be verified"
  namespace_has_alias "$NS_B" "$NS_IF_B" "$NS_ALIAS_B" || fail "Device B veth ownership cannot be verified"
}

start_one() {
  local ns="$1" suffix="$2" endpoint="$3" device_id="$4" token_file="$5" tunnel_ip="$6" keyfile="$7"
  local logfile="$STATE_DIR/$suffix.log"
  if agent_running_in_namespace "$ns"; then fail "$suffix Ghostwire agent is already running"; fi
  export GHOSTWIRE_COORDINATION_URL="$COORDINATION_URL"
  export GHOSTWIRE_DEVICE_ID="$device_id"
  export GHOSTWIRE_REFRESH_TOKEN_FILE="$token_file"
  export GHOSTWIRE_GW_IP="$tunnel_ip"
  export GHOSTWIRE_WG_PRIVATE_KEY_FILE="$keyfile"
  export GHOSTWIRE_WG_LISTEN_PORT="$WG_PORT"
  export GHOSTWIRE_WG_INTERFACE="gw-e2e-$suffix"
  export GHOSTWIRE_NAT_BIND_ADDRESS=":$NAT_PORT"
  export GHOSTWIRE_WG_ENDPOINT="$endpoint:$NAT_PORT"
  ip netns exec "$ns" "$AGENT_BIN" >> "$logfile" 2>&1 &
  chmod 600 "$logfile"
  sleep 2
  agent_running_in_namespace "$ns" || { tail -n 40 "$logfile" >&2; fail "$suffix agent exited during startup"; }
  printf 'Started %s agent in %s; log: %s\n' "$suffix" "$ns" "$logfile"
}

agent_running_in_namespace() {
  local ns="$1" pid args
  while read -r pid; do
    [[ -n "$pid" ]] || continue
    args="$(ps -p "$pid" -o args= 2>/dev/null || true)"
    [[ "$args" == *"$AGENT_BIN"* ]] && return 0
  done < <(ip netns pids "$ns" 2>/dev/null || true)
  return 1
}

start_agents() {
  require_root
  verify_owned_topology
  [[ -x "$AGENT_BIN" && -f "$KEY_A" && -f "$KEY_B" ]] || fail "run prepare first"
  check_registered_values
  printf '%s\n' "$DEVICE_A_REFRESH_TOKEN" > "$STATE_DIR/device-a.refresh"
  printf '%s\n' "$DEVICE_B_REFRESH_TOKEN" > "$STATE_DIR/device-b.refresh"
  chmod 600 "$STATE_DIR/device-a.refresh" "$STATE_DIR/device-b.refresh"
  start_one "$NS_A" device-a "$A_IP" "$DEVICE_A_ID" "$STATE_DIR/device-a.refresh" "$DEVICE_A_GW_IP" "$KEY_A"
  start_one "$NS_B" device-b "$B_IP" "$DEVICE_B_ID" "$STATE_DIR/device-b.refresh" "$DEVICE_B_GW_IP" "$KEY_B"
  printf 'Agents are running. See %s/device-a.log and device-b.log (tokens are not logged).\n' "$STATE_DIR"
}

status() {
  require_root
  verify_owned_topology
  need_cmd wg
  printf '%s\n' '--- Device A ---'
  ip -n "$NS_A" -brief addr
  ip netns exec "$NS_A" wg show
  printf '%s\n' '--- Device B ---'
  ip -n "$NS_B" -brief addr
  ip netns exec "$NS_B" wg show
}

read_peer_value() {
  local ns="$1" iface="$2" peer_public="$3" kind="$4"
  if [[ "$kind" == handshake ]]; then
    ip netns exec "$ns" wg show "$iface" latest-handshakes | awk -v key="$peer_public" '$1 == key {print $2}'
  else
    ip netns exec "$ns" wg show "$iface" transfer | awk -v key="$peer_public" '$1 == key {print $2, $3}'
  fi
}

verify() {
  require_root
  verify_owned_topology
  need_cmd wg
  need_cmd ping
  local iface_a=gw-e2e-device-a iface_b=gw-e2e-device-b
  ip -n "$NS_A" link show dev "$iface_a" >/dev/null || fail "Device A WireGuard interface is missing"
  ip -n "$NS_B" link show dev "$iface_b" >/dev/null || fail "Device B WireGuard interface is missing"
  local pub_a pub_b
  pub_a="$(cat "$PUB_A")"
  pub_b="$(cat "$PUB_B")"
  printf 'Waiting up to 30 seconds for recent WireGuard handshakes...\n'
  local deadline=$((SECONDS + 30)) hs_a=0 hs_b=0 tx_a=0 rx_a=0 tx_b=0 rx_b=0 values now
  while (( SECONDS < deadline )); do
    ip netns exec "$NS_A" ping -I "$A_TUNNEL" -c 1 -W 1 "$B_TUNNEL" >/dev/null 2>&1 || true
    hs_a="$(read_peer_value "$NS_A" "$iface_a" "$pub_b" handshake)"
    hs_b="$(read_peer_value "$NS_B" "$iface_b" "$pub_a" handshake)"
    if [[ "${hs_a:-0}" != 0 && "${hs_b:-0}" != 0 ]]; then break; fi
    sleep 1
  done
  now="$(date +%s)"
  (( ${hs_a:-0} > 0 && ${hs_b:-0} > 0 )) || fail "WireGuard handshake missing on one or both namespaces"
  (( now - hs_a < 180 && now - hs_b < 180 )) || fail "handshake is not recent"
  printf 'Testing A to B tunnel ping...\n'
  ip netns exec "$NS_A" ping -I "$A_TUNNEL" -c 3 -W 2 "$B_TUNNEL" || fail "Device A to B tunnel ping failed"
  printf 'Testing B to A tunnel ping...\n'
  ip netns exec "$NS_B" ping -I "$B_TUNNEL" -c 3 -W 2 "$A_TUNNEL" || fail "Device B to A tunnel ping failed"
  values="$(read_peer_value "$NS_A" "$iface_a" "$pub_b" transfer)"
  read -r rx_a tx_a <<< "${values:-0 0}"
  values="$(read_peer_value "$NS_B" "$iface_b" "$pub_a" transfer)"
  read -r rx_b tx_b <<< "${values:-0 0}"
  (( rx_a + tx_a > 0 && rx_b + tx_b > 0 )) || fail "WireGuard transfer counters did not increase"
  printf 'PASS: recent handshakes A=%s B=%s\n' "$(date -d "@$hs_a" '+%H:%M:%S')" "$(date -d "@$hs_b" '+%H:%M:%S')"
  printf 'PASS: Device A transfer rx=%s tx=%s; Device B rx=%s tx=%s\n' "$rx_a" "$tx_a" "$rx_b" "$tx_b"
  printf 'PASS: bidirectional tunnel pings succeeded\n'
}

stop_agents_in_namespace() {
  local ns="$1" pid args
  while read -r pid; do
    [[ -n "$pid" ]] || continue
    args="$(ps -p "$pid" -o args= 2>/dev/null || true)"
    if [[ "$args" == *"$AGENT_BIN"* ]]; then
      kill -TERM "$pid" 2>/dev/null || true
    fi
  done < <(ip netns pids "$ns" 2>/dev/null || true)
}

wait_agents_stopped() {
  local ns="$1" attempts=0
  while agent_running_in_namespace "$ns"; do
    (( attempts < 50 )) || fail "Ghostwire agent in $ns did not stop; refusing to remove its namespace"
    sleep 0.1
    ((attempts += 1))
  done
}

cleanup() {
  require_root
  verify_owned_topology
  stop_agents_in_namespace "$NS_A"
  stop_agents_in_namespace "$NS_B"
  wait_agents_stopped "$NS_A"
  wait_agents_stopped "$NS_B"
  namespace_has_alias "$NS_A" "$NS_IF_A" "$NS_ALIAS_A" || fail "refusing cleanup: Device A veth alias changed"
  namespace_has_alias "$NS_B" "$NS_IF_B" "$NS_ALIAS_B" || fail "refusing cleanup: Device B veth alias changed"
  ip netns del "$NS_A"
  ip netns del "$NS_B"
  if is_link "$HOST_A"; then has_alias "$HOST_A" "$HOST_ALIAS:$NS_A" || fail "refusing to delete $HOST_A: ownership alias mismatch"; ip link del "$HOST_A"; fi
  if is_link "$HOST_B"; then has_alias "$HOST_B" "$HOST_ALIAS:$NS_B" || fail "refusing to delete $HOST_B: ownership alias mismatch"; ip link del "$HOST_B"; fi
  has_alias "$BRIDGE" "$BRIDGE_ALIAS" || fail "refusing to delete bridge: ownership alias mismatch"
  ip link del "$BRIDGE"
  rm -f -- "$MARKER" "$STATE_DIR/owned-bridge" "$STATE_DIR/owned-$NS_A" "$STATE_DIR/owned-$NS_B" "$STATE_DIR/owned-$HOST_A" "$STATE_DIR/owned-$HOST_B"
  printf 'PASS: removed only owned namespaces, veths, and bridge. Private keys/config remain in %s\n' "$STATE_DIR"
}

case "$COMMAND" in
  prepare) prepare ;;
  setup) setup ;;
  start) start_agents ;;
  status) status ;;
  verify) verify ;;
  cleanup) cleanup ;;
  *) usage; fail "unknown command: $COMMAND" ;;
esac
