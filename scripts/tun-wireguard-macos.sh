#!/usr/bin/env bash
set -euo pipefail

KITE=$1
RELAY=$2
WIREGUARD=$3
work=$(mktemp -d)
socket=$work/kite.sock
anchor=com.apple/zzz-kite-wireguard-test
pf_token=
pids=()

cleanup() {
  set +eu
  for pid in "${pids[@]}"; do kill "$pid" 2>/dev/null; done
  for pid in "${pids[@]}"; do wait "$pid" 2>/dev/null; done
  "$KITE" restore
  pfctl -a "$anchor" -F rules
  if [ -n "$pf_token" ]; then pfctl -X "$pf_token"; fi
  rm -rf "$work"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

fail() {
  echo "FAIL: $*" >&2
  for log in "$work"/*.log; do sed '/pairing code /d' "$log" >&2; done
  exit 1
}
wait_for() {
  local description=$1
  shift
  for _ in {1..40}; do
    if "$@"; then return 0; fi
    sleep 0.25
  done
  fail "timed out waiting for $description"
}
kite() { "$KITE" "$@" --socket "$socket"; }
route_interface() { route -n get "$1" | awk '/interface:/ { print $2 }'; }
tunnel_device() { ifconfig | awk '/^utun/ { dev=$1 } /inet 198\.18\.0\.1 / { sub(":", "", dev); print dev }'; }
ready() {
  local device
  device=$(tunnel_device)
  [ -n "$device" ] && [ "$(route_interface 203.0.113.8)" = "$device" ]
}
fetch() {
  local response
  response=$(curl --noproxy '*' -fsS --connect-timeout 2 --max-time 3 http://10.77.0.1:8080/) &&
    [ "$response" = kite-local-wireguard ]
}
pairing_code() { grep -q '^pairing code ' "$work/relay.log"; }

"$WIREGUARD" peer "$work" >"$work/peer.log" 2>&1 &
pids+=("$!")
wait_for "the WireGuard peer" grep -q 'local WireGuard peer ready' "$work/peer.log"
"$RELAY" 127.0.0.1:7000 --allow-loopback --refuse-external >"$work/relay.log" 2>&1 &
pids+=("$!")
"$KITE" daemon --socket "$socket" --state-dir "$work/state" >"$work/daemon.log" 2>&1 &
pids+=("$!")
wait_for "the Kite daemon" test -S "$socket"
kite pair --tcp 127.0.0.1:7000 < <(
  wait_for "the pairing code" pairing_code
  awk '/^pairing code / { code=$3 } END { print code }' "$work/relay.log"
)
kite connect --tcp 127.0.0.1:7000 --tun
wait_for "the WireGuard endpoint route via Kite" ready
kite_dev=$(tunnel_device)

"$WIREGUARD" client "$work" >"$work/client.log" 2>&1 &
vpn_pid=$!
pids+=("$vpn_pid")
wait_for "the WireGuard device" grep -Eq '^utun[0-9]+$' "$work/client.log"
vpn=$(awk '/^utun[0-9]+$/ { print; exit }' "$work/client.log")
[ "$vpn" != "$kite_dev" ] || fail "WireGuard reused Kite's interface"
ifconfig "$vpn" inet 10.77.0.2 10.77.0.1 up
[ "$(route_interface 10.77.0.1)" = "$vpn" ] || fail "the private destination does not use WireGuard"
[ "$(route_interface 203.0.113.8)" = "$kite_dev" ] || fail "the peer does not use Kite"
wait_for "the HTTP marker over WireGuard" fetch
grep -q 'local WireGuard endpoint reached through the Kite relay' "$work/relay.log" ||
  fail "the Kite relay did not handle the WireGuard transport"
echo "WireGuard HTTP marker passed through $vpn; endpoint crossed $kite_dev and the Kite relay"

pf_output=$(pfctl -E 2>&1)
pf_token=$(awk '/Token/ { print $NF }' <<<"$pf_output")
[[ "$pf_token" =~ ^[0-9]+$ ]] || fail "cannot read the pf enable token"
pfctl -a "$anchor" -f - <<<"block return out quick on $vpn inet proto tcp from any to 10.77.0.1 port 8080"
if fetch; then fail "the independent pf rule did not block the VPN traffic"; fi
rules=$(pfctl -a "$anchor" -s rules -v 2>/dev/null)
grep -Eq 'Packets:[[:space:]]+[1-9]' <<<"$rules" || fail "the independent pf rule matched no packets"
pfctl -a "$anchor" -F rules
wait_for "the HTTP marker after clearing the independent rule" fetch
echo "Independent pf block matched traffic; WireGuard HTTP recovered when the rule was removed"
