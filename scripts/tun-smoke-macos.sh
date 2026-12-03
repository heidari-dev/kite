#!/usr/bin/env bash
# Smoke test of TUN mode on macOS, with relay-dev standing in for the phone on the loopback
# address. It checks what kite changes on the system and that all of it is gone again, after a
# clean disconnect and after the daemon was killed. The relay runs on this machine, so it cannot
# carry real traffic: relay-dev refuses every target but the loopback. What it can show is that
# packets enter the tunnel (the TCP handshake with an outside address is answered by tun2proxy and
# the connection is then closed by the relay) and that name lookups no longer reach the resolvers
# of the network.
#
# It also tests the kill switch: with the tunnel's routes taken away, as if the device were gone, a
# TCP connection to 1.0.0.1 and a DNS query to 8.8.8.8 must fail while the kill switch is on and the
# relay is dead, and work again after disconnect. Without the switch, clean disconnect also restores
# direct connectivity. A daemon that is killed leaves the block up until
# `kite restore`. It needs a working Internet connection for that, and pf must be as it was (off
# or on) before and after.
#
# The tunnel must be the primary network service with the default route through 198.18.0.2, which
# is what a second VPN looks at to find its way out, and the kill switch must hold no pass rule: a
# block in another anchor (a second VPN's kill switch, stood in for by an anchor of the test) must
# still stop traffic into the tunnel while the kill switch is on.
# An isolated Ethernet pair provides a local IPv6 UDP probe with and without each firewall.
#
# Usage: sudo bash scripts/tun-smoke-macos.sh path/to/kite path/to/relay-dev
# It changes this machine's routes, DNS settings and pf rules while it runs, and puts them back.
set -euo pipefail

[ "$(id -u)" -eq 0 ] || { echo "run this as root" >&2; exit 1; }
KITE=$(cd "$(dirname "$1")" && pwd)/$(basename "$1")
RELAY_DEV=$(cd "$(dirname "$2")" && pwd)/$(basename "$2")
RELAY=127.0.0.1:7000
TCP_TARGET=1.0.0.1
DNS_TARGET=8.8.8.8
WORK=$(mktemp -d)
SOCK=$WORK/kite.sock
pids=""
v6_sender=
v6_peer=
v6_capture=
pf_enabled_for_test=false

fail() {
  local target
  echo "FAIL: $*" >&2
  for target in "$TCP_TARGET" "$DNS_TARGET"; do
    echo "route to $target uses: $(route_device "$target" 2>/dev/null || true)" >&2
  done
  for log in "$WORK"/*.log; do
    echo "--- $log" >&2
    cat "$log" >&2 || true
  done
  exit 1
}

cleanup() {
  set +e
  if [ -n "$v6_capture" ]; then
    kill "$v6_capture" 2>/dev/null
    wait "$v6_capture" 2>/dev/null
  fi
  for pid in $pids; do kill -9 "$pid" 2>/dev/null; done
  "$KITE" restore 2>/dev/null
  pfctl -a com.apple/zzz-kite-test -F rules 2>/dev/null
  if "$pf_enabled_for_test"; then pfctl -d >/dev/null 2>&1; fi
  if [ -n "$v6_sender" ]; then ifconfig "$v6_sender" destroy; fi
  if [ -n "$v6_peer" ]; then ifconfig "$v6_peer" destroy; fi
  rm -rf "$WORK"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

kite() { "$KITE" "$@" --socket "$SOCK"; }
# Read the whole status first: grep -q stops at the first match, and under pipefail the
# broken pipe that leaves kite with would fail the check.
kite_has() { grep -q "$1" <<<"$(kite status)"; }

wait_for() { # description, command...
  local what=$1
  shift
  for _ in $(seq 1 120); do
    if "$@" >/dev/null 2>&1; then return 0; fi
    sleep 0.5
  done
  fail "timed out waiting for $what"
}

# What TUN mode changes, as the system reports it.
tunnel_device() { ifconfig | awk '/^utun/ { dev = $1 } /inet 198\.18\.0\.1 / { sub(":", "", dev); print dev }'; }
route_device() { route -n get "$1" | awk '/interface:/ { print $2 }'; }
dns_key() { scutil <<<'show State:/Network/Service/kite/DNS' | grep -q 'ServerAddresses'; }
resolver_listed() { grep -q 'nameserver\[[0-9]*\] : 1\.1\.1\.1' <<<"$(scutil --dns)"; }
resolves() { [ -n "$(dscacheutil -q host -a name example.com)" ]; }
anchor_rules() { pfctl -a com.apple/kite -s rules 2>/dev/null; }
block_rules() { pfctl -a com.apple/kite/block -s rules 2>/dev/null; }
service_key() { scutil <<<'show State:/Network/Service/kite/IPv4' | grep -q 'Router'; }
default_gateway() { route -n get default 2>/dev/null | awk '/gateway:/ { print $2 }'; }
# The first interface of `scutil --nwi` for IPv4 is the primary one.
primary_interface() { awk '/^IPv4 network interface information/ { on = 1; next } on && / : flags/ { print $1; exit }' <<<"$(scutil --nwi)"; }
pf_status() { pfctl -s info 2>/dev/null | awk '/^Status:/ { print $2 }'; }
PF_BEFORE=$(pf_status)

# The rules kite loads, for a sample IPv4 and IPv6 relay, must parse under this pfctl (the loopback
# relay of this test never loads the relay lines). Keep in step with blocks() in tun_mac.rs.
pf_parses() { # rules on stdin
  pfctl -n -f - >/dev/null 2>"$WORK/pf-syntax.log" || { cat "$WORK/pf-syntax.log" >&2; echo "FAIL: pfctl does not parse the kill switch's rules" >&2; exit 1; }
}
pf_parses <<'RULES'
anchor "block" out on ! lo0 all
RULES
pf_parses <<'RULES'
block return out quick on ! utun9 inet proto tcp from any to ! 203.0.113.9
block return out quick on ! utun9 inet proto tcp from any to 203.0.113.9 port != 47810
block return out quick on ! utun9 inet6 proto tcp all
block return out quick on ! utun9 inet6 proto tcp from any to ! 2001:db8::9
block return out quick on ! utun9 inet6 proto tcp from any to 2001:db8::9 port != 47810
block return out quick on ! utun9 inet proto tcp all
block return out quick on ! utun9 proto tcp all
block return out quick on ! utun9 inet proto udp from any port != 68
block return out quick on ! utun9 inet proto udp from any port 68 to any port != 67
block return out quick on ! utun9 inet6 proto udp from any port != 546
block return out quick on ! utun9 inet6 proto udp from any port 546 to any port != 547
block return out quick on ! utun9 inet proto icmp all
block return out quick on ! utun9 inet6 proto icmp6 all icmp6-type { 128, 129, 139, 140 }
block return out quick on ! utun9 proto { 4, 41, 47, 50, 51, 103, 112, 115, 132 } all
RULES

# Use a different address from the tunnel's resolver and its HTTP check. On macOS, nc -O -b uses
# IP_BOUND_IF, so the test controls the interface and checks only the TCP handshake.
reach() { LC_ALL=C /usr/bin/nc -n -z -v -O -G 5 -b "$tcp_uplink" "$TCP_TARGET" 443; }
# An answer is an address: dig prints its errors ("no servers could be reached") on stdout too.
reach_dns() {
  dig -b "$dns_source" +time=3 +tries=1 +short "@$DNS_TARGET" example.com 2>/dev/null |
    grep -Eq '^[0-9]+[.][0-9]+[.][0-9]+[.][0-9]+$'
}
# What got out, and what pf did about it, for the log of a failure.
explain_leak() {
  echo "--- dig from the uplink to @$DNS_TARGET" >&2
  dig -b "$dns_source" +time=3 +tries=1 "@$DNS_TARGET" example.com >&2 2>&1 || true
  echo "--- pf rules of the kill switch, with counters" >&2
  pfctl -a com.apple/kite -s rules -v >&2 2>&1 || true
  pfctl -a com.apple/kite/block -s rules -v >&2 2>&1 || true
  echo "--- pf main ruleset" >&2
  pfctl -s rules >&2 2>&1 || true
  echo "--- routes to $DNS_TARGET" >&2
  route -n get "$DNS_TARGET" >&2 2>&1 || true
}
# Remove the tunnel routes while keeping the firewall and DNS state available for inspection.
drop_routes() {
  local dev
  dev=$(tunnel_device)
  scutil <<<'remove State:/Network/Service/kite/IPv4'
  [ -n "$dev" ] || return 0
  for half in 0.0.0.0/1 128.0.0.0/1; do route -n delete -inet "$half" -interface "$dev" >/dev/null 2>&1 || true; done
  for half in ::/1 8000::/1; do route -n delete -inet6 "$half" -interface "$dev" >/dev/null 2>&1 || true; done
}
# configd updates the primary route asynchronously. A blocked probe only tests pf once the uplink
# route is back.
uplink_routes() {
  [ "$(route_device "$TCP_TARGET")" = "$tcp_uplink" ] &&
    [ "$(route_device "$DNS_TARGET")" = "$dns_uplink" ]
}
assert_open() {
  wait_for "the uplink routes ($1)" uplink_routes
  reach || fail "$1: a connection to $TCP_TARGET does not get out"
  reach_dns || fail "$1: a DNS query to $DNS_TARGET gets no answer"
}
blocked_packets() {
  pfctl -a com.apple/kite/block -s rules -v 2>/dev/null |
    awk -v rule="${2:+$2 }proto $1" '
      $1 == "block" || $2 == "block" { selected = index($0, " " rule " ") }
      selected { for (i = 1; i < NF; i++) if ($i == "Packets:") total += $(i+1) }
      END { print total+0 }
    '
}
local_ipv6_probe() {
  local expected=$1 capture=$WORK/ipv6.log
  tcpdump -ln -i "$v6_peer" 'ip6 and udp and dst host ff02::114 and dst port 54321' >"$capture" 2>&1 &
  v6_capture=$!
  wait_for "the IPv6 peer capture" grep -q 'listening on' "$capture"
  python3 - "$v6_sender" <<'PY'
import socket
import sys

index = socket.if_nametoindex(sys.argv[1])
with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as probe:
    probe.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_IF, index)
    probe.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_LOOP, 0)
    probe.sendto(b"Kite IPv6 smoke probe", ("ff02::114", 54321, 0, index))
PY
  if [ "$expected" = open ]; then
    wait_for "the IPv6 UDP packet" grep -q 'UDP, length 21' "$capture"
  else
    sleep 1
  fi
  kill "$v6_capture"
  wait "$v6_capture" 2>/dev/null || true
  v6_capture=
  if [ "$expected" != open ] && grep -q 'UDP, length 21' "$capture"; then
    fail "IPv6 UDP reached the peer ($expected)"
  fi
  echo "local IPv6 UDP: $expected"
}
assert_blocked() {
  wait_for "the uplink routes ($1)" uplink_routes
  local result before
  before=$(blocked_packets tcp) || fail "$1: cannot read TCP block counters"
  if result=$(reach 2>&1); then fail "$1: a connection to $TCP_TARGET got out of the computer"; fi
  case $result in
    *"failed: Connection refused"* | *"failed: Operation timed out"* | *"failed: Connection reset by peer"*) ;;
    *) fail "$1: unexpected TCP probe result: $result" ;;
  esac
  [ "$(blocked_packets tcp)" -gt "$before" ] || fail "$1: pf matched no TCP packets"
  before=$(blocked_packets udp) || fail "$1: cannot read UDP block counters"
  if reach_dns; then
    explain_leak
    fail "$1: a DNS query to $DNS_TARGET got out of the computer"
  fi
  [ "$(blocked_packets udp)" -gt "$before" ] || fail "$1: pf matched no UDP packets"
}

is_up() {
  local dev
  dev=$(tunnel_device)
  [ -n "$dev" ] && [ "$(route_device 1.1.1.1)" = "$dev" ] && [ "$(route_device 200.1.1.1)" = "$dev" ] \
    && dns_key && resolver_listed
}
is_clean() {
  [ -z "$(tunnel_device)" ] && ! dns_key && ! service_key && ! resolver_listed \
    && ! route_device 1.1.1.1 | grep -q '^utun' \
    && [ -z "$(anchor_rules)" ] && [ -z "$(block_rules)" ] && [ "$(pf_status)" = "$PF_BEFORE" ] \
    && [ ! -s /var/db/kite/tun.state ]
}

assert_up() {
  wait_for "the tunnel" is_up
  # What a second VPN reads to find its way out (wg-quick and OpenVPN the default gateway, a Network
  # Extension VPN the primary interface).
  [ "$(default_gateway)" = 198.18.0.2 ] || { route -n get default >&2; fail "the default route goes through $(default_gateway), not 198.18.0.2"; }
  [ "$(primary_interface)" = "$(tunnel_device)" ] || { scutil --nwi >&2; fail "the primary interface is $(primary_interface), not the tunnel"; }
  echo "tunnel is up: $(tunnel_device), primary with the default route, DNS resolver as expected"
  # The handshake is answered inside the tunnel; the relay then refuses the target and closes it.
  # Outside the tunnel this address would answer for real, or time out (28).
  local code=0
  curl -sS -o /dev/null --connect-timeout 5 -m 10 http://1.1.1.1/ 2>/dev/null || code=$?
  case $code in
    52 | 56) echo "packets enter the tunnel (curl exit $code)" ;;
    *) fail "a connection to 1.1.1.1 ended with curl exit $code, not through the tunnel" ;;
  esac
  dscacheutil -flushcache
  if resolves; then fail "names still resolve through the network's own resolvers"; fi
  echo "name lookups no longer reach the network's resolvers"
}

assert_clean() {
  wait_for "the tunnel to be removed ($1)" is_clean
  wait_for "names to resolve again ($1)" resolves
  echo "clean $1"
}

resolves || fail "this machine cannot resolve names before the test"
assert_clean "before the test"
tcp_uplink=$(route_device "$TCP_TARGET") || fail "missing TCP probe route before the test"
dns_uplink=$(route_device "$DNS_TARGET") || fail "missing DNS probe route before the test"
if [ -z "$tcp_uplink" ] || [ -z "$dns_uplink" ]; then fail "missing uplink routes before the test"; fi
dns_source=$(ifconfig "$dns_uplink" inet | awk '/^[[:space:]]*inet / && !seen++ { print $2 }')
[ -n "$dns_source" ] || fail "the DNS uplink has no IPv4 address"
assert_open "before the test"
v6_sender=$(ifconfig feth create)
v6_peer=$(ifconfig feth create)
ifconfig "$v6_sender" peer "$v6_peer"
ifconfig "$v6_sender" up
ifconfig "$v6_peer" up
ifconfig "$v6_sender" inet6 -ifdisabled -dad
ifconfig "$v6_sender" inet6 fd42:6b69:7465::1/64 alias
local_ipv6_probe open

start_relay() { # log name
  "$RELAY_DEV" "$RELAY" --refuse-external >"$WORK/$1.log" 2>&1 &
  relay=$!
  pids="$pids $relay"
  wait_for "relay-dev" grep -q listening "$WORK/$1.log"
}

# Pairing: kite pair asks for the code the phone would show.
pair() { # log name
  {
    for _ in $(seq 1 100); do
      code=$(grep -o 'pairing code [0-9]*' "$WORK/$1.log" | tail -1 | grep -o '[0-9]*$' || true)
      if [ -n "$code" ]; then
        echo "$code"
        break
      fi
      sleep 0.3
    done
  } | kite pair --tcp "$RELAY" || fail "pairing failed"
}

start_relay relay
"$KITE" daemon --socket "$SOCK" --state-dir "$WORK/state" >"$WORK/daemon.log" 2>&1 &
daemon=$!
pids="$pids $daemon"
wait_for "the daemon" grep -q 'daemon ready' "$WORK/daemon.log"
[ "$(stat -f '%Lp' "$SOCK")" = 660 ] || fail "the socket is not 0660"

pair relay

# A clean disconnect takes everything away.
kite connect --tcp "$RELAY" --tun
assert_up
kite status
kite disconnect
assert_clean "after disconnect"
assert_open "after disconnect without the kill switch"
echo "uplink TCP and DNS work after disconnect without the kill switch"

# The kill switch: the phone goes away, the tunnel's routes go too, and nothing may leave.
kite connect --tcp "$RELAY" --tun --kill-switch
assert_up
kite_has 'kill switch: on' || fail "status does not show the kill switch"
# Another program's block of traffic into the tunnel still stops it: the kill switch passes
# nothing. Dropping an outbound SYN on utun times out (curl 28) or sends RST (curl 7), whereas
# packets entering the tunnel reach tun2proxy and close immediately (curl 52 or 56).
dev=$(tunnel_device)
pfctl -a com.apple/zzz-kite-test -f - <<<"block return out quick on $dev proto tcp from any to 1.1.1.1 port 80" || fail "loading the test anchor failed"
code=0
curl -sS -o /dev/null --connect-timeout 5 -m 10 http://1.1.1.1/ 2>/dev/null || code=$?
test_rule=$(pfctl -a com.apple/zzz-kite-test -s rules -v 2>/dev/null || true)
pfctl -a com.apple/zzz-kite-test -F rules || fail "flushing the test anchor failed"
[ "$code" = 7 ] || [ "$code" = 28 ] || fail "another anchor's block did not hold with the kill switch on (curl exit $code)"
grep -Eq 'Packets:[[:space:]]+[1-9]' <<<"$test_rule" || { printf '%s\n' "$test_rule" >&2; fail "the test anchor rule matched no packets"; }
after_code=0
curl -sS -o /dev/null --connect-timeout 5 -m 10 http://1.1.1.1/ 2>/dev/null || after_code=$?
[ "$after_code" = 52 ] || [ "$after_code" = 56 ] || fail "tunnel did not accept packets after removing the test anchor (curl exit $after_code)"
echo "kill switch: another program's block still holds"
# The link to the relay was dialled before the rules went up; it must survive them.
sleep 3
kite_has 'state: connected' || fail "the tunnel dropped when the kill switch went up"
kill -9 "$relay"
wait "$relay" 2>/dev/null || true
reconnecting() { kite_has 'state: reconnecting'; }
wait_for "the tunnel to notice the lost relay" reconnecting
grep -q 'anchor "block"' <<<"$(anchor_rules)" || fail "the kill switch's rules are not in pf"
grep -q 'block return out quick on ! utun' <<<"$(block_rules)" || fail "the kill switch's blocks are not in pf"
if grep -q '^pass' <<<"$(anchor_rules; block_rules)"; then fail "the kill switch has a pass rule"; fi
drop_routes
assert_blocked "kill switch on, relay gone"
before_v6=$(blocked_packets udp inet6)
local_ipv6_probe "blocked by Kite after relay loss"
[ "$(blocked_packets udp inet6)" -gt "$before_v6" ] || fail "pf matched no IPv6 probe with the kill switch on"
echo "kill switch: nothing gets out while the relay is gone"
kite disconnect
assert_clean "after disconnect with the kill switch"
assert_open "after disconnect with the kill switch"
echo "kill switch: lifted by disconnect"

# A new relay, a new pairing.
start_relay relay2
pair relay2

# A firewall the user switched on stays on, with its own rules intact.
if [ "$PF_BEFORE" != Enabled ]; then
  pf_enabled_for_test=true
  pfctl -e >/dev/null 2>&1
fi
pfctl -a com.apple/zzz-kite-test -f - <<RULES
block drop out quick inet proto tcp from any to 192.0.2.1 port 80
block drop out quick on $v6_sender inet6 proto udp from any to ff02::114 port 54321
RULES
independent_rules() { pfctl -a com.apple/zzz-kite-test -s rules 2>/dev/null; }
rules_before=$(independent_rules)
[ -n "$rules_before" ] || fail "the independent anchor has no rules"
kite connect --tcp "$RELAY" --tun --kill-switch
assert_up
kite disconnect
gone() { [ -z "$(tunnel_device)" ] && [ -z "$(anchor_rules)" ] && [ -z "$(block_rules)" ]; }
wait_for "the tunnel to be removed" gone
[ "$(pf_status)" = Enabled ] || fail "kite switched off a firewall that was on"
[ "$(independent_rules)" = "$rules_before" ] || fail "disconnect changed the independent anchor"
local_ipv6_probe "blocked by the independent anchor after disconnect"
if "$pf_enabled_for_test"; then
  pfctl -d >/dev/null 2>&1
  pf_enabled_for_test=false
fi
wait_for "names to resolve again" resolves
echo "pf stays on when it was on"

# A daemon that is killed leaves the resolver and the block behind; restore takes them away.
kite connect --tcp "$RELAY" --tun --kill-switch
assert_up
kill -9 "$daemon"
wait "$daemon" 2>/dev/null || true
sleep 2
echo "after the kill: device=$(tunnel_device) resolver=$(dns_key && echo yes || echo no)"
dns_key || fail "the tunnel resolver disappeared after the daemon was killed"
drop_routes
assert_blocked "after the daemon was killed with the kill switch on"
"$KITE" restore || fail "kite restore failed"
assert_clean "after kill and restore"
assert_open "after kill and restore"
[ "$(independent_rules)" = "$rules_before" ] || fail "restore changed the independent anchor"
echo "independent pf rules survived disconnect and restore"
pfctl -a com.apple/zzz-kite-test -F rules
local_ipv6_probe open
echo "ok"
