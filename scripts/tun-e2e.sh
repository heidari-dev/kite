#!/usr/bin/env bash
# End-to-end test of TUN mode with two network namespaces standing in for two hosts:
#
#   pc (kite --tun) --- phone (relay-dev) --- host --- Internet
#   10.200.0.2          10.200.0.1 / 10.201.0.2        10.201.0.1
#
# The phone also forwards and NATs the pc's packets, so anything that bypasses the tunnel would
# work and is caught by packet counters instead of failing silently. Traffic has left through the
# relay when the pc sent nothing but the relay connection, the phone forwarded nothing, and the
# phone's own sockets carried the connections.
#
# A second VPN on top of the tunnel is WireGuard set up by wg-quick in the pc, with its server on
# the Internet side: its own packets must go through the tunnel and the phone, its tunnel must carry
# the pc's traffic, and its kill switch (nftables) must keep blocking with kite running.
#
# Usage: sudo bash scripts/tun-e2e.sh path/to/kite path/to/relay-dev
# Needs: iproute2, iptables, nft, capsh, curl, dig, python3, wg and wg-quick.
set -euo pipefail

PC=kite-pc
PHONE=kite-phone
RELAY=10.200.0.1:7000
HOST_IP=10.201.0.1
UDP_ECHO=$HOST_IP:9999
WG_CONF=/etc/wireguard/kitewg0.conf
BIN=$(mktemp -d)
ROOT=$(pwd)
chmod 755 "$BIN"
install -m 755 "$1" "$BIN/kite"
install -m 755 "$2" "$BIN/relay-dev"
# nobody has no home; its key and paired phones go here.
CONF=$BIN/conf
install -d -m 700 -o nobody "$CONF"
pids=()
kite_pid=
forward=$(sysctl -n net.ipv4.ip_forward)

cleanup() {
  set +e
  [ -n "$kite_pid" ] && kill -9 "$kite_pid" 2>/dev/null
  for pid in "${pids[@]}"; do kill "$pid" 2>/dev/null; done
  ip netns del "$PC" 2>/dev/null
  ip netns del "$PHONE" 2>/dev/null
  ip link del wg-srv 2>/dev/null
  rm -f "$WG_CONF"
  iptables -t nat -D POSTROUTING -s 10.201.0.0/24 -j MASQUERADE 2>/dev/null
  iptables -D FORWARD -s 10.201.0.0/24 -j ACCEPT 2>/dev/null
  iptables -D FORWARD -d 10.201.0.0/24 -j ACCEPT 2>/dev/null
  iptables -D INPUT -d "$HOST_IP" -p tcp --dport 8004 -j DROP 2>/dev/null
  sysctl -qw net.ipv4.ip_forward="$forward"
  rm -rf "/etc/netns/$PC" "$BIN"
  true
}
trap cleanup EXIT

fail() {
  echo "FAIL: $*" >&2
  if [ -f "$BIN/kite.log" ]; then cat "$BIN/kite.log" >&2; fi
  dmesg | grep kite-leak | tail -20 >&2
  exit 1
}
pc() { ip netns exec "$PC" "$@"; }
phone() { ip netns exec "$PHONE" "$@"; }
rss() { awk '/VmRSS/ {print $2 " KiB"}' "/proc/$1/status"; }
# kite runs as nobody with only CAP_NET_ADMIN, as an ambient capability, the way a systemd unit
# would start it. Every step execs, so $! is kite itself.
as_nobody=(ip netns exec "$PC" capsh --caps="cap_net_admin+eip cap_setpcap,cap_setuid,cap_setgid+ep"
  --keep=1 --user=nobody --addamb=cap_net_admin --)

# host <-> phone, with NAT to the Internet.
ip netns add "$PHONE"
ip link add veth-host type veth peer name veth-up netns "$PHONE"
ip addr add "$HOST_IP/24" dev veth-host
ip link set veth-host up
phone ip link set lo up
phone ip addr add 10.201.0.2/24 dev veth-up
phone ip link set veth-up up
phone ip route add default via "$HOST_IP"
sysctl -qw net.ipv4.ip_forward=1
iptables -t nat -A POSTROUTING -s 10.201.0.0/24 -j MASQUERADE
iptables -I FORWARD -s 10.201.0.0/24 -j ACCEPT
iptables -I FORWARD -d 10.201.0.0/24 -j ACCEPT

# phone <-> pc. The phone routes and NATs for the pc like a tethering phone would.
ip netns add "$PC"
phone ip link add veth-down type veth peer name veth-pc netns "$PC"
phone ip addr add 10.200.0.1/24 dev veth-down
phone ip link set veth-down up
phone sysctl -qw net.ipv4.ip_forward=1
phone iptables -t nat -A POSTROUTING -s 10.200.0.0/24 -o veth-up -j MASQUERADE
pc ip link set lo up
pc ip addr add 10.200.0.2/24 dev veth-pc
pc ip link set veth-pc up
pc ip route add default via 10.200.0.1
# The pc's resolver is a LAN address, as with a home router.
mkdir -p "/etc/netns/$PC"
echo "nameserver 10.200.0.1" > "/etc/netns/$PC/resolv.conf"

pc curl -sS --max-time 15 -o /dev/null https://1.1.1.1/ || fail "no direct path out of the pc"

# A UDP echo server on the Internet side.
python3 - "$UDP_ECHO" <<'PY' &
import socket, sys
host, port = sys.argv[1].rsplit(":", 1)
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind((host, int(port)))
while True:
    data, peer = s.recvfrom(65535)
    s.sendto(data, peer)
PY
pids+=($!)
# Sends a datagram of $1 bytes (8 by default) and waits for it to come back unchanged. Above 1472
# bytes the pc sends IP fragments and the reply comes back as fragments too, as with the IKEv2
# messages that carry certificates.
udp_echo() {
  pc python3 - "$UDP_ECHO" "${1:-8}" <<'PY'
import socket, sys
host, port = sys.argv[1].rsplit(":", 1)
data = bytes(i % 251 for i in range(int(sys.argv[2])))
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(5)
for _ in range(3):
    s.sendto(data, (host, int(port)))
    try:
        if s.recvfrom(65535)[0] == data:
            sys.exit(0)
    except socket.timeout:
        pass
sys.exit(1)
PY
}
sleep 0.5
udp_echo 9000 || fail "no direct UDP path out of the pc"

# Leak counters. pc: everything that leaves except the relay connection, logged to the kernel log.
# phone: everything it forwards for the pc, and what its own sockets send.
sysctl -qw net.netfilter.nf_log_all_netns=1
pc iptables -A OUTPUT -o veth-pc -p tcp -d 10.200.0.1 --dport 7000:7002 -j ACCEPT
pc iptables -A OUTPUT -o veth-pc -j LOG --log-prefix "kite-leak: "
pc ip6tables -A OUTPUT -o veth-pc -p ipv6-icmp -j ACCEPT
pc ip6tables -A OUTPUT -o veth-pc -j LOG --log-prefix "kite-leak: "
phone iptables -A FORWARD -i veth-down -j LOG --log-prefix "kite-leak forwarded: "
phone iptables -A OUTPUT -o veth-up -p tcp --dport 443
phone iptables -A OUTPUT -o veth-up -p tcp --dport 53
phone iptables -A OUTPUT -o veth-up -p udp -d "$HOST_IP" --dport 9999
phone iptables -A OUTPUT -o veth-up -p udp -d "$HOST_IP" --dport 51820
phone iptables -A OUTPUT -o veth-up -p tcp --dport 853
phone iptables -A OUTPUT -o veth-up -p udp --dport 53
# Packet count of rule number $4 in chain $3 of table command $2, run through $1.
counter() { "$1" "$2" -L "$3" -v -n -x | awk -v n="$4" 'NR == n + 2 {print $1}'; }
leaks() {
  echo $(($(counter pc iptables OUTPUT 2) + $(counter pc ip6tables OUTPUT 2) + $(counter phone iptables FORWARD 1)))
}
check_leaks() { [ "$(leaks)" = 0 ] || fail "$(leaks) packets left outside the tunnel ($1)"; }

# Another program's rule at kite's priority must survive every kite exit path.
pc ip rule add pref 32760 lookup 52
foreign_rule() { grep -q "^32760:.*lookup 52" <<<"$(pc ip rule)"; }

phone "$BIN/relay-dev" "$RELAY" > "$BIN/relay.log" 2>&1 &
pids+=($!)

# Pair once, typing the code relay-dev prints where the phone would show it.
shown_code() { sed -n 's/^pairing code \([0-9]\{6\}\)$/\1/p' "$BIN/relay.log" | tail -1; }
for _ in $(seq 50); do
  c=$(shown_code)
  if [ -n "$c" ]; then echo "$c"; break; fi
  sleep 0.2
done | "${as_nobody[@]}" -c "XDG_CONFIG_HOME=$CONF exec $BIN/kite pair --foreground --tcp $RELAY" \
  > "$BIN/pair.log" 2>&1 || { cat "$BIN/pair.log" >&2; fail "kite pair"; }
[ "$(stat -c %a "$CONF/kite/key")" = 600 ] || fail "key file is not owner-only"

start_kite() {
  "${as_nobody[@]}" -c "XDG_CONFIG_HOME=$CONF exec $BIN/kite connect --foreground --tcp $RELAY --tun $*" > "$BIN/kite.log" 2>&1 &
  kite_pid=$!
  for _ in $(seq 50); do
    # IPv6 rules are added last.
    if grep -q "lookup 5300" <<<"$(pc ip -6 rule)"; then
      sleep 1
      return
    fi
    kill -0 "$kite_pid" 2>/dev/null || fail "kite exited"
    sleep 0.2
  done
  fail "kite did not set up routing"
}

# Sends a lookup over UDP and one over TCP to the LAN's resolver from sockets that are bound to the network card.
card_lookups() {
  pc python3 - <<'PY'
import socket
query = b"\x12\x34\1\0\0\1\0\0\0\0\0\0\7example\3com\0\0\1\0\1"
for kind in socket.SOCK_DGRAM, socket.SOCK_STREAM:
    s = socket.socket(socket.AF_INET, kind)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, b"veth-pc")
    s.settimeout(1)
    try:
        s.connect(("10.200.0.1", 53))
        s.send(query)
    except OSError:
        pass
PY
}
phone iptables -A INPUT -i veth-down -p udp --dport 53
phone iptables -A INPUT -i veth-down -p tcp --dport 53
card_lookups_arrived() { echo $(($(counter phone iptables INPUT 1) + $(counter phone iptables INPUT 2))); }
card_lookups
[ "$(card_lookups_arrived)" -ge 2 ] || fail "lookups on the network card do not arrive without kite either"

start_kite
phone iptables -Z INPUT
card_lookups
[ "$(card_lookups_arrived)" = 0 ] || fail "a lookup left on the network card"
# Counting starts with the tunnel up; late replies to the direct checks above are not leaks.
pc iptables -Z OUTPUT
pc ip6tables -Z OUTPUT
phone iptables -Z
[ "$(stat -c %u "/proc/$kite_pid")" = "$(id -u nobody)" ] || fail "kite is not running as nobody"
for set in CapPrm CapEff CapAmb; do
  grep -q "^$set:\s*0000000000001000$" "/proc/$kite_pid/status" || fail "$set is not CAP_NET_ADMIN only"
done
"${as_nobody[@]}" -c "exec $BIN/kite restore" 2>/dev/null && fail "kite restore ran while kite was up"
grep -q "not from all fwmark" <<<"$(pc ip rule)" || fail "kite restore removed live rules"
echo "kite idle RSS: $(rss "$kite_pid")"
# The rules come right before the main table's, and the default route has a gateway on kite0's /30.
# A network service that starts again leaves what is marked as the kernel's.
[ "$(pc ip -d rule | grep -c 'lookup 5300.*proto kernel')" = 3 ] || { pc ip -d rule >&2; fail "kite's rules are not marked as the kernel's"; }
grep -q "^32763:.*not from all fwmark 0x14b4 lookup 5300" <<<"$(pc ip rule)" || { pc ip rule >&2; fail "kite's rules are not at 32760 to 32763"; }
grep -q "^default via 198.18.0.2 dev kite0" <<<"$(pc ip route show table 5300)" || { pc ip route show table 5300 >&2; fail "no default route through 198.18.0.2"; }

echo "== TCP through the tunnel"
pc curl -sS --max-time 20 https://1.1.1.1/cdn-cgi/trace | grep -q '^ip=' || fail "curl by address"
pc curl -sS --max-time 20 -o /dev/null https://example.com/ || fail "curl by name"
check_leaks TCP

echo "== DNS through the tunnel"
for q in "example.com" "@9.9.9.9 example.com" "@9.9.9.9 +tcp example.com"; do
  # shellcheck disable=SC2086
  out=$(pc dig +short +time=10 +tries=1 $q A) || fail "dig $q"
  [ -n "$out" ] || fail "dig $q returned nothing"
done
# DNS over TCP to a LAN resolver enters the tunnel but the phone does not serve DNS there. It may
# fail; it must not leak.
pc dig +short +time=5 +tries=1 +tcp example.com A > /dev/null || true
check_leaks DNS

echo "== UDP through the tunnel"
udp_echo || fail "UDP echo through the tunnel"
for size in 3000 9000; do
  udp_echo "$size" || fail "a $size-byte UDP datagram through the tunnel"
done
check_leaks UDP

echo "== a download that breaks off is not taken for a whole one"
# No length in the answer, so only the end of the connection says whether that was all: /all ends in order,
# anything else with a reset once the program has it.
python3 - "$HOST_IP" <<'PY' &
import socket, struct, sys
s = socket.create_server((sys.argv[1], 8010))
while True:
    c, _ = s.accept()
    asked = c.recv(4096)
    c.sendall(b"HTTP/1.0 200 OK\r\n\r\n" + b"x" * 200000)
    if b"/all" not in asked:
        c.recv(1)
        c.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
    c.close()
PY
pids+=($!)
sleep 0.5
[ "$(pc curl -sS --max-time 20 "http://$HOST_IP:8010/all" | wc -c)" = 200000 ] || fail "a download that ends in order"
pc python3 - "$HOST_IP" <<'PY' || fail "a download that broke off looks whole"
import socket, sys
s = socket.create_connection((sys.argv[1], 8010), 20)
s.sendall(b"GET /part HTTP/1.0\r\n\r\n")
got = 0
while got < 200000:
    got += len(s.recv(65536))
s.sendall(b"!")
try:
    end = s.recv(65536)
except ConnectionResetError:
    sys.exit(0)
print("the program got", got, "bytes and then", end)
sys.exit(1)
PY

echo "== a connect ends the way the phone's does"
# connect PORT SECONDS: how it ended, and the milliseconds it took.
connect() {
  pc python3 - "$HOST_IP" "$1" "$2" <<'PY'
import socket, sys, time
s = socket.socket()
s.settimeout(float(sys.argv[3]))
start = time.monotonic()
try:
    s.connect((sys.argv[1], int(sys.argv[2])))
    how = "connected"
except ConnectionRefusedError:
    how = "refused"
except TimeoutError:
    how = "silent"
except OSError as e:
    how = f"error {e.errno}"
print(how, round((time.monotonic() - start) * 1000))
PY
}
python3 -m http.server 8002 --bind "$HOST_IP" --directory "$(mktemp -d)" > /dev/null 2>&1 &
pids+=($!)
# 8004 exists and never answers.
iptables -I INPUT -d "$HOST_IP" -p tcp --dport 8004 -j DROP
sleep 1
read -r how ms <<<"$(connect 8003 5)"
echo "closed port: $how after $ms ms"
{ [ "$how" = refused ] && [ "$ms" -lt 500 ]; } || fail "a connect to a closed port: $how after $ms ms"
read -r how ms <<<"$(connect 8004 4)"
echo "silent port: $how after $ms ms"
[ "$how" = silent ] || fail "a connect that nothing answers: $how after $ms ms"
read -r how ms <<<"$(connect 8002 5)"
echo "open port: $how after $ms ms"
[ "$how" = connected ] || fail "a connect to an open port: $how after $ms ms"
phone tc qdisc add dev veth-up root netem delay 300ms
for _ in 1 2 3; do
  read -r how ms <<<"$(connect 8002 5)"
  echo "open port, 300 ms away: $how after $ms ms"
  { [ "$how" = connected ] && [ "$ms" -ge 300 ] && [ "$ms" -lt 600 ]; } || fail "a connect to a target 300 ms away: $how after $ms ms"
done
phone tc qdisc del dev veth-up root
# Many at once, none of them answered: they must not stop the others, and free their flows.
pc python3 - "$HOST_IP" <<'PY' || fail "open ports beside many unanswered connects"
import socket, sys, time
half = []
for _ in range(300):
    s = socket.socket(); s.setblocking(False); s.connect_ex((sys.argv[1], 8004)); half.append(s)
time.sleep(0.5)
start = time.monotonic()
for _ in range(50):
    socket.create_connection((sys.argv[1], 8002), 3).close()
print(f"50 connects beside 300 unanswered ones: {(time.monotonic() - start) * 1000:.0f} ms")
PY
iptables -D INPUT -d "$HOST_IP" -p tcp --dport 8004 -j DROP

echo "== no local port, and no TCP but the link to the phone"
sockets=$(pc ss -Htanp | grep "pid=$kite_pid," | grep -v " $RELAY " || true)
[ -z "$sockets" ] || fail "kite has other TCP sockets: $sockets"

echo "== the relay carried it"
[ "$(counter phone iptables OUTPUT 1)" -gt 0 ] || fail "the relay opened no HTTPS connection"
[ "$(counter phone iptables OUTPUT 2)" -gt 0 ] || fail "the relay sent no DNS"
[ "$(counter phone iptables OUTPUT 3)" -gt 0 ] || fail "the relay sent no UDP"

echo "== load"
loads=()
for _ in $(seq 20); do
  pc curl -sS --max-time 60 -o /dev/null "https://speed.cloudflare.com/__down?bytes=2000000" &
  loads+=($!)
done
sleep 2
echo "kite RSS with 20 downloads: $(rss "$kite_pid")"
for pid in "${loads[@]}"; do wait "$pid" || fail "parallel downloads"; done
check_leaks load
echo "kite RSS after the downloads: $(rss "$kite_pid")"

# The median of nine lookups, in ms, with the Internet 50 ms away from the phone.
lookup_ms() {
  phone tc qdisc add dev veth-up root netem delay 50ms
  for _ in $(seq 9); do
    pc dig +time=10 +tries=1 @1.1.1.1 example.com A | awk '/Query time/ {print $4}'
  done | sort -n | sed -n 5p
  phone tc qdisc del dev veth-up root
}
echo "a lookup, plain: $(lookup_ms) ms"

echo "== SIGTERM restores routing"
kill -TERM "$kite_pid"
wait "$kite_pid" || fail "kite exited with an error on SIGTERM"
kite_pid=
if pc ip link show kite0 2>/dev/null; then fail "kite0 still exists"; fi
if grep -q "lookup 5300" <<<"$(pc ip rule)"; then fail "rules left after SIGTERM"; fi
if grep -q "lookup 5300" <<<"$(pc ip -6 rule)"; then fail "IPv6 rules left after SIGTERM"; fi
pc curl -sS --max-time 15 -o /dev/null https://1.1.1.1/ || fail "direct path broken after SIGTERM"
foreign_rule || fail "SIGTERM removed another program's rule"

echo "== SIGKILL leaves the network working, kite restore cleans up"
start_kite
kill -9 "$kite_pid"
wait "$kite_pid" 2>/dev/null || true
kite_pid=
if pc ip link show kite0 2>/dev/null; then fail "kite0 survived SIGKILL"; fi
grep -q "lookup 5300" <<<"$(pc ip rule)" || fail "expected leftover rules after SIGKILL"
pc curl -sS --max-time 15 -o /dev/null https://1.1.1.1/ || fail "direct path broken after SIGKILL"
pc dig +short +time=5 +tries=1 @1.1.1.1 example.com A > /dev/null || fail "DNS broken after SIGKILL"
# What a killed 0.1.0-rc.2 left: the same rules at 5300 to 5303.
pc ip rule add pref 5300 ipproto udp dport 53 lookup 5300
pc ip rule add pref 5301 ipproto tcp dport 53 lookup 5300
pc ip rule add pref 5302 lookup main suppress_prefixlength 0
pc ip rule add pref 5303 not fwmark 5300 lookup 5300
"${as_nobody[@]}" -c "exec $BIN/kite restore" || fail "kite restore"
if grep -q "lookup 5300" <<<"$(pc ip rule)"; then fail "rules left after kite restore"; fi
if grep -q "^530[0-3]:" <<<"$(pc ip rule)"; then fail "rules of an earlier version left after kite restore"; fi
foreign_rule || fail "kite restore removed another program's rule"

echo "== the first resolver is closed"
start_kite
# The packets of the direct checks above are not leaks.
pc iptables -Z OUTPUT
pc ip6tables -Z OUTPUT
phone iptables -Z
phone iptables -t raw -A PREROUTING -s 1.1.1.1 -p tcp --sport 53 -j DROP
for _ in 1 2 3; do
  pc dig +short +time=10 +tries=1 example.com A | grep -q . || fail "no other resolver was asked"
done
check_leaks "the first resolver is closed"
phone iptables -t raw -D PREROUTING -s 1.1.1.1 -p tcp --sport 53 -j DROP
kill -TERM "$kite_pid"
wait "$kite_pid" || fail "kite exited with an error on SIGTERM without the first resolver"
kite_pid=

echo "== encrypted DNS"
encrypted=$CONF/kite/encrypted-dns
install -m 600 -o nobody /dev/null "$encrypted"
start_kite
echo "kite idle RSS, encrypted DNS on: $(rss "$kite_pid")"
pc iptables -Z OUTPUT
pc ip6tables -Z OUTPUT
phone iptables -Z
# Nothing the phone sends is a plain lookup, whatever server a program asks and however.
no_plain_dns() {
  local sent=$(($(counter phone iptables OUTPUT 2) + $(counter phone iptables OUTPUT 6)))
  [ "$sent" = 0 ] || fail "$sent packets of plain lookups left the phone ($1)"
}
names_resolve() {
  for q in "example.com" "@9.9.9.9 example.com" "@9.9.9.9 +tcp example.com"; do
    # shellcheck disable=SC2086
    pc dig +short +time=10 +tries=1 $q A | grep -q . || fail "dig $q ($1)"
  done
}
names_resolve "encrypted"
pc curl -sS --max-time 20 -o /dev/null https://example.com/ || fail "curl by name with encrypted DNS"
[ "$(counter phone iptables OUTPUT 5)" -gt 0 ] || fail "the phone opened no connection to an encrypted resolver"
no_plain_dns "encrypted"
check_leaks "encrypted DNS"
sockets=$(pc ss -Htuanp | grep "pid=$kite_pid," | grep -v " $RELAY " || true)
[ -z "$sockets" ] || fail "kite has other sockets with encrypted DNS: $sockets"
echo "a lookup, encrypted: $(lookup_ms) ms"
echo "kite RSS after encrypted lookups: $(rss "$kite_pid")"
# Every resolver alone.
# The first lookup may find its connection cut, and after a failure kite rests for 2 s.
settle() {
  for _ in 1 2 3 4; do
    pc dig +short +time=12 +tries=1 example.com A | grep -q . && return
    sleep 1
  done
}
resolvers=(1.1.1.1 9.9.9.9 8.8.8.8)
cut_resolver() { phone iptables -t raw "$1" PREROUTING -s "$2" -p tcp -m multiport --sports "${3:-443,853}" -j DROP; }
for alone in "${resolvers[@]}"; do
  for ip in "${resolvers[@]}"; do [ "$ip" = "$alone" ] || cut_resolver -A "$ip"; done
  settle
  names_resolve "only $alone"
  for ip in "${resolvers[@]}"; do [ "$ip" = "$alone" ] || cut_resolver -D "$ip"; done
done
# A network that lets nothing through on port 853.
for ip in "${resolvers[@]}"; do cut_resolver -A "$ip" 853; done
settle
names_resolve "only port 443"
no_plain_dns "only port 443"
for ip in "${resolvers[@]}"; do cut_resolver -D "$ip" 853; done
# None: the lookup fails, kite says so, and nothing goes out plain.
for ip in "${resolvers[@]}"; do cut_resolver -A "$ip"; done
for _ in 1 2; do
  pc dig +time=12 +tries=1 example.com A | grep -q "status: SERVFAIL" || fail "a lookup without a resolver did not fail"
done
grep -q "encrypted DNS: no server answers" "$BIN/kite.log" || fail "kite does not say that no resolver answers"
no_plain_dns "no resolver"
check_leaks "encrypted DNS, no resolver"
for ip in "${resolvers[@]}"; do cut_resolver -D "$ip"; done
settle
names_resolve "resolvers back"
no_plain_dns "resolvers back"
kill -TERM "$kite_pid"
wait "$kite_pid" || fail "kite exited with an error on SIGTERM with encrypted DNS"
kite_pid=
rm "$encrypted"

echo "== routes for half of all addresses each"
end_kite() {
  kill "$kite_pid"
  wait "$kite_pid" || fail "kite exited with an error on SIGTERM"
  kite_pid=
}
beside='network card carries traffic'
# On a tunnel device they are a second VPN's. It is set up as OpenVPN does it: a host route to the server by
# the way the server is reached now, and both halves over the VPN's own device, which only notes what it gets.
pc python3 - "$BIN/vpn.log" <<'PY' &
import fcntl, os, socket, struct, sys
tun = os.open("/dev/net/tun", os.O_RDWR)
fcntl.ioctl(tun, 0x400454CA, struct.pack("16sH22x", b"vpntest", 0x1001))  # TUNSETIFF, IFF_TUN | IFF_NO_PI
with open(sys.argv[1], "w", buffering=1) as log:
    while True:
        packet = os.read(tun, 65535)
        if packet[0] >> 4 == 4:
            print(socket.inet_ntoa(packet[16:20]), file=log)
PY
vpn_pid=$!
pids+=("$vpn_pid")
for _ in $(seq 25); do pc ip link show vpntest > /dev/null 2>&1 && break; sleep 0.2; done
pc ip addr add 10.77.0.2/24 dev vpntest
pc ip link set vpntest up
# vpn_carries WHEN: everything enters the VPN, and only its own packets to the server enter kite0.
vpn_carries() {
  : > "$BIN/vpn.log"
  pc curl -sS --max-time 3 -o /dev/null https://1.1.1.1/ 2>/dev/null && fail "an answer without the VPN ($1)"
  grep -q '^1\.1\.1\.1$' "$BIN/vpn.log" || fail "the traffic does not enter the VPN ($1)"
  udp_echo || fail "the VPN does not reach its server through the tunnel ($1)"
  sleep 3
  if grep -q "$beside" "$BIN/kite.log"; then fail "a VPN was taken for a network card ($1)"; fi
  check_leaks "$1"
}
start_kite
pc iptables -Z OUTPUT
pc ip6tables -Z OUTPUT
phone iptables -Z
grep -q "via 198.18.0.2 dev kite0" <<<"$(pc ip route get "$HOST_IP")" || fail "a VPN would not reach its server through the tunnel"
pc ip route add "$HOST_IP" via 198.18.0.2 dev kite0
pc ip route add 0.0.0.0/1 via 10.77.0.1
pc ip route add 128.0.0.0/1 via 10.77.0.1
vpn_carries "a VPN on top"
end_kite
start_kite
pc iptables -Z OUTPUT
pc ip6tables -Z OUTPUT
phone iptables -Z
pc ip route add "$HOST_IP" via 198.18.0.2 dev kite0
vpn_carries "a VPN that was there first"
end_kite
# By its argument: what runs in the background here is a shell around it.
pkill -f "$BIN/vpn.log"
wait "$vpn_pid" 2>/dev/null || true
if pc ip link show vpntest > /dev/null 2>&1; then fail "the test's VPN is still there"; fi

# On a network card such a route takes traffic from the tunnel.
pc ip route add 0.0.0.0/1 via 10.200.0.1
for switch in "" --kill-switch; do
  if "${as_nobody[@]}" -c "XDG_CONFIG_HOME=$CONF exec $BIN/kite connect --foreground --tcp $RELAY --tun $switch" > "$BIN/kite.log" 2>&1; then
    fail "kite started beside a network card that has half of all addresses"
  fi
  grep -q "large part of all addresses" "$BIN/kite.log" || fail "kite does not say why it did not start"
  if grep -q "lookup 5300" <<<"$(pc ip rule; pc ip -6 rule)"; then fail "rules left after a refused start"; fi
  if grep -q kite <<<"$(pc nft list tables)"; then fail "a table left after a refused start"; fi
done
pc ip route del 0.0.0.0/1 via 10.200.0.1
start_kite
pc ip route add 0.0.0.0/1 via 10.200.0.1
sleep 3
grep -q "$beside" "$BIN/kite.log" || fail "kite does not tell of a network card that has half of all addresses"
pc ip route del 0.0.0.0/1 via 10.200.0.1
end_kite

echo "== kill switch: the link drops mid-download"
phone iptables -Z INPUT
card_lookups
[ "$(card_lookups_arrived)" -ge 2 ] || fail "kite left its DNS guard behind"
start_kite --kill-switch
phone iptables -Z INPUT
card_lookups
[ "$(card_lookups_arrived)" = 0 ] || fail "a lookup left on the network card with the kill switch"
pc iptables -Z OUTPUT
pc ip6tables -Z OUTPUT
phone iptables -Z
# A slow endless download from the Internet side (about 1 MB/s), so it is still running when the
# link is cut.
python3 - "$HOST_IP" <<'PY' &
import http.server, sys, time
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        # With a length, a body cut short is an error for curl, not the end of the download.
        self.send_header("Content-Length", str(600 * 100000))
        self.end_headers()
        try:
            for _ in range(600):
                self.wfile.write(b"x" * 100000)
                time.sleep(0.1)
        except OSError:
            pass
    def log_message(self, *a):
        pass
http.server.ThreadingHTTPServer((sys.argv[1], 8000), H).serve_forever()
PY
pids+=($!)
sleep 1
pc curl -sS --max-time 60 -o /dev/null "http://$HOST_IP:8000/" 2>/dev/null &
download=$!
sleep 2
kill -0 "$download" 2>/dev/null || fail "the download ended before the link was cut"
# The phone goes away: every packet of the tunnel is answered with a reset, and so is every redial.
cut=(INPUT -p tcp --dport 7000 -j REJECT --reject-with tcp-reset)
phone iptables -I "${cut[@]}"
wait "$download" && fail "the download survived a dead link"
kill -0 "$kite_pid" 2>/dev/null || fail "kite exited when the link dropped"
pc ip link show kite0 > /dev/null || fail "kite0 went away with the link"
pc curl -sS --max-time 5 -o /dev/null https://1.1.1.1/ 2>/dev/null && fail "TCP got out while the link was down"
pc dig +short +time=3 +tries=1 @9.9.9.9 example.com A > /dev/null && fail "DNS got out while the link was down"
udp_echo && fail "UDP got out while the link was down"
sleep 5
check_leaks "kill switch, link down"
phone iptables -D "${cut[@]}"
for _ in $(seq 40); do
  pc curl -sS --max-time 5 https://1.1.1.1/cdn-cgi/trace 2>/dev/null | grep -q '^ip=' && break
  sleep 1
done
pc curl -sS --max-time 20 https://1.1.1.1/cdn-cgi/trace | grep -q '^ip=' || fail "traffic did not come back with the link"
pc curl -sS --max-time 30 -o /dev/null https://example.com/ || fail "curl by name after reconnecting"
check_leaks "kill switch, link back"

echo "== kill switch: kite killed, traffic stays blocked until kite restore"
kill -9 "$kite_pid"
wait "$kite_pid" 2>/dev/null || true
kite_pid=
if pc ip link show kite0 2>/dev/null; then fail "kite0 survived SIGKILL"; fi
pc curl -sS --max-time 5 -o /dev/null https://1.1.1.1/ 2>/dev/null && fail "traffic left after kite was killed with the kill switch on"
check_leaks "kill switch, kite killed"
# The next start with the kill switch builds on that block: a program that keeps sending must not get a
# packet out in between.
pc python3 - kite-sender <<'PY' &
import socket, time
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
while True:
    try:
        s.sendto(b"x", ("1.1.1.1", 9))
    except OSError:
        pass
    time.sleep(0.0005)
PY
start_kite --kill-switch
# By name: what runs in the background here is a shell around it.
pkill -f kite-sender || fail "the sender was not running"
check_leaks "kill switch, started again over the block"
pc curl -sS --max-time 20 https://1.1.1.1/cdn-cgi/trace | grep -q '^ip=' || fail "no traffic after starting over the block"
# One that fails leaves the block. Here it is the device: another program has one with its name.
kill -9 "$kite_pid"
wait "$kite_pid" 2>/dev/null || true
kite_pid=
pc ip link add kite0 type dummy
if "${as_nobody[@]}" -c "XDG_CONFIG_HOME=$CONF exec $BIN/kite connect --foreground --tcp $RELAY --tun --kill-switch" > "$BIN/kite.log" 2>&1; then
  fail "kite started on a device that is not its own"
fi
pc ip link del kite0
pc curl -sS --max-time 5 -o /dev/null https://1.1.1.1/ 2>/dev/null && fail "traffic left after a start with the kill switch failed"
check_leaks "kill switch, a start failed"
"${as_nobody[@]}" -c "exec $BIN/kite restore" || fail "kite restore"
pc curl -sS --max-time 15 -o /dev/null https://1.1.1.1/ || fail "direct path broken after kite restore"
foreign_rule || fail "kite restore removed another program's rule"

echo "== a second VPN on top: WireGuard, set up by wg-quick"
command -v wg-quick > /dev/null || fail "wg-quick is missing"
srv_key=$(wg genkey)
cli_key=$(wg genkey)
# The server, on the Internet side.
ip link add wg-srv type wireguard
wg set wg-srv listen-port 51820 private-key <(echo "$srv_key") peer "$(echo "$cli_key" | wg pubkey)" allowed-ips 10.99.0.2/32
ip addr add 10.99.0.1/24 dev wg-srv
ip link set wg-srv up
# A web server inside the VPN that says which address the request came from.
python3 - <<'PY' &
import http.server
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = self.client_address[0].encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, *a):
        pass
http.server.ThreadingHTTPServer(("10.99.0.1", 8080), H).serve_forever()
PY
pids+=($!)
for _ in $(seq 25); do curl -s -o /dev/null http://10.99.0.1:8080/ && break; sleep 0.2; done
# wg-quick reads its configuration only from /etc/wireguard under Ubuntu's AppArmor profile; the
# name is the interface's, and one of its own.
install -d -m 700 /etc/wireguard
cat > "$WG_CONF" <<CONF
[Interface]
PrivateKey = $cli_key
Address = 10.99.0.2/32

[Peer]
PublicKey = $(echo "$srv_key" | wg pubkey)
Endpoint = $HOST_IP:51820
AllowedIPs = 0.0.0.0/0
CONF
chmod 600 "$WG_CONF"
# Its kill switch, the way VPN apps do it with "allow LAN" on (the phone is on the LAN): nothing but
# the VPN's own packets leaves except through kitewg0.
vpn_kill_switch() {
  pc nft -f - <<'NFT'
table inet vpn2 {
  chain out {
    type filter hook output priority 0; policy accept;
    oifname "lo" accept
    meta mark 51820 accept
    oifname "kitewg0" accept
    ip daddr 10.200.0.0/24 accept
    reject
  }
}
NFT
}
vpn_get() { pc curl -sS --max-time "${1:-20}" http://10.99.0.1:8080/ 2>/dev/null; }
install -m 600 -o nobody /dev/null "$encrypted"
start_kite --kill-switch
names_resolve "before the second VPN"
pc wg-quick up "$WG_CONF" > "$BIN/wg.log" 2>&1 || { cat "$BIN/wg.log" >&2; fail "wg-quick up"; }
pc iptables -Z OUTPUT
pc ip6tables -Z OUTPUT
phone iptables -Z
# wg-quick's rules come before kite's; its own packets (mark 51820) fall through to kite's.
rules=$(pc ip rule)
wg_pref=$(awk -F: '/lookup 51820/ {print $1; exit}' <<<"$rules")
if [ -z "$wg_pref" ] || [ "$wg_pref" -ge 32760 ]; then
  printf '%s\n' "$rules" >&2
  fail "wg-quick's rules are not before kite's"
fi
route_out=$(pc ip route get "$HOST_IP" mark 51820)
grep -q "dev kite0" <<<"$route_out" || { printf '%s\n' "$route_out" >&2; fail "the VPN's own packets would not go through the tunnel"; }
[ "$(vpn_get)" = 10.99.0.2 ] || fail "the pc's traffic does not leave with the VPN's address"
[ "$(counter phone iptables OUTPUT 4)" -gt 0 ] || fail "the relay did not carry the VPN's packets"
check_leaks "second VPN"
vpn_kill_switch
[ "$(vpn_get)" = 10.99.0.2 ] || fail "the VPN does not work with its kill switch on"
echo "kite RSS with a second VPN on top: $(rss "$kite_pid")"
# The VPN drops with its kill switch on: kite must not let anything past that block.
pc ip link del kitewg0
pc curl -sS --max-time 5 -o /dev/null https://1.1.1.1/ 2>/dev/null && fail "traffic got past the VPN's kill switch through kite"
pc dig +short +time=3 +tries=1 @9.9.9.9 example.com A > /dev/null && fail "DNS got past the VPN's kill switch through kite"
pc nft delete table inet vpn2
pc curl -sS --max-time 20 -o /dev/null https://1.1.1.1/ || fail "the tunnel does not carry traffic again without the VPN"
# wg-quick cannot take down what it no longer finds: its two rules and its own nftables table.
pc ip rule del pref "$wg_pref"
pc ip rule del pref "$((wg_pref - 1))"
pc nft delete table ip wg-quick-kitewg0 2> /dev/null || true
# Encrypted DNS is on in this part. The VPN and its kill switch did not touch it.
names_resolve "after the second VPN"
no_plain_dns "second VPN"
# kite dies while the VPN is up: with kite's kill switch the VPN's packets must not leave by
# themselves.
pc wg-quick up "$WG_CONF" > "$BIN/wg.log" 2>&1 || { cat "$BIN/wg.log" >&2; fail "wg-quick up again"; }
[ "$(vpn_get)" = 10.99.0.2 ] || fail "the VPN does not come back"
pc iptables -Z OUTPUT
pc ip6tables -Z OUTPUT
phone iptables -Z
kill -9 "$kite_pid"
wait "$kite_pid" 2>/dev/null || true
kite_pid=
[ -n "$(vpn_get 8)" ] && fail "the VPN went around the phone after kite was killed"
check_leaks "kite killed under a second VPN"
pc wg-quick down "$WG_CONF" > /dev/null 2>&1 || true
"${as_nobody[@]}" -c "exec $BIN/kite restore" || fail "kite restore after the second VPN"
rm "$encrypted"
echo "== systemd-resolved hands DNS back after VPN changes"
systemd-sysusers "$ROOT/packaging/linux/kite.sysusers"
phone ip -6 addr add fd00:200::1/64 dev veth-down nodad
pc ip -6 addr add fd00:200::2/64 dev veth-pc nodad
dns_opts=(--keep-in-foreground --pid-file= --no-resolv --no-hosts --bind-interfaces --except-interface=lo
  --address=/test/192.0.2.53 --log-queries --log-facility=- --user=root)
phone dnsmasq "${dns_opts[@]}" --interface=veth-down > "$BIN/lan-dns.log" 2>&1 &
pids+=($!)
phone dnsmasq "${dns_opts[@]}" --interface=veth-down --port=1053 > "$BIN/lan6-dns.log" 2>&1 &
pids+=($!)
dnsmasq "${dns_opts[@]}" --interface=wg-srv > "$BIN/vpn-dns.log" 2>&1 &
pids+=($!)
pc unshare --mount --propagation private --pid --fork --kill-child --mount-proc \
  bash "$ROOT/scripts/tun-resolved.sh" "$BIN" "$RELAY" "$WG_CONF" || {
    for log in resolved resolved-kite polkit lan-dns lan6-dns vpn-dns; do
      if [[ -f $BIN/$log.log ]]; then tail -20 "$BIN/$log.log" >&2; fi
    done
    fail "resolver handoff"
  }
ip link del wg-srv
pc curl -sS --max-time 15 -o /dev/null https://1.1.1.1/ || fail "direct path broken after the second VPN"

echo "== the daemon"
# A second phone: relay-dev pairs the first computer it meets, and the first one was kite above.
RELAY2=10.200.0.1:7001
phone "$BIN/relay-dev" "$RELAY2" > "$BIN/relay2.log" 2>&1 &
pids+=($!)
RUN=$BIN/run
install -d -m 750 -o nobody "$RUN"
install -d -m 700 -o nobody "$BIN/state"
sock=(--socket "$RUN/kite.sock")
kite_cli() { "${as_nobody[@]}" -c "exec $BIN/kite $*"; }
"${as_nobody[@]}" -c "exec $BIN/kite daemon ${sock[*]} --state-dir $BIN/state" > "$BIN/daemon.log" 2>&1 &
daemon_pid=$!
pids+=("$daemon_pid")
for _ in $(seq 50); do
  [ -S "$RUN/kite.sock" ] && break
  kill -0 "$daemon_pid" 2>/dev/null || { cat "$BIN/daemon.log" >&2; fail "daemon exited"; }
  sleep 0.2
done
[ "$(stat -c %a "$RUN/kite.sock")" = 660 ] || fail "daemon socket is not 0660"
for set in CapPrm CapEff CapAmb; do
  grep -q "^$set:\s*0000000000001000$" "/proc/$daemon_pid/status" || fail "daemon $set is not CAP_NET_ADMIN only"
done
echo "daemon idle RSS: $(rss "$daemon_pid")"

shown_code2() { sed -n 's/^pairing code \([0-9]\{6\}\)$/\1/p' "$BIN/relay2.log" | tail -1; }
for _ in $(seq 50); do
  c=$(shown_code2)
  if [ -n "$c" ]; then echo "$c"; break; fi
  sleep 0.2
done | kite_cli pair --tcp "$RELAY2" "${sock[@]}" > "$BIN/pair2.log" 2>&1 || { cat "$BIN/pair2.log" "$BIN/daemon.log" >&2; fail "kite pair through the daemon"; }
[ "$(stat -c %a "$BIN/state/key")" = 600 ] || fail "daemon key file is not owner-only"
[ "$(kite_cli peers "${sock[@]}" | wc -l)" = 1 ] || fail "the daemon did not keep the phone"

pc iptables -Z OUTPUT
pc ip6tables -Z OUTPUT
phone iptables -Z
kite_cli connect --tcp "$RELAY2" --tun "${sock[@]}" || { cat "$BIN/daemon.log" >&2; fail "kite connect through the daemon"; }
grep -q '^state: connected' <<<"$(kite_cli status "${sock[@]}")" || fail "daemon status is not connected"
pc curl -sS --max-time 20 https://1.1.1.1/cdn-cgi/trace | grep -q '^ip=' || fail "curl through the daemon"
pc dig +short +time=10 +tries=1 example.com A | grep -q . || fail "DNS through the daemon"
check_leaks daemon
echo "daemon RSS with the tunnel up: $(rss "$daemon_pid")"
kite_cli connect --tcp "$RELAY2" --tun "${sock[@]}" 2>/dev/null && fail "a second connect was accepted"
kite_cli disconnect "${sock[@]}" || fail "kite disconnect"
if pc ip link show kite0 2>/dev/null; then fail "kite0 still exists after disconnect"; fi
if grep -q "lookup 5300" <<<"$(pc ip rule)"; then fail "rules left after disconnect"; fi
for cycle in 1 2 3 4 5; do
  kite_cli connect --tcp "$RELAY2" --tun "${sock[@]}" || fail "reconnect $cycle"
  for _ in $(seq 100); do
    grep -q 'lookup 5300' <<<"$(pc ip -6 rule)" && break
    sleep 0.05
  done
  grep -q 'lookup 5300' <<<"$(pc ip -6 rule)" || fail "routing never started on cycle $cycle"
  kite_cli disconnect "${sock[@]}" || fail "disconnect $cycle"
  if pc ip link show kite0 2>/dev/null; then fail "kite0 left after cycle $cycle"; fi
  for family in -4 -6; do
    if grep -q 'lookup 5300' <<<"$(pc ip "$family" rule)"; then fail "$family rules left after cycle $cycle"; fi
  done
done
echo "five immediate TUN reconnects passed"

echo "== the daemon counts, slows down and stops at the limit"
# GET /N sends N bytes; POST takes a body.
python3 - "$HOST_IP" <<'PY' &
import http.server, sys
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        n = int(self.path[1:])
        self.send_response(200)
        self.send_header("Content-Length", str(n))
        self.end_headers()
        try:
            self.wfile.write(b"x" * n)
        except OSError:
            pass
    def do_POST(self):
        left = int(self.headers["Content-Length"])
        while left:
            left -= len(self.rfile.read(min(left, 65536)))
        self.send_response(204)
        self.end_headers()
    def log_message(self, *a):
        pass
http.server.ThreadingHTTPServer((sys.argv[1], 8005), H).serve_forever()
PY
pids+=($!)
sleep 1
data() { kite_cli data "$@" "${sock[@]}" > /dev/null || fail "kite data $*"; }
# The daemon's own number; the command rounds it.
used() {
  "${as_nobody[@]}" -c "exec python3 - $RUN/kite.sock" <<'PY'
import json, socket, sys
s = socket.socket(socket.AF_UNIX)
s.connect(sys.argv[1])
s.sendall(b'{"cmd":"status"}\n')
print(json.loads(s.makefile().readline())["status"]["data"]["used"])
PY
}
# get N: how long N bytes take, in ms.
get() { pc curl -sS --max-time 40 -o /dev/null -w '%{time_total}' "http://$HOST_IP:8005/$1" | awk '{print int($1 * 1000)}'; }
between() { if [ "$2" -lt "$1" ] || [ "$2" -gt "$3" ]; then fail "$4: $2 is not between $1 and $3"; fi; }
data reset
kite_cli connect --tcp "$RELAY2" --tun "${sock[@]}" || fail "connect to count"
before=$(used)
full=$(get 40000000)
now=$(used)
echo "40 MB in $full ms without a limit, counted as $((now - before))"
between 40000000 $((now - before)) 40200000 "bytes counted for 40 MB down"
head -c 5000000 /dev/zero > "$BIN/up"
pc curl -sS --max-time 20 --data-binary "@$BIN/up" "http://$HOST_IP:8005/" || fail "upload"
between 5000000 $(($(used) - now)) 5100000 "bytes counted for 5 MB up"
# 8 Mbps is a megabyte a second, for all together and in each direction.
data speed 8
slow=$(get 4000000)
between 3700 "$slow" 5000 "4 MB down at 8 Mbps, in ms"
start=$(date +%s%N)
gets=()
for _ in 1 2 3 4 5; do
  get 800000 > /dev/null & gets+=($!)
done
pc curl -sS --max-time 20 --data-binary "@$BIN/up" "http://$HOST_IP:8005/" & gets+=($!)
sleep 0.5
small=$(get 1000)
udp_echo || fail "UDP beside downloads at 8 Mbps"
pc dig +short +time=5 +tries=1 example.com A | grep -q . || fail "a lookup beside downloads at 8 Mbps"
wait "${gets[@]}"
both=$((($(date +%s%N) - start) / 1000000))
echo "8 Mbps: 4 MB in $slow ms; five downloads and an upload together in $both ms, a small page beside them in $small ms"
between 4500 "$both" 7500 "5 MB up beside 4 MB down at 8 Mbps, in ms"
between 0 "$small" 2000 "a small page beside downloads at 8 Mbps, in ms"
data speed off
between 0 "$(get 40000000)" $((full * 3 + 500)) "40 MB after the speed limit, in ms"
check_leaks "speed limit"
# Killed: the counter of a moment ago is still there.
before=$(used)
sleep 3
kill -9 "$daemon_pid"
wait "$daemon_pid" 2>/dev/null || true
rm -f "$RUN/kite.sock"
"${as_nobody[@]}" -c "exec $BIN/kite daemon ${sock[*]} --state-dir $BIN/state" > "$BIN/daemon.log" 2>&1 &
daemon_pid=$!
pids+=("$daemon_pid")
for _ in $(seq 50); do [ -S "$RUN/kite.sock" ] && break; sleep 0.2; done
between $((before - 10000000)) "$(used)" "$before" "the counter after the daemon was killed"
# The limit ends the connection, and with the kill switch nothing gets out around the phone.
data reset
kite_cli connect --tcp "$RELAY2" --tun --kill-switch "${sock[@]}" || { cat "$BIN/daemon.log" >&2; fail "connect with the kill switch"; }
pc iptables -Z OUTPUT
pc ip6tables -Z OUTPUT
phone iptables -Z
data limit 0.02
get 5000000 > /dev/null || fail "a download below the data limit"
pc curl -sS --max-time 20 -o /dev/null "http://$HOST_IP:8005/60000000" 2>/dev/null && fail "a download went past the data limit"
for _ in $(seq 50); do
  status=$(kite_cli status "${sock[@]}" || true)
  grep -q '^state: idle' <<<"$status" && break
  sleep 0.2
done
grep -q '^last error: the data limit is reached' <<<"$status" || fail "the status does not say that the limit is reached: $status"
echo "a limit of 20000000 stopped at $(used)"
between 20000000 "$(used)" 21000000 "bytes used at the data limit"
pc curl -sS --max-time 4 -o /dev/null https://1.1.1.1/ 2>/dev/null && fail "TCP got out after the data limit"
udp_echo 2>/dev/null && fail "UDP got out after the data limit"
kite_cli connect --tcp "$RELAY2" --tun --kill-switch "${sock[@]}" 2>/dev/null && fail "connected past the data limit"
check_leaks "data limit with the kill switch"
data reset
grep -q 'data limit is reached' <<<"$(kite_cli status "${sock[@]}" 2>&1 || true)" && fail "the limit is still reported after a reset"
kite_cli connect --tcp "$RELAY2" --tun --kill-switch "${sock[@]}" || fail "connect after the reset"
get 5000000 > /dev/null || fail "a download after the reset"
check_leaks "after the data limit"
data limit off
kite_cli disconnect "${sock[@]}" || fail "disconnect after the data limit"
pc curl -sS --max-time 15 -o /dev/null https://1.1.1.1/ || fail "direct path broken after disconnect"
kill -TERM "$daemon_pid"
wait "$daemon_pid" || fail "the daemon exited with an error on SIGTERM"
[ ! -e "$RUN/kite.sock" ] || fail "daemon socket left behind"

echo "== the systemd unit"
# The real unit, with its sandbox, in the pc namespace: only the unit file's own settings count.
# The resolver is the pc's, so the daemon does not ask the host's systemd-resolved for a link
# that lives in another namespace.
RELAY3=10.200.0.1:7002
phone "$BIN/relay-dev" "$RELAY3" > "$BIN/relay3.log" 2>&1 &
pids+=($!)
install -m 755 "$BIN/kite" /usr/bin/kite
systemd-sysusers "$ROOT/packaging/linux/kite.sysusers"
install -m 644 "$ROOT/packaging/linux/kite.service" /etc/systemd/system/kite.service
install -d /etc/systemd/system/kite.service.d
cat > /etc/systemd/system/kite.service.d/e2e.conf <<EOF
[Service]
NetworkNamespacePath=/run/netns/$PC
BindReadOnlyPaths=/etc/netns/$PC/resolv.conf:/etc/resolv.conf
EOF
unit_cleanup() { systemctl stop kite 2>/dev/null; rm -rf /etc/systemd/system/kite.service /etc/systemd/system/kite.service.d /usr/bin/kite; systemctl daemon-reload; }
trap 'unit_cleanup; cleanup' EXIT
systemctl daemon-reload
systemctl start kite || { journalctl -u kite --no-pager | tail -30 >&2; fail "the unit did not start"; }
for _ in $(seq 50); do
  [ -S /run/kite/kite.sock ] && break
  sleep 0.2
done
unit_fail() { journalctl -u kite --no-pager | tail -30 >&2; fail "$1"; }
[ -S /run/kite/kite.sock ] || unit_fail "no socket from the unit"
[ "$(stat -c '%a %U:%G' /run/kite/kite.sock)" = "660 kite:kite" ] || unit_fail "socket is $(stat -c '%a %U:%G' /run/kite/kite.sock)"
[ "$(stat -c %a /var/lib/kite)" = 700 ] || unit_fail "state directory is not 0700"
unit_pid=$(systemctl show -p MainPID --value kite)
[ "$(stat -c %u "/proc/$unit_pid")" = "$(id -u kite)" ] || unit_fail "the unit does not run as kite"
for set in CapPrm CapEff CapAmb CapBnd; do
  grep -q "^$set:\s*0000000000001000$" "/proc/$unit_pid/status" || unit_fail "$set is not CAP_NET_ADMIN only"
done
for _ in $(seq 50); do
  c=$(sed -n 's/^pairing code \([0-9]\{6\}\)$/\1/p' "$BIN/relay3.log" | tail -1)
  if [ -n "$c" ]; then echo "$c"; break; fi
  sleep 0.2
done | /usr/bin/kite pair --tcp "$RELAY3" > "$BIN/pair3.log" 2>&1 || { cat "$BIN/pair3.log" >&2; unit_fail "kite pair through the unit"; }
pc iptables -Z OUTPUT
pc ip6tables -Z OUTPUT
phone iptables -Z
/usr/bin/kite connect --tcp "$RELAY3" --tun || unit_fail "kite connect through the unit"
pc curl -sS --max-time 20 https://1.1.1.1/cdn-cgi/trace | grep -q '^ip=' || unit_fail "curl through the unit"
pc dig +short +time=10 +tries=1 example.com A | grep -q . || unit_fail "DNS through the unit"
check_leaks unit
echo "unit RSS with the tunnel up: $(rss "$unit_pid")"
/usr/bin/kite disconnect || unit_fail "kite disconnect through the unit"

unit_state() { /usr/bin/kite status | sed -n 's/^state: //p'; }
echo "== the network swallows everything: both sides notice"
/usr/bin/kite connect --tcp "$RELAY3" --tun || unit_fail "kite connect before the silence"
gone_before=$(grep -c "^10.200.0.2:" "$BIN/relay3.log" || true)
phone iptables -I INPUT -p tcp --dport 7002 -j DROP
silent=$SECONDS
for _ in $(seq 100); do
  [ "$(unit_state)" != connected ] && [ "$(grep -c "^10.200.0.2:" "$BIN/relay3.log")" -gt "$gone_before" ] && break
  sleep 0.5
done
echo "noticed after $((SECONDS - silent)) s"
[ "$(unit_state)" != connected ] || unit_fail "the computer still says connected"
[ "$(grep -c "^10.200.0.2:" "$BIN/relay3.log")" -gt "$gone_before" ] || { cat "$BIN/relay3.log" >&2; fail "the phone still counts the computer"; }
phone iptables -D INPUT -p tcp --dport 7002 -j DROP
/usr/bin/kite disconnect || unit_fail "kite disconnect after the silence"

echo "== the phone's user turns Kite off"
/usr/bin/kite connect --tcp "$RELAY3" --tun || unit_fail "kite connect before the goodbye"
pkill -USR1 -f "relay-dev $RELAY3" || fail "no relay to turn off"
states=
for _ in $(seq 100); do
  states+=" $(unit_state)"
  [[ $states == *idle ]] && break
  sleep 0.1
done
[[ $states == *idle ]] || unit_fail "the tunnel outlives the phone's goodbye:$states"
[[ $states == *reconnecting* ]] && unit_fail "the goodbye was taken for a lost link:$states"
if grep -q "lookup 5300" <<<"$(pc ip rule)"; then fail "rules left after the phone's goodbye"; fi
pc curl -sS --max-time 15 -o /dev/null https://1.1.1.1/ || fail "direct path broken after the phone's goodbye"
# With the kill switch only this computer's user lets traffic out again. The relay stays off: it says
# goodbye to every tunnel, so the command may never see Connected; the state below tells.
/usr/bin/kite connect --tcp "$RELAY3" --tun --kill-switch > /dev/null 2>&1 || true
pc iptables -Z OUTPUT
pc ip6tables -Z OUTPUT
phone iptables -Z
# Longer than a lost link is dialled again without it.
sleep 12
[ "$(unit_state)" != idle ] || unit_fail "the phone's goodbye ended the kill switch"
pc curl -sS --max-time 3 -o /dev/null https://1.1.1.1/ 2>/dev/null && fail "traffic passes after the phone's goodbye"
check_leaks "goodbye with the kill switch"
/usr/bin/kite disconnect || unit_fail "kite disconnect after the goodbye"
pc curl -sS --max-time 15 -o /dev/null https://1.1.1.1/ || fail "direct path broken after the kill switch"
systemctl stop kite || unit_fail "the unit did not stop cleanly"
if pc ip link show kite0 2>/dev/null; then fail "kite0 still exists after the unit stopped"; fi
if grep -q "lookup 5300" <<<"$(pc ip rule)"; then fail "rules left after the unit stopped"; fi
unit_cleanup
trap cleanup EXIT

echo "all TUN mode checks passed"
