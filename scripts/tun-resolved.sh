#!/usr/bin/env bash
# Called by tun-e2e inside the pc network namespace with private mounts and PID 1.
set -euo pipefail
bin=$1
relay=$2
wg_conf=$3
export XDG_CONFIG_HOME="$bin/resolved-conf"
cp -r "$bin/conf" "$XDG_CONFIG_HOME"
chown -R kite:kite "$XDG_CONFIG_HOME"

# All resolver IPC, including the system bus and varlink, stays inside the fixture.
mount -t tmpfs tmpfs /run
mkdir -p /run/dbus
install -d -o systemd-resolve -g systemd-resolve /run/systemd/resolve
stub=$(readlink -m /etc/resolv.conf)
if [[ $stub != /run/systemd/resolve/stub-resolv.conf ]]; then
  if [[ $stub == /run/* ]]; then mkdir -p "$(dirname "$stub")"; touch "$stub"; fi
  echo 'nameserver 127.0.0.53' > "$bin/stub.conf"
  mount --bind "$bin/stub.conf" "$stub"
fi
dbus-daemon --system --fork --nopidfile
mount -t tmpfs tmpfs /etc/polkit-1/rules.d
install -m644 packaging/linux/50-kite.rules /etc/polkit-1/rules.d/
/usr/lib/polkit-1/polkitd > "$bin/polkit.log" 2>&1 &
/usr/lib/systemd/systemd-resolved > "$bin/resolved.log" 2>&1 &
wait_for() {
  for _ in $(seq 60); do
    if "$@"; then return 0; fi
    sleep 0.1
  done
  echo "timed out waiting for $*" >&2
  cat "$bin/resolved.log" >&2
  return 1
}
wait_for resolvectl dns veth-pc
resolvectl dns veth-pc 10.200.0.1
resolvectl default-route veth-pc yes
query() {
  local name=$1
  shift
  timeout 2 resolvectl query "$@" --type=A "$name.test." >/dev/null 2>&1 || true
}
seen() { grep -Fq "query[A] $1.test" "$2"; }
# The test's DNS servers may still be starting, and a query sent too early is not sent again.
reaches() { query "$1" --cache=no; seen "$1" "$2"; }
wait_for reaches control "$bin/lan-dns.log"
resolvectl dns veth-pc '[fd00:200::1]:1053'
# Keep the IPv6 LAN resolver routable even when wg-quick tears down its routing rules.
ip -6 rule add pref 100 to fd00:200::1/128 lookup main
trap 'ip -6 rule del pref 100 to fd00:200::1/128 lookup main' EXIT
wait_for reaches control-v6 "$bin/lan6-dns.log"
resolvectl dns veth-pc 10.200.0.1

as_kite=(setpriv --reuid=kite --regid=kite --init-groups "--bounding-set=-all,+net_admin"
  "--inh-caps=-all,+net_admin" "--ambient-caps=-all,+net_admin" --no-new-privs)
owns_dns() { resolvectl domain kite0 2>/dev/null | grep -Fq '~.'; }
delegated() { ! owns_dns && resolvectl default-route kite0 | grep -qw no; }
start() {
  "${as_kite[@]}" "$bin/kite" connect --foreground --tcp "$relay" --tun "$@" > "$bin/resolved-kite.log" 2>&1 &
  kite_pid=$!
  wait_for owns_dns
  [[ $(stat -c %u "/proc/$kite_pid") == "$(id -u kite)" ]]
  for set in CapPrm CapEff CapAmb CapBnd; do
    grep -q "^$set:\s*0000000000001000$" "/proc/$kite_pid/status"
  done
}
start
awk '/VmRSS/ {print "Kite RSS with resolved guard:", $2, "KiB"}' "/proc/$kite_pid/status"
wg-quick up "$wg_conf"
resolvectl dns kitewg0 10.99.0.1
resolvectl domain kitewg0 '~.'
wait_for delegated
query through-vpn
wait_for seen through-vpn "$bin/vpn-dns.log"
nft -f - <<'NFT'
table inet independent_dns {
  chain out {
    type filter hook output priority 100; policy accept;
    oifname "kitewg0" meta l4proto { udp, tcp } th dport 53 counter drop
    oifname "veth-pc" meta l4proto { udp, tcp } th dport 53 counter comment "LAN IPv4"
    oifname "veth-pc" meta l4proto { udp, tcp } th dport 1053 counter comment "LAN IPv6"
  }
}
NFT
query blocked-by-vpn
nft list chain inet independent_dns out | grep -Eq 'counter packets [1-9][0-9]* bytes [0-9]+ drop'
if seen blocked-by-vpn "$bin/vpn-dns.log"; then exit 1; fi

# Pause the client so the resolver can complete a lookup before Kite polls again.
kill -STOP "$kite_pid"
resolvectl domain kitewg0 ''
resolvectl default-route kitewg0 no
resolvectl dns kitewg0 ''
query lost-settings
nft list chain inet independent_dns out | grep -Eq 'counter packets [1-9][0-9]* .*"LAN IPv4"'
if seen lost-settings "$bin/lan-dns.log"; then
  echo "physical resolver received lost-settings.test while the VPN link remained up" >&2
  exit 1
fi
kill -CONT "$kite_pid"
wait_for owns_dns

resolvectl dns veth-pc '[fd00:200::1]:1053'
resolvectl dns kitewg0 10.99.0.1
resolvectl domain kitewg0 '~.'
wait_for delegated
kill -STOP "$kite_pid"
wg-quick down "$wg_conf"
query lost-link
query bound-v6 --interface=veth-pc
rules=$(nft list chain inet independent_dns out)
echo "$rules"
grep -Eq 'counter packets [1-9][0-9]* .*"LAN IPv6"' <<<"$rules"
if seen lost-link "$bin/lan6-dns.log" || seen bound-v6 "$bin/lan6-dns.log"; then
  echo "physical resolver received lost-link.test after the VPN link was removed" >&2
  exit 1
fi
kill -CONT "$kite_pid"
wait_for owns_dns
timeout 15 resolvectl query --cache=no --type=A example.com >/dev/null
kill -TERM "$kite_pid"
wait "$kite_pid"
query restored
wait_for seen restored "$bin/lan6-dns.log"
resolvectl dns veth-pc 10.200.0.1
if nft list table inet kite_resolved 2>/dev/null; then exit 1; fi

for switch in off on; do
  args=()
  if [[ $switch == on ]]; then args+=(--kill-switch); fi
  start "${args[@]}"
  kill -KILL "$kite_pid"
  wait "$kite_pid" 2>/dev/null || true
  query "crash-$switch"
  if [[ $switch == on ]]; then
    nft list table inet kite_resolved_locked >/dev/null
    if seen crash-on "$bin/lan-dns.log"; then exit 1; fi
  else
    wait_for seen crash-off "$bin/lan-dns.log"
  fi
  "${as_kite[@]}" "$bin/kite" restore
  if nft list table inet kite_resolved_locked 2>/dev/null; then exit 1; fi
  nft list chain inet independent_dns out | grep -Fq 'drop'
done
query after-restore
wait_for seen after-restore "$bin/lan-dns.log"
nft 'add table inet kite_resolved_locked { comment "independent firewall"; }'
"${as_kite[@]}" "$bin/kite" restore
nft list table inet kite_resolved_locked | grep -Fq 'independent firewall'
nft delete table inet kite_resolved_locked
echo "DNS handoff, independent firewall and crash cleanup passed"
