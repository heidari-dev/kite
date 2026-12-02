#!/usr/bin/env bash
# Called by tun-e2e inside the pc network namespace with private mounts and PID 1.
set -euo pipefail
bin=$1
relay=$2
wg_conf=$3
export XDG_CONFIG_HOME="$bin/resolved-conf"
cp -r "$bin/conf" "$XDG_CONFIG_HOME"
chown -R root:root "$XDG_CONFIG_HOME"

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
query() { timeout 1 resolvectl query --type=A "$1.test." >/dev/null 2>&1 || true; }
seen() { grep -Fq "query[A] $1.test" "$2"; }
query control
wait_for seen control "$bin/lan-dns.log"

# The resolver accepts root on the private bus. Bound the client to the service capability.
setpriv --bounding-set=-all,+net_admin "$bin/kite" connect --foreground --tcp "$relay" --tun > "$bin/resolved-kite.log" 2>&1 &
kite_pid=$!
owns_dns() { resolvectl domain kite0 2>/dev/null | grep -Fq '~.'; }
delegated() { ! owns_dns && resolvectl default-route kite0 | grep -qw no; }
wait_for owns_dns
wg-quick up "$wg_conf"
resolvectl dns kitewg0 10.99.0.1
resolvectl domain kitewg0 '~.'
wait_for delegated
query through-vpn
wait_for seen through-vpn "$bin/vpn-dns.log"

# Pause only Kite's observer so the handoff is deterministic even on a busy runner.
kill -STOP "$kite_pid"
resolvectl domain kitewg0 ''
resolvectl default-route kitewg0 no
resolvectl dns kitewg0 ''
query lost-settings
if seen lost-settings "$bin/lan-dns.log"; then
  echo "physical resolver received lost-settings.test while the VPN link remained up" >&2
  exit 1
fi
kill -CONT "$kite_pid"
wait_for owns_dns

resolvectl dns kitewg0 10.99.0.1
resolvectl domain kitewg0 '~.'
wait_for delegated
kill -STOP "$kite_pid"
wg-quick down "$wg_conf"
query lost-link
if seen lost-link "$bin/lan-dns.log"; then
  echo "physical resolver received lost-link.test after the VPN link was removed" >&2
  exit 1
fi
kill -CONT "$kite_pid"
wait_for owns_dns
kill -TERM "$kite_pid"
wait "$kite_pid"
query restored
wait_for seen restored "$bin/lan-dns.log"
