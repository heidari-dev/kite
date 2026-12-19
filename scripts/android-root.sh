#!/usr/bin/env bash
# Does a computer on the phone's hotspot or WiFi still reach Kite when a VPN is on?
# A veth pair plays the network: ap9 is the phone's side, vk1 in its own namespace is the computer.
set -uo pipefail
kite=$1 vpn=$2 probe=$3 out=$4 computer=$5
export ANDROID_SERIAL=emulator-5554
pkg=io.github.heidaridev.kite
mkdir -p "$out"
adb root; sleep 3; adb wait-for-device

# Magisk on the running emulator, with its own script for that.
magisk_up() {
  mkdir -p /tmp/m; cd /tmp/m
  curl -sSLo magisk.apk https://github.com/topjohnwu/Magisk/releases/download/v31.1/Magisk-v31.1.apk
  echo "89cefac0a318afa39fb3880c45c87b036c05bc1ebf02a7a715b7f8d7c26ac6e7  magisk.apk" | sha256sum -c || exit 1
  curl -sSLo avd_setup.sh https://raw.githubusercontent.com/topjohnwu/Magisk/v31.1/scripts/avd_setup.sh
  unzip -oq magisk.apk 'lib/x86_64/*' 'lib/x86/*'
  for f in lib/x86_64/lib*.so; do b=$(basename "$f" .so); cp "$f" "${b#lib}"; done
  [ -f lib/x86/libmagisk.so ] && cp lib/x86/libmagisk.so magisk32
  ls -l
  adb push busybox magisk magisk32 magiskpolicy magiskboot magiskinit magisk.apk avd_setup.sh /data/local/tmp/ > /dev/null
  adb shell sh /data/local/tmp/avd_setup.sh
  for _ in $(seq 60); do [ "$(adb shell getprop sys.boot_completed | tr -d '\r')" = 1 ] && break; sleep 2; done
  sleep 15; cd - > /dev/null
}
magisk_up > "$out/magisk.txt" 2>&1
sh() { adb shell "$@" < /dev/null; }
sh getprop ro.build.version.sdk; sh uname -r
sh 'ip addr; ip rule; ls /sys/fs/bpf /sys/fs/bpf/netd_shared 2>/dev/null; cat /proc/sys/net/ipv4/tcp_fwmark_accept' > "$out/start.txt" 2>&1
adb install -r -g "$kite" > /dev/null; adb install -r -g "$vpn" > /dev/null
adb push "$probe" /data/local/tmp/probe > /dev/null; sh chmod 755 /data/local/tmp/probe
sh appops set io.github.heidaridev.vpntest ACTIVATE_VPN allow
sh dumpsys deviceidle whitelist +$pkg > /dev/null

cat > /tmp/net.sh <<'S'
/data/local/tmp/probe hold /data/local/tmp/ns &
sleep 2
P=$(cat /data/local/tmp/ns)
ip link add ap9 type veth peer name vk1
ip link set vk1 netns $P
ip addr add 192.168.77.1/24 dev ap9
ip link set ap9 up
/data/local/tmp/probe in $P ip addr add 192.168.77.2/24 dev vk1
/data/local/tmp/probe in $P ip link set vk1 up
/data/local/tmp/probe in $P ip link set lo up
/data/local/tmp/probe in $P ip route add default via 192.168.77.1
S
adb push /tmp/net.sh /data/local/tmp/net.sh > /dev/null
(timeout 1200 "$(type -P adb)" shell sh /data/local/tmp/net.sh > "$out/net.txt" 2>&1 < /dev/null &)
sleep 5; cat "$out/net.txt"
echo "local network:"; sh ndc network interface add local ap9; sh ndc network route add local ap9 192.168.77.0/24

# Share over WiFi on, then start the app and its service.
sh pm clear $pkg > /dev/null; sh pm grant $pkg android.permission.POST_NOTIFICATIONS; sh dumpsys deviceidle whitelist +$pkg > /dev/null
sh am start -W -n $pkg/.MainActivity > /dev/null; sleep 3
sh am force-stop $pkg
U=$(sh stat -c %u /data/data/$pkg | tr -d '\r')
sh "mkdir -p /data/data/$pkg/shared_prefs; echo '<?xml version=\"1.0\" encoding=\"utf-8\" standalone=\"yes\" ?><map><boolean name=\"share\" value=\"true\" /></map>' > /data/data/$pkg/shared_prefs/wifi.xml; chown -R $U:$U /data/data/$pkg/shared_prefs; restorecon -R /data/data/$pkg/shared_prefs"
sh am start -W -n $pkg/.MainActivity > /dev/null; sleep 2
sh am start-foreground-service -n $pkg/.RelayService; sleep 8

note() { echo "$*" | tee -a "$out/result.txt"; }
ns="/data/local/tmp/probe in \$(cat /data/local/tmp/ns) /data/local/tmp/probe"
ui() { sh uiautomator dump /sdcard/ui.xml > /dev/null 2>&1; sh cat /sdcard/ui.xml; }
tap_at() {
  local b; b=$(ui | grep -o "$1\"[^>]*" | grep -o 'bounds="[^"]*"' | head -1 | tr -cs '0-9' ' ')
  set -- $b
  [ -n "${4:-}" ] && sh input tap $(( ($1 + $3) / 2 )) $(( ($2 + $4) / 2 )); sleep 2
}
vpn() { sh am start -W -n io.github.heidaridev.vpntest/.Start --es mode "$1" > /dev/null; sleep 7; }
note "##### sdk $(sh getprop ro.build.version.sdk | tr -d '\r') kernel $(sh uname -r | tr -d '\r')"
shot() { adb exec-out screencap -p > "$out/$1.png"; }
main() { sh am start -W -n $pkg/.MainActivity > /dev/null; sleep "${1:-6}"; }
db() { sh "PATH=\$PATH:/debug_ramdisk:/sbin magisk --sqlite \"$1\""; }
U=$(sh stat -c %u /data/data/$pkg | tr -d '\r')
db "REPLACE INTO settings (key,value) VALUES('root_access',3)"
policy() { db "REPLACE INTO policies (uid,policy,until,logging,notification) VALUES($U,$1,0,1,0)"; }
gatep() { sh 'ps -A -o UID,PID,RSS,ARGS' | grep 'kite_gate' | grep -v 'grep\|su -c' | tr -s ' ' | tr '\r\n' ' ;'; }
shot() { adb exec-out screencap -p > "$out/$1.png"; }
card() { ui | grep -o 'Blocked by VPN\|Needs root' | head -1; }
main() { sh am start -W -n $pkg/.MainActivity > /dev/null; sleep "${1:-6}"; }
tcp() { sh "$ns tcp 192.168.77.1:47810" 2>&1 | grep -o 'CONNECTED\|TIMEOUT\|error.*' | head -1; }
note "su as the app sees it: $(sh 'ls -l /system/bin/su /debug_ramdisk/su /sbin/su 2>/dev/null' | tr '\r\n' ' ;')"
policy 2
vpn off; vpn full; main
note "before: $(tcp), card '$(card)'"; shot 1-card
tap_at "id/choose_wifi"; sleep 8
note "after choosing WiFi: $(tcp), gate: $(gatep)"; shot 2-chosen
adb logcat -d | grep -iE "magisk|kite-gate|kite_gate|avc.*(kite|gate)" | tail -30 > "$out/su.txt"

# Pair and connect over WiFi through the gate.
(timeout 900 adb shell "$ns relay /data/local/tmp/relay.sock 192.168.77.1:47810" > "$out/relay.txt" 2>&1 < /dev/null &)
sleep 2; sh chmod 777 /data/local/tmp/relay.sock
adb forward tcp:7200 localfilesystem:/data/local/tmp/relay.sock
mkfifo /tmp/c; "$computer" 127.0.0.1:7200 < /tmp/c > /tmp/c.log 2>&1 & exec 3> /tmp/c
sleep 4; sh input text "$(sed -n 's/^code //p' /tmp/c.log)"; sleep 4
echo >&3; sleep 3; echo >&3; sleep 5
note "pair and connect: $(tr '\n' ' ' < /tmp/c.log | sed 's/code [0-9]*/code/')"
note "home: $(ui | grep -o 'text="Connected[^"]*"')"; shot 3-connected
note "gate while connected: $(gatep)"
exec 3>&-; sleep 3
tap_at "id/open_settings"; shot 4-settings; sh input keyevent BACK; sleep 2
vpn off; sleep 3; note "vpn off, gate stays: $(tcp)"; vpn full; sleep 3; note "vpn on again: $(tcp)"
main 3; tap_at "id/kite"; sleep 6; note "screen: $(ui | grep -o 'text="[A-Z][^"]*"' | tr "\n" " ")"; note "sharing stopped, gate: '$(gatep)' $(tcp)"
tap_at "id/kite"; sleep 10; note "sharing again: $(tcp), gate: $(gatep)"
sh am force-stop $pkg; sleep 4; note "app killed, gate: '$(gatep)'"

# The user says no.
policy 1; sh pm clear $pkg > /dev/null; sh pm grant $pkg android.permission.POST_NOTIFICATIONS; sh dumpsys deviceidle whitelist +$pkg > /dev/null
sh am start -W -n $pkg/.MainActivity > /dev/null; sleep 3; tap_at "id/kite"; sleep 8
note "su refused, before: card '$(card)'"; tap_at "id/choose_wifi"; sleep 10; shot 5-refused
note "su refused, after choosing WiFi: $(tcp), gate '$(gatep)', says $(ui | grep -o 'text="Your VPN[^"]*"')"
sh input keyevent BACK; sleep 3; note "back on step 2: card '$(card)'"
policy 2
adb logcat -d -s AndroidRuntime > "$out/crashes.txt"; note "crashes: $(grep -c 'FATAL' "$out/crashes.txt")"
exit 0
