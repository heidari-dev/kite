#!/usr/bin/env bash
# Does a computer on the phone's hotspot or WiFi still reach Kite when a VPN is on?
# A veth pair plays the network: ap9 is the phone's side, vk1 in its own namespace is the computer.
set -uo pipefail
kite=$1 vpn=$2 probe=$3 out=$4
export ANDROID_SERIAL=emulator-5554
pkg=io.github.heidaridev.kite
mkdir -p "$out"
adb root; sleep 3; adb wait-for-device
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
for m in off full v4 v4-allow6 split split4 split-no6 bypass exclude-route; do
  vpn off; vpn $m
  tcp=$(sh "$ns tcp 192.168.77.1:47810" 2>&1 | grep -o 'CONNECTED\|TIMEOUT\|error.*' | head -1)
  main
  says=$(ui | grep -o 'Blocked by VPN' | head -1)
  want=$([ "$tcp" = CONNECTED ] && echo "" || echo "Blocked by VPN")
  note "vpn $m: $tcp, card says '$says' $([ "$says" = "$want" ] && echo OK || echo WRONG)"
done
for scale in 1.0 1.3; do
  sh settings put system font_scale $scale
  vpn off; main; shot "step2-off-$scale"
  vpn full; main; shot "step2-blocked-$scale"
  note "bounds at $scale: $(ui | grep -o 'resource-id="[^"]*choose_[a-z]*"[^>]*' | grep -o 'choose_[a-z]*\|bounds="[^"]*"' | tr '\n' ' ')"
done
sh settings put system font_scale 1.0; main
tap_at "id/need"; shot help; ui | grep -o 'text="[^"]*"' > "$out/help.txt"; tap_at "android:id/button1"
tap_at "id/open_settings"; shot settings-blocked; sh input keyevent BACK; sleep 1
vpn off; main; note "after the VPN is off: '$(ui | grep -o 'Blocked by VPN' | head -1)'"
adb logcat -d -s AndroidRuntime > "$out/crashes.txt"; note "crashes: $(grep -c FATAL "$out/crashes.txt")"
exit 0
