#!/usr/bin/env bash
apk=$1 vpn=$2 probe=$3 computer=$4; export ANDROID_SERIAL=emulator-5554; mkdir -p out
# An adb call that hangs must not end the whole run.
adb() { timeout 60 "$(type -P adb)" "$@"; }; export -f adb
adb logcat -G 16M
bash scripts/android-screens.sh "$apk" "$computer" out/usb > out/usb.log 2>&1 && echo "usb: OK" || echo "usb: FAILED"
bash scripts/android-wifi-vpn.sh "$apk" "$vpn" "$probe" out > out/wifi.log 2>&1
adb shell settings put global hide_error_dialogs 1
("$(type -P adb)" logcat -v threadtime > out/logcat.txt 2>&1 &)
for i in 1 2 3 4; do
  adb shell am start -W -n io.github.heidaridev.vpntest/.Start --es mode full > /dev/null; sleep 6
  if bash scripts/android-screens.sh "$apk" "$computer" out/vpn$i > out/vpn$i.log 2>&1; then echo "usb with vpn $i: OK"; else echo "usb with vpn $i: FAILED $(grep -m1 'timed out\|never said\|no view' out/vpn$i.log)"; fi | tee -a out/result.txt
done
adb shell dumpsys activity exit-info io.github.heidaridev.kite > out/exits.txt 2>&1
grep -iE "FATAL|signal [0-9]+ \(|Killing .*heidaridev.kite|heidaridev.kite.*ANR|WIN DEATH.*kite" out/logcat.txt | grep -v "stop io.github" | tail -25 | cut -c1-230 | tee -a out/result.txt
exit 0
