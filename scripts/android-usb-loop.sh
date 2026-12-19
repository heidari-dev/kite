#!/usr/bin/env bash
# The USB path again and again with a VPN on; says why when the app dies.
apk=$1 vpn=$2 computer=$3; export ANDROID_SERIAL=emulator-5554; mkdir -p out
adb install -r -g "$vpn" > /dev/null; adb shell appops set io.github.heidaridev.vpntest ACTIVATE_VPN allow
adb logcat -G 16M; adb logcat -c
for i in 1 2 3 4 5; do
  adb shell am start -W -n io.github.heidaridev.vpntest/.Start --es mode off > /dev/null; sleep 2
  adb shell am start -W -n io.github.heidaridev.vpntest/.Start --es mode full > /dev/null; sleep 5
  if bash scripts/android-screens.sh "$apk" "$computer" out/run$i > out/run$i.log 2>&1; then echo "run $i: OK"; else echo "run $i: FAILED $(grep -m1 'timed out\|never said\|no view' out/run$i.log)"; adb logcat -d > out/logcat$i.txt; fi | tee -a out/result.txt
done
adb logcat -b crash -d > out/crash.txt
adb logcat -d | grep -iE "Process io.github.heidaridev.kite .*died|Killing .*heidaridev.kite|am_kill|Force stopping io.github|lowmemorykiller.*kite" > out/deaths.txt
echo "crash lines: $(wc -l < out/crash.txt)" | tee -a out/result.txt; head -40 out/crash.txt | tee -a out/result.txt; grep -v "Force stopping" out/deaths.txt | tail -20 | tee -a out/result.txt
exit 0
