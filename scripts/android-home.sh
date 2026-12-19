#!/usr/bin/env bash
# Home with a paired computer, WiFi on and a VPN that blocks it.
out=out; pkg=io.github.heidaridev.kite; export ANDROID_SERIAL=emulator-5554
ui() { adb shell uiautomator dump /sdcard/ui.xml > /dev/null 2>&1; adb exec-out cat /sdcard/ui.xml; }
tap() {
  local b; b=$(ui | grep -o "resource-id=\"$pkg:id/$1\"[^>]*" | grep -o 'bounds="[^"]*"' | head -1 | tr -cs '0-9' ' ')
  set -- $b; adb shell input tap $(( ($1 + $3) / 2 )) $(( ($2 + $4) / 2 )); sleep 2
}
adb shell am start -W -n io.github.heidaridev.vpntest/.Start --es mode off > /dev/null; sleep 3; adb shell am start -W -n io.github.heidaridev.vpntest/.Start --es mode full > /dev/null; sleep 6
adb shell am start -W -n $pkg/.MainActivity > /dev/null; sleep 3
ui | grep -q 'text="Tap the kite\|Sharing"' ; ui | grep -q 'Not sharing' && tap kite; sleep 8
tap open_settings; tap wifi; sleep 6; adb exec-out screencap -p > $out/settings-home.png
adb shell input keyevent BACK; sleep 3; adb exec-out screencap -p > $out/home-blocked.png
echo "home: $(ui | grep -o 'text="[^"]*"' | tr '\n' ' ')" | tee -a $out/result.txt
