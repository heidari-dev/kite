# A fresh emulator is busy for a while; its own apps then "are not responding" over Kite.
adb shell settings put global hide_error_dialogs 1
for i in $(seq 30); do
  l=$(adb shell cat /proc/loadavg | cut -d. -f1); [ "${l:-9}" -lt 3 ] && break; sleep 5
done
echo "emulator load $l after $((i * 5)) s"
mkdir -p shots
if [ "$1" = vpn ]; then
  sudo env "PATH=$PATH" "HOME=$HOME" timeout 1500 python3 -u exp/full-check.py kite.apk exp/vpn/vpn.apk shots
else
  a=0; b=0
  timeout 900 bash scripts/android-screens.sh kite.apk target/debug/examples/screens-computer shots || a=$?
  sudo systemctl stop kite
  timeout 1200 python3 -u scripts/android-and-computer.py kite.apk /usr/bin/kite shots || b=$?
  echo "screens $a, phone and computer $b"
  [ $a = 0 ] && [ $b = 0 ]
fi
