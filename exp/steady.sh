# A fresh emulator is busy for a while; its own apps then "are not responding" over Kite.
adb shell settings put global hide_error_dialogs 1
for i in $(seq 40); do
  l=$(adb shell cat /proc/loadavg | cut -d. -f1); [ "${l:-9}" -lt 2 ] && break; sleep 5
done
echo "emulator load $l after $((i * 5)) s"
mkdir -p shots
sudo env "PATH=$PATH" "HOME=$HOME" timeout 1400 python3 -u exp/steady-check.py kite.apk exp/vpn/vpn.apk shots "$1"
