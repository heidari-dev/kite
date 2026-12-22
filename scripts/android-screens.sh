#!/usr/bin/env bash
# Drives the debug APK on a running emulator and saves screenshots of the first run (step 1, step 2,
# step 3, code accepted), home (waiting, connected, off) and Settings, in light, dark, with large
# text and on a phone in Persian, which must look like the first. The computer is played by the
# screens-computer example of kite-relay, which pairs over the app's socket the way the desktop's
# Pair this phone does. Run by .github/workflows/android-screens.yml, which boots the emulator.
#
# Usage: android-screens.sh APK COMPUTER OUT_DIR
set -euo pipefail

apk=$1
computer=$2
out=$3
pkg=io.github.heidaridev.kite
port=7100
mkdir -p "$out"

# The screen as XML. A dump can fail while the screen is busy; callers retry.
ui() {
  adb shell uiautomator dump /sdcard/ui.xml > /dev/null 2>&1 || true
  adb exec-out cat /sdcard/ui.xml
}

# Waits up to 60 s for a node whose text starts with $1. The screen is the only signal the app gives.
wait_for() {
  local xml
  for _ in $(seq 60); do
    xml=$(ui) || xml=""
    if grep -q "text=\"$1" <<< "$xml"; then
      return 0
    fi
    sleep 1
  done
  echo "timed out waiting for: $1" >&2
  ui > "$out/last-ui.xml" || true
  adb exec-out screencap -p > "$out/last.png" || true
  return 1
}

# Waits up to 60 s for a line starting with $1 in the computer's output.
wait_line() {
  for _ in $(seq 60); do
    if grep -q "^$1" "$log"; then
      return 0
    fi
    sleep 1
  done
  echo "the computer never said: $1" >&2
  cat "$log" >&2
  return 1
}

# Taps the middle of the view with this resource id.
tap() {
  local id=$1 xml bounds
  xml=$(ui) || xml=""
  bounds=$(grep -o "resource-id=\"$pkg:id/$id\"[^>]*" <<< "$xml" | grep -o 'bounds="[^"]*"' | head -n 1 | tr -cs '0-9' ' ') || true
  if [ -z "$bounds" ]; then
    echo "no view $id on screen" >&2
    return 1
  fi
  # shellcheck disable=SC2086 # four numbers: left top right bottom
  set -- $bounds
  adb shell input tap $(( ($1 + $3) / 2 )) $(( ($2 + $4) / 2 ))
}

# Where every view is.
places() {
  ui | grep -o "resource-id=\"$pkg:id/[^>]*" | sed 's/^resource-id="\([^"]*\)".* bounds="\([^"]*\)".*/\1 \2/' > "$out/$1.places"
  [ -s "$out/$1.places" ]
}

# A state change fades when animations are on; the text is there before it ends.
settle() {
  sleep 1
}

shot() {
  adb exec-out screencap -p > "$out/$1.png"
  [ -s "$out/$1.png" ]
}

adb install -r -g "$apk" > /dev/null
adb forward tcp:$port localabstract:kite > /dev/null
# Mains power, so the cable does not pick USB and step 2 shows.
adb shell dumpsys battery reset

# A fresh install each time: no key, no computer, the first run. $1 names the files, $2 is the
# phone's language if it is not English.
screens() {
  adb shell am force-stop "$pkg"
  adb shell pm clear "$pkg" > /dev/null
  adb shell cmd locale set-app-locales "$pkg" --user current --locales "${2:-en-US}"
  adb shell pm grant "$pkg" android.permission.POST_NOTIFICATIONS
  # Without this the app asks about battery limits when sharing starts, and the dialog covers the screen.
  adb shell dumpsys deviceidle whitelist +"$pkg" > /dev/null
  # The extra lets a debuggable build skip FLAG_SECURE, which screencap would show as black.
  adb shell am start -W -n "$pkg/.MainActivity" --ez screenshots true > /dev/null

  wait_for "Tap the kite"; settle; shot "$1-1-kite"
  tap kite
  wait_for "USB or WiFi?"; settle; shot "$1-2-choose"
  tap choose_usb
  wait_for "Open Kite on your computer"; settle; shot "$1-3-code"

  log=$(mktemp)
  fifo=$(mktemp -u)
  rm -f "$fifo"
  mkfifo "$fifo"
  "$computer" "127.0.0.1:$port" < "$fifo" > "$log" 2>&1 &
  local pid=$!
  exec 3> "$fifo"
  wait_line "code "
  adb shell input text "$(sed -n 's/^code //p' "$log")"
  wait_for "✓ Code accepted"; settle; shot "$1-4-accepted"
  echo >&3 # Done on the computer
  wait_for "Waiting for a computer"; settle; shot "$1-5-waiting"
  echo >&3 # look for the phone
  wait_for "Ready to connect"; settle; shot "$1-5-ready"
  # Where a keyboard is, on one button after another.
  if [ "$1" = light ]; then
    for n in 1 2 3; do adb shell input keyevent KEYCODE_TAB; shot "$1-5-keyboard-$n"; done
  fi
  # The arc turns only with animations on. Two looks at it.
  adb shell settings put global animator_duration_scale 1
  tap action
  sleep 1
  # A busy emulator can take the same frame twice, so the second look is taken until it differs.
  adb shell "screencap -p /sdcard/a.png; for n in 1 2 3 4 5; do sleep 0.2; screencap -p /sdcard/b.png; cmp -s /sdcard/a.png /sdcard/b.png || break; done"
  adb pull /sdcard/a.png "$out/$1-5-turning-a.png" > /dev/null
  adb pull /sdcard/b.png "$out/$1-5-turning-b.png" > /dev/null
  if cmp -s "$out/$1-5-turning-a.png" "$out/$1-5-turning-b.png"; then
    echo "nothing moves while connecting" >&2
    return 1
  fi
  adb shell settings put global animator_duration_scale 0
  echo >&3 # connect
  wait_line connected
  wait_for "Connected"; settle; shot "$1-6-connected"
  wait_for "USB · 1 min"
  tap open_settings
  wait_for "Share over WiFi"; settle; shot "$1-7-settings"; places "$1"
  # The other look, against the system's, and back to home in it.
  if [ "$1" = dark ]; then tap theme_light; else tap theme_dark; fi
  wait_for "Share over WiFi"; settle; shot "$1-8-picked"
  tap back
  wait_for "Connected"; settle; shot "$1-9-home"
  tap kite
  wait_for "Tap the kite"; settle; sleep 1; shot "$1-10-off"
  exec 3>&-
  wait "$pid" || true
  rm -f "$fifo"
}

adb shell cmd uimode night no
screens light

adb shell cmd uimode night yes
screens dark

adb shell cmd uimode night no
adb shell settings put system font_scale 1.3
screens large-text
adb shell settings put system font_scale 1.0

# Not mirrored and no digits of its own: the app is in English everywhere.
screens persian fa-IR
diff "$out/light.places" "$out/persian.places"

adb shell am force-stop "$pkg"
ls -l "$out"
