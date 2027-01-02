#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
bt=$(ls -d "$ANDROID_HOME"/build-tools/3[4-6].* | sort -V | tail -1)
jar=$(ls -d "$ANDROID_HOME"/platforms/android-3[4-6]/android.jar | sort -V | tail -1)
rm -rf o && mkdir o
javac -source 11 -target 11 -cp "$jar" -d o/c src/t/lock/*.java
"$bt/d8" --lib "$jar" --min-api 26 --output o o/c/t/lock/*.class
(cd o && zip -q lock.jar classes.dex)
