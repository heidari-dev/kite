#!/usr/bin/env bash
# The test VPN app, with the SDK's own tools: no Gradle, nothing to download.
set -euo pipefail
cd "$(dirname "$0")"
bt=$(ls -d "$ANDROID_HOME"/build-tools/3[4-6].* | sort -V | tail -1)
jar=$(ls -d "$ANDROID_HOME"/platforms/android-3[4-6]/android.jar | sort -V | tail -1)
rm -rf o && mkdir o
"$bt/aapt2" compile --dir res -o o/res.zip
"$bt/aapt2" link -I "$jar" --manifest AndroidManifest.xml -o o/a.apk o/res.zip
javac -source 11 -target 11 -cp "$jar" -d o/c src/t/vpn/*.java
"$bt/d8" --lib "$jar" --min-api 26 --output o o/c/t/vpn/*.class
(cd o && zip -q a.apk classes.dex)
"$bt/zipalign" 4 o/a.apk o/b.apk
keytool -genkeypair -keystore o/k -storepass testtest -alias a -keyalg RSA -dname CN=test -validity 30
"$bt/apksigner" sign --ks o/k --ks-pass pass:testtest --out vpn.apk o/b.apk
