#!/usr/bin/env bash
# Builds libkite_ffi.so for the app's ABIs and generates its Kotlin bindings, both into
# app/src/main where the Android build picks them up (they are not committed).
# Needs: rustup targets aarch64-linux-android, armv7-linux-androideabi, x86_64-linux-android;
# cargo-ndk; ANDROID_NDK_HOME pointing at an NDK.
set -euo pipefail
cd "$(dirname "$0")/../.."
main=apps/android/app/src/main
# The relay encrypts every byte on the phone's slower CPU; code built for speed moves about 25%
# more per CPU second there, for about 95 KB more library. The desktop keeps the size profile.
CARGO_PROFILE_RELEASE_OPT_LEVEL=3 cargo ndk -t arm64-v8a -t armeabi-v7a -t x86_64 --platform 26 -o "$main/jniLibs" \
  build --release -p kite-ffi --lib
# kite-gate is a program, but Android only installs lib*.so files; RootGate.kt runs it from the APK.
cargo ndk -t arm64-v8a -t armeabi-v7a -t x86_64 --platform 26 build --release -p kite-gate
for abi in arm64-v8a:aarch64-linux-android armeabi-v7a:armv7-linux-androideabi x86_64:x86_64-linux-android; do
  cp "target/${abi#*:}/release/kite-gate" "$main/jniLibs/${abi%%:*}/libkite_gate.so"
done
# The release libraries are stripped, which removes the metadata uniffi reads, so the bindings come
# from a debug build for this machine. The interface is the same on every target.
cargo build -q -p kite-ffi --lib
for host in target/debug/libkite_ffi.so target/debug/libkite_ffi.dylib target/debug/kite_ffi.dll; do
  [ -f "$host" ] && break
done
# The generator is installed outside the workspace so that its dependencies stay out of Cargo.lock.
# Its version must be the one of the uniffi library, so it is read from Cargo.lock.
uniffi=$(awk '/^name = "uniffi"$/ { getline; gsub(/^version = "|"$/, ""); print; exit }' Cargo.lock)
[ -n "$uniffi" ] || { echo "uniffi is not in Cargo.lock" >&2; exit 1; }
root=target/uniffi-bindgen-$uniffi
[ -x "$root/bin/uniffi-bindgen" ] ||
  cargo install uniffi --version "=$uniffi" --locked --features cli --bin uniffi-bindgen --root "$root"
"$root/bin/uniffi-bindgen" generate --no-format \
  --library "$host" --language kotlin --out-dir "$main/java"
# Their licences go into the APK.
mkdir -p "$main/assets"
python3 scripts/third-party-licenses.py "$main/assets/third-party.txt" --target aarch64-linux-android \
  --also "JNA 5.19.1: Apache-2.0 OR LGPL-2.1-or-later (https://github.com/java-native-access/jna)" \
  --also "Kotlin standard library: Apache-2.0 (https://github.com/JetBrains/kotlin)" kite-ffi kite-gate
