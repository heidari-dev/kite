# Kite for Android

The phone side of Kite: a small app that runs the relay (`crates/kite-relay`, through
`crates/kite-ffi`) in a foreground service. It listens on the abstract socket `kite`, which
`kite connect --usb` reaches through adb. Plain Android Views, no Compose, minSdk 26.

## Build

You need a JDK 17 or newer, the Android SDK with NDK r28 or newer (for 16 KB page alignment),
Gradle 9.9, Rust with the Android
targets, and cargo-ndk:

```
rustup target add aarch64-linux-android armv7-linux-androideabi x86_64-linux-android
cargo install cargo-ndk --locked
apps/android/build-rust.sh
cd apps/android && gradle assembleDebug
```

`build-rust.sh` puts `libkite_ffi.so` for arm64-v8a, armeabi-v7a and x86_64 under
`app/src/main/jniLibs` and the generated Kotlin bindings under `app/src/main/java/.../ffi`. Both
are build outputs and ignored by git. CI builds the same debug APK and attaches it to every run.

The Kotlin generator (`uniffi-bindgen`) is installed by the script on first use, in
`target/uniffi-bindgen-VERSION`, at the same version as the `uniffi` crate in `Cargo.lock`. It is not
a dependency of the workspace, so its crates are not in `Cargo.lock`.

## Dependency verification

`gradle/verification-metadata.xml` pins the SHA-256 of every dependency and plugin artifact, and
Gradle refuses to build when one does not match (CI and the release build included). When you add
or update a dependency, regenerate it and review the diff:

```
cd apps/android
gradle --write-verification-metadata sha256 help assembleDebug assembleRelease
```

Commit the file with the change that needed it. Only checksums are kept, no PGP keys. Delete the file
before regenerating so versions no longer used drop out. `settings.gradle.kts` forces patched
versions of a few libraries the Android Gradle Plugin uses for the build itself; check that list when
upgrading the plugin.

## Try it

Install the APK, open Kite and tap **Start sharing**. For USB, enable USB debugging in Android's
Developer options, connect with a USB data cable, and approve Android's debugging prompt for
your computer. **USB setup** in Kite shows these steps.

On the phone, tap **Add computer** under **Computers** to open pairing for two minutes. Choose
**Pair a phone** in Kite on the computer or run `kite pair --usb`. Compare the fingerprints on
both devices, tap **Allow** on the phone if they match, then enter the code on the computer.
Connect from Kite on the computer or run:

```
kite connect --usb
```

The phone shows how many computers are connected. Tap **Stop sharing** to disconnect them.
Previously paired computers can reconnect after sharing starts again. Remove a computer from
**Computers** to require pairing again.

Share over WiFi (off by default) also makes the relay listen on TCP port 47810 of the phone's
WiFi, hotspot and ethernet addresses, and announce `_kite._tcp` while it does. It never listens on
mobile data or a VPN interface, and the screen shows the addresses it listens on. Computers still
need to be paired, and a stranger on the network is dropped after the handshake unless pairing is
open.

The relay's private key is stored in the app's no-backup directory, encrypted with an AES key that
stays in Android Keystore; the paired computers' public keys are stored next to it.

## The screen

The screen shows sharing status, live speed while connected, and a Computers section for pairing
and removal. Start and Stop use the same bottom button.
The kite follows [docs/design/motion.md](../../docs/design/motion.md): each layer is a vector
drawable in its own `ImageView` (`res/layout/view_kite.xml`), moved with property animators, and
the numbers live in `KiteMotion.kt`. It rests while sharing is off, leans back and wobbles while it
waits for a computer, flies upright when one is connected and flutters its tail faster with
throughput, and falls and shows a badge when the relay cannot start. The loops run from one frame
callback at most 30 times a second and stop when the app is not in front or the screen is off.
With animations turned off in the system settings (animator duration scale 0) it fades between
states instead of moving. Light and dark follow the system.

To check first run on a test phone:

1. With a fresh install, check that **Start sharing** is the only primary action. Start sharing and check
   that **USB setup** explains USB debugging, the data cable and Android's trust prompt.
2. Try pairing before tapping **Add computer**. Kite should show no approval prompt. Open
   pairing and try again. Deny the request and verify that no code appears. Retry, compare the
   fingerprints, allow the request and complete pairing with the displayed code.
3. Connect and check the connected count. Stop and start sharing, then reconnect from the same
   computer without pairing again. Check that the **Share over WiFi** setting persists.

## Screenshots

The `Android screens` workflow (push to main, or run it by hand) boots an emulator, installs the debug
APK and saves screenshots of the main screen in light and dark: stopped, waiting for a computer and
pairing open. They are the `android-screens` artifact of the run. `scripts/android-screens.sh` does
the driving. Screenshots show a secure window black, so the script starts a debuggable build with
`--ez screenshots true`, which skips `FLAG_SECURE`; release builds never do.
