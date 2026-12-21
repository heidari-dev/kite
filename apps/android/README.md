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

Install the APK and open Kite. Until a computer is paired, three steps show, one dot each:

1. Tap the kite. It starts sharing; tap it again later to stop.
2. Pick **USB** or **WiFi**. A plugged-in cable with USB debugging on picks USB for you. USB needs
   USB debugging in Android's Developer options, a data cable and a yes to Android's debugging
   prompt. WiFi turns on **Share over WiFi** and opens pairing for two minutes; the computer must be
   on the same network or the phone's hotspot. Pairing never opens over WiFi by itself.
3. On the computer, click **Pair this phone** in Kite. It shows a 6-digit code; type it into the six
   boxes on the phone. A match shows "Code accepted". The phone keeps the computer only once you
   click **Done** there, then goes home. A wrong code costs one of three tries; Cancel, or the
   code's two minutes running out, ends the attempt. The screen stays on meanwhile.

Home says the state in words (Off, Waiting for a computer, Ready to connect, Connecting, Connected) and
in the ring around the kite: grey, amber, or green once connected. Under "Connected" it shows the way and
how long, as in "USB · 12 min". Settings has light and dark; until you pick one, the phone decides.
To pair another computer, open Settings and tap **Add another computer**: steps 2 and 3 again.
Remove a computer there to require pairing again.

Computers connect from Kite on the computer, or with:

```
kite connect --usb
```

When a paired computer is on the cable but not connected, the phone shows **Connect**, which asks
that computer to connect. The phone never starts a connection over WiFi, and a Disconnect on the
computer stops these requests until the computer connects again.

`kite pair --usb` still works the older way: the phone asks "Allow this computer?" with the
computer's fingerprint, then shows a code to type on the computer.

Share over WiFi (Settings, off by default) also makes the relay listen on TCP port 47810 of the
phone's WiFi, hotspot and ethernet addresses, and announce `_kite._tcp` while it does. It never
listens on mobile data or a VPN interface. On a rooted phone, **Use root when a VPN blocks WiFi** lets
`crates/kite-gate` listen there instead while Android keeps the app out. Computers
still need to be paired, and a stranger on the network is dropped after the handshake unless
pairing is open.

The relay's private key is stored in the app's no-backup directory, encrypted with an AES key that
stays in Android Keystore; the paired computers' public keys are stored next to it.

## The screen

The kite is the power button. Under it: what sharing is doing, live speed while connected, three
setup steps while no computer is connected, the pairing card while a computer pairs, and
**Computers**. A bar at the bottom holds the one other action when there is one: Connect, Cancel or
Try again. The gear opens Settings: Share over WiFi, battery and notification settings, Developer
options, and diagnostics after an error. The pairing card sets `FLAG_SECURE` while it shows.
The kite follows [docs/design/motion.md](../../docs/design/motion.md): each layer is a vector
drawable in its own `ImageView` (`res/layout/view_kite.xml`), moved with property animators, and
the numbers live in `KiteMotion.kt`. It rests while sharing is off, leans back and wobbles while it
waits for a computer, flies upright when one is connected and flutters its tail faster with
throughput, and falls and shows a badge when the relay cannot start. The loops run from one frame
callback at most 30 times a second and stop when the app is not in front or the screen is off.
With animations turned off in the system settings (animator duration scale 0) it fades between
states instead of moving. Light and dark follow the system.

To check first run on a test phone:

1. With a fresh install, check that step 1 shows only the kite and "Tap the kite", and that tapping
   it starts sharing and moves to step 2. With USB debugging off, check the one line under the
   cards; plug in with it on and check that step 2 is skipped.
2. Click **Pair this phone** on the computer. Type a wrong code once, then the right one. Check that
   the phone shows "Code accepted" and stays on with the screen on, then click Done and check that
   it goes home. Repeat with Cancel on the computer instead of Done and check that the phone says
   pairing ended.
3. Check home: "Connected", USB and the minutes. Turn Kite off and on with the kite, then
   reconnect from the same computer without pairing again. Check that **Share over WiFi** persists.

## Screenshots

The `Android screens` workflow (push to main, or run it by hand) boots an emulator, installs the debug
APK and saves screenshots of every first-run step, code accepted, home sharing and connected, and
Settings, in light, dark and large text. The `screens-computer` example of kite-relay plays the
computer: it pairs over the app's socket and connects. They are the `android-screens` artifact of the run. `scripts/android-screens.sh` does
the driving. Screenshots show a secure window black, so the script starts a debuggable build with
`--ez screenshots true`, which skips `FLAG_SECURE` on the code step; release builds never do.
