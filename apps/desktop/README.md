# Kite for the desktop

A small window and a tray icon for the Kite daemon, written with [Slint](https://slint.dev) (GPL-3.0
option, software renderer: no GPU, no web view). The app only shows and controls what the daemon
does, over `/run/kite/kite.sock` and the `kite-ipc` types, so closing the window or quitting the app
does not drop the connection.

```
cargo run -p kite-desktop            # open the window
cargo run -p kite-desktop -- --hidden  # tray only
```

Building on Linux needs the fontconfig headers (`libfontconfig1-dev` on Debian and Ubuntu).

- The window shows the next step until the phone is reachable. When it is ready, the main button
  offers Pair or Connect. While connected, the window shows the phone, transport, duration and speeds.
- The daemon must be running and your user must be in the `kite` group. If not, the window says what
  to do.
- Pairing changes which phones this computer trusts. On Linux the daemon allows only root and its
  own user to pair. When authorized, compare the fingerprint on both screens, allow the request on
  the phone and enter its 6-digit code in the app. If the daemon refuses pairing, click
  **Copy pairing command** and run it in a terminal with sudo access. After pairing succeeds,
  return to the app and click **Connect**.
- The phone is reached by USB or over WiFi. For WiFi, Share over WiFi must be on in the phone app and
  both must be on the same WiFi or hotspot. Type the phone's address, or leave it empty to find it
  automatically. The kill switch needs an IP address there, not a name.
  For USB, the window shows debugging and offline states when available. A phone that only
  charges may be invisible to the computer. Pair and Connect become available after Kite answers
  on the selected link.
- The window remembers the mode, the kill switch ("Block traffic if the phone disconnects", off
  until you turn it on), USB or WiFi and the address in `kite/desktop.json` in your config
  directory.
- "Connect when the phone is plugged in" (off until you turn it on) is kept by the daemon, not the
  window; `kite auto-connect on` does the same.
- The tray icon needs a desktop that shows StatusNotifier icons. GNOME needs the AppIndicator
  extension.

## On Windows

The app talks to the Kite service over the named pipe `\\.\pipe\kite`. If the service is not
running, or your user is not in the local group `kite`, the window says so (an administrator adds
you with `net localgroup kite YOUR_NAME /add`; sign in again afterwards). Pairing needs an
administrator. Open Kite on the phone, then choose Pair on the computer and approve Windows
consent. With Android, enter the code shown in the main Kite window on the phone. For WiFi,
open pairing on Android before requesting a code.
If a connection is active, click Disconnect before pairing. The settings file is `%APPDATA%\kite\desktop.json`.

The daemon remembers the transport, mode and kill switch from the last successful connection.
While idle, it can repeat that connection when the paired phone asks. Turn off **Allow a paired
phone to connect** under Settings to require starting connections from the computer. This setting
is independent of automatic USB plug-in connections.

The tray icon is Slint's own (no extra crate: Slint uses the Windows notification area API and
`ksni` is only for Linux). Windows 11 puts a new icon in the overflow flyout of the taskbar; drag
it out to keep it visible.
Reduced motion ("Animation effects" off) and text scaling ("Make text bigger") are read from Windows settings each time the window opens; `--reduced-motion` forces the first.

## Look and feel

Use the Connect or Disconnect button. A clear sky shows an active connection and a grey sky shows
that the connection is down. The clouds drift on the same timer as the kite. With the window hidden
or minimized, both pause and resume from where they were. Reduced motion keeps the sky still.

The kite follows [docs/design/motion.md](../../docs/design/motion.md). With the window closed to
the tray, at rest and in reduced motion nothing is scheduled. Reduced motion is read from GNOME's
`enable-animations` setting each time the window opens, or forced with `--reduced-motion`. Text
follows GNOME's `text-scaling-factor`. The window follows the system's light or dark setting.

Every control works from the keyboard: Tab and Shift+Tab move, Space and Enter act, and the focus
ring is 3:1 against its background in both themes. Controls have names and roles for screen
readers (through AT-SPI); the state of the connection is read with the main button.

## Trying the window without a phone

A debug build can talk to a stand-in for the daemon, which answers from a JSON file you edit while
it runs (see the header of `examples/fake-daemon.rs`):

```
cargo run -p kite-desktop --example fake-daemon -- /tmp/fake.sock /tmp/fake.json
KITE_SOCKET=/tmp/fake.sock cargo run -p kite-desktop
```

A release build always uses `/run/kite/kite.sock`.
