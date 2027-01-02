# Kite for the desktop

A small window and a tray icon for the Kite daemon, written with [Slint](https://slint.dev) (GPL-3.0
option, software renderer: no GPU, no web view). The app only shows and controls what the daemon
does, over `/run/kite/kite.sock` and the `kite-ipc` types, so closing the window does
not drop the connection.

**Quit** in the tray menu disconnects. After it nothing starts by itself, neither when the phone is plugged in
nor with the phone's Connect button, until you open the window or connect again. That holds across a restart.

```
cargo run -p kite-desktop            # open the window
cargo run -p kite-desktop -- --hidden  # tray only
```

Building on Linux needs the fontconfig headers (`libfontconfig1-dev` on Debian and Ubuntu).

- The fixed 396 × 524 window has a connection page and a Settings page. The connection page shows
  the next step until the phone is reachable. Click the kite or use the primary button to act.
  While connected, the window shows the phone, transport, duration and transfer rates.
- Settings, behind the gear button, has what is used every day: Automatic, USB or WiFi, the kill switch, Phone VPN
  only, the data counter with its limit, and the paired phones. Advanced, at its end, has the rest. A page scrolls when it
  is taller than the window, as with large text or a long error.
- Where Connect cannot work, the window offers what helps in its place, such as the guide or the other way to reach
  the phone. "What went wrong" has a text to copy for someone who helps, without addresses, codes, keys and names.
- The daemon must be running and your user must be in the `kite` group. If not, the window says what
  to do.
- Pairing changes which phones this computer trusts. On Linux the daemon allows only root and its
  own user to pair. When authorized, the window shows a six-digit code: type it in Kite on your
  phone. When the phone says Code accepted, click **Done** on the computer; the phone then shows
  Paired. The computer trusts the phone only after that click, so click Cancel if the phone does
  not accept the code. Older phones show a code to enter on the computer instead.
  If the daemon refuses pairing, click **Copy pairing command** and run it in a terminal with sudo
  access. After pairing succeeds, return to the app and click **Connect**.
- The phone is reached by USB or over WiFi. For WiFi, Share over WiFi must be on in the phone app and
  both must be on the same WiFi or hotspot. Type the phone's address, or leave it empty to find it
  automatically. The kill switch needs an IP address there, not a name.
  For USB, the window shows debugging and offline states when available. A phone that only
  charges may be invisible to the computer. Pair and Connect become available after Kite answers
  on the selected link.
- The window remembers the mode, the kill switch (off until you turn it on), USB or WiFi and the
  address in `kite/desktop.json` in your config directory.
- "Auto-connect on USB plug-in" (off until you turn it on) is kept by the daemon, not the
  window; `kite auto-connect on` does the same.
- The tray icon needs a desktop that shows StatusNotifier icons. GNOME needs the AppIndicator
  extension.

## On Windows

The app talks to the Kite service over the named pipe `\\.\pipe\kite`. If the service is not
running, or your user is not in the local group `kite`, the window says so (an administrator adds
you with `net localgroup kite YOUR_NAME /add`; sign in again afterwards). Pairing needs an
administrator. Open Kite on the phone, then click **Pair a phone** on the computer and approve
Windows consent. With Android, enter the code shown in the main Kite window on the phone, then click
**Done** once the phone says Code accepted. For WiFi, pick WiFi on the phone first
(Settings, **Add another computer**); one that knew this computer before only needs Kite open. If a connection is active, click Disconnect before pairing. The settings file is
`%APPDATA%\kite\desktop.json`.

While idle, the daemon connects when you tap Connect in Kite on a paired Android phone that is
plugged in by USB with USB debugging allowed. It uses the mode of the last successful connection
(Full mode if there was none) and the kill switch as it is in Settings, always over USB.
Nothing is sent over WiFi for this, and nothing is dialled unless such a phone is plugged in. A
tap on the phone also works after you clicked Disconnect on the computer. Turn off
**Let the phone start the connection** in Settings to start connections only from the computer; the
phone then shows no Connect. This setting is independent of automatic USB plug-in connections.

The tray icon is Slint's own (no extra crate: Slint uses the Windows notification area API and
`ksni` is only for Linux). Windows 11 puts a new icon in the overflow flyout of the taskbar; drag
it out to keep it visible.
Reduced motion ("Animation effects" off) and text scaling ("Make text bigger") are read from Windows settings each time the window opens; `--reduced-motion` forces the first.

## Look and feel

The kite rests on a meadow before connecting. The meadow pans down and out of the scene during
takeoff. A clear sky and drifting clouds mark flight, and the hill returns as the kite lands.
The animation pauses when the connection page is hidden or the window is minimized.

The kite follows [docs/design/motion.md](../../docs/design/motion.md). Reduced motion uses a brief
fade between grounded and airborne scenes, then keeps the sky still. It is read from GNOME's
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
