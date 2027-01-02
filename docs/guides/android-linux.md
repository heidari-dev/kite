# Android and Linux

Share an Android phone's connection with a Linux computer, over a USB cable or over WiFi. You need
Debian 12, Ubuntu 22.04 or newer (64-bit Intel or AMD) and an Android phone with Android 8 or newer.

## 1. Put Kite on the phone

1. On the phone, open the [releases page](https://github.com/heidari-dev/kite/releases) and download
   the file ending in `.apk`.
2. Open it. Android asks whether your browser may install apps. Allow it for this one install, then
   tap Install.
3. Play Protect may ask to scan the app first, because it has not seen it before. Let it scan, or open
   **More details** there and install without the scan.

**On a Samsung**, Auto Blocker stops this, and it also switches USB debugging off and greys it out. If the
install is refused, open Settings, Security and privacy, Auto Blocker, and turn it off. It protects the
phone from unknown apps and from commands over a cable, so turn it on again if you use Kite over WiFi
only. With the cable it has to stay off.

## 2. Turn on USB debugging

Skip this if you only want WiFi. Kite uses USB debugging as its way into the phone; it does not
give the computer access to your files.

1. Settings, About phone, then tap Build number seven times. Android says you are a developer.
   On a Samsung, Build number is under About phone, Software information.
2. Settings, System, Developer options, then switch on USB debugging. The menu names differ a
   little between brands.

## 3. Put Kite on the computer

1. Download `kite_VERSION_amd64.deb` from the same releases page.
2. Open it with your software centre and install, or in a terminal:

   ```
   sudo apt install ./kite_*.deb
   ```

3. Log out and back in once. This lets your account use Kite.

Kite is now in your application menu, and its icon shows in the tray. GNOME needs the AppIndicator
extension to show tray icons; the window works without it.

## 4. Share from the phone

Open Kite on the phone and tap the kite to turn it on. In its Settings (the gear), turn on
**Keep running in the background**: without it, Android can stop Kite when the screen is off.

## 5. Pair, once

Pairing tells each side which device to trust. On packaged Linux it needs administrator access.

1. Plug the phone into the computer. The phone may ask "Allow USB debugging?". Tap Allow. Leave
   "Always allow" off.
2. Keep Kite open on the phone and pick **USB**. To add another computer, tap
   **Add another computer** in Settings first.
3. Choose USB in the desktop app and click **Pair this phone**. The window shows a 6-digit code: type
   it into Kite on the phone. When the phone says Code accepted, click **Done** on the computer;
   the phone is then ready to connect. Click **Cancel** if the phone does not accept the code: the
   computer trusts the phone only after Done. Over the cable Done fills up and clicks itself after 5
   seconds; over WiFi you click it.

If the app asks you to use a terminal, click **Copy pairing command** and run the copied command.
For terminal-only pairing, run:

```
sudo kite pair --usb
```

The terminal pairs the older way. It shows a short fingerprint, like `3F2A 91C0 77D4 0B1E`, and the
phone asks "Allow this computer?" with a fingerprint. If it is the same, tap **Allow**; if not, tap
Don't allow: something else reached the phone first. The phone then shows a 6-digit code: enter it
in the terminal.

Over WiFi, switch on **Share over WiFi** in the phone app and put both devices on the same WiFi
or the phone's hotspot. Choose WiFi under Transport in the desktop app's Settings (the gear), or run
`sudo kite pair --wifi`. If the phone has a VPN on, its app usually has to allow the local network
(often called **Allow LAN**); without that, use the cable.

## 6. Connect

After pairing Kite connects by itself. Later, or after Disconnect:

Open **Kite** from the menu and press **Connect**. USB or WiFi is under Transport in its Settings (the
gear); leave Mode on **Full**. The phone says Connected.

Check it: before and after pressing Connect, open <https://ifconfig.me>. After, the address is the
one your phone's VPN or mobile network gives it. Press **Disconnect** to stop.

> **Using a VPN on the phone? Check that the address is the VPN's.** Kite follows the phone's VPN only
> when the VPN app runs as an Android VPN, which puts a small key in the status bar. Many such apps also
> have a mode called **Proxy only** or similar. In that mode only programs set to use the proxy go
> through it: your computer's traffic leaves with the phone's **real address**. Pick the app's VPN mode.
> [How to check](troubleshooting.md#it-connects-but-my-address-is-the-phones-real-one).

## Next times

Plug in the phone, tap the kite on the phone, press Connect. To skip the last step, turn on
**Auto-connect on USB plug-in** under Advanced in the Kite window's Settings (or run `kite auto-connect on`): the
computer then repeats your last USB connection by itself, and it keeps trying while you start
sharing on the phone. If the phone does not answer for about a minute, Kite stops trying until you
plug it in again, and so it does after you press Disconnect or turn Kite off on the phone.

## Options worth knowing

- **Proxy only** (Settings, Advanced, Mode) sends only the programs you point at Kite's local proxy through the
  phone, and needs no special rights. Everything else uses your normal connection.
  To send just one browser: [One browser through the phone](browser.md).
- **Kill switch** (Settings) stops the computer from falling back to its own connection if the cable
  comes out. It is off until you turn it on.
- From a terminal: `kite connect --usb --tun` and `kite disconnect`. Every command is in
  [cli.md](../cli.md).

## Taking Kite off

```
sudo apt remove kite
```

This also forgets the paired phones. On the phone, open Kite and remove the computer in its Settings, under Computers. More about the packages: [packaging/linux](../../packaging/linux/README.md).

Stuck? [Troubleshooting](troubleshooting.md).
