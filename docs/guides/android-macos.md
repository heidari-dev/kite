# Android and macOS

Share an Android phone's connection with a Mac, over a USB cable or over WiFi. You need macOS 12 or
newer (Apple silicon or Intel) and an Android phone with Android 8 or newer.

Kite on macOS needs testers: it has only been run on GitHub's test machines, not on many real Macs.
If something does not work, please [open an issue](https://github.com/heidari-dev/kite/issues).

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

## 3. Put Kite on the Mac

1. Download `Kite-VERSION.pkg` from the same releases page and open it.
2. macOS says it cannot verify the package. Kite's package is not signed with an Apple developer
   certificate, because that costs money the project does not have
   ([how to check the file yourself](faq.md#why-is-the-installer-not-signed)). Open System
   Settings, Privacy & Security, scroll to the message about the package and click **Open
   Anyway**.
3. Enter an administrator's password when the installer asks.

Kite is now in Applications and shows an icon in the menu bar after you log in.

## 4. Share from the phone

Open Kite on the phone and tap the kite to turn it on. In its Settings (the gear), turn on
**Keep running in the background**: without it, Android can stop Kite when the screen is off.

## 5. Pair, once

Pairing tells each side which device to trust.

1. Plug the phone into the Mac. The phone may ask "Allow USB debugging?". Tap Allow. Leave
   "Always allow" off.
2. Keep Kite open on the phone and pick **USB**. To add another computer, tap
   **Add another computer** in Settings first.
3. On the Mac, open **Kite** from Applications and click **Pair this phone**. The window shows a
   6-digit code: type it into Kite on the phone. You have three tries before you need another code.
4. When the phone says Code accepted, click **Done** on the Mac; the phone is then ready to connect. Over
   the cable Done fills up and clicks itself after 5 seconds; over WiFi you click it. The
   Mac trusts the phone only after Done, so click **Cancel** instead if the phone does not accept
   the code.

In Terminal, `kite pair --usb` pairs the older way: the phone asks "Allow this computer?" with the
Mac's fingerprint, then shows a code to type on the Mac.

Over WiFi instead of a cable: put both devices on the same WiFi (or the phone's hotspot), choose WiFi
under Transport in the Kite window's Settings (the gear), and pick **WiFi** on the phone, in its first
steps or after **Add another computer** in its Settings. Until you pick it, for two minutes at a time,
the phone refuses new computers on WiFi, and the window says what to do. A computer that this phone was
paired with before only needs Kite open on the phone.

## 6. Connect

After pairing Kite connects by itself. Later, or after Disconnect:

Click **Connect** in the Kite window. USB or WiFi is under Transport in its Settings (the gear); leave
Mode on **Full**.
The phone says Connected.

Check it: before and after clicking Connect, open <https://ifconfig.me>. After, the address is the
one your phone's VPN or mobile network gives it. Click **Disconnect** to stop.

> **Using a VPN on the phone? Check that the address is the VPN's.** Kite follows the phone's VPN only
> when the VPN app runs as an Android VPN, which puts a small key in the status bar. Many such apps also
> have a mode called **Proxy only** or similar. In that mode only programs set to use the proxy go
> through it: your computer's traffic leaves with the phone's **real address**. Pick the app's VPN mode.
> [How to check](troubleshooting.md#it-connects-but-my-address-is-the-phones-real-one).

## Next times

Plug in the phone, tap the kite on the phone, click Connect. To skip the last step, turn on
**Auto-connect on USB plug-in** under Advanced in the Kite window's Settings (or run `kite auto-connect on`): the
computer then repeats your last USB connection by itself, and it keeps trying while you start
sharing on the phone. If the phone does not answer for about a minute, Kite stops trying until you
plug it in again, and so it does after you click Disconnect or turn Kite off on the phone.

## Good to know

- **Proxy only** (Settings, Advanced, Mode) sends only the programs you point at Kite's local proxy through the
  phone. Everything else uses your normal connection.
  To send just one browser: [One browser through the phone](browser.md).
- If the phone drops out, the Mac goes back to its normal connection, with your own address, unless
  you turned on **Kill switch** in Settings. With it on, nothing leaves until the
  phone is back or you press Disconnect. If Kite itself crashes, the block stays; press Disconnect,
  run `sudo kite restore` or restart the Mac to get your normal connection back.
- While connected, names that only your home network knows stop resolving. Disconnect to get them
  back.
- Only one program can hold the phone's USB connection. If you also use `adb`, run
  `adb kill-server` first.

## Taking Kite off

```
sudo "/Library/Application Support/Kite/uninstall.sh"
```

On the phone, open Kite and remove the computer in its Settings, under Computers. More about what the package
does: [macos.md](../macos.md).

Stuck? [Troubleshooting](troubleshooting.md).
