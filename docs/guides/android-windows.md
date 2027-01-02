# Android and Windows

Share an Android phone's connection with a Windows computer, over a USB cable or over WiFi. You need
Windows 10 or 11 (64-bit) and an Android phone with Android 8 or newer.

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

1. Download `kite-VERSION-x86_64.msi` from the same releases page and open it.
2. Windows shows a blue "Windows protected your PC" window that says the publisher is unknown.
   Kite's installer is not signed, because a signing certificate costs money the project does not
   have ([why this is safe to continue, and how to check the file](faq.md#why-is-the-installer-not-signed)).
   Click **More info**, then **Run anyway**.
3. Windows asks once whether to let the installer make changes. Say yes. There are no other
   questions.

Kite is now in the Start menu and starts hidden in the tray when you sign in.

## 4. Share from the phone

Open Kite on the phone and tap the kite to turn it on. In its Settings (the gear), turn on
**Keep running in the background**: without it, Android can stop Kite when the screen is off.

## 5. Pair, once

Pairing tells each side which device to trust. It changes where all of your traffic can go, so
Windows asks for administrator permission.

1. Plug the phone into the computer. The phone may ask "Allow USB debugging?". Tap Allow. Leave
   "Always allow" off.
2. Keep Kite open on the phone and pick **USB**. To add another computer, tap
   **Add another computer** in Settings first.
3. Open Kite on Windows and click **Pair this phone**. Approve the Windows permission prompt.
4. Read the six-digit code in the main Kite window on Windows and type it into Kite on the phone.
   You have three tries before you need another code.
5. When the phone says Code accepted, click **Done** on the computer; the phone is then ready to connect.
   Over the cable Done fills up and clicks itself after 5 seconds; over WiFi you click it.
   The computer trusts the phone only after Done, so click **Cancel** instead if the phone does not
   accept the code.

Over WiFi instead of a cable: put both devices on the same WiFi (or the phone's hotspot), choose WiFi
under Transport in the Kite window's Settings (the gear), and pick **WiFi** on the phone, in its first
steps or after **Add another computer** in its Settings. Until you pick it, for two minutes at a time,
the phone refuses new computers on WiFi, and the window says what to do. A computer that this phone was
paired with before only needs Kite open on the phone.
If the phone has a VPN on, its app usually has to allow the local network (often called
**Allow LAN**); without that, use the cable.

If Connect shows **Pair again**, keep Kite open and sharing on the phone. Click **Pair again**
on the computer, enter the new code on the phone and click **Done** once it says Code accepted.
Kite retries the original connection.
Click **Cancel** to dismiss the offer. Disconnect before pairing while a connection is active.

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
- If the phone drops out, Windows goes back to its normal connection, with your own address, unless
  you turned on **Kill switch** in Settings. With it on, nothing leaves until the
  phone is back or you press Disconnect. If Kite itself crashes, the block stays; connect again or
  restart Windows to get your normal connection back.
- While connected, names that only your home network knows (a router's `.lan` name) stop resolving.
  Disconnect to get them back.
- Some phones (Samsung's, for one) have a USB driver of their own. Kite then uses the adb that comes
  with it, by itself; there is nothing to install. If it still says it needs the WinUSB driver, see
  [troubleshooting](troubleshooting.md#windows-says-kite-needs-the-winusb-driver).

## Taking Kite off

Settings, Apps, Kite, Uninstall. This also forgets the paired phones. On the phone, open Kite and
remove the computer in its Settings, under Computers. More about what the installer does:
[windows.md](../windows.md).

Stuck? [Troubleshooting](troubleshooting.md).
