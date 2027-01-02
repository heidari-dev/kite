# Troubleshooting

Find the symptom, try the fix. If nothing here helps, [open an issue](https://github.com/heidari-dev/kite/issues)
and say what the Kite window or `kite status` printed. Leave out pairing codes.

## Before anything else

1. Is Kite open and sharing on the phone? On Android, tap the kite; on an iPhone, tap **Start sharing**
   and keep Kite the app on the screen.
2. Is the phone's screen allowed to stay on, and is Kite exempt from battery limits? Android stops
   background apps with the screen off.
3. Restart the connection: Disconnect, then Connect.

## The computer does not find the phone

**No phone found, over USB.**
- Check USB debugging is on (see the guide for your computer) and try another cable. Some cables
  only charge.
- USB debugging is greyed out on a Samsung: turn off Auto Blocker in Settings, Security and privacy.
- On the phone, pull down the notification and make sure USB mode is not "No data transfer".
- Linux: unplug and replug the phone after installing Kite, and log out and in once so your
  account is in the `kite` group.

**Several phones connected.** Unplug the others, or from a terminal pick one with
`kite connect --usb --serial SERIAL` (`kite devices` lists the serials).

**The phone is "unauthorized".** The phone asked "Allow USB debugging?" and nobody tapped Allow.
Unplug, replug and tap Allow. Kite waits 60 seconds for the tap.

**The phone is "offline".** Unplug and replug it.

**"Phone needs a USB driver", on Windows.** The phone offers USB debugging, but Windows has no driver
for it. Most phones need none. A few describe themselves to Windows in a way that makes it take the whole
phone for a media device or a modem; adb does not see them either. Install the USB driver from the phone
maker's support site, then plug the phone in again. Or use WiFi, which needs no driver.

**A USB media device is listed without ADB.** If it is your phone, turn on USB debugging. If it is on
already, unplug the cable, plug it in again and pick **File transfer** in the phone's USB notification;
if that changes nothing, try **PTP** (photos). Some phones offer USB debugging only then.
Kite needs a data connection over USB before it can check whether the phone is ready.

**The Kite app is not listening.** Open Kite on the phone and start sharing: tap the kite on Android,
**Start sharing** on an iPhone.

**Over WiFi: nothing is found.**
- Switch on **Share over WiFi** in the Android app. The iPhone app needs no switch.
- Both devices must be on the same network. Some routers and most guest or hotel networks stop
  devices from seeing each other. Use the phone's hotspot instead.
- Type the phone's address in the Kite window (or `kite connect --wifi ADDRESS`). The Android app shows
  it in Settings, under **Share over WiFi**. A hotspot is usually `192.168.43.1` on Android and `172.20.10.1` on an iPhone.
- Several phones on the same WiFi: Kite uses the one that is paired and asks when there is more than one. **A new phone does not show up there** until you open pairing on it: in Kite on that phone pick **WiFi** in the
  first steps, or **Add another computer** in Settings (**Pair a computer** on iPhone). For two minutes
  **Connect** in the window then also offers **Pair a new phone**. From a terminal, give its address:
  `kite pair --wifi ADDRESS`.

**Over WiFi or the hotspot: it stops when the phone's VPN goes on.**
- From Android 10, a VPN that takes all of the phone's traffic usually makes Android drop everything
  that comes in from WiFi and the hotspot. No app can lift that, Kite included. Kite on the phone
  says so when it sees it, and **How to fix** names the setting for common VPN apps.
- In the VPN app, turn on the setting that allows the local network. It is often called **Allow LAN**,
  **Local network sharing** or **Bypass LAN**. Turn the VPN off and on again after that.
  In Clash Meta for Android it is **Bypass Private Network**, in NekoBox **Bypass LAN**, in sing-box
  **Allow Bypass**. In Hiddify, add `192.168.0.0/16`, `10.0.0.0/8` and `172.16.0.0/12` to
  **Excluded ranges** (from version 6.1); its **Bypass LAN** does not help here. "Share on LAN" and "Allow connections
  from LAN" in such apps do something else.
- **Allow Bypass** in sing-box does nothing while Android's **Block connections without VPN** is on. Turn that off, or
  use the cable.
- If the VPN app has no such setting, use the cable. USB does not go through this block.
- On a phone that is already rooted, Kite can take WiFi in with root: the WiFi card says **Needs root**,
  and Settings has a switch for it. Do not root a phone for this; it makes the phone less safe.
- If WiFi still does not work after you turned the VPN off, restart the phone. Android 10 sometimes
  leaves the block in place.

## Pairing fails

- **The code is wrong or expired.** Codes last two minutes. Start again with
  **Pair this phone** on the computer, or over WiFi, pick **WiFi** again on Android or tap
  **Pair a computer** on iPhone. After five wrong tries
  the phone refuses pairing for a minute.
- **The code does not match even though you typed it right.** Something may be sitting between the
  two devices. Stop, move to a network you trust, or use a USB cable.
- **The fingerprints differ.** Tap Don't allow. Another device reached the phone first.
- **Linux says pairing needs administrator access.** Click **Copy pairing command**, then paste
  it into a terminal and run it with `sudo`. If you lack sudo access, ask an administrator to
  run it while pairing is open on your phone.
- **Windows asks for a permission and nothing happens.** Pairing needs an administrator. Run Kite
  again and say yes to the question, or use `kite pair --usb` in a terminal opened as administrator.
- **You want to start over.** `kite peers` lists the paired phones and `kite peers remove KEY`
  forgets one. Remove the computer on the phone too.

## It connects, but my address did not change

- In the Kite window's Settings, look under Advanced, Mode: **Proxy only** sends only programs that use Kite's
  proxy. Choose **Full**.
- Your address is the phone's address. If the phone has no VPN, that is the mobile network's
  address, which is not yours at home. If it does have one, that is the VPN's. Open the VPN app
  on the phone and check that it is on. See [the FAQ](faq.md#why-does-my-vpn-address-show-up).
- A browser that uses its own secure DNS or its own proxy setting can skip parts of this. Try
  another browser or <https://ifconfig.me> in a terminal: `curl https://ifconfig.me`.

## It connects, but my address is the phone's real one

You use a VPN app on the phone, and websites still see the address of your mobile network. To be sure
which address that is:

1. On the phone, turn the VPN app off and open <https://ifconfig.me>. This is the phone's real address.
   Then turn the app on again.
2. On the computer, connect with Kite and open the same page.

If both are the same, the computer's traffic does not go through the VPN:

- **The app is not running as an Android VPN.** Kite follows the VPN that Android itself uses, the one
  that shows a small key in the status bar. Many apps can also run as a proxy only, often called
  **Proxy only**, which gives no key: the phone's browser may use it, Kite does not. Choose the VPN mode
  in the app's settings.
- **The app leaves Kite out.** If it has a list of apps that use the VPN (per-app VPN, split tunnelling),
  Kite must be among them.

To keep the real address from getting out when the VPN stops, see
[Always-on VPN](faq.md#why-does-my-vpn-address-show-up).

## The connection drops

- Android: the system stopped Kite. Turn on **Keep running in the background** in its Settings, and
  keep the cable in.
- iPhone: Kite left the screen. Open it again.
- A phone that changes WiFi networks gets a new address. Connect again.
- Over WiFi, a weak signal on either side shows up as stalls. Try the cable.
- After the phone drops out, a computer with the kill switch on blocks everything until it is back.
  Press Disconnect to get your normal connection. Without the switch the computer falls back to its
  own connection by itself. Over WiFi Kite then goes on looking for the phone and connects again when it is
  back; Stop ends that.

## One program loses its connection when it does nothing

A connection on which nothing is sent for five minutes, in either direction, is closed. Most programs open a new one by
themselves. For a remote shell or the like, turn on its own keepalive (`ServerAliveInterval 60` in SSH).

## `ping` gets no answer

Kite carries TCP and UDP, which is what programs use. `ping` uses neither, so it gets no answer while all traffic goes
through the phone. To see whether the connection works, open a site or run `curl https://ifconfig.me`.

## Your phone has no Internet

Kite says so when nothing has come back for 10 to 15 seconds. Turn on the phone's mobile data or WiFi, and check whether
the data plan is used up: Android goes on showing a connection then.

"No Internet through the VPN" means that the phone's VPN is on, but nothing comes back through it. Try another
server in the VPN app, or turn the VPN off and on.

## No site opens with encrypted DNS on

The Kite window says "Encrypted DNS gets no answer", and `kite status` "no server answers". The phone's network or VPN blocks the servers
(1.1.1.1, 9.9.9.9 and 8.8.8.8), on port 443 too. Turn encrypted DNS off in Settings, or turn on the phone's
VPN, or use another one. Kite does not switch to plain DNS by itself. A wrong clock on the computer has the same effect, since certificates look expired.

## Names on my home network stopped working

While connected, every name lookup goes to the phone, so a router's own name or a printer's `.lan`
name does not resolve. Disconnect to get them back. Addresses still work.

## My internet is broken after Kite crashed

Run `kite restore` (with `sudo` on Linux and macOS, in an administrator terminal on Windows). It
removes leftover routing rules and DNS settings. Connecting again in Full mode clears them too.

## iPhone

- **Over USB, Kite does not find the iPhone.** Unlock the iPhone and tap Trust This Computer. The
  computer needs the Apple USB service: `sudo apt install usbmuxd` on Linux, Apple Mobile Device
  Support (installed with iTunes or Apple Devices) on Windows. A Mac has it. Kite says which of
  these is missing.
- **It says the Kite app is not listening.** Open Kite on the iPhone and tap Start sharing, and
  leave it on the screen.
- **The iPhone shows "wants to find devices on your local network" or computers cannot find it over
  WiFi.** Allow it in Settings, Kite, Local Network.
- **Sharing stopped when you switched apps.** That is how iOS works. Open Kite again.

## Linux

- **The window says the daemon is not running.** `sudo systemctl status kite`, and `sudo systemctl
  start kite`.
- **The window says you are not allowed.** Log out and in once after installing. To check,
  `groups` should list `kite`.
- **No tray icon.** GNOME needs the AppIndicator extension. The window still works from the menu.
- **USB permission denied.** Unplug and replug the phone after installing Kite.

## Windows

### Windows says Kite needs the WinUSB driver

Kite talks to the phone's ADB interface through a driver called WinUSB, and goes through the adb
that comes with it when the phone has a driver of its own. If you see this message, neither worked.
Reinstall Kite (the adb files may be missing), then try again. If it still fails, attach WinUSB to
the phone's ADB interface (not the file transfer or camera one) with
[Zadig](https://zadig.akeo.ie/): pick "Android ADB Interface", choose WinUSB, click Replace Driver.

**The USB interface is busy.** Only one program can hold it. Run `adb start-server`, or close
whatever runs `adb`.

**Another tethering program says that `adb.exe` is in the way.** For a phone with a driver of its own
Kite runs adb, also while it is not connected. Quit Kite from its tray icon, which ends Kite's adb;
Disconnect does not. If an `adb.exe` is still there, another program started it, or a
`kite connect --foreground` in a terminal.

**The window says the service is not running.** Open Services, find Kite and start it.

**The window says you are not allowed.** Your account is not in the local group `kite`. An
administrator runs `net localgroup kite NAME /add`, then you sign in again.

## macOS

- **"Kite cannot be opened" or the package will not open.** See step 3 of the
  [macOS guide](android-macos.md#3-put-kite-on-the-mac) for Open Anyway.
- **No menu bar icon.** Open Kite from Applications once.
- **USB is busy.** Run `adb kill-server`, then connect again.

More detail for every command: [cli.md](../cli.md).
