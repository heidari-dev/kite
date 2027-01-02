# Kite on Windows

Kite shares your phone's connection with a Windows computer, with the phone's VPN or proxy intact.
This page is about installing it, using it from the Start menu and removing it. The command line is in
[cli.md](cli.md), what Kite does to the system and why in [threat-model.md](threat-model.md).

Windows 10 or 11, 64-bit.

## Install

Download `kite-VERSION-x86_64.msi` from the [releases page](https://github.com/heidari-dev/kite/releases)
and open it. Windows asks once whether to let the installer make changes (the UAC prompt); there are
no other questions.

### The SmartScreen warning

The installer is not signed yet, because a code signing certificate costs money the project does not
have. Windows therefore shows a blue "Windows protected your PC" window that says the publisher is
unknown. This is expected. To continue, click **More info**, then **Run anyway**.

You do not have to trust the download on faith. Compare it with what the project published:

```
Get-FileHash kite-VERSION-x86_64.msi -Algorithm SHA256       # compare with SHA256SUMS on the release
gh attestation verify kite-VERSION-x86_64.msi --repo heidari-dev/kite
```

The release also holds a Sigstore bundle for the file (`kite-VERSION-x86_64.msi.sigstore.json`), see
[releasing.md](releasing.md). The installer is built by the release workflow from the tagged commit and
by nothing else.

### What it installs

- `C:\Program Files\Kite`: `kite.exe` (the command line and the service), `kite-desktop.exe` (the
  window and tray icon), `wintun.dll` with its license, Google's `adb.exe` with its two DLLs and its
  notice (see [adb](#adb)), and Kite's license.
- The Windows service **Kite**, started at boot and restarted if it fails. It runs as LocalSystem,
  because making the network adapter and changing routes need administrator rights; the installer cuts
  its token down to the four privileges it uses.
- A Start menu entry, and the app starts hidden in the tray at every sign-in.
- The local group **kite**, with you (the person who installed) in it, and a place for the service's
  key and settings in `C:\ProgramData\Kite`, which only administrators can open.

Installing again over an older version upgrades it and keeps your key and the paired phones.

## Use

1. Open **Kite** from the Start menu. Its icon sits in the tray; Windows 11 puts a new icon in the
   overflow flyout (the arrow at the right of the taskbar), and you can drag it out.
2. Install the Kite app on the phone, turn on USB debugging, connect the phone by USB or put it on the
   same WiFi, and start sharing on the phone. Kite talks to the phone over USB itself, or through the
   adb that comes with it when the phone's driver does not allow that, see below; the phone asks once
   to allow this computer ("Allow USB debugging?").
3. Click **Pair this phone**. Pairing decides where all of your traffic may go, so only an administrator
   may do it, and Windows asks for permission. The window shows a 6-digit code: type it into Kite on
   the phone, and click **Done** once the phone says Code accepted. Do this once per phone.
4. Click **Connect**. All of this computer's traffic and DNS go through the phone.

From a terminal the same things are `kite pair --usb` (in an administrator prompt), `kite connect --usb
--tun` and `kite disconnect`.

If the link to the phone drops, the tunnel ends and Windows returns to its own network. The kill
switch (the switch in the app, or `--kill-switch`; off until you turn it on) blocks everything
instead, and Kite dials the phone again until it answers or you disconnect. It uses Windows
Filtering Platform filters that allow only loopback, the Kite adapter, Kite's own connection to the
phone, DHCP and IPv6 neighbour discovery. Disconnect, `kite restore` (from an administrator
prompt) and uninstalling remove the filters, and so does a restart of Windows. If the service
itself crashes the block stays, so you are not left unprotected; connect again, or run `kite restore`
to get your normal connection back. Programs that already had a connection open when you connected
keep it until they close it.

### Blocking Microsoft's connections

**Block Microsoft connections** in Settings, under Advanced, keeps Windows Update, the Store, OneDrive, Office and more
off your phone's data while Kite is connected. Security updates of Windows and Defender stop as well, so
turn it off now and then, on a connection where the size does not matter. Edge and websites keep working.
What it covers is in [cli.md](cli.md#kite-block-microsoft).

### Phones with a driver of their own

Kite first reaches the phone's ADB interface itself, through WinUSB, which Windows 10 and 11 bind to
many phones by themselves. Some phones come with a driver that WinUSB cannot replace (Samsung's, for
one). For those Kite goes through adb: when no adb server runs and the phone cannot be reached
directly, the Kite service starts the `adb.exe` that is installed next to `kite.exe`, waits for it,
and uses it. You install nothing and click nothing; the phone asks once to allow this computer, as
it does for any adb. A phone that works directly never starts adb, and an adb server that is running
already (yours, from Android's platform-tools, say) is used as it is.

While Kite's adb runs, it holds the phone, and another USB tethering program cannot use it. **Quit** in
the tray menu ends it, and Kite does not start it again until you open the window, connect or pair. It
also ends with the service. Disconnect alone leaves it running: Kite keeps asking the phone whether you
tapped Connect on it. An adb server that Kite did not start is never stopped.

If that does not work either (Kite says "USB: ... WinUSB driver"), bind WinUSB to the phone's
**ADB interface** (not the MTP or camera one), for example with [Zadig](https://zadig.akeo.ie/):
pick the device called "Android ADB Interface" or similar, choose WinUSB and click Replace Driver.

Only one program can hold the interface at a time: if another `adb` holds it and Kite says the
interface is busy, close that `adb` (`adb kill-server`) and try again.

### Letting someone else use it

Everyone who may start and stop the tunnel has to be allowed. As an administrator, either add the
person to the group (they sign in again afterwards):

```
net localgroup kite NAME /add
```

or allow them at once, which takes effect when the service starts again:

```
kite allow NAME
sc stop Kite
sc start Kite
```

### If something does not work

- The window says the service is not running: open **Services**, find **Kite** and start it, or run
  `sc start Kite` as an administrator.
- It says you are not allowed to use the service: you are not in the group `kite` (see above).
- Names do not resolve on the local network while connected (a router's own name, say): the tunnel
  sends every lookup to the phone. Disconnect to get them back.
- After a crash of the service names may not resolve for a moment; the service removes what it
  left when it starts again, or run `kite restore` as an administrator.
- A VPN on the computer on top of Full mode: start it after Kite is connected. See the
  [architecture](architecture.md#a-second-vpn-on-the-computer) for which VPNs find Kite by
  themselves. Some (Proton VPN, Lantern, sing-box and what is built on it) use the "Kite Ethernet
  adapter" that shows up while Full mode runs. If the computer also has Internet without the phone,
  they may take that instead: set their outbound interface to `kite0`, or turn the other one off.

## Remove

**Settings, Apps, Kite, Uninstall** (or `msiexec /x` on the MSI). It stops the service, runs
`kite restore`, and removes the programs, the service, the Start menu entry, the autostart entry, the
group `kite` and `C:\ProgramData\Kite` (the service's key and paired phones). The app's own
settings in `%APPDATA%\kite` are yours and stay.

## Wintun

Kite's TUN mode uses [Wintun](https://www.wintun.net/), the driver of WireGuard, which the installer
puts next to `kite.exe` unmodified together with its license. Kite checks that the DLL is signed by
WireGuard LLC before it loads it. For a build from source, `scripts\fetch-wintun.ps1` downloads it and
checks its hash.

## adb

The installer puts Google's `adb.exe`, `AdbWinApi.dll` and `AdbWinUsbApi.dll` (from Android's
platform-tools, unmodified) next to `kite.exe`, with Google's notice in `adb-NOTICE.txt`. adb is
Apache-2.0 licensed, and handing it out unchanged with its notice is allowed; it is what scrcpy does
too. The build downloads the zip from `dl.google.com`, checks it against a SHA-256 in
`scripts\fetch-adb.ps1` and checks that the three files are signed by Google LLC; it fails otherwise.
Kite starts adb only from its own folder under Program Files, which only administrators can change,
never from `PATH` or another folder. For a build from source, run `scripts\fetch-adb.ps1` and put
the files next to `kite.exe` in a folder under Program Files; elsewhere Kite does not start adb.
