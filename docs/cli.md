# kite command line

`kite` connects this computer to the Kite app on a phone and shares the phone's connection with it.
`--usb` reaches the phone over the cable and `--wifi` over the network. `--tcp` is for a relay at any other
address, such as the `relay-dev` example (see the README).

```
kite daemon [--state-dir DIR]
kite pair (--tcp HOST:PORT | --wifi [ADDR[:PORT]] | --usb [--serial SERIAL])
kite peers [remove KEY]
kite connect (--tcp HOST:PORT | --wifi [ADDR[:PORT]] | --usb [--serial SERIAL]) [--listen ADDR]
kite connect (--tcp HOST:PORT | --wifi [ADDR[:PORT]] | --usb [--serial SERIAL]) --tun [--kill-switch]
kite disconnect
kite devices
kite auto-connect [on|off]
kite encrypted-dns [on|off]
kite phone-vpn-only [on|off|go-on]
kite block-microsoft [on|off]
kite data [reset | limit GB | limit off | speed MBPS | speed off]
kite status
kite restore
kite allow USER
kite --version | -V
kite --help | -h | help
```

On Linux, macOS and Windows the tunnel is owned by the [daemon](#kite-daemon) (a systemd unit, a launchd daemon, a Windows
service), and `pair`, `peers`, `connect`, `disconnect`, `devices`, `auto-connect`, `encrypted-dns`, `block-microsoft`, `data` and `status` talk to it. `pair`,
`peers` and `connect` also take `--foreground`: they then run in the `kite` process itself, with the
key and the paired phones of the user who runs it, and need no daemon. Every command takes `--socket
PATH` to reach a daemon that listens somewhere other than `/run/kite/kite.sock` (`/var/run/kite/kite.sock` on macOS; on Windows the pipe
`\\.\pipe\kite`). Everything below that says "kite" without saying more works the same either way.
Elsewhere there is no daemon and the commands always run in the process.

## kite daemon

Runs the background service. It owns the transports, the TUN device and the tunnel, so closing a
terminal or the desktop app does not drop the connection, and it is the only part that needs
`CAP_NET_ADMIN`. It keeps its own key and the paired phones in `--state-dir` (default
`/var/lib/kite`, mode 0700), separate from the ones of any user's `--foreground` runs.

It listens on `/run/kite/kite.sock`, mode 0660, group `kite`. Each caller's credentials are checked
as well: only root, the daemon's own user and members of the daemon's group get an answer; the
socket's mode is what enforces this, the check is a second layer. On a system that mounts `/proc`
with `hidepid`, a caller whose groups the daemon cannot read is refused. Members of the group can
connect, disconnect, read status and forget a paired phone (`peers remove`), but pairing (`pair`) is
for root and the daemon's user only, because the phones decide where all of the computer's traffic
can go: run it with `sudo`.
On macOS it is a launchd daemon that runs as root, with its state in `/var/db/kite` and its socket in `/var/run/kite` for the group `admin`; see [macos.md](macos.md).
On Windows the daemon is the service `Kite` (started by `kite daemon --service`, which only the
service manager can run); `kite daemon` in an administrator's console runs the same daemon by hand.
It listens on the named pipe `\\.\pipe\kite`. The pipe is closed to remote clients, and its access
list lets in SYSTEM, the administrators and the members of the local group `kite`; the daemon also
asks the system who is on the other end when a request would add a paired phone, and only an
elevated administrator (or SYSTEM) may do that: run `kite pair` from an administrator prompt. The daemon keeps its key, the paired phones, its log (`kite.log`) and the TUN
state in `%ProgramData%\Kite`, a directory that only SYSTEM and the administrators can use (with
`--state-dir` it keeps the key and the phones elsewhere; kite replaces that directory's permissions
with the same ones, so give it a directory of its own). Add a user to the group with `net localgroup kite USER /add`; the person has to sign in again. The
service is installed by the MSI; by hand, with an administrator prompt:

```
sc create Kite binPath= "\"C:\Program Files\Kite\kite.exe\" daemon --service" start= auto
sc start Kite
```

The protocol is one JSON object per line (`crates/kite-ipc`): `status`, `devices`, `connect`,
`disconnect`, `stats`, `pair_start`, `pair`, `peers`, `remove_peer` and `set_auto_connect`. Requests over 4 KiB, with
unknown commands or unknown fields, or that take over 10 s to arrive, are refused; at most 8 clients
are served at once. `connect` returns when the tunnel is starting, and `status` tells how it went.
State-changing requests are written to the system log, never with keys, codes, addresses or the
caller's identity. The unit file that starts the daemon at boot is `packaging/linux/kite.service`; the Linux packages
install it.

```
sudo -u kite kite daemon     # what the unit does; add --socket and --state-dir to try it by hand
kite connect --usb --tun
kite disconnect
```

`kite disconnect` closes the tunnel and, with it, the routes it set up. `kite devices` lists the
phones connected by USB as `serial state`: iPhones (state `iPhone`, the serial is the UDID) and the
Android phones the adb server sees.

## kite pair

Pairs this computer with a phone, once. kite prints a fingerprint of this computer's key and the
phone asks you to allow the computer, showing the same fingerprint. After you allow it the phone
shows a 6-digit code; type it when kite asks. Both sides then remember each other's key, and
`kite connect` only talks to a paired phone.

```
$ kite pair --usb
This computer is 3F2A 91C0 77D4 0B1E.
Allow it on the phone, then type the 6-digit code the phone shows and press Enter:
123456
paired with phone 3f9a...
```

If the fingerprints differ, tap Don't allow: some other device reached the phone first. The code comes from the encrypted session itself, so it only matches when nothing sits between the
two devices. A code that does not match stops pairing: if you typed it right, someone is
intercepting the link. Codes expire after 2 minutes. The phone accepts a new computer only for 2
minutes after you open pairing in its app, one at a time, and after 5 failed attempts it refuses
pairing for 60 seconds. `relay-dev` keeps pairing open until the first computer pairs.

This computer's key and the paired phones live in `$XDG_CONFIG_HOME/kite` (`~/.config/kite`;
`%APPDATA%\kite` on Windows): `key` and `phones`, readable only by you. kite refuses to use them
if other users can read or write them. With the daemon they live in its state directory instead
(`/var/lib/kite`), and `kite pair` asks the daemon to pair: it dials the phone, waits for the code
you type, and gives it one try per pairing. A new `kite pair` takes the place of one that still waits
for its code; while the desktop app shows a code it is refused.

## kite peers

Lists the paired phones by public key. `kite peers remove KEY` forgets the phone whose key starts
with `KEY`; give enough of it to match one phone. Remove this computer on the phone too.

## kite connect

Opens one tunnel to the relay. With the daemon it returns as soon as the tunnel is up (or says why it
could not come up) and the tunnel lives on in the daemon until `kite disconnect`. With
`--foreground` it keeps running until it is stopped or the tunnel fails.

| Option | Meaning | Default |
|--------|---------|---------|
| `--tcp HOST:PORT` | Relay to connect to over the network. A name is resolved once; every address is tried for up to 10 s in total. One of `--tcp` and `--usb` is required. | none |
| `--wifi [ADDR[:PORT]]` | Reach the phone on the same WiFi or on its hotspot. Without an address kite looks for the phone with mDNS. See [WiFi](#wifi). | off |
| `--usb` | Reach the relay on a phone connected by USB: an iPhone through usbmuxd, else an Android phone through a running adb server or directly. See [USB](#usb). | off |
| `--serial SERIAL` | With `--usb`: the phone to use when several are connected, an iPhone's UDID or an Android serial. | the only phone |
| `--listen ADDR` | Proxy mode only. `IP:PORT` of the local SOCKS5 proxy. It must be a loopback address. | `127.0.0.1:1080` |
| `--tun` | TUN mode (Linux, macOS and Windows): send all traffic and DNS of this computer through the relay. Cannot be combined with `--listen`. | off |
| `--kill-switch` | With `--tun`: while the link to the phone is down, block all traffic and reconnect, until `kite disconnect`. With `--tcp` or `--wifi ADDR` the relay must be an IP address: a name would be looked up again at every redial, into the block. See [Kill switch](#kill-switch). | off |

Without `--tun` kite runs in proxy mode: it serves a SOCKS5 proxy on `--listen`, needs no special
privileges, and only programs that use the proxy go through the phone. Use `socks5h://` (proxy
resolves names) so DNS goes through the phone too:

```
curl --proxy socks5h://127.0.0.1:1080 https://ifconfig.me
```

Every connection to the proxy becomes one stream to the relay. At most 992 run at once, or 224 with an
older app on the phone; further connections wait. A client that sends nothing for 10 s is dropped.

Stop kite with Ctrl+C or SIGTERM. It closes local connections, closes the tunnel and exits with 0.
If the relay closes the tunnel or it fails, kite prints the error and exits with 1.

### USB

An iPhone connected by USB wins: `--usb` and `--usb --serial UDID` use it when usbmuxd lists one, and
Android phones are tried otherwise. With several iPhones, or an iPhone and an Android phone and a
`--serial` that names the Android one, give `--serial`.

#### iPhone

`--usb` asks usbmuxd, the service that owns the USB link to Apple devices, to open a connection to
port 47810 of the iPhone. The Kite app listens on that port on its loopback address while it shares,
and it is the only thing there; the stream carries the same tunnel as `--tcp`, so proxy and TUN mode
work the same. usbmuxd is the one macOS ships, `usbmuxd` on Linux (`apt install usbmuxd`, which also
lets the phone's "Trust This Computer" prompt appear) and Apple Mobile Device Support on Windows
(it comes with iTunes or Apple Devices). Kite does not ask for any key: the iPhone must be unlocked
and trusted by the computer, as for any tool that uses it. Only iPhones attached by USB count, not
the ones usbmuxd sees over WiFi sync. Open Kite on the iPhone and tap Start sharing first.

```
kite pair --usb       # once: allow the computer in Kite, type the code Kite shows
kite connect --usb
```

If the iPhone is not found, kite says whether usbmuxd is missing, the iPhone is not trusted, or the
Kite app is not listening (open it and start sharing). Unplugging the iPhone, or leaving the app,
closes the tunnel: kite prints the error and exits with 1.

#### Android

`--usb` finds the connected phones, picks one, and opens the abstract socket `kite` on it; that
stream carries the same tunnel as `--tcp`, so proxy and TUN mode work the same. It needs USB
debugging turned on and the Kite app listening on the phone, and it reaches the phone in one of two
ways:

- If an adb server runs on 127.0.0.1:5037 (`adb start-server`), kite asks it, as before: the server
  owns the USB interface. Only phones connected by USB count; adb over WiFi is ignored.
- Otherwise kite talks ADB to the phone's USB interface itself, with no adb installed. The first time
  it makes an RSA key (`adbkey` in the state directory, owner only) and shows it to the phone, which
  asks "Allow USB debugging?": tap Allow and run kite again if it gave up waiting (it waits 60 s).
  Leave "Always allow from this computer" off unless you trust this computer: a phone that
  remembers the key lets whoever holds `adbkey` run `adb shell` on it, not only use Kite. Linux needs access to the USB device: the `kite`
  package installs `51-kite-adb.rules`, which gives the group `kite` and the person at the console
  any device with an ADB interface (class ff, subclass 42, protocol 01) unless it also has a keyboard
  or mouse interface; replug the phone after installing. On Windows, a phone whose driver is not
  WinUSB goes through the adb that the installer brings, which kite starts when no server runs and which
  ends with kite, see [windows.md](windows.md#phones-with-a-driver-of-their-own). Only one program can hold the interface: close `adb` or run
  `adb start-server` to let it have it.

Kite explains what is missing:

- no phone found;
- several phones connected: choose one with `--serial` (the serial is the first column of `adb devices`, or of `kite devices`);
- the phone is `unauthorized` (adb server) or did not allow the computer (direct): accept the USB debugging prompt on the phone and run kite again;
- the phone is `offline`: unplug and replug it;
- no permission to use the phone over USB (Linux), or no driver (Windows);
- the Kite app is not listening: open it on the phone and start sharing.

Unplugging the phone, or stopping the adb server, closes the tunnel: kite prints the error and exits
with 1, and in TUN mode removes its rules as usual.

Every link, TCP or USB, is encrypted with Noise and kite checks the phone's key against the paired
phones before sending its own, so a program that pretends to be the relay, such as a fake adb
server started by another local user, gets nothing.
Without `--tun` nothing needs special privileges.

### WiFi

Turn on Share over WiFi in the phone app, put the computer on the same WiFi or on the phone's
hotspot, and run:

```
kite pair --wifi            # once; the phone shows a code, as with --usb
kite connect --wifi         # finds the phone with mDNS
kite connect --wifi 192.168.43.1 --tun --kill-switch
```

The phone listens on port 47810, so `--wifi ADDR` is `--tcp ADDR:47810`. Without an address kite
sends one mDNS question for `_kite._tcp.local` from an ephemeral port and waits 3 s for answers;
the phone's address is the one the answer came from. If several phones answer, kite asks each
whether it is paired with this computer. One that is gets used; of several the window lets you pick, and `kite`
lists their names and asks for `--wifi ADDRESS`. If none answers, it tries port 47810 on the gateway of each network it
is on (a phone's hotspot is its own gateway; not on macOS) and on the address where it last reached a
phone over WiFi: a phone with a VPN on often cannot answer mDNS. If that finds nothing either, check
that the switch is on, that both devices are on the same network and that a VPN on the phone allows the
local network (see [Troubleshooting](guides/troubleshooting.md#the-computer-does-not-find-the-phone)).
The question leaves on every interface that has a private IPv4 address. The address is looked up once, when the
tunnel starts, so the kill switch never waits for a lookup; if the phone's address changes
while connected, run `kite connect` again.

Over WiFi the tunnel is the same Noise session as over USB and kite checks the phone's key before
sending its own, so another device that answers the question or takes the phone's address gets
nothing. In TUN mode the socket to the phone carries the same firewall mark as `--tcp`: the
policy rules leave it out of the tunnel, so the tunnel does not carry itself, and no route is
added that `kite restore` would have to remove.

### TUN mode

On Windows, see [TUN mode on Windows](#tun-mode-on-windows); on macOS, [macos.md](macos.md). On Linux
`kite connect --tcp HOST:PORT --tun` needs `CAP_NET_ADMIN`, not full root:

```
sudo setcap cap_net_admin+ep ./kite     # once, or run kite as root
./kite connect --tcp 192.168.1.50:7000 --tun
```

What it changes on the system, and nothing else:

- The TUN device `kite0` (198.18.0.1/30), created without persistence.
- Four policy rules per address family, at priorities 32760 to 32763, and one routing table, 5300,
  that holds only the default routes through `kite0` (IPv4 through 198.18.0.2):

  ```
  32760  ipproto udp dport 53 -> table 5300
  32761  ipproto tcp dport 53 -> table 5300
  32762  table main, suppress_prefixlength 0
  32763  not fwmark 5300 -> table 5300
  ```

  The socket to the relay carries firewall mark 5300, so it never enters its own tunnel. Specific
  routes, such as your LAN, still win over the tunnel (but Full mode does not start when a network card
  has one for half of all addresses, and `kite status` says so when that comes up later), and so do the rules of a VPN started on top
  (see [A second VPN](architecture.md#a-second-vpn-on-the-computer)). Versions up to 0.1.0-rc.2
  used priorities 5300 to 5303; `kite restore` removes those too.
- If this host resolves through systemd-resolved (its stub in `/etc/resolv.conf`, or `resolve` in the
  `hosts:` line of `/etc/nsswitch.conf`), the link `kite0` gets the DNS server 1.1.1.1, the `~.`
  routing domain and the default-route flag, through `resolvectl`. While a VPN started on top carries
  the default route and has DNS servers of its own, `kite0` loses the domain and the flag, so names
  go to that VPN. Kite blocks resolved on the physical network throughout the handoff. This needs
  a dedicated account for resolved. Without root, resolved asks polkit; see [architecture.md](architecture.md) for a
  rule. Otherwise `/etc/resolv.conf` is not touched, and Kite blocks port 53 on the physical network for
  every program. With `dns=dnsmasq` in NetworkManager's settings the tunnel does not start: that dnsmasq
  asks only through the network card. Take the line out and restart NetworkManager, or use Proxy mode.
- Either way the tunnel needs nf_tables in the kernel, and Linux 5.12 or newer. Proxy mode does not.

DNS queries go to the relay as DNS over TCP, other UDP through the relay's UDP gateway. AAAA answers
are dropped, so clients use IPv4.

How it is undone:

- Normal stop (signal, relay or phone lost, error): kite deletes the rules, and the kernel removes `kite0`,
  its routes and resolved's settings for that link.
- Kite killed or crashed: the kernel still removes `kite0`, its routes and resolved's settings. The
  four rules stay but point at an empty table, so traffic falls through to your normal routes and the
  network keeps working. They are removed the next time kite starts in TUN mode, or by `kite restore`.

Without `--kill-switch`, kite does not block traffic if the tunnel drops; it ends the tunnel and
normal routing returns.

### TUN mode on Windows

`kite connect --usb --tun` needs an administrator, which the service is, so the usual way is the
service (`kite connect` talks to it) or the desktop app. With `--foreground` run it from an
administrator prompt. It needs `wintun.dll` next to `kite.exe`: the installer puts it there; for a
build from source run `scripts\fetch-wintun.ps1 target\release`. Kite loads it from that directory
only.

What it changes on the system, and nothing else:

- The Wintun adapter `kite0` (198.18.0.1/30, interface metric 3, DNS server 1.1.1.1), which goes away
  with the process.
- Default routes on that adapter: `0.0.0.0/0` through 198.18.0.2 and `::/0`, metric 0. With the
  interface metric of 3 they win over every network card, and lose to a VPN started on top that sets
  a lower one (see [A second VPN](architecture.md#a-second-vpn-on-the-computer)). The local network and
  the other adapters' own subnets keep working, and the network card's default route is not
  touched. If a network card's default route still wins, for IPv4 or IPv6, or the card has a
  route for half of all addresses, Full mode does not start. If that comes up later, the connection
  stays, and `kite status` and the log say that a network card carries traffic. Routes of a second
  VPN's virtual adapter do not count.
- A host route for the relay's address when the system reaches it through the default route (a
  `--tcp` address on the Internet), with the next hop it had, so the connection to the phone does
  not enter its own tunnel. A phone on the same WiFi or on its hotspot needs none. USB needs none:
  adb is on the loopback address.
- A second adapter, "Kite Ethernet adapter" (198.51.100.1/30, a default route that loses to all
  others), for VPN clients that do not accept a virtual adapter as the computer's way out (see
  [A second VPN](architecture.md#a-second-vpn-on-the-computer)). It appears a few seconds after the
  tunnel. It is one of Windows' own loopback adapters, without a wire. While it is there `kite0` takes
  packets for its address too.
- The DNS guard: Windows Filtering Platform filters (`Kite DNS guard`) that block DNS on every
  adapter but the loopback, `kite0`, the Ethernet adapter and other virtual adapters (a VPN's). Windows asks the DNS
  servers of all its adapters at once; with the guard only `kite0`'s 1.1.1.1 answers, and the
  tunnel carries it to the phone as DNS over TCP. Names that only the local network knows (a
  router's `.lan` name) stop resolving while the tunnel is up. While a second VPN with its own DNS
  servers carries the default route, `kite0` offers no DNS server, so names go to that VPN; a
  dial-up VPN (IKEv2) gets its DNS through the guard while it carries the default route.
- `tun.lock`, `tunnel.state` and `adapter.luid` in `%ProgramData%\Kite`: the first keeps two kites
  from setting up at once, the second remembers the relay's host route, the third the number Windows
  gave `kite0` last time, so the adapter comes back as the same network. It stays until Kite is
  uninstalled.

How it is undone: a normal stop (Ctrl+C, `kite disconnect`, the link lost, an error) removes the
routes, the DNS guard, the state file and the Ethernet adapter. If kite was killed, `kite0` goes away
with the process and takes its routes with it; the DNS guard, the host route and the Ethernet adapter
stay until the service starts again, the next TUN start or `kite restore` (names do not resolve
meanwhile). What is sent on the Ethernet adapter then goes nowhere. Nothing else is touched. Versions up to 0.1.0-rc.2
added a catch-all DNS rule (NRPT, comment `kite`) instead of the guard; the next start or
`kite restore` removes one they left.

Without `--kill-switch`, when the link to the phone is lost the tunnel ends and normal routing
returns. With it, see [Kill switch](#kill-switch).

### Kill switch

With `--kill-switch` a lost link (phone unplugged, WiFi gone, the app stopped) does not end the
tunnel. `kite0`, its rules and the DNS settings stay, so everything that is not loopback, the local
network or the link to the phone keeps going into the tunnel and stops there: new connections are
refused at once and nothing leaves the computer. kite dials the phone again after 0.2 s, then
after 1 s, and backs off to every 15 s, and traffic resumes as soon as the phone answers. `kite status` says
`reconnecting` meanwhile, with the last error, and counts the reconnects. `kite disconnect` (or
stopping a `--foreground` kite with Ctrl+C) is the only way out, and it restores normal routing.

The kill switch also holds if kite itself dies: table 5300 then gets a blackhole default route that
outlives the device, so traffic stays blocked after a crash or SIGKILL until `kite restore` or the
next `kite connect` without `--kill-switch`; one with it builds on the block, and leaves it when it
fails. It is opt-in everywhere: off on the command line unless `--kill-switch` is
given, and off in the desktop app until the user turns it on.

On Windows the block is a set of Windows Filtering Platform filters, not a route. Kite adds them
before it adds its routes and removes them after it removes the routes. They block every new
connection and every new inbound flow, IPv4 and IPv6, except loopback, anything on the adapter
`kite0` or another virtual adapter (a VPN started on top, whose own connection to its server must
then go through `kite0`), this program's own connection to the relay (by program and address), DHCP,
and IPv6 neighbour discovery, so the link to the router or the phone stays up and DNS cannot go out of the
physical adapter either. Windows Firewall needs to be running (the Base Filtering Engine service,
which it always is by default). The filters belong to no session, so they outlive the Kite process:
after a crash (or a service that was killed) or an error of the tunnel traffic stays blocked until
`kite restore`, `kite disconnect` or the next `kite connect` without `--kill-switch`, as on Linux; an
orderly stop lifts it. They are not persistent, so a reboot (or restarting that
service) removes them and the computer is never left offline for good. Connections that were
already open when the block went up end too, with the next thing they send or get.

Devices that share this computer's Internet (mobile hotspot, Internet Connection Sharing) are cut off while the kill
switch is on, since Windows sends their traffic over the network card and not through the phone.

On macOS the block is a set of pf rules in the anchor `com.apple/kite`, loaded with `pfctl -a
com.apple/kite -f -`. It holds one rule, `anchor "block" out on ! lo0`, which sends what does not
leave on the loopback to the blocks in `com.apple/kite/block`. Those refuse everything going out
(with a reset, so programs fail at once) except through the tunnel's `utun` device, TCP to the
relay's address and port, DHCP and IPv6 link discovery. There is no pass rule: what Kite does not
block, the rest of pf decides, so another program's block, a VPN's kill switch, still holds. The anchor sits under `com.apple` because the main ruleset macOS ships has
`anchor "com.apple/*"`, so Kite does not rewrite your main ruleset; if that line is missing, Kite
refuses to start with the kill switch instead of running a block that does nothing. pf is enabled
with `pfctl -E`, which takes a reference (kept in `tun.state`) instead of switching it on, and
released with `pfctl -X`; Kite notes whether pf was on before, so a firewall you had on stays on and
one that was off goes off again. The main ruleset must have the line `anchor "com.apple/*" all`
(the default has). The
rules go up before the routes and come off after them. They are kernel state, so they outlive the
Kite process: after a crash, a daemon that was killed or an error of the tunnel, traffic stays
blocked until `sudo kite restore`, `kite disconnect` or the next `kite connect` without
`--kill-switch`, and launchd starting the daemon again does not lift them. A reboot clears them.
Packets of connections that were open before are blocked too, since they have no pf state; Kite's own
pass rules keep no state for that reason. A block that a crash left also stops a `kite connect
--kill-switch` to a different phone (it passes only the old relay): run `sudo kite restore` first.
Stopping the daemon (a package upgrade, `launchctl bootout`, shutdown) is an orderly stop and lifts
the block.

## kite auto-connect

```
kite auto-connect [on|off]
```

With `on`, the daemon connects by itself when a phone is plugged in by USB, so the steps are plug
in, start sharing on the phone (tap the kite on Android), done. It repeats the last USB connection
that came up: the mode (all traffic or proxy) and the phone. The kill switch is as it is set in the desktop
app, or as last time if it never was. Until there has been
a connection, it does nothing. It is off until you turn it on, and the daemon keeps the choice across
restarts. Without an argument the command shows the setting. The desktop app has the same switch.

The daemon looks every 2 seconds, and only while the setting is on and no tunnel is up or
reconnecting. If the remembered phone is plugged in (or, when it is not, exactly one phone is), it
tries to connect. If that fails, for example because the phone app is not sharing yet, it tries
again, a little less often after each failure (a few seconds at first, at most 20), so you can
start sharing on the phone after plugging in. If the phone has not answered after six tries, about a
minute and a half, Kite stops trying until the phone is unplugged and plugged in again, as after
Disconnect. With several phones and none of them the remembered one, it does nothing. Pairing is
unchanged: a phone that is not paired is refused as before.

When you press Disconnect, or turn Kite off on the phone, while the phone stays plugged in, the
daemon does not connect again by itself until the phone has been unplugged and plugged in again. After Quit in the
desktop app it does not until the window is opened, or something connects or pairs on purpose. USB only: over WiFi
the daemon only takes up a connection again that was lost, see `kite status`. A `--listen` address given to `kite connect` is not remembered; proxy mode uses the default.

## kite encrypted-dns

```
kite encrypted-dns [on|off]
```

With `on`, names that programs look up through the tunnel go to the resolver in DNS over TLS or HTTPS
instead of plain DNS over TCP. Only TUN mode: in proxy mode the phone looks names up. It is off until you turn
it on. The daemon keeps the choice, and a change applies to the running tunnel at once. Without an
argument the command shows the setting. The desktop app has the same switch in Settings.

- The connection to the resolver goes through the phone like everything else, so through the phone's
  VPN if it has one on, and over the phone's plain connection if not.
- The servers are 1.1.1.1 (Cloudflare), 9.9.9.9 (Quad9) and 8.8.8.8 (Google), on port 853. Where a
  network closes that port, the first and the last are asked on port 443, as websites are. The first one
  that answers is kept; another is used only when it stops answering. A server that a program or the
  system asks for by itself is not used, as in plain mode for a server on the local network.
- For two minutes after the last lookup Kite asks the server a small question every 8 s, so that it keeps
  the connection and the next lookup is fast. The question names no site.
- Their certificates are always checked, against the public authorities built into Kite.
- If none of them answers, lookups fail, `kite status` says so, and nothing goes out plain. A
  network that blocks the servers' addresses does that: turn the switch off there, or turn the phone's VPN
  on.
- A connection to TCP port 53 that is not DNS, such as a VPN server that listens there, does not work
  while it is on.

**What it does not hide.** The phone's VPN, or the mobile network without one, no longer reads your
lookups. It still sees the address of every site you open, and for most sites the name too, which
browsers send in the clear at the start of a TLS connection. Only a second VPN on the computer hides
both from it.

## kite phone-vpn-only

```
kite phone-vpn-only [on | off | go-on]
```

"Phone VPN only" in the window: nothing goes out while the phone's VPN is off. When it drops during a connection, Kite
waits for it. Off until turned on. A change applies at once; turning it on while a VPN is there makes the open
connections start again once.

- It begins with the first moment a VPN of the phone carries the connection. Until then, and without a VPN,
  everything is as without the option.
- While the VPN is away, new connections wait up to 30 s, and name lookups get no answer, so programs ask again. UDP is lost
  and goes on by itself when the VPN is back, so a UDP VPN on the computer (WireGuard, OpenVPN, IKEv2) does not have to
  connect again. Open TCP connections cannot be saved, since the VPN's address is gone with it: they end at once, and
  programs connect again.
- A short loss is not shown. After 30 s the window asks, and `kite status` says so. `kite phone-vpn-only go-on` lets this
  connection go on without the VPN. The next one waits again.
- It holds through a lost link to the phone and when Kite's app on the phone is started anew.
- It is not the kill switch, which acts on the computer when the phone is gone and does not guard against the phone's VPN
  going away. Both can be on together: `go-on` never lifts the kill switch, and `kite disconnect` never turns this option
  off. If the phone is lost while Kite waits, the kill switch blocks; once the phone is back, Kite waits again.
- When the VPN comes back, Android sends empty resets for the old connections of every app, which can leave outside the
  VPN. They hold no data and no names.
- It needs a phone whose Android can tie a connection to the VPN (Linux 5.7 or newer inside, which most phones that came
  out with Android 13 or later have) and an app on it that knows the option. The phone finds out by itself. If it cannot,
  the option stays off while that phone is connected, everything is as without it, and the window and `kite status` say
  so. iPhones cannot.

## kite block-microsoft

```
kite block-microsoft [on|off]
```

Windows only. With `on`, Windows' own updates and Microsoft's programs have no network while Kite is
connected, so they use none of your phone's data. It is off until you turn it on. The daemon keeps the
choice, and a change applies to the running connection at once, in TUN and in proxy mode. Without an
argument the command shows the setting. The desktop app has the same switch in Settings.

**Security updates of Windows and Defender stop too.** It is your choice. When you turn it off, or
disconnect, Windows may download everything it missed.

- Blocked: Windows and driver updates, Delivery Optimization, the Store and its app updates, updates of
  Edge, Defender's updates and cloud checks, OneDrive, Office, Outlook and Teams, diagnostics and error
  reports, Widgets, Copilot, the online part of the Start menu's search, Xbox and Maps. Downloads that are
  running when you turn it on are cut.
- Not blocked: Edge itself and every website in every browser, so Outlook and Teams on the web work;
  programs of other makers, also those that use WebView2; Visual Studio Code, GitHub, winget; name
  lookups, the clock, certificates and Windows' check for an Internet connection.
- Nothing is changed for good: no service, registry entry, hosts file or firewall rule of yours. The
  block goes when you turn it off, disconnect, or restart Windows, and also when the service crashes.
- Also stopped, because Windows does not tell them apart from its updates: downloads that a program
  hands to Windows' background transfer service (BITS) instead of doing them itself, Firefox's own
  updates among them, signing in to a Microsoft account in Windows' settings, web folders mapped as a
  drive (WebDAV), Windows' services per user (clipboard sync, nearby sharing and the like), and services
  in `svchost.exe` that have no service SID or were installed after Kite connected.
- Where Windows runs several services in one process, with little memory or after a tweak that groups them,
  some of the listed services can still get out. Kite leaves such a process alone, since name lookups may
  be in it.
- If Windows refuses the filters, Kite stays connected without them, and `kite status` says so.

## kite data

```
kite data
kite data reset
kite data limit GB | off
kite data speed MBPS | off
```

Without an argument it shows what the daemon carried to and from the phone since the counter started,
and the two limits:

```
used: 3.2 GB
since: 2026-12-01
data limit: 5 GB
speed limit: off
```

- `reset` starts the counter again from zero. Nothing else does: not a restart, and not a new month.
- `limit GB` disconnects once that much is used, up and down together. After that nothing connects, not
  by itself and not from the phone, until you raise the limit, turn it off or reset the counter. With
  the kill switch on, everything stays blocked then, as after any other lost connection, until
  `kite disconnect` or Unblock the Internet in the app. Without it the computer goes back to its other connections, also to a hotspot of
  the same phone.
- `speed MBPS` goes no faster than that, each way, for all programs together. It applies to the running
  tunnel too. Name lookups are counted but do not wait.

GB are 1000 MB, as phones and operators count them. The counter holds what goes through the daemon's
tunnel, in all modes. It does not hold what the phone uses by itself, a `--foreground` tunnel, the few
percent that packet headers and the phone's VPN add, or what the phone had already fetched for a download
that a program broke off. So set the limit somewhat below what your plan has
left. The daemon writes the counter down after every 10 MB, or once a minute when there is less, so a
computer that loses power forgets little more than that. The desktop app has all of this in Settings.

## kite status

Prints the tunnel of the daemon:

```
auto-connect: off
encrypted DNS: off
phone VPN only: off
block Microsoft connections: off
data used: 3.2 GB of 5 GB
state: connected
relay: 192.168.1.50:7000
mode: SOCKS5 proxy
streams: 3 of 992
reconnects: 0
uptime: 42s
```

`auto-connect` is `on` or `off`, see [kite auto-connect](#kite-auto-connect), and so is
`encrypted DNS`, see [kite encrypted-dns](#kite-encrypted-dns).
`phone VPN only`, see [kite phone-vpn-only](#kite-phone-vpn-only).
`block Microsoft connections` is there on Windows only, see [kite block-microsoft](#kite-block-microsoft).
`phone VPN: detected` is there while a VPN of the phone carries the connection. A line says when the phone has no
Internet, or none through its VPN, once that has lasted for about 10 to 15 s. Both need a phone app that tells.
`data used` is the counter of
[kite data](#kite-data), with the limit if there is one. `state` is `connecting`, `connected`, `reconnecting` or, once the tunnel has ended, `idle`; then
`last error` says why. `mode` is `all traffic through the tunnel` in TUN mode. With no daemon, it
shows a tunnel started with `--foreground` instead: that kite listens on
`$XDG_RUNTIME_DIR/kite.sock` (a Unix socket, mode 0600) and only writes `relay`, `mode`, `streams`,
`uptime` and what the phone says of its VPN and Internet. If `XDG_RUNTIME_DIR` is unset or open to other users, such a kite still runs but
prints `status unavailable`. `kite status` exits with 1 and prints `not connected` when nothing has
connected since the service started; after a connection has ended it shows `state: idle` and exits
with 0. On Windows only the service answers, not a `--foreground` tunnel. On macOS a `--foreground` kite listens on `kite.sock` in `TMPDIR`.

## kite restore

Removes what a TUN mode kite that was killed left behind. Needs `CAP_NET_ADMIN` on Linux, root on macOS, an
administrator on Windows. It fails while a TUN mode kite is running. On Linux it only deletes rules
that exactly match the ones kite adds, so rules from other programs stay. On Windows it deletes the
routes on the adapter `kite0`, the host route in `tunnel.state`, the DNS guard, the kill switch's
filters and the DNS rule an earlier version left. On macOS it removes the host route, the DNS resolver, the
kill switch's pf rules and the pf reference.

## kite allow

Windows only, from an administrator prompt: `kite allow USER` lets the user use the service, besides
the members of the group `kite`. It looks the name up (a user, with or without its domain), adds its SID
to the users file in `%ProgramData%\Kite` and says to restart the service, which reads the file when it
starts: `sc stop Kite`, `sc start Kite`. The MSI does this for the person who installs. Allowed users
may start and stop the tunnel; pairing stays for administrators. See [windows.md](windows.md).

## Options for every command

`--pause` keeps the window open until Enter is pressed, after the result is printed. The desktop app
adds it when it opens `kite pair` in a window of its own.

## Exit codes

| Code | Meaning |
|------|---------|
| 0 | Normal stop, or `--help` and `--version` |
| 1 | Any error: bad arguments (usage is printed), relay unreachable, phone not paired or code wrong, tunnel lost, status not available |
