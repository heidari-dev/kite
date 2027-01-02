# Architecture

Kite keeps one idea: every connection the computer makes is re-created as a real socket on the phone.
Android routes app sockets through an active VPN or proxy, so the computer exits with the phone's
address. Plain USB tethering is forwarded in the kernel and skips the VPN, which is what Kite avoids.

## Data path

```
 computer                                                       phone
 apps -> TUN (Linux tun / macOS utun / Wintun) -> tun2proxy, in memory
      or the SOCKS5 port on 127.0.0.1 (proxy mode)
      -> each flow or local connection = one yamux stream
      -> Noise-encrypted session
      -> one byte stream: ADB local socket | usbmux TCP (iPhone) | TCP over WiFi
                                                                -> Noise -> yamux accept
                                                                -> SOCKS5 / UDP handler
                                                                -> real socket on the phone
                                                                -> phone VPN or proxy -> Internet
```

- The computer side never parses SOCKS itself; it pipes local connections into new yamux streams.
- DNS goes over the tunnel (DNS over TCP or virtual DNS), so queries leave through the phone.
- UDP is carried by a UDP gateway protocol (udpgw) served by the phone relay. See below.
- The phone refuses targets on its own loopback, any address assigned to one of its interfaces and
  link-local ranges by default, plus unspecified, broadcast and multicast addresses. Names resolve on the phone and are checked after resolution.

## UDP

tun2proxy's udpgw client does not dial the gateway directly. It opens a stream through the same
SOCKS5 proxy as everything else and sends a CONNECT for the gateway address it was given. So the
phone needs no second protocol on a yamux stream: its SOCKS5 handler treats a CONNECT to the reserved
address `192.0.2.1:7300` as "speak udpgw on this stream" and serves it in-process. That address is in
TEST-NET-1 (RFC 5737) and never routes; 198.18.0.0/15 was avoided because tun2proxy's virtual DNS
hands out addresses from it. The desktop side runs tun2proxy with `--udpgw-server 192.0.2.1:7300`.

The relay implements the udpgw wire format itself instead of depending on tun2proxy. tun2proxy
exports only the frame types as a library; the server lives in its `udpgw-server` binary, and the
crate pulls in the TUN device, a TCP/IP stack, a DNS library and a CLI parser, none of which belong
on the phone. The format is small:

```
LEN u16 | FLAGS u8 | CONN_ID u16 | ATYP, address, port (DATA only) | payload
```

All fields are big-endian and LEN counts the bytes after itself. FLAGS is KEEPALIVE (0x01, echoed),
DATA (0x02), CLOSE (0x04, drops the socket for CONN_ID) or ERR (0x20, sent back when a datagram cannot
be delivered). Each CONN_ID gets its own UDP socket on the phone, connected to the resolved target,
so replies come back as DATA frames with the same CONN_ID. A frame body is at most 65535 bytes, which
fits the largest IPv4 datagram (65507 bytes).

A socket keeps the phone's address that it began with. When the phone's VPN comes back, what an older socket sends goes
into the VPN with the address of the network below, and most VPNs give that no answer. So after the VPN changed, a socket
whose address is not the one that a new socket would get is replaced once a datagram had no answer for 2 s. One that
still gets answers stays.
- A proxy-only mode stops at the local SOCKS5 listener and needs no administrator rights.

## A program's connect

tun2proxy's TCP stack completes every handshake at once, before anything was dialled. A program that
connects to find out whether a server is there, or which of many is the fastest, would hear from Kite
alone. So the packet layer between the adapter and the stack (`kite-link::connects`) keeps the stack's
SYN-ACK back until the phone has answered the SOCKS request, which it does after its own connect:

- reached: the SYN-ACK goes out, so the connect takes as long as the phone's;
- refused, not allowed, or the flow ended for any other reason (the flow limit, a lost link): the
  program gets a reset;
- no answer within the phone's 10 s: nothing is sent, and the program times out by its own clock.

Until then a repeated SYN stays the same flow, and the flow counts against the limit. Phones have always
answered this way, so it works with every version of the app. A VPN or proxy on the phone that
completes handshakes itself still answers for its servers.

## TUN mode on Linux

`kite connect --tun` creates the TUN device `kite0` and runs tun2proxy on it as a library. tun2proxy
turns each TCP connection into a SOCKS5 stream to kite's own proxy, sends DNS over TCP, and carries
other UDP through the relay's gateway. The streams are in memory, with no port and no TCP of their
own on every OS: some VPN clients close the TCP connections of all other programs when they connect,
the loopback included, and flows over it would be cut too. When such a client closes a program's own
connection, its flow ends at once, whatever the target does. The other way round, a program whose target or
tunnel broke off gets a reset, not the end of the data. This takes a small change to tun2proxy,
whose copy is in `vendor/tun2proxy` (see `KITE.md` there). It drops AAAA answers: many
phones have no IPv6, and every program would try such a target first and lose time. Routing follows wg-quick:

```
pref 32760  ipproto udp dport 53 -> table 5300   every DNS query, even to a LAN resolver
pref 32761  ipproto tcp dport 53 -> table 5300
pref 32762  table main, suppress_prefixlength 0  LAN and other specific routes stay as they are
pref 32763  not fwmark 5300 -> table 5300         everything else except the relay transport
```

The rules come last, right before the main table's (32766), so a VPN started on top puts its own
before them (see [A second VPN](#a-second-vpn-on-the-computer)). Table 5300 holds only default
routes through `kite0`, the IPv4 one through 198.18.0.2, and the socket to the relay carries
firewall mark 5300 so it never enters the tunnel it carries. Rules and routes are marked `proto kernel`,
which systemd-networkd leaves alone when it starts again. `/etc/resolv.conf` is left alone. With
systemd-resolved, which sends each query out of the link its server belongs to, `kite0` gets its own
DNS server and the `~.` routing domain.

Nothing here depends on kite exiting cleanly. The device is not persistent, so when the process ends
in any way the kernel removes it together with its routes and resolved forgets its DNS settings. The
rules left behind point at an empty table and fall through to the main table, so the network keeps
working. kite deletes them at the next start, on a clean exit, and with `kite restore`.

With the kill switch the device and the rules also outlive a lost link, not only a clean exit: the
proxy and tun2proxy keep running, the proxy refuses flows while no tunnel is up, and kite dials the relay again after 0.2 s, then with backoff (1 s up to 15 s). Everything that enters the device
ends at a proxy with nothing behind it, so nothing leaves. A blackhole default route (metric 1) in
table 5300 outlives the device and keeps traffic blocked if kite dies, until `kite restore`.

Routes, rules and the device need only `CAP_NET_ADMIN`. systemd-resolved does not accept that
capability for link settings and asks polkit instead, so on a host that resolves through it a
non-root kite needs a polkit rule for the user it runs as. The Linux packages install
`packaging/linux/50-kite.rules`, which lets the `kite` user do the three things TUN mode asks of
resolved (`set-dns-servers`, `set-domains`, `set-default-route`) and nothing else; `kite.pkla` says
the same to the older polkit of Ubuntu 22.04. polkit cannot
name the link, so the rule covers any link, and the daemon only touches its own. Without it TUN mode
stops with an error instead of running with DNS that could leak.

### Lookups without encryption

Programs that name no server of their own ask `kite0`'s, 1.1.1.1. `kite-link::dot` answers those over one
connection that all programs share, and tries 8.8.8.8, the phone itself and 9.9.9.9 in this order when a
server does not answer: some networks let nothing through to public resolvers. What answered is kept
for as long as the tunnel is up. The phone answers on `192.0.2.1:53`, a reserved address like the UDP
gateway's, with what its own resolver says (`kite-relay::names`). It knows addresses only, and says that
there is none of any other kind. Phones from before it fail to reach the address, and the next server is
asked. A lookup that a program sends to another server goes there, and so does what is not DNS.

### The phone's VPN and Internet

On a stream that the computer's Kite opens for itself the phone sends one byte, and another whenever it changes: whether its VPN carries the relay's connections, and whether its Internet has not worked for a
while (`kite-relay::net`). The computer asks once per tunnel and shows it in the window and in `kite status`.
Such a stream does not begin like SOCKS5, and the computer passes nothing else on from programs, so none of them can open
one. Phones from before it drop the stream, and nothing is shown.

The system keeps the addresses of names for as long as their answers say. When the phone's VPN came or went during a
connection in TUN mode, Kite clears them on Windows and with systemd-resolved, at most once in 10 s, so that names which
the other way out answers differently are asked again. It does so on Windows when it connects and disconnects too;
systemd-resolved does that by itself. Programs that keep addresses of their own, as browsers do for a minute, are not reached.

A VPN counts only if it carries Kite: the app looks which address its own connections leave from
(`PhoneNetwork`), since a VPN may leave an app out or take a few addresses only. Android's word on the
Internet is not enough, as it goes on saying "connected" with a used-up data plan, and says "no Internet"
where its check address is blocked. What the computers asked for and got counts: any data from the Internet
proves that it works, except on ports 53 and 80, where a network without Internet answers itself. When
nothing came back for 6 s, the phone asks three well-known sites over HTTPS, which takes up to 7 s, so that
a dead server is not taken for a dead Internet. It does not do so while anything arrives, and not more often than
every 10 s. A phone without any network says so after 10 s.

### Phone VPN only

Off by default (`kite phone-vpn-only on`). Noticing that the phone's VPN is gone always comes a moment late, so nothing
depends on it. With the option on, the relay ties every socket of the computer's tunnel to the VPN's own network
(`Network.bindSocket`) before it connects, and to its interface.
It asks the VPN's name servers itself over such sockets: Android's resolver goes to the network below for a moment while
a VPN comes or goes. When the
VPN goes away the network does too, and what is tied to it fails; Android gives it no other way. A VPN that comes back is a new
network, so sockets have to be made anew (`kite-relay::steady`):

- TCP: the open connections are reset, so that programs connect again. New ones wait for up to 30 s, which the
  computer passes on by holding back the SYN-ACK (see above).
- UDP: the flow stays and its next datagram gets a new socket. Until then datagrams are lost.
- Lookups: the phone waits, and the computer passes no SERVFAIL on, so programs ask again.

The socket is also bound to the phone's address in the VPN. Android has a rule that lets what a VPN does not carry
take the network below, and while a VPN is being taken down that could catch a new connection; without its address
the kernel finds no way for it at all.

Linux lets apps bind to an interface by its name from 5.7 on. On older kernels the relay uses an IPv6 socket, for IPv4
targets too: a bind to a link-local address names the interface by its number, and the kernel keeps that although it
then refuses the address, which is none of the phone's. The relay asks the kernel for the interface of each such
socket and uses none that has no answer. Without a bound interface some packets of the connections that break can still
leave over the network below, so the relay tries both ways on each start (`steady::can_hold`) instead of trusting a version.
A phone where they fail takes no such wish from the computer and says so in what it tells of itself (see above). The option is
then off and locked while that phone is connected, and everything is as without it.

When a VPN comes back, Android resets connections of every app that are left from before. Such resets hold no data,
and can leave over the network below.

It begins when a VPN carries the tunnel for the first time. What was opened before that ends then. The computer
says what it wants on a stream of its own (see above): on, on again after a lost link, the same with a VPN seen, and
off. It does so before anything else goes through a new tunnel, and a phone that gives no answer gets no traffic.
One that refuses is used as without the option. Both sides remember that a VPN was seen, so a lost link or a restart of
either app does not end it. What the phone says of itself (see above) has bits for it too: nothing goes out, that
this has lasted for 30 s, and that the phone cannot do it. "Go on without VPN" turns the option off for the running connection.

### Encrypted DNS

Off by default (`kite encrypted-dns on`). With it on, every flow to port 53 that comes out of the stack,
which carries all lookups as DNS over TCP, ends in Kite's proxy instead of at the phone. `kite-link::dot`
answers it over one DNS over TLS connection that all programs share, or DNS over HTTPS (HTTP/1.1, the
questions sent without waiting) where port 853 is closed. That connection is an ordinary stream
of the tunnel: the phone opens it, so it takes the phone's VPN, and Kite opens no socket for it on the
computer. A second VPN, its firewall or its kill switch finds nothing more than the link to the phone.
Stepping aside for a second VPN's DNS works as without it, since it decides where programs send their
lookups, not what happens to the ones that reach `kite0`.

The resolvers close a connection on port 853 after 10 s of quiet, and a new one costs a lookup three round
trips instead of one. So Kite asks for the root's SOA record every 8 s, for two minutes after the last
lookup of a program. The answer goes to nobody, and a connection that gives none is dropped.

The next server is tried beside a slow one after 1.5 s, and at once after a failure. A server that owes an
answer and says nothing for 5 s is left. Questions still open are asked again on the new connection, and
one without an answer after 11 s fails. The window and `kite status` say that no server answers once that has
lasted for 15 s and the phone did not say that it has no Internet at all. After all servers failed, lookups fail at once for 2 s. Plain lookups
that are still open when it is turned on are closed. What does not parse as a lookup is dropped, never passed on.

### Data counter and limits

One object of the daemon counts what every stream to the relay reads and writes, over all sessions, and
holds the data limit and the speed limit (`kite data`). When the limit is reached the session closes the
tunnel as at a disconnect, so the phone hears a clean end, but reports an error; the kill switch therefore
keeps its block. `start_connection`, the one place that starts a session, refuses until the limit is
lifted, and the phone is told that its Connect is not followed.

The speed limit gives each direction a time at which everything so far is through at the set rate. A
stream that moved some bytes waits until its own are, so streams take turns, and it moves about 25 ms
worth at a time. Waiting happens where Kite reads and writes the streams, so the yamux and TCP windows
slow the sender down and no queue grows. Without a limit this costs one atomic read per call.

### Blocking Microsoft's connections

Windows only, off by default (`kite block-microsoft on`). While a session is connected the daemon holds
block filters at the ALE connect layers, IPv4 and IPv6, in a sublayer of their own
(`kite-win::firewall::microsoft`). They match who connects: a service by its SID, a program by its file
name, a packaged app by the package family in its token. Addresses would not do, since Windows Update,
Microsoft's websites and those of its customers share servers. The WebView2 windows of a sandboxed app
run under that app's package, and those of other makers' programs do not, so the shared
`msedgewebview2.exe` needs no filter.

The update services connect as whoever asked them to, a user or the system, and then the token that a
filter sees has the SID of no service. So `svchost.exe` gets out only with the SID of a service that is not
on the list; Kite reads which services there are when the filters go up. One thing this cannot tell apart:
BITS connects the same way when a user's program hands it a download, so those downloads are refused too,
and so are Windows' services per user, which have no service SID.
With little memory, or a setting that groups them, Windows puts many services into one process, whose
token has the SIDs of all of them. Such a process gets out when it acts for itself, because name lookups may be in it.

While the filters are up, Kite also answers lookups in the tunnel for the names of updates and reports with
"does not exist", in plain and in encrypted mode, so that Windows gives up sooner. The names come from the
endpoint lists that Microsoft publishes. Lookups that do not go through Kite are not answered there: in
proxy mode, with a second VPN's own DNS or with DNS over HTTPS set in Windows, the filters do it alone.

The filters belong to a dynamic session of the filtering engine: Windows removes them when the daemon
closes it or ends, however it ends. There are only blocks, so beside the kill switch, the DNS guard and
another VPN's filters they can make a decision stricter and nothing else. They go up in one transaction,
so a failure leaves none, the connection goes on without them, and `status` reports it. While the setting
is off the engine is not opened and a lookup is passed on unread, as before.

## A second VPN on the computer

Where the phone's VPN gives only a way out, a second VPN or proxy on the computer can run over Kite
for a clean address: Kite carries the second VPN's own connection to its server through the phone's
VPN, and the second VPN carries everything else. For that the second VPN's connection to its server
must take Kite's TUN device, and the second VPN's tunnel must win over Kite's for everything else.

VPN clients do not all follow the routing table for their own connection. They pick an uplink and
pin to it:

| Client | How it picks its way out |
|--------|--------------------------|
| WireGuard for Windows (wireguard-nt) | The routing table, its own adapter left out. Adds the AllowedIPs as routes (`0.0.0.0/0` as one route), interface metric 0. Its kill switch blocks everything outside its adapter, and DNS to any server but its own. |
| OpenVPN | A host route to its server through the gateway of the route the server is reached by, then `0.0.0.0/1` and `128.0.0.0/1` (or `0.0.0.0/0`) through its adapter. `block-outside-dns` blocks DNS outside its adapter. |
| sing-box (v2rayN and other v2ray/Xray clients in TUN mode) | The `0.0.0.0/0` route with the lowest metric, but it skips virtual adapters (`IF_TYPE_PROP_VIRTUAL`), and it binds its own sockets to the adapter it found. Kite's Wintun adapter is virtual, so it never picks that; Kite has an Ethernet adapter for it (see below). Beside a network card with a default route it picks the card, unless Kite's kill switch is on: set the outbound interface to `kite0` by hand. |
| Windows IKEv2, SSTP, L2TP | The routing table; Windows raises the other adapters' metrics while the VPN is up. |
| System proxy (v2ray/Xray, Psiphon) | No adapter: the proxy's own connections follow the routing table, so they enter Kite like any other. |

So Kite presents its TUN device the way a network card with the best metric looks: a real default
route, a gateway, and the lowest metric of all network cards, but not lower than a VPN's. A VPN that
reads the routing table for its server then goes through Kite, and its own default route (metric 0,
or the more specific halves) wins for everything else. Kite never punches through another program's
firewall: it adds blocks and soft permits only, so a second VPN's kill switch blocks what it blocks
whether Kite runs or not.

### Windows

- `0.0.0.0/0` through `198.18.0.2` (the other address of `kite0`'s /30) and `::/0`, route metric 0,
  interface metric 3. Automatic metrics of network cards start at 5, so Kite wins over them;
  WireGuard sets 0 and Windows' own IKEv2 connection 1, so they win over Kite. If a network card
  still wins, for IPv4 or IPv6, Kite refuses to start rather than leak.
  Up to 0.1.0-rc.2 Kite used the four halves (`0.0.0.0/1` and so on) instead, which won over a VPN's
  single default route by being more specific: traffic went around the VPN into Kite, and a
  WireGuard kill switch then blocked all of it.
- DNS: Windows asks the DNS servers of every adapter at once, each through its own adapter. The DNS
  guard, Windows Filtering Platform filters in a sublayer of the lowest weight, goes up before the
  routes and blocks DNS (UDP and TCP port 53) on every adapter but the loopback, `kite0` and other
  virtual adapters (`IF_TYPE_PROP_VIRTUAL`: Wintun, WireGuard, TAP-Windows 9, OpenVPN DCO, the kind
  a VPN makes), and `kite0` offers 1.1.1.1. So a network card's resolver (Ethernet, Wi-Fi, mobile
  broadband, USB tethering, Hyper-V and VMware switches) and a PPPoE connection's never see a name.
  Up to 0.1.0-rc.2 a catch-all NRPT rule sent every name to 1.1.1.1 instead, which also took DNS
  away from a second VPN; its kill switch then blocked it.
- While a second VPN with DNS servers of its own carries the default route, `kite0` offers no DNS
  server, so names go only to that VPN's servers and not around it through the phone. Kite looks
  four times a second and gives 1.1.1.1 back when the VPN goes. A dial-up VPN (IKEv2, SSTP, L2TP) is
  a PPP adapter, the same type as PPPoE, so the guard lets its DNS through only while it carries the
  default route.
- Some clients look for the computer's way out among the default routes and leave out every virtual
  adapter, so also `kite0`: Proton VPN's current engine, Lantern and what is built on sing-tun
  (sing-box, v2rayN, Hiddify, mihomo). For them the tunnel has a second adapter of Ethernet type, one of
  Windows' own loopback adapters (`netloop.inf`), with 198.51.100.1/30 and a default route that loses
  to `kite0` and every network card. A program that binds to it sends its packets there; the adapter
  has no wire, and Kite reads them with a raw socket and feeds them to the same stack as `kite0`'s. The
  answers come out of `kite0`, which for that takes packets for the second address (weak host
  receive). Kite makes the adapter in the background once the tunnel is up and removes it when the
  tunnel ends. If that fails, the log says so and everything else works. On a computer that also has a
  network card with a default route, such a client takes the card. With the kill switch that would be
  blocked, so there the adapter's route wins over the cards' (metric 4) and the client goes through the
  phone.
- The kill switch also permits virtual adapters (Wintun, WireGuard, TAP-Windows, OpenVPN DCO), so a
  VPN on top of the tunnel works with it on; the VPN's own connection to its server still has to go
  through `kite0` or the relay, since everything else on the network cards stays blocked. The
  adapter of a dial-up VPN (IKEv2, SSTP, L2TP) has the same type as PPPoE's, which is the computer's own
  Internet. So Kite asks Windows (RAS) four times a second about the one that carries the default route, and
  permits that adapter alone, and only while it is a VPN whose own connection starts at `kite0`'s
  address. The permit goes before the tunnel's routes do, and with Kite's process if that dies.
- A VPN's own kill switch also covers Kite's connection to the phone. Over USB that is on the
  loopback and passes; over WiFi it is a LAN address, so the VPN needs its "allow LAN" setting.
- If Kite stops while a VPN runs on top, the VPN's connection to its server falls back to the
  network card, around the phone, unless Kite's kill switch is on and holds its block.

### Linux

- Kite's rules sit at 32760 to 32763, right before the main table's. A VPN's rules come first:
  wg-quick and NetworkManager add theirs without a priority, which the kernel puts right before the
  first rule after `local` (so a VPN started after Kite lands before it), sing-box uses 9000 and
  Tailscale 5210 to 5270. The VPN's own packets carry its firewall mark, skip its rules, fall through
  to Kite's and go into `kite0`. Up to 0.1.0-rc.2 Kite's rules sat at 5300 to 5303, before sing-box's.
- Table 5300's IPv4 default route goes through 198.18.0.2, so OpenVPN, which looks up the route to
  its server through the rules, adds its server's host route through `kite0` with a gateway.
- With systemd-resolved, two links with the `~.` routing domain both get every query. While another
  link carries the default route and takes every name itself (DNS servers and `~.`, as wg-quick
  sets them), Kite takes `~.` and the default route flag off `kite0`, so names go to that VPN only.
  Kite rechecks the DNS settings even when the VPN keeps the same interface and route.
- Before changing routes or resolver settings, Kite installs an nftables guard. With systemd-resolved it
  is for the user that owns resolved's bus name, and drops that user's packets on physical links for
  IPv4 and IPv6, including DNS over TLS and custom ports. Without resolved it drops what any program
  sends to port 53 there: a routing rule does not move a socket that is bound to a link. A DNS server
  given as a link-local IPv6 address is therefore not asked while Kite is connected. Loopback, TUN/TAP, WireGuard, XFRM
  and VTI links continue through the other firewall chains. A lookup can time out during a
  handoff. A VPN using another link type also loses DNS while Kite is active.
- OpenVPN's halves in the main table win over Kite's rules, which is how it works on top of Kite. A network
  card with a route wider than /8 would win the same way, so Kite does not start then. While connected it looks
  every 2 s, and `kite status` and the log say when a network card carries traffic.
- Kite does not start the tunnel when the guard cannot go up (it needs nf_tables in the kernel, and
  without the kill switch Linux 5.12 or newer: a table that goes when Kite does), nor when names go to a dnsmasq that NetworkManager runs (`dns=dnsmasq`), which binds each query to the
  network card. NetworkManager itself is asked for that, over D-Bus.
- The guard needs the service's existing `CAP_NET_ADMIN`. Without the kill switch the kernel
  releases it with Kite's netlink socket. With the kill switch a crash leaves the guard and
  blackhole route in place until the next TUN session or `kite restore`.
- Start the VPN after Kite: one started before has its rules after Kite's, and Kite takes its
  traffic. sing-box finds its outbound interface in the main table, where Kite's routes are not:
  set `default_interface` to `kite0`. Without systemd-resolved, a VPN's DNS server in
  `/etc/resolv.conf` is caught by Kite's DNS rule (OpenVPN's, whose routes are in the main table),
  so names fail; wg-quick's rules come first and are not affected.

### macOS

- The tunnel is published as a network service, `State:/Network/Service/kite/IPv4` with the router
  198.18.0.2 and `OverridePrimary`, the way a VPN publishes its own. configd makes it the primary
  service and points the default route at it, so wg-quick and OpenVPN (which read the default
  gateway) and Network Extension VPNs (which bind their own connection to the primary interface)
  leave through the tunnel. Their own routes (`0.0.0.0/1` and `128.0.0.0/1`, or their service)
  then win for everything else. Up to 0.1.0-rc.2 Kite used those same halves, so a VPN could not
  add its own. If configd does not follow within three seconds, Kite falls back to the halves.
- DNS is the service's own (1.1.1.1), the resolver of the primary service, which a VPN that becomes
  primary replaces with its own. Up to 0.1.0-rc.2 it was a resolver that matched every name.
- IPv6 stays on `::/1` and `8000::/1`: the device has no IPv6 address to be a primary service with.
- The pf kill switch is blocks only. A `pass quick` in Kite's anchor would end pf's evaluation
  before another program's anchor could block, so a VPN's kill switch would not hold for traffic
  into Kite's tunnel. The anchor `com.apple/kite` holds `anchor "block" out on ! lo0`, and each
  block in `com.apple/kite/block` leaves out the tunnel device and what the link to the phone needs.
  A VPN's own `utun` device is blocked too, so with a VPN on top use its kill switch, not Kite's.

## Transports

The session does not care what carries it, as long as it is one reliable byte stream. `kite-link`
opens it:

- **USB (Android)**: through a running adb server on the computer, which owns the USB device and the
  authorization. kite switches an adb connection to the phone's transport and opens the abstract
  socket `kite` that the app listens on. Talking to the phone without an adb server is
  [#52](https://github.com/heidari-dev/kite/issues/52).
- **WiFi**: a TCP connection to the phone's port 47810, on the phone's WiFi, hotspot or ethernet
  address. It is off until the user turns on "Share over WiFi". `kite connect --wifi` finds the
  phone with one mDNS question (`_kite._tcp`); the answer only gives a port, and the Noise
  handshake decides whether it is the right phone. If nobody answers, it tries the gateways' addresses
  and the phone's last one (`kite-link::knock`): with a VPN on, older Android routes its unicast
  mDNS answer into the VPN.
- **WiFi with a VPN on the phone**: replies are not the problem, Android keeps an accepted connection
  on the interface it came in on. But from Android 10 (with Linux 4.9 or newer) an eBPF filter drops
  everything that reaches an app covered by a VPN from any interface but the VPN's and the loopback, if
  the VPN has the default route and does not call `allowBypass`. The app cannot turn it off. It detects
  the case (`WifiShare.vpnBlocks`) and says what to switch on. USB arrives on the loopback and passes.
- **WiFi with a VPN on a rooted phone**: system users are not filtered. If the user agrees, the app runs
  `kite-gate` with `su` (`RootGate`), straight from the APK through the system's linker. It binds port
  47810 on the WiFi and hotspot addresses in place of the app, becomes the shell user, and pipes every
  connection to the abstract socket `kite-gate`, the computer's IPv4 address first, so the caps per
  address still hold. The relay treats it as WiFi. It ends when the app closes its input or dies.
- **iPhone over USB** (usbmux): the computer asks usbmuxd, the system service that owns the USB link
  to Apple devices, for a connection to TCP port 47810 of the iPhone, where the app listens on its
  loopback address while it shares (`kite-link::usbmux`). After the reply the socket is the byte
  stream. The Noise handshake decides whether it is the right phone.

## Session and pairing

Every transport carries the same thing: a Noise XX handshake (`snow`: 25519, ChaChaPoly, BLAKE2s),
then yamux inside the encrypted frames. After the handshake each side holds the other's static key. A
computer the phone has not paired is refused, unless the user has opened pairing in the app. Pairing
derives a 6-digit code from the handshake. Older phones show it and the user types it on the
computer. The Android app works the other way: the computer shows the code, the user types it on the
phone, and once the phone says Code accepted the user clicks Done on the computer. Only that click
makes the computer store the phone, because whatever answered its dial could work out the code and
claim a match. Over a cable, where nobody on the network can answer, Done clicks itself after 5 s unless
the user cancels. The phone stores the computer and shows Paired only after the computer's final OK.
The computer waits the code's whole two minutes for the phone, not one protocol step.

The computer opens every yamux stream but one: when the user turns Kite off on the phone (or only
Share over WiFi, for the computers there), or removes the computer there, the phone opens a stream to say so. The computer then ends the connection instead of
dialling a lost link again, and auto-connect waits for the next plug-in. With the kill switch on, only
the computer's user ends it: traffic stays blocked and the phone is dialled until it is back.

Where the code comes from, why a man in the middle cannot match it, and the limits on attempts are in
[`kite-relay/src/pair.rs`](../crates/kite-relay/src/pair.rs) and the
[threat model](threat-model.md).

## Crates

| Crate | Role |
|-------|------|
| `kite-relay` | Phone side: Noise and yamux server, pairing, SOCKS5 and UDP handling per stream (tokio) |
| `kite-link` | Transports that yield one async byte stream: adb, TCP, and mDNS discovery of the phone |
| `kite-ipc` | The local protocol between the daemon and its clients: request and response types, strict parser |
| `kite-cli` | The `kite` binary: daemon, proxy mode, TUN mode, status |
| `kite-gate` | On a rooted Android phone: takes computers on WiFi in while a VPN blocks the app |
| `kite-ffi` | Bindings of the relay (UniFFI), which the Android app calls through JNA |

Apps live under `apps/`: a Slint desktop app and a Kotlin Views Android app with a foreground
service that runs the relay. An iOS app (SwiftUI, foreground only) is sideloaded. The relay core is shared with the mobile apps
through the bindings.

## Daemon

`kite daemon` (Linux first) owns the TUN device and the transports. The desktop app (with tray icon)
and the `kite` command line are thin clients of that daemon over local IPC, so closing the window
costs no connection and frees the GUI's memory.

```
 kite CLI / desktop app ==[ /run/kite/kite.sock, JSON lines ]== kite daemon
                                                                  |-- main thread: accepts clients, one task each
                                                                  `-- tunnel thread: transport, Noise, yamux, TUN
```

- The protocol lives in the small `kite-ipc` crate, so a client links only the request and response
  types. One JSON object per line: `status`, `devices`, `probe`, `connect`, `disconnect`, `stats`,
  `pair_start`, `pair`, `pair_display_start`, `pair_display_wifi_start`, `pair_display_wait`,
  `pair_display_answer`, `peers`, `remove_peer`, `set_auto_connect`, `set_allow_phone_connect`. A
  request is capped at 4 KiB, parsed strictly
  (unknown commands and fields are refused) and checked again for its values before anything acts
  on it. Private keys never travel over it.
- The socket is 0660 and belongs to the daemon's group. The daemon also checks each caller's
  credentials (SO_PEERCRED, then `/proc/PID/status` for supplementary groups) and answers only
  root, its own user and its group; only root and its own user may pair a phone. At
  most 8 clients are served at once, each request has a timeout (`pair_display_wait` waits up to
  the code's two minutes and ends when its client hangs up), and no request carries a path or a
  command line.
- The tunnel runs on its own thread with its own runtime, the same code that `kite connect
  --foreground` runs in the CLI process, so a slow request never stalls traffic. `connect` returns
  once the thread is started; `status` reports `connecting`, `connected` and, after the end, `idle`
  with the error.
- `packaging/linux/kite.service` runs it as the `kite` user with `CAP_NET_ADMIN` and nothing else,
  `NoNewPrivileges`, a read-only system, no home directories and a system call and address family
  filter. `systemd-analyze security` rates it 1.9 (OK), CI keeps it under 2.5, and the netns test
  runs the real unit.
- The daemon's key and the paired phones live in its state directory (`/var/lib/kite`, 0700),
  never in a user's home. Pairing with a phone that shows the code is two requests, `pair_start`
  (dial the phone) and `pair` (the typed code). With the Android app it is three:
  `pair_display_start` (dial the phone, answer with the code to show), `pair_display_wait` (wait
  until the phone says its user typed the code, answer with the phone's fingerprint; nothing is
  stored) and `pair_display_answer` (Done stores the phone; cancel stores nothing). One try per
  start, and the same two-minute lifetime as on the phone. On Windows a headless helper, started
  through UAC, sends these for the window, which passes it the Done click over a private pipe.
- While idle the daemon follows a Connect tapped on a paired Android phone, if
  `set_allow_phone_connect` is on (the default). Every 2 s, only while a phone is paired and no
  tunnel is up, it lists the USB devices; only when adb lists a phone as ready does it dial it and
  ask, with its own key, whether that phone wants to connect. Never over WiFi or mDNS. A
  `disconnect` before the tunnel is up also ends the request that started it; a new tap on the phone
  is followed.

## Desktop delivery

Installers set up the app, CLI, daemon service and autostart with at most one administrator prompt:
`.deb` and AppImage for Linux first, then an MSI for Windows and a `.dmg` for macOS.

## Security

See the [threat model](threat-model.md) for assets, trust boundaries and which mitigations exist today.

## Prior art

PdaNet+ pioneered sharing a phone connection while keeping the phone's VPN. Kite is an independent,
open-source, cross-platform design with encrypted sessions.
