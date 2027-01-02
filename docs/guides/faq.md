# FAQ

## What does Kite do?

It lets a computer use a phone's internet connection, the way tethering does, with one difference:
the computer's traffic leaves through whatever the phone itself uses, which can be a VPN or the plain
mobile network. Start with the [guides](README.md).

## Why does my VPN address show up?

That is the point. When you tether normally, the computer's packets are forwarded by the phone's
operating system, and on most phones they do not enter the VPN. Kite works differently. The Kite app
on the phone receives each request from the computer and opens a real connection of its own, so the
connection is treated like one from any other app on the phone. If the phone's VPN is on, the
website sees the VPN's address. Names are looked up on the phone too, so DNS follows the VPN.

This holds for an app that runs as an Android VPN. One that only opens a proxy on the phone (often called
**Proxy only**) does not carry Kite's traffic, which then leaves with the phone's real address:
[how to check](troubleshooting.md#it-connects-but-my-address-is-the-phones-real-one).

The phone's VPN can read which names you look up. [Encrypted DNS](../cli.md#kite-encrypted-dns) stops
that, but the VPN still sees which sites you open.

If you do not want that, turn the VPN off on the phone. Kite then uses the mobile network.

The same happens when the VPN drops by itself: until it is back, the computer's traffic leaves through
the plain mobile network, and the Kite window only stops saying "Phone VPN detected". To prevent that, turn on
**Phone VPN only** in the window's Settings (or [`kite phone-vpn-only on`](../cli.md#kite-phone-vpn-only)): Kite then
waits for the VPN, and nothing of the computer goes out without it. If a phone cannot do that, the window says so.
For the whole phone, open Android's VPN settings and turn on **Always-on VPN** and **Block connections without VPN** for your VPN app. If that app chooses
which apps use the VPN, make sure Kite is one of them. On Android 10 and 11 that block does not cover
everything: names of sites can still go out while the VPN is away. **Phone VPN only** covers them for the computer.

With **Block connections without VPN** on, the cable works as before. A computer on WiFi or the hotspot gets in only if
the VPN app leaves the local network out of the VPN
([which setting that is](troubleshooting.md#the-computer-does-not-find-the-phone)). A setting that only lets apps go
around the VPN, as **Allow Bypass** in sing-box, does nothing while the block is on.

## Can I use a VPN or proxy on the computer too?

Yes. Start it after Kite. Its connection to its server then goes through the phone, and websites see
the second VPN's address.

- WireGuard and most VPN apps work as they are, and so do programs that set the system proxy, such as
  v2rayN without its TUN mode.
- On Linux, a VPN from the desktop's network menu other than WireGuard (OpenConnect, OpenVPN, L2TP, SSTP) is
  bypassed. Use its own client.
- On Windows, with Kite's kill switch on, start a dial-up VPN (IKEv2, SSTP, L2TP) after Kite. One that was
  dialled before goes around the phone and stays blocked, and so does one that does not carry all traffic.
- If the computer also has WiFi or a cable with Internet of its own, a program built on sing-box in TUN
  mode (v2rayN, for one) may leave through that and around the phone. Turn Kite's kill switch on, disconnect
  the other network, or set its outbound interface to `kite0`.
- A VPN server that listens on port 53 does not work over Kite. Choose another port.
- Over WiFi, a kill switch in the second VPN also blocks Kite's link to the phone unless it allows the
  local network. Over USB it does not.

[The details](../architecture.md#a-second-vpn-on-the-computer).

## Can another program use the phone over USB while Kite runs?

Not always. Only one program can hold the phone's USB debugging, and Kite may use it while it is not
connected, to see whether you tapped Connect on the phone. Before you use another USB tethering program,
quit Kite from its tray icon; Disconnect is not enough. Kite leaves the phone alone until you open its
window again.

## Does it need root on the phone?

No. On Android you install an app and turn on USB debugging if you want the cable. On an iPhone you
sign the app with your own Apple ID. Nothing is jailbroken or rooted.

## Is it safe?

Short version: only a phone and a computer that you paired can talk to each other, the link is
encrypted, and the computer cannot reach the phone's own files or apps.

- **Pairing.** You pair once, with a 6-digit code that both sides compute from the encrypted
  connection itself. With an Android phone the computer shows the code and you type it on the phone;
  an iPhone, and pairing in a terminal, show a fingerprint of the computer first, to compare with the
  one on the computer. Over WiFi, open pairing by picking **WiFi** in Kite's first steps or **Add another computer**
  in Settings on Android, or **Pair a computer** on iPhone. Pairing stays open for two minutes, and five wrong tries lock it
  for a minute. An Android phone that still has the computer in its list asks for the code by itself while Kite is open.
- **Encryption.** Every link, cable or WiFi, uses [Noise](https://noiseprotocol.org/) (25519,
  ChaChaPoly, BLAKE2s) through the `snow` library, with no home-made cryptography. After pairing,
  each side accepts only the other's key.
- **What the phone cannot be made to reach.** The relay on the phone refuses connections to the
  phone itself: its loopback address, every address of its own network interfaces, link-local and
  multicast addresses. It checks after the name lookup, so a trick with DNS does not get around it.
- **What it can reach, by design.** The computer can open connections to other devices on the networks
  the phone is on, such as other devices on a hotspot, because your traffic needs them. A paired
  computer can use all of the phone's data; there is no quota yet.
- **No middleman.** Kite has no server and no account. Traffic goes only between your phone and your
  computer, and then out to the Internet from the phone. Kite does not touch HTTPS, so websites stay
  encrypted from end to end. It logs no keys, codes, payloads or hostnames.
- **WiFi sharing is off until you turn it on.** The phone only listens on WiFi, hotspot and
  ethernet addresses, never on mobile data or a VPN. Turn it off on public WiFi.

Kite is early software. The [threat model](../threat-model.md) lists what is done and a section of
known gaps, including the ones that matter on a shared network.

## USB or WiFi?

Use the cable when you can. It works with every VPN on the phone, and nobody else on the network sees
it. WiFi and the hotspot are for when a cable is not practical, and the phone's VPN app then usually
has to allow the local network (see
[Troubleshooting](troubleshooting.md#the-computer-does-not-find-the-phone)).

## My computer has no Internet yet. How does Kite get on it?

Download the computer's file on the phone, from the [releases page](https://github.com/heidari-dev/kite/releases).
Connect the phone by cable, tap the USB notification on the phone and pick **File transfer**. Then copy the file from
the phone's Download folder to the computer and open it there.

## Why is the installer not signed?

A Windows code signing certificate and an Apple developer account cost money, and Kite is a free
project with none. So Windows shows "unknown publisher" and macOS says it cannot verify the package.
Signing would tell you who built the file; it is not the only way to know. You can check that the
file is the one the project built:

- Compare its SHA-256 with `SHA256SUMS` on the release page.
- Run `gh attestation verify FILE --repo heidari-dev/kite`. It proves the file was built by the
  project's release workflow from a tagged commit.

The steps for each system are in [windows.md](../windows.md#the-smartscreen-warning) and
[macos.md](../macos.md#the-gatekeeper-warning). The Android app is signed with the project's own
key. The iPhone app is signed by you.

## What about my carrier's tethering limits?

Here is what is known, and what is not.

- Kite's traffic leaves the phone the way the phone's own apps' traffic does: the Kite app opens the
  connections itself, so they come from the phone with its own network settings.
- Kite is not built to hide tethering and does not promise to. Nobody has tested it against any
  particular carrier. How a carrier spots tethering is its own business, and it can use more than
  how packets are forwarded: how much data you use, which sites you visit, and what your traffic
  looks like.
- The data counts against your plan like any other data on the phone. If your plan caps or forbids
  tethering, its terms still apply to what you do.
- With a VPN on the phone, the carrier sees the encrypted VPN traffic and not the sites.

Check your plan's terms before relying on Kite for something the plan does not allow.

## What about native tethering?

Native USB and WiFi tethering is simpler and faster to set up, and needs nothing on the computer.
Its drawback is that on most phones the tethered traffic skips the phone's VPN. Use it when you do
not need the VPN. Use Kite when you do. There is a short comparison in the
[README](../../README.md#kite-and-native-tethering).

## Does it use my mobile data and battery?

Yes. The computer's traffic goes through the phone's connection, so it counts against the data plan.
The phone does the work of relaying it, which costs some battery. Keep it plugged in for long
sessions.

## Can Kite stop before my data runs out?

Yes. The window shows how much went through Kite. In Settings, under Data, turn on **Data limit** and type
how many GB it may use: Kite warns you near it and disconnects when it is reached. **Speed limit** makes
the data last longer. Kite counts only its own traffic, not what the phone uses by itself, so set the
limit a little below what your plan has left. With the kill switch on, the computer stays without
Internet after the limit is reached.

## Can I stop Windows from using up my data?

Yes. In Settings, turn on **Block Microsoft connections**: updates, the Store, OneDrive, Office and other
programs of Microsoft get no network while Kite is connected. Edge and websites work as before. Security
updates stop too, and so do the updates of some other programs, Firefox among them. Turn it off now and
then, on a connection without a limit.

## Can I use more than one computer?

Yes, once each is paired. A phone serves up to four computers at a time.

## Can I use more than one phone?

Yes. Pair each one once. If several are on the same WiFi, the window asks which one you mean. A new phone appears in
that list when you open pairing on it: in Kite on that phone pick **WiFi** in the first steps, or **Add another
computer** in Settings (**Pair a computer** on iPhone).

## Is there a kill switch?

Yes, on Linux, Windows and macOS: **Kill switch** in the window's Settings, off until you turn it
on. Without it, when the link to the phone drops, the computer goes back to its own connection.

It does not guard against the phone's VPN going away while the phone is still there. **Phone VPN only**
([here](#why-does-my-vpn-address-show-up)) does, and both can be on together.

On Windows, devices that share the computer's Internet, over its mobile hotspot for example, are cut off while the kill
switch is on.

## Why must Kite stay open on an iPhone?

iOS suspends apps in the background, which would end the connection. Kite runs while it is on the
screen and keeps the screen on while sharing. See the [iPhone guide](iphone.md).

## How do I remove a computer or a phone?

On the phone, remove the computer in Settings, under Computers. On the computer, `kite peers` lists the
paired phones and `kite peers remove KEY` forgets one. Remove the pairing on both sides.
Removing a computer in the app also ends the tunnel it has open.

## It does not work

Try [Troubleshooting](troubleshooting.md), then ask in
[Discussions](https://github.com/heidari-dev/kite/discussions) or
[open an issue](https://github.com/heidari-dev/kite/issues). Security problems go to
[SECURITY.md](../../SECURITY.md), not a public issue.
