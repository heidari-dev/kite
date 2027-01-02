"""Steady connection on a runner. Usage (root): steady-check.py KITE_APK VPN_APK OUT_DIR PART   PART: leak, off, drops, ask"""
import datetime
import random
import sys

PART = sys.argv[-1]
base = open("exp/status-check.py", encoding="utf-8").read().split("\ntry:\n    until(")[0]
exec(base.replace("PART = sys.argv.pop()", "sys.argv.pop()"), globals())
KS = PART in ("leak", "refuse") or PART.startswith("both") and PART[4] == "1"
ON = PART[5] == "1" if PART.startswith("both") else PART != "off"
CONTROL = PART == "udpon"
PART = "udp" if CONTROL else PART
NAME = "leaktest"
CAP = "/data/local/tmp"
count = dict.fromkeys(("tcp", "tcp_bad", "udp", "udp_lost", "dns", "dns_bad"), 0)
run = threading.Event()
last = {}  # what: when it last worked

TCP = """
import socket,sys,time
while True:
    try:
        s=socket.create_connection(('25.1.1.1',8443),60); s.settimeout(40)
        s.sendall(b'GET /stream HTTP/1.0\\r\\n\\r\\n')
        while s.recv(65536): print('tcp',flush=True)
    except OSError as e: pass
    print('tcp_bad',flush=True); time.sleep(0.2)
"""
UDP = """
import socket,time
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.settimeout(0.1); s.connect(('25.1.1.1',9999))
while True:
    try: s.send(b'leaktest'); s.recv(99); print('udp',flush=True)
    except OSError: print('udp_lost',flush=True)
    time.sleep(0.05)
"""
DNS = """
import socket,time,random
while True:
    label=b'leaktest%06d'%random.randrange(10**6)
    q=b'\\x12\\x34\\x01\\0\\0\\x01\\0\\0\\0\\0\\0\\0'+bytes([len(label)])+label+b'\\x07example\\0\\0\\x01\\0\\x01'
    s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.settimeout(4)
    # The second one is the phone itself, which asks its own resolver.
    try: s.sendto(q,(random.choice(('1.1.1.1','192.0.2.1')),53)); print('dns' if s.recv(999)[3]&15==0 else 'dns_bad',flush=True)
    except OSError: print('dns_bad',flush=True)
    time.sleep(0.1)
"""


def load():
    def follow(p):
        for line in p.stdout:
            what = line.strip()
            count[what] += 1
            last[what] = time.monotonic()

    for code in [TCP] * 4 + [UDP] * 3 + [DNS] * 3:
        p = subprocess.Popen(["ip", "netns", "exec", "pc", "python3", "-c", code], stdout=subprocess.PIPE, text=True)
        loads.append(p)
        threading.Thread(target=follow, args=(p,), daemon=True).start()


loads = []


def capture():
    """Every card of the phone but the VPN's own."""
    for _ in range(6):
        if subprocess.run(["adb", "root"], capture_output=True, timeout=60).returncode == 0:
            break
        time.sleep(5)
    time.sleep(3)
    adb("wait-for-device")
    cards = re.findall(r"^\d+: ([\w.]+)", adb("shell", "ip", "-o", "link").decode(), re.M)
    cards = [c for c in cards if re.match(r"(wlan|eth|radio|rmnet)", c)]
    for c in cards:
        caps.append(subprocess.Popen(["adb", "shell", f"tcpdump -i {c} -s 200 -U -w {CAP}/{c}.pcap"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
    caps.append(subprocess.Popen(["adb", "shell", f"ip -ts monitor link address route rule > {CAP}/monitor.txt"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
    here = time.time()
    there = float(adb("shell", "echo $EPOCHREALTIME").decode().strip())
    skew[0] = there - (here + time.time()) / 2
    print("capture on", cards, "kernel", adb("shell", "uname", "-r").decode().strip(), "skew", round(skew[0], 3), flush=True)
    time.sleep(2)
    return cards


caps = []


def captured(cards):
    """Packets that Kite sent or got outside the VPN. All it does here is for SITE, for the resolvers and for names
    with NAME; the phone's system asks for none of them."""
    time.sleep(1)
    adb("shell", "pkill tcpdump; pkill -f '[i]p -ts monitor'; sleep 1; true")
    found, total = [], 0
    watched = {socket.inet_aton(a) for a in (SITE, *DNS_SERVERS)}
    for c in cards:
        local = f"{folder}/{c}.pcap"
        if subprocess.run(["adb", "pull", f"{CAP}/{c}.pcap", local], capture_output=True).returncode:
            continue
        raw = open(local, "rb").read()
        with open(f"{out_dir}/{c}.pcap", "wb") as f:
            f.write(raw)
        at = 24
        while at + 16 <= len(raw):
            sec, usec, size = struct.unpack_from("<III", raw, at)
            p = raw[at + 16 : at + 16 + size]
            at += 16 + size
            total += 1
            ip = p[14:] if p[12:14] == b"\x08\x00" else b""
            # Datagrams of the VPN itself are inside ones to 10.0.2.2.
            if ip[16:20] == b"\x0a\x00\x02\x02" or ip[12:16] == b"\x0a\x00\x02\x02":
                continue
            if ip and (ip[12:16] in watched or ip[16:20] in watched) or NAME.encode() in p or b"cloudflare" in p:
                found.append((sec + usec / 1e6, c, ip))
    kinds, whose = {}, {}
    for at, c, ip in found:
        src, dst = (socket.inet_ntoa(ip[n : n + 4]) for n in (12, 16))
        head = (ip[0] & 15) * 4
        l4 = ip[head:]
        kind = {6: "tcp", 17: "udp"}.get(ip[9], str(ip[9]))
        data = 0
        if kind == "tcp":
            f = l4[13]
            kind += " " + "".join(n for n, b in zip("FSRPA", (1, 2, 4, 8, 16)) if f & b)
            data = int.from_bytes(ip[2:4]) - head - (l4[12] >> 4) * 4
        elif kind == "udp":
            data = int.from_bytes(l4[4:6]) - 8
        before = [t for t, _ in moments if t <= at]
        last_moment = max(before, default=0)
        what = dict(moments).get(last_moment, "?")
        ports = (int.from_bytes(l4[:2]), int.from_bytes(l4[2:4])) if ip[9] in (6, 17) else ()
        who = "PLAIN APP" if 8444 in ports else "KITE"
        whose[who] = whose.get(who, 0) + 1
        if data or kind.startswith("udp"):
            whose["data"] = whose.get("data", 0) + (who == "KITE")
        k = (who, c, kind, "data" if data else "empty", "from the VPN's address" if src.startswith("10.99.") else "to it" if dst.startswith("10.99.") else f"{src} > {dst}", f"after {what}")
        n, low, high = kinds.get(k, (0, 9e9, 0))
        kinds[k] = (n + 1, min(low, at - last_moment), max(high, at - last_moment))
    for k, (n, low, high) in sorted(kinds.items()):
        print(f"OUT {n} x {' | '.join(k)} | {low:.3f} to {high:.3f} s", flush=True)
    log = adb("shell", f"cat {CAP}/monitor.txt").decode(errors="replace")
    with open(f"{out_dir}/monitor.txt", "w") as f:
        f.write(f"{moments}\n{log}")
    for at, c, ip in found[:2]:
        # What the phone's network did around the first ones.
        stamp = datetime.datetime.fromtimestamp(at, datetime.timezone.utc).strftime("%H:%M:%S")
        print("packet at", stamp, f"{at % 1:.3f}", c, ip[:60].hex(), flush=True)
        part = log.split("Timestamp: ")
        print("\n".join(x[:400].replace("\n", " | ") for x in part if stamp in x)[:5000], flush=True)
    note(f"captured {total} packets; outside the VPN: {whose}")
    # Empty resets for old connections are Android's own, once a VPN is back; any other packet counts.
    resets = sum(n for k, (n, *_) in kinds.items() if k[0] == "KITE" and k[2] in ("tcp R", "tcp RA") and k[3] == "empty" and k[5] == "after on")
    note(f"SUM Kite outside the VPN: {whose.get('data', 0)} with data, {whose.get('KITE', 0) - resets} other, {resets} empty resets after the VPN came back")
    return total, whose.get("KITE", 0) - resets


# When the VPN was told to go or to come, by the phone's clock.
moments = []


def moment(what):
    moments.append((time.time() + skew[0], what))


skew = [0.0]
DNS_SERVERS = ("1.1.1.1", "8.8.8.8", "9.9.9.9")


def direct():
    return len(asked["direct"]), sum(NAME in n for n in names["direct"])


def on_again(what, since, limit=40):
    """How long after `since` each kind works again."""
    got = {}
    while len(got) < 3 and time.monotonic() - since < limit:
        for k in ("tcp", "udp", "dns"):
            if k not in got and last.get(k, 0) > since:
                got[k] = round(last[k] - since, 1)
        time.sleep(0.05)
    note(f"{what}: works again after {got}")
    return got


def quick_vpn(on):
    phone_peer.clear()
    moment("on" if on else "off")
    adb("shell", "am", *(["start", "-n", "t.vpn/.Main", "--es", "do", "on"] if on else ["force-stop", "t.vpn"]))
    if on:
        end = time.monotonic() + 15
        while not (phone_peer and has_vpn()) and time.monotonic() < end:
            time.sleep(0.05)
    return time.monotonic()


def part_leak():
    adb("install", "-r", "-g", "exp/plain/plain.apk")
    adb("shell", "dumpsys", "deviceidle", "whitelist", "+t.plain")
    adb("shell", "am", "start", "-n", "t.plain/.Main")
    time.sleep(3)
    open_app()
    cards = capture()
    before = direct()
    load()
    time.sleep(5)
    for n in range(30):
        quick_vpn(False)
        time.sleep(random.choice((0, 0.3, 1, 2, 4)))
        quick_vpn(True)
        time.sleep(random.choice((0.5, 1.5, 3)))
    back = time.monotonic()
    on_again("after 30 drops", back)
    print("counts", count, flush=True)
    # A lost link, and the app started anew, while the VPN is away.
    quick_vpn(False)
    time.sleep(2)
    pull_cable()
    time.sleep(3)
    cable.set()
    until("the link is back", is_state("connected"), 30)
    time.sleep(4)
    note(f"after a lost link: {told()}, {direct()} direct")
    adb("shell", "am", "force-stop", PKG)
    time.sleep(2)
    open_app()
    until("the phone is off", is_off)
    tap("kite")
    until("connected to the new app", is_state("connected"), 40)
    time.sleep(6)
    note(f"kernel {adb('shell', 'uname', '-r').decode().strip()}, cannot {status()['steady_cannot']}")
    note(f"after the app was started anew: {told()}, {direct()} direct")
    on_again("after both", quick_vpn(True))
    print("plain app:", [x for x in adb("shell", "ps", "-A").decode().splitlines() if "t.plain" in x], sum(p == "/stream" for p in asked["vpn"]), "streams in all", flush=True)
    for p in loads:
        p.kill()
    total, leaks = captured(cards)
    if direct() != before:
        wrong(f"the site or the resolver was asked outside the VPN: {before} {direct()}")
    if leaks or total < 100:
        wrong(f"{leaks} packets outside the VPN, {total} captured")


def part_off():
    """The same without the option, which shows that the capture sees it."""
    cards = capture()
    load()
    time.sleep(3)
    for n in range(3):
        quick_vpn(False)
        time.sleep(4)
        on_again(f"option off, drop {n}", quick_vpn(True))
    for p in loads:
        p.kill()
    total, leaks = captured(cards)
    note(f"without the option: {leaks} packets of Kite outside the VPN, {direct()} direct")
    if not leaks:
        wrong("the capture sees nothing")


def part_drops():
    for on in (True, False):
        ask("set_steady", on=on)
        time.sleep(2)
        load()
        time.sleep(4)
        for away in (1, 5, 20, 60):
            quick_vpn(False)
            gone = dict(count)
            time.sleep(away)
            during = {k: count[k] - gone[k] for k in count}
            shown = told() + (status()["waits_for_vpn"],)
            since = quick_vpn(True)
            on_again(f"option {'on' if on else 'off'}, {away} s away, window {shown}, meanwhile {during}", since, 60)
            time.sleep(4)
        while loads:
            loads.pop().kill()


def part_vpns():
    """WireGuard and OpenVPN over UDP on the computer, whose server is behind the phone's VPN."""
    lab = "/etc/openvpn/lab"
    sh("bash", "-ec", f"""mkdir -p {lab} /etc/wireguard; cd /etc/wireguard; umask 077
wg genkey > s; wg genkey > c; wg pubkey < s > S; wg pubkey < c > C
ip -n vpn link add wg0 type wireguard; ip -n vpn addr add 10.66.0.1/24 dev wg0
ip netns exec vpn wg set wg0 listen-port 51820 private-key /etc/wireguard/s peer $(cat C) allowed-ips 10.66.0.2/32
ip -n vpn link set wg0 mtu 1280 up
ip -n pc link add wg0 type wireguard; ip -n pc addr add 10.66.0.2/24 dev wg0
ip netns exec pc wg set wg0 private-key /etc/wireguard/c peer $(cat S) allowed-ips 10.66.0.1/32 endpoint {SITE}:51820
ip -n pc link set wg0 mtu 1280 up
ip link add both0 type veth peer name both1 netns vpn
ip addr add 10.250.0.1/24 dev both0; ip link set both0 up; ip -n vpn addr add 10.250.0.2/24 dev both1; ip -n vpn link set both1 up
iptables -t nat -A OUTPUT -d {SITE} -p udp -m multiport --dports 51820,1194,500,4500 -j DNAT --to-destination 10.250.0.2
iptables -t nat -A POSTROUTING -o both0 -j MASQUERADE
for side in vpn pc; do
ip -n $side addr add 10.88.0.$([ $side = vpn ] && echo 1 || echo 2)/32 dev lo
mkdir -p /etc/ike-$side; echo '@c @s : PSK "test-only"' > /etc/ike-$side/secrets
done
printf 'config setup\nconn t\n keyexchange=ikev2\n authby=secret\n forceencaps=yes\n dpddelay=5s\n dpdaction=clear\n left=%%any\n leftid=@s\n leftsubnet=10.88.0.1/32\n right=%%any\n rightid=@c\n rightsubnet=10.88.0.2/32\n auto=add\n' > /etc/ike-vpn/conf
printf 'config setup\nconn t\n keyexchange=ikev2\n authby=secret\n forceencaps=yes\n dpddelay=5s\n dpdaction=restart\n closeaction=restart\n keyingtries=%%forever\n left=%%defaultroute\n leftid=@c\n leftsubnet=10.88.0.2/32\n right={SITE}\n rightid=@s\n rightsubnet=10.88.0.1/32\n auto=start\n' > /etc/ike-pc/conf
ipsec stop >/dev/null 2>&1 || true; systemctl stop strongswan-starter 2>/dev/null || true; aa-teardown >/dev/null 2>&1 || true
for side in vpn pc; do
ip netns exec $side bash -c "mount --bind /etc/ike-$side/conf /etc/ipsec.conf; mount --bind /etc/ike-$side/secrets /etc/ipsec.secrets; mount -t tmpfs tmpfs /run; exec ipsec start --nofork" > {lab}/ike-$side.log 2>&1 &
sleep 2; done
cd {lab}
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout ca.key -out ca.crt -subj /CN=ca -days 9 2>/dev/null
for n in server client; do
openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout $n.key -out $n.csr -subj /CN=$n 2>/dev/null
openssl x509 -req -in $n.csr -CA ca.crt -CAkey ca.key -CAcreateserial -out $n.crt -days 9 2>/dev/null; done
ip netns exec vpn openvpn --daemon --cd {lab} --log {lab}/s.log --dev ovs --dev-type tun --proto udp4 --multihome --port 1194 --server 10.77.0.0 255.255.255.0 --topology subnet --dh none --ca ca.crt --cert server.crt --key server.key --keepalive 10 60
sleep 1
ip netns exec pc openvpn --daemon --cd {lab} --log {lab}/c.log --client --dev ovc --dev-type tun --proto udp4 --remote {SITE} 1194 --nobind --ca ca.crt --cert client.crt --key client.key
""")
    hosts = {"WireGuard": "10.66.0.1", "OpenVPN": "10.77.0.1", "IKEv2": "10.88.0.1"}
    seen = {}

    def ping(name):
        p = subprocess.Popen(["ip", "netns", "exec", "pc", "ping", "-n", "-i", "0.2", *(["-I", "10.88.0.2"] if name == "IKEv2" else []), hosts[name]], stdout=subprocess.PIPE, text=True)
        for line in p.stdout:
            if "bytes from" in line:
                seen[name] = time.monotonic()

    for name in hosts:
        threading.Thread(target=ping, args=(name,), daemon=True).start()
    try:
        until("the VPNs of the computer are up", lambda: len(seen) == 3, 60)
    except BaseException:
        print("IKE", open(f"{lab}/ike-pc.log").read()[-3000:], open(f"{lab}/ike-vpn.log").read()[-1500:], flush=True)
        raise
    for on in (False, True):
        with contextlib.suppress(BaseException):
            ask("set_steady", on=on)
        time.sleep(3)
        for away in (5, 20, 40):
            quick_vpn(False)
            time.sleep(away)
            during = [name for name in hosts if seen[name] > time.monotonic() - 2]
            since = quick_vpn(True)
            time.sleep(1.5)  # what was on its way
            got = {}
            while len(got) < 3 and time.monotonic() - since < 60:
                for name in hosts:
                    if name not in got and seen[name] > since + 1.5:
                        got[name] = round(seen[name] - since, 1)
                time.sleep(0.05)
            note(f"VPNS option {'on' if on else 'off'}, {away} s away, went on meanwhile {during}: back after {got}")
            time.sleep(4)


def part_roam():
    """From WiFi to mobile data and back, without a VPN and with one. Nothing of this is a change of the VPN."""
    load()
    for n in range(2):
        (vpn if n else lambda on: vpn(False))(True)
        time.sleep(4)
        for to in ("disable", "enable") * 2:
            adb("shell", "svc", "wifi", to)
            marks = []
            for _ in range(12):
                was = count["udp"]
                time.sleep(1)
                marks.append(count["udp"] - was)
            print("ROAM", "VPN" if n else "no VPN", "WiFi", to, "answers each second", marks, sockets(), flush=True)


def outside():
    """What the site, its UDP echo and the home resolver saw: over the computer's own card, and from the phone without its VPN."""
    seen = list(callers["direct"])
    return sum(c == "10.200.0.2" for c in seen), sum(c != "10.200.0.2" for c in seen)


def part_both():
    """Kill switch and Steady connection, each on or off: the VPN lost, the link lost, and both in either order."""
    load()
    threading.Thread(target=ask_web, daemon=True).start()
    wanted.set()
    time.sleep(4)

    def link(on):
        cable.set() if on else pull_cable()

    def step(what, away):
        card0, phone0 = outside()
        time.sleep(away)
        card, phone = outside()
        s = status()
        note(f"{what}: {card - card0} over the card, {phone - phone0} from the phone without VPN; {s['state']}, kill switch {s['kill_switch']}, waits {s['waits_for_vpn']}, error {s['error']}")
        return card - card0, phone - phone0, s

    def promised(what, got, link_up, vpn_up):
        card, phone, s = got
        if KS and card:
            wrong(f"{what}: {card} over the card with the kill switch on")
        if ON and phone:
            wrong(f"{what}: {phone} outside the VPN with the option on")
        if link_up and s["state"] != "connected":
            wrong(f"{what}: a wait for the VPN looks like a lost phone: {s['state']}")
        if not link_up and KS and s["state"] != "reconnecting":
            wrong(f"{what}: {s['state']} instead of the kill switch's block")

    def normal():
        quick_vpn(True)
        link(True)
        if is_state("idle")():
            connect(kill_switch=KS)
        until("connected", is_state("connected"), 40)
        expect("back to normal", VPN)
        time.sleep(1)

    for what, first, second in (("VPN lost", "vpn", None), ("link lost", "link", None), ("VPN, then link", "vpn", "link"), ("link, then VPN", "link", "vpn")):
        up = {"vpn": True, "link": True}
        outside_before = outside()
        for name in filter(None, (first, second)):
            quick_vpn(False) if name == "vpn" else link(False)
            up[name] = False
            # Long enough for a link that is given up without the kill switch.
            got = step(f"{what}: {name} gone", 12)
            if name == "link" and not KS:
                continue
            promised(f"{what}: {name} gone", got, up["link"], up["vpn"])
        if second and KS:
            link(True)
            until("the link is back", is_state("connected"), 40)
            got = step(f"{what}: link back, VPN not", 10)
            promised(f"{what}: link back, VPN not", got, True, False)
            if ON and not got[2]["waits_for_vpn"] and not got[2]["phone_vpn"]:
                wrong(f"{what}: it does not wait any more: {got[2]}")
        normal()
    if not (KS and ON):
        return
    # One click never opens both.
    quick_vpn(False)
    time.sleep(3)
    ask("go_on_without_vpn")
    time.sleep(3)
    got = step("Go on without VPN", 4)
    if not got[1] or got[0]:
        wrong(f"after Go on: {got[:2]}")
    link(False)
    got = step("and the link lost", 8)
    if got[0] or got[1] or got[2]["state"] != "reconnecting":
        wrong(f"Go on weakened the kill switch: {got}")
    normal()
    quick_vpn(False)
    link(False)
    time.sleep(3)
    ask("disconnect")
    time.sleep(2)
    got = step("Stop while both are gone", 4)
    if not got[0] or got[1] or not got[2]["steady"] or got[2]["kill_switch"]:
        wrong(f"after Stop: {got}")
    normal()
    quick_vpn(False)
    time.sleep(1)
    promised("the connection after Stop", step("the connection after Stop", 6), True, False)


def part_ask():
    wanted.set()
    threading.Thread(target=ask_web, daemon=True).start()
    start = quick_vpn(False)
    while not status()["waits_for_vpn"] and time.monotonic() - start < 45:
        if not status()["phone_vpn"] or told()[2]:
            wrong(f"a short loss is shown after {time.monotonic() - start:.1f} s: {status()}")
            break
        time.sleep(0.5)
    note(f"the user is asked after {time.monotonic() - start:.1f} s: {told()}")
    window("waiting")
    print(sh("kite", "status", check=False), flush=True)
    vpn(True)
    check("the VPN is back", VPN_ON, 10)
    if status()["waits_for_vpn"] or where() != VPN:
        wrong("it still waits")
    vpn(False)
    time.sleep(33)
    ask("go_on_without_vpn")
    expect("go on without VPN", PHONE)
    if status()["waits_for_vpn"] or not status()["steady"]:
        wrong(f"after go on: {status()}")
    vpn(True)
    expect("a VPN again", VPN)
    vpn(False)
    expect("and off: this connection does not wait any more", PHONE)
    ask("disconnect")
    vpn(True)
    connect()
    expect("the next connection", VPN)
    vpn(False)
    time.sleep(1)
    if got := where(wait=6):
        wrong(f"the next connection does not hold: {got}")
    ask("disconnect")
    vpn(False)
    connect()
    expect("no VPN seen in this connection: as always", PHONE)


def part_udp():
    """Without the option: UDP flows that go on all the time, through a VPN that goes and comes."""
    load()
    time.sleep(4)
    back = 0
    for n in range(8):
        quick_vpn(False)
        time.sleep(random.choice((3, 5, 8)))
        since = quick_vpn(True)
        time.sleep(3)
        early = count["udp"]
        time.sleep(6)
        print("UDPN answers from second 3 to 9:", count["udp"] - early, flush=True)
        # Answers that are still coming, not one that was on its way.
        back += last.get("udp", 0) > since + 6
    note(f"UDPSUM back {back} of 8")


def sockets():
    """The phone's own UDP sockets to the echo: the address that each leaves from."""
    out = adb("shell", "cat /proc/net/udp /proc/net/udp6").decode()
    found = []
    for line in out.splitlines():
        f = line.split()
        if len(f) > 3 and f[2].endswith(":270F"):
            found.append(socket.inet_ntoa(bytes.fromhex(f[1].split(":")[0][-8:])[::-1]) + ":" + str(int(f[1].split(":")[1], 16)))
    return sorted(found)


def part_why():
    """The option is off. Which address do the flows' sockets have, and what goes into the VPN with it?"""
    capture()
    load()
    time.sleep(4)
    print("WHY VPN on from the start:", sockets(), flush=True)
    for n in range(4):
        quick_vpn(False)
        time.sleep(6)
        print("WHY VPN away:", sockets(), flush=True)
        quick_vpn(True)
        time.sleep(4)
        before = count["udp"]
        seen = adb("shell", "timeout 4 tcpdump -i tun0 -n -c 400 udp port 9999 2>/dev/null; true").decode()
        kinds = {}
        for a, b in re.findall(r"IP ([\d.]+)\.\d+ > ([\d.]+)\.\d+", seen):
            kinds[a, b] = kinds.get((a, b), 0) + 1
        print("WHY VPN back:", sockets(), "| in the VPN:", kinds, "| answers in that time:", count["udp"] - before, flush=True)


def part_digits1():
    note("DIGITS paired")


part_digits2 = part_digits1


def part_names():
    """The system's old addresses are gone once the phone's VPN comes or goes. The daemon talks to this host's systemd-resolved."""
    def kept():
        out = subprocess.run(["resolvectl", "statistics"], capture_output=True, text=True).stdout
        return int(re.search(r"Current Cache Size: *(\d+)", out)[1])

    for n in range(3):
        for on in (False, True):
            time.sleep(12)
            subprocess.run(["resolvectl", "flush-caches"])
            for name in ("github.com", "ubuntu.com", "debian.org"):
                subprocess.run(["resolvectl", "query", "-4", name], capture_output=True)
            time.sleep(3)
            before = kept()
            quick_vpn(on)
            time.sleep(4)
            after = kept()
            note(f"NAMES VPN {'comes' if on else 'goes'}: {before} kept, then {after}")
            if not before or after:
                wrong(f"names stay: {before} {after}")


def part_lock():
    """Android's "Block connections without VPN": a computer on the phone's network, and one on the cable."""
    adb("root")
    time.sleep(5)
    adb("wait-for-device")
    uid = re.search(r"userId=(\d+)|appId=(\d+)", adb("shell", "dumpsys", "package", PKG).decode())
    uid = uid[1] or uid[2]
    print("LOCK uid", uid, adb("shell", "ip -4 -o addr").decode(), subprocess.run(["adb", "emu", "redir", "add", "tcp:47811:47811"], capture_output=True, text=True).stdout.strip(), flush=True)

    def inbound(what):
        """A program with the app's user id listens on the phone, and this host connects to it over the phone's network card."""
        p = subprocess.Popen(["adb", "shell", f"su {uid},{uid},3003 sh -c 'echo hello | toybox nc -l -p 47811 -s 10.0.2.15 -W 6'"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        time.sleep(2)
        got = b""
        try:
            with socket.create_connection(("127.0.0.1", 47811), 5) as c:
                c.settimeout(5)
                got = c.recv(99)
        except OSError as e:
            got = repr(e).encode()
        time.sleep(5)
        p.kill()
        note(f"LOCK over the network, {what}: {got} {p.stdout.read(300)}")

    adb("push", "exp/lock/o/lock.jar", "/data/local/tmp/lock.jar")

    def always_on(package, block):
        out = adb("shell", f"CLASSPATH=/data/local/tmp/lock.jar app_process / t.lock.Main {package} {block} 2>&1; true").decode().strip()
        time.sleep(8)
        rules = adb("shell", "ip rule | grep -i prohibit; dumpsys vpn_management 2>/dev/null | grep -i -m6 -E 'lockdown|always'; true").decode()
        print(f"LOCK set {package} {block}: {out[-300:]} | VPN {has_vpn()} | {rules}", flush=True)

    for how in ("bypass", "lan", "on"):
        vpn(False)
        vpn(True, how)
        inbound(how)
        always_on("t.vpn", "true")
        adb("shell", "am", "force-stop", "t.vpn")
        time.sleep(6)
        print("LOCK VPN is off:", not has_vpn(), flush=True)
        inbound(f"{how}, blocked, VPN off")
        vpn(True, how)
        inbound(f"{how}, blocked, VPN started under the block")
        inbound(f"{how}, blocked, VPN started under the block, again")
        if how != "on":
            always_on("-", "false")
    ask("disconnect")
    time.sleep(2)
    connect()
    expect("LOCK over the cable, connections without VPN blocked", VPN)
    always_on("t.vpn", "false")
    inbound("the same, not blocked any more")

def part_refuse():
    """A phone that cannot hold, or whose app does not know the option: all goes on as without it."""
    time.sleep(3)
    s = status()
    print("status", {k: s[k] for k in ("steady", "steady_cannot", "steady_unknown", "phone_vpn", "waits_for_vpn")}, flush=True)
    if not s["steady"] or s["steady_cannot"] == s["steady_unknown"]:
        wrong(f"it is not said: {s}")
    print(sh("kite", "status", check=False), sh("kite", "phone-vpn-only", "off", check=False), flush=True)
    again = subprocess.run(["kite", "phone-vpn-only", "on"], capture_output=True, text=True)
    note(f"turned on by hand: {again.returncode} {again.stdout.strip()} {again.stderr.strip()}; on now: {status()['steady']}")
    if s["steady_cannot"] and (again.returncode == 0 or status()["steady"]):
        wrong("it could be turned on")
    if s["steady_cannot"]:
        # Kept from before, as with another phone.
        ask("disconnect")
        ask("set_steady", on=True)
        connect(kill_switch=KS)
    window("refuse")
    for n in range(2):
        vpn(True)
        expect("the VPN", VPN)
        vpn(False)
        expect("without it", PHONE)
        vpn(True)
        expect("the VPN again", VPN)
        pull_cable()
        time.sleep(4)
        cable.set()
        until("the link is back", is_state("connected"), 40)
        expect("the VPN after a lost link", VPN)
        vpn(False)
        pull_cable()
        time.sleep(4)
        cable.set()
        until("the link is back", is_state("connected"), 40)
        expect("no VPN after a lost link", PHONE)
    if status()["waits_for_vpn"]:
        wrong("it waits")


def marked(on):
    """WiFi with "!": neither Android's own check nor the sites that Kite asks can be reached, and all else can."""
    # By name, in the resolver of this host, which the emulator asks. A rule for its user would cut off the runner too.
    sites = "www.google.com google.com connectivitycheck.gstatic.com www.gstatic.com connectivitycheck.android.com clients3.google.com play.googleapis.com www.cloudflare.com www.microsoft.com"
    hosts = open("/etc/hosts").read().split("# marked")[0]
    with open("/etc/hosts", "w") as f:
        f.write(hosts + (f"# marked\n192.0.2.9 {sites}\n" if on else ""))
    subprocess.run(["resolvectl", "flush-caches"])
    adb("shell", "svc", "data", "disable" if on else "enable")
    adb("shell", "svc", "wifi", "disable")
    time.sleep(2)
    adb("shell", "svc", "wifi", "enable")


def networks():
    text = adb("shell", "dumpsys", "connectivity").decode(errors="replace").splitlines()
    return [("VPN" if "VPN" in x.split("Capabilities")[0] else "WiFi" if "WIFI" in x else "mobile", "VALIDATED" in x) for x in text if "NetworkAgentInfo{" in x]


def watch(what, seconds, never):
    """What the window would be told, with the time of each change."""
    start, seen = time.monotonic(), []
    while time.monotonic() - start < seconds:
        s = status()
        now = ("vpn" * s["phone_vpn"], "NO INTERNET" * s["no_internet"], "asks" * s["waits_for_vpn"], s["state"])
        if not seen or seen[-1][1] != now:
            seen.append((round(time.monotonic() - start, 1), now))
        if never(s):
            wrong(f"{what}: {now} after {time.monotonic() - start:.1f} s")
            break
        time.sleep(0.3)
    note(f"{what}: {seen}, counts {dict(count)}")
    return seen


def part_mark():
    load()
    marked(True)
    time.sleep(25)
    print("MARK the phone asks for", adb("shell", "ping -c 1 -W 1 www.google.com 2>&1; true").decode().splitlines()[:1], flush=True)
    note(f"MARK networks with the VPN on: {networks()}")
    for on in (True, False):
        ask("set_steady", on=on)
        quick_vpn(True)
        time.sleep(6)
        count.update(dict.fromkeys(count, 0))
        quick_vpn(False)
        time.sleep(3)
        note(f"MARK networks without it: {networks()}")
        seen = watch(f"MARK option {'on' if on else 'off'}, VPN gone", 60, lambda s: s["no_internet"])
        if on and not any("asks" in x[1] for x in seen):
            wrong("MARK the user is not asked")
        print("site asked outside the VPN", direct(), flush=True)
    # Only what the phone itself does not count as proof comes back: names and web pages without encryption.
    while loads:
        loads.pop().kill()
    end = time.monotonic() + 45
    worked = 0
    while time.monotonic() < end:
        worked += where(wait=3) == PHONE
        if status()["no_internet"]:
            note(f"MARK pages on port 80 only: NO INTERNET after {45 - end + time.monotonic():.0f} s, {worked} pages came")
            break
        time.sleep(1)
    else:
        note(f"MARK pages on port 80 only: nothing is said, {worked} pages came")
    marked(False)


def part_always():
    """Whether an app without rights can read that Android's own always-on VPN is set, and its block."""
    adb("root")
    time.sleep(5)
    adb("wait-for-device")
    adb("install", "-r", "-g", "exp/plain/plain.apk")
    adb("push", "exp/lock/o/lock.jar", "/data/local/tmp/lock.jar")
    for package, block in (("-", "false"), ("t.vpn", "false"), ("t.vpn", "true")):
        out = adb("shell", f"CLASSPATH=/data/local/tmp/lock.jar app_process / t.lock.Main {package} {block} 2>&1; true").decode().strip()
        time.sleep(4)
        subprocess.run(["adb", "logcat", "-c"])
        time.sleep(1)
        adb("shell", "am", "force-stop", "t.plain")
        adb("shell", "am", "start", "-n", "t.plain/.Main")
        time.sleep(3)
        said = [x.split("tplain", 1)[1] for x in adb("logcat", "-d").decode(errors="replace").splitlines() if "tplain" in x]
        note(f"ALWAYS {package} block {block} ({out[-60:]}): the app reads {said}")


def part_lockoff():
    """The option off, and Android's block on instead."""
    adb("root")
    time.sleep(5)
    adb("wait-for-device")
    adb("push", "exp/lock/o/lock.jar", "/data/local/tmp/lock.jar")
    adb("shell", "CLASSPATH=/data/local/tmp/lock.jar app_process / t.lock.Main t.vpn true 2>&1; true")
    time.sleep(6)
    cards = capture()
    load()
    time.sleep(5)
    for n in range(10):
        quick_vpn(False)
        time.sleep(random.choice((0.3, 1, 4)))
        quick_vpn(True)
        time.sleep(3)
    for p in loads:
        p.kill()
    total, leaks = captured(cards)
    note(f"LOCKOFF Android's block, 10 drops: {leaks} packets of Kite outside the VPN, {direct()} direct, {total} captured, counts {count}")


try:
    until("the installed service runs", lambda: os.path.exists(sock), 10)
    time.sleep(1)
    print(f"== Android API {API}, steady {PART}", flush=True)
    if PART.startswith("digits"):
        plain_adb = adb

        def adb(*args, **kw):
            """The code is typed in Persian digits, or half in Arabic ones and with a letter, by a keyboard of the test."""
            if args[:3] != ("shell", "input", "text"):
                return plain_adb(*args, **kw)
            code = args[3]
            fa, ar = ("".join(chr(base + int(d)) for d in code) for base in (0x6F0, 0x660))
            typed = fa if PART == "digits1" else fa[:3] + "x" + ar[3:]
            plain_adb("shell", "am", "broadcast", "-a", "t.keys", "--es", "keys", "-".join(f"{ord(c):x}" for c in typed))
            print("DIGITS typed", ascii(typed), flush=True)

        plain_adb("shell", "ime enable t.vpn/.Keys; ime set t.vpn/.Keys")
        globals()["adb"] = adb
    first_run()
    pair()
    vpn(True)
    if PART not in ("udp", "why", "lock", "roam", "vpns", "names", "always", "lockoff", "mark") or CONTROL:
        ask("set_steady", on=ON)
    connect(kill_switch=KS)
    expect("the VPN", VPN)
    print("status", told(), status().get("steady"), status().get("steady_unknown"), flush=True)
    globals()["part_both" if PART.startswith("both") else f"part_{PART}"]()
    if bad:
        sys.exit("\n".join(["BAD:", *bad]))
    print("ALL GOOD", flush=True)
finally:
    cable.set()
    print("\n".join(["-- notes", *notes, "-- bad", *bad]), flush=True)
    print(sh("journalctl", "-u", "kite", "--no-pager", "-n", "40", check=False), flush=True)
    log = adb("logcat", "-d").decode(errors="replace").splitlines()
    print("\n".join([x for x in log if "tvpn" in x and "receive" not in x or "E AndroidRuntime" in x or PKG in x and " E " in x][-40:]))
