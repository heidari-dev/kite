"""The installed .deb with its real service, an emulator with the debug APK, and a VPN on that phone.

Three places: "pc" (a network namespace with the service), this host (the phone's mobile network and the
pc's home network) and "vpn" (what is behind the phone's VPN). A web server on 25.1.1.1 is in the last two
and says where it is and who asks.

Usage (root): full-check.py KITE_APK VPN_APK OUT_DIR
"""
import contextlib
import fcntl
import http.server
import os
import select
import socket
import struct
import subprocess
import sys
import threading
import time

apk_kite, apk_vpn, out_dir = sys.argv[1:]
code = open("scripts/android-and-computer.py").read().split('\nadb_server()\nadb("install"')[0]
code = code.replace('create_server(("127.0.0.1", 0))', 'create_server(("10.200.0.1", 0))')
code = code.replace('return "127.0.0.1:%d"', 'return "10.200.0.1:%d"').replace("ADB_PORT = 5038", "ADB_PORT = 5037")
sys.argv = ["x", apk_kite, "/usr/bin/kite", out_dir]
exec(code, globals())
sock = "/run/kite/kite.sock"
API = int(adb("shell", "getprop", "ro.build.version.sdk"))
SITE = "25.1.1.1"
notes = []
slept = [""]


def sh(*args, check=True, **kw):
    return subprocess.run(args, check=check, stdout=subprocess.PIPE, text=True, timeout=120, **kw).stdout


def note(text):
    notes.append(text)
    print(f"NOTE: {text}", flush=True)


@contextlib.contextmanager
def inside(ns):
    with open("/proc/self/ns/net") as old, open(f"/run/netns/{ns}") as new:
        os.setns(new.fileno(), os.CLONE_NEWNET)
        try:
            yield
        finally:
            os.setns(old.fileno(), os.CLONE_NEWNET)


def past_hang(look=screen):
    """The emulator's own System UI hangs now and then on Android 16. Answer "Wait", but never for Kite."""
    nodes = look()
    hung = [t for _, t, _ in nodes if t.endswith("isn't responding")]
    if hung and not any("Kite" in t for t in hung):
        note(f"emulator: {hung[0]}")
        for _, t, (x, y) in nodes:
            if t == "Wait":
                adb("shell", "input", "tap", str(x), str(y))
        time.sleep(3)
        return look()
    return nodes


screen = past_hang


def first_run():
    adb("shell", "am", "force-stop", PKG)
    adb("shell", "pm", "clear", PKG)
    if API >= 33:
        adb("shell", "pm", "grant", PKG, "android.permission.POST_NOTIFICATIONS")
    adb("shell", "dumpsys", "deviceidle", "whitelist", f"+{PKG}")
    open_app()
    until("the phone is off", is_off)
    tap("kite")
    until("the phone is on", lambda: shows("USB or WiFi?"))


asked = {"vpn": [], "direct": []}
names = {"vpn": [], "direct": []}


def serve(place, dns):
    """The web, DNS and a UDP echo of one place. Called inside its namespace."""

    class Page(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            asked[place].append(self.path)
            self.send_response(200)
            self.end_headers()
            try:
                if self.path == "/stream":
                    while True:
                        self.wfile.write(b"x" * 16384)
                        time.sleep(0.25)
                elif self.path == "/big":
                    for _ in range(640):
                        self.wfile.write(bytes(65536))
                else:
                    self.wfile.write(f"{place} {self.client_address[0]}".encode())
            except OSError:
                pass

        def log_message(self, *_):
            pass

    web = http.server.ThreadingHTTPServer((SITE, 80), Page)
    web.daemon_threads = True
    threading.Thread(target=web.serve_forever, daemon=True).start()

    def reply(q):
        end = 12
        labels = []
        while q[end]:
            labels.append(q[end + 1 : end + 1 + q[end]].decode())
            end += q[end] + 1
        end += 5
        names[place].append(".".join(labels))
        is_a = q[end - 4 : end - 2] == b"\0\1"
        head = q[:2] + b"\x81\x80\0\1" + (b"\0\1" if is_a else b"\0\0") + b"\0\0\0\0"
        return head + q[12:end] + (b"\xc0\x0c\0\1\0\1\0\0\0\1\0\4" + socket.inet_aton(SITE) if is_a else b"")

    def udp(s, answer):
        while True:
            data, peer = s.recvfrom(65535)
            s.sendto(answer(data), peer)

    def tcp(listener):
        def one(c):
            with c, contextlib.suppress(OSError):
                f = c.makefile("rb")
                while size := f.read(2):
                    a = reply(f.read(int.from_bytes(size)))
                    c.sendall(len(a).to_bytes(2) + a)

        while True:
            threading.Thread(target=one, args=(listener.accept()[0],), daemon=True).start()

    for address in dns:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.bind((address, 53))
        threading.Thread(target=udp, args=(s, reply), daemon=True).start()
        threading.Thread(target=tcp, args=(socket.create_server((address, 53)),), daemon=True).start()
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind((SITE, 9999))
    threading.Thread(target=udp, args=(s, lambda d: place.encode() + b" " + d), daemon=True).start()


def world():
    sh("bash", "-ec", f"""
ip netns add pc; ip netns add vpn
ip link add veth-up type veth peer name veth-pc netns pc
ip addr add 10.200.0.1/24 dev veth-up; ip link set veth-up up
ip addr add {SITE}/32 dev lo
ip -n pc link set lo up; ip -n pc addr add 10.200.0.2/24 dev veth-pc; ip -n pc link set veth-pc up
ip -n pc route add default via 10.200.0.1
mkdir -p /etc/netns/pc; echo nameserver 10.200.0.1 > /etc/netns/pc/resolv.conf
ip -n vpn link set lo up; ip -n vpn addr add {SITE}/32 dev lo; ip -n vpn addr add 1.1.1.1/32 dev lo
""")
    serve("direct", ["10.200.0.1"])
    tunnel = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    tunnel.bind(("127.0.0.1", 5555))
    with inside("vpn"):
        tun = os.open("/dev/net/tun", os.O_RDWR)
        fcntl.ioctl(tun, 0x400454CA, struct.pack("16sH22x", b"tun0", 0x1001))
        sh("ip", "addr", "add", "10.99.0.1/24", "dev", "tun0")
        sh("ip", "link", "set", "tun0", "mtu", "1400", "up")
        serve("vpn", ["10.99.0.1", "1.1.1.1"])
    phone = []

    def up():
        while True:
            data, peer = tunnel.recvfrom(4000)
            phone[:] = [peer]
            if len(data) > 1:
                with contextlib.suppress(OSError):
                    os.write(tun, data)

    def down():
        while True:
            data = os.read(tun, 4000)
            if phone:
                tunnel.sendto(data, phone[0])

    threading.Thread(target=up, daemon=True).start()
    threading.Thread(target=down, daemon=True).start()
    # The pc's adb server: the host's, with the emulator as a phone on a cable.
    with inside("pc"):
        listener = socket.create_server(("127.0.0.1", 5037))

    def accept():
        while True:
            threading.Thread(target=answer, args=(listener.accept()[0],), daemon=True).start()

    threading.Thread(target=accept, daemon=True).start()
    return phone


def pc(*args, **kw):
    return sh("ip", "netns", "exec", "pc", *args, check=False, **kw)


def where(url=f"http://{SITE}/", wait=8):
    return pc("curl", "-s", "--max-time", str(wait), url)


def expect(what, want, url=f"http://{SITE}/"):
    got = [""]

    def right():
        got[0] = where(url)
        return got[0] == want

    end = time.monotonic() + 25
    while not right():
        if time.monotonic() > end:
            fail(f"{what}: wanted {want!r}, got {got[0]!r}")
        time.sleep(0.5)
    print(f"ok: {what}: the site sees {want!r}", flush=True)


VPN = "vpn 10.99.0.2"
HOME = "direct 10.200.0.2"
# Through the phone without a VPN: the emulator's network leaves from this host.
PHONE = f"direct {SITE}"


def has_vpn():
    return "tun0" in adb("shell", "ip", "addr").decode()


def vpn(on):
    phone_peer.clear()
    if on:
        adb("shell", "am", "start", "-n", "t.vpn/.Main", "--es", "do", "on")
    else:
        # Android 8 keeps the interface while a read of it waits, so the app goes as a whole.
        adb("shell", "am", "force-stop", "t.vpn")
    if on:
        until("the phone's VPN is on", lambda: has_vpn() and phone_peer)
    else:
        until("the phone's VPN is off", lambda: not has_vpn())
    time.sleep(2)
    open_app()


def connect(kill_switch=False, transport=None):
    ask("connect", transport=transport or {"type": "usb", "serial": serial}, mode="tun", kill_switch=kill_switch)
    until("the computer is connected", is_state("connected"), 20)
    until("the phone says Connected", lambda: shows("Connected"), 10)


def echo():
    code = (
        "import socket;s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.settimeout(3)\n"
        "for _ in range(4):\n"
        f"  s.sendto(b'hi',('{SITE}',9999))\n"
        "  try: print(s.recv(99).decode(),end='');break\n"
        "  except OSError: pass"
    )
    return pc("python3", "-c", code)


def stream(seconds, what):
    """A download that never stops, while the screen is off. The longest silence in it."""
    adb("shell", "input", "keyevent", "223")
    time.sleep(2)
    curl = subprocess.Popen(
        ["ip", "netns", "exec", "pc", "curl", "-sN", f"http://{SITE}/stream"], stdout=subprocess.PIPE, bufsize=0
    )
    start = last = time.monotonic()
    longest = total = 0
    while time.monotonic() - start < seconds:
        if select.select([curl.stdout], [], [], 1)[0]:
            data = os.read(curl.stdout.fileno(), 65536)
            if not data:
                fail(f"{what}: the download ended after {time.monotonic() - start:.0f} s")
            total += len(data)
            longest = max(longest, time.monotonic() - last)
            last = time.monotonic()
        elif time.monotonic() - last > 20:
            fail(f"{what}: nothing arrives for 20 s")
    curl.kill()
    slept[:] = [adb("shell", "dumpsys", "deviceidle").decode()]
    awake = "mWakefulness=Awake" in adb("shell", "dumpsys", "power").decode()
    note(f"{what}: {seconds} s, {total // 1024} KiB, longest silence {longest:.1f} s, screen on: {awake}")
    if awake:
        fail(f"{what}: the screen was not off")
    if longest > 5 or not is_state("connected")():
        fail(f"{what}: it stuttered or the tunnel fell: {status()}")
    adb("shell", "input", "keyevent", "224")
    adb("shell", "wm", "dismiss-keyguard")
    open_app()


def window(name):
    """The desktop app of the package, next to the connected service."""
    env = dict(os.environ, HOME=folder, XDG_CONFIG_HOME=folder, XDG_RUNTIME_DIR=folder)
    script = f"kite-desktop & p=$!; sleep 8; import -window root {out_dir}/window-{name}.png; kill $p"
    subprocess.run(["xvfb-run", "-a", "-s", "-screen 0 500x760x24", "bash", "-c", script], env=env, timeout=60)


phone_peer = world()
adb("install", "-r", "-g", apk_kite)
adb("install", "-r", "-g", apk_vpn)
adb("shell", "cmd", "appops", "set", "t.vpn", "ACTIVATE_VPN", "allow")
adb("shell", "dumpsys", "deviceidle", "whitelist", "+t.vpn")
serial = adb("get-serialno").decode().strip()
os.makedirs("/etc/systemd/system/kite.service.d", exist_ok=True)
with open("/etc/systemd/system/kite.service.d/e2e.conf", "w") as f:
    f.write("[Service]\nNetworkNamespacePath=/run/netns/pc\nBindReadOnlyPaths=/etc/netns/pc/resolv.conf:/etc/resolv.conf\n")
sh("systemctl", "daemon-reload")
sh("systemctl", "restart", "kite")
try:
    until("the installed service runs", lambda: os.path.exists(sock), 10)
    time.sleep(1)
    print(f"== Android API {API}", flush=True)
    expect("before Kite", HOME)

    print("== 1 pair and connect over the cable, no VPN", flush=True)
    first_run()
    pair()
    connect()
    expect("the phone's own network", PHONE)
    ask("disconnect")
    expect("after Disconnect", HOME)

    print("== 2 the phone's VPN", flush=True)
    vpn(True)
    seen = {k: len(v) for k, v in asked.items()}, {k: len(v) for k, v in names.items()}
    connect()
    expect("by address", VPN)
    expect("by name", VPN, "http://only-in-the-vpn.example/")
    if (got := echo()) != "vpn hi":
        fail(f"UDP: {got!r}")
    print("ok: UDP goes through the VPN too", flush=True)
    start = time.monotonic()
    size = pc("curl", "-s", "--max-time", "90", "-o", "/dev/null", "-w", "%{size_download}", f"http://{SITE}/big")
    if size != str(640 * 65536):
        fail(f"the 40 MiB download: {size}")
    note(f"40 MiB in {time.monotonic() - start:.1f} s through phone and VPN (emulator)")
    if len(asked["direct"]) != seen[0]["direct"] or len(names["direct"]) != seen[1]["direct"]:
        fail(f"past the VPN: {asked['direct'][seen[0]['direct']:]} {names['direct'][seen[1]['direct']:]}")
    if "only-in-the-vpn.example" not in names["vpn"]:
        fail("the VPN's DNS never saw the name")
    print("ok: no request and no name lookup went past the VPN", flush=True)
    shot("vpn-connected")
    window("connected")

    print("== 5 the screen off", flush=True)
    adb("shell", "dumpsys", "battery", "set", "ac", "0")
    adb("shell", "dumpsys", "battery", "set", "usb", "1")
    stream(180, "cable, screen off")

    print("== the VPN goes off and on under a running connection", flush=True)
    vpn(False)
    note(f"VPN off while connected: the site sees {where()!r}, state {status()['state']}")
    vpn(True)
    expect("the VPN is back", VPN)

    print("== 3 the cable is pulled", flush=True)
    pull_cable()
    adb("shell", "dumpsys", "battery", "unplug")
    until("the phone notices", lambda: not shows("Connected"), 10)
    until("the computer gives up", is_state("idle"), 40)
    expect("back on its own network", HOME)
    adb("shell", "dumpsys", "battery", "set", "usb", "1")
    cable.set()
    time.sleep(3)

    print("== the kill switch", flush=True)
    connect(kill_switch=True)
    expect("with the kill switch", VPN)
    pull_cable()
    before = len(asked["direct"]), len(names["direct"])
    end = time.monotonic() + 25
    while time.monotonic() < end:
        if got := where(wait=2) or where("http://leak.example/", wait=2):
            fail(f"the kill switch let {got!r} out")
    if (len(asked["direct"]), len(names["direct"])) != before:
        fail("something left past the kill switch")
    print("ok: nothing leaves while the phone is gone", flush=True)
    cable.set()
    until("it comes back by itself", is_state("connected"), 60)
    expect("after the cable is back", VPN)
    ask("disconnect")
    expect("Disconnect opens the way", HOME)

    print("== the counter, the speed limit and the data limit", flush=True)
    data = lambda: status()["data"]
    ask("reset_data")
    connect(kill_switch=True)
    big = 640 * 65536
    first = data()["used"]
    curl = ("curl", "-s", "-o", "/dev/null", "-w", "%{size_download}")
    pc(*curl, "--max-time", "90", f"http://{SITE}/big")
    counted = data()["used"] - first
    note(f"40 MiB through the phone counted as {counted} bytes, {counted / big - 1:+.2%}")
    if not big <= counted <= big * 1.02:
        fail("the counter is off")
    ask("set_speed_limit", mbps=8)
    size = int(pc(*curl, "--max-time", "10", f"http://{SITE}/big"))
    note(f"8 Mbps: {size * 8 / 10 / 1e6:.1f} Mbps over 10 s")
    if not 7e6 < size * 8 / 10 < 9.5e6:
        fail("the speed limit is off")
    ask("set_speed_limit", mbps=None)
    limit = data()["used"] + 5_000_000
    ask("set_data_limit", bytes=limit)
    size = int(pc(*curl, "--max-time", "60", f"http://{SITE}/big"))
    until("the data limit ends the connection", is_state("idle"), 20)
    note(f"the limit let {size} of 5000000 bytes through and stopped at {data()['used'] - limit:+d}")
    if size > 6_000_000:
        fail("it went past the limit")
    until("the phone no longer says Connected", lambda: not shows("Connected"), 10)
    shot("data-limit")
    note(f"phone at the limit: {[t for _, t, _ in screen() if t]}")
    ask("set_allow_phone_connect", on=True)
    time.sleep(6)
    if offers_connect():
        tap("action")
        note("the phone's Connect was tapped at the limit")
    end = time.monotonic() + 25
    while time.monotonic() < end:
        if not is_state("idle")():
            fail("it connected again past the limit")
        if got := where(wait=2):
            fail(f"after the limit the kill switch let {got!r} out")
    print("ok: nothing connects and nothing leaves after the limit", flush=True)
    note(f"phone after the limit: {[t for _, t, _ in screen() if t]}")
    window("data-limit")
    ask("reset_data")
    time.sleep(8)
    if is_state("idle")():
        connect(kill_switch=True)
    until("it connects after the reset", is_state("connected"), 20)
    expect("after the reset", VPN)
    ask("set_data_limit", bytes=None)
    ask("disconnect")
    expect("and Disconnect opens the way", HOME)

    print("== 4 WiFi", flush=True)
    vpn(False)
    adb("shell", "dumpsys", "battery", "reset")
    ask("remove_peer", key=ask("peers")["peers"][0])
    first_run()
    address = re.search(r"inet ([\d.]+)", adb("shell", "ip", "-4", "addr", "show", "wlan0").decode())[1]
    wifi = {"type": "wifi", "addr": wifi_forward(address)}
    tap("choose_wifi")
    until("the phone waits for a computer on WiFi", lambda: shows("Open Kite"))
    time.sleep(3)
    pair("pair_display_wifi_start", addr=wifi["addr"])
    ask("set_allow_phone_connect", on=False)
    connect(transport=wifi)
    expect("over WiFi, no VPN", PHONE)
    ask("disconnect")
    vpn(True)
    time.sleep(5)
    shot("wifi-with-vpn")
    note(f"phone on WiFi with a full VPN says: {[t for _, t, _ in screen() if t]}")
    try:
        ask("connect", transport=wifi, mode="tun")
        time.sleep(8)
        note(f"WiFi with the VPN on: {status()['state']} {status()['error']}, the site sees {where()!r}")
    except SystemExit as e:
        note(f"WiFi with the VPN on: {e}")
    if is_state("connected")():
        adb("shell", "dumpsys", "battery", "unplug")
        adb("shell", "input", "keyevent", "223")
        time.sleep(1)
        adb("shell", "dumpsys", "deviceidle", "enable", "all")
        note("deep sleep: " + adb("shell", "dumpsys", "deviceidle", "force-idle").decode().strip())
        stream(120, "WiFi, on battery, phone in deep sleep")
        note("before unforce: " + " ".join(re.findall(r"mState=\w+|mLightState=\w+", slept[0])))
        adb("shell", "dumpsys", "deviceidle", "unforce")
    print("ALL GOOD", flush=True)
finally:
    cable.set()
    print("\n".join(["-- notes", *notes]), flush=True)
    print(sh("journalctl", "-u", "kite", "--no-pager", "-n", "60", check=False), flush=True)
    print("\n".join(x for x in adb("shell", "dumpsys", "connectivity").decode().splitlines() if "NetworkAgentInfo" in x)[:3000])
    log = adb("logcat", "-d").decode(errors="replace").splitlines()
    print("\n".join([x for x in log if "tvpn" in x or "WifiStateMachine" in x or "E AndroidRuntime" in x or "ConnectivityService" in x or PKG in x and " E " in x][-70:]))
