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
stuck = threading.Event()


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
# Who asked for anything at all, names and datagrams included.
callers = {"vpn": [], "direct": []}


def serve(place, dns):
    """The web, DNS and a UDP echo of one place. Called inside its namespace."""

    class Page(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            # 8444 is the plain app's, which Kite has nothing to do with.
            if self.server.server_address[1] != 8444:
                asked[place].append(self.path)
                callers[place].append(self.client_address[0])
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
    # Data from another port than 80 proves to the phone that the Internet works.
    # 8444 is for the plain app.
    for port in (8443, 8444):
        other = http.server.ThreadingHTTPServer((SITE, port), Page)
        other.daemon_threads = True
        threading.Thread(target=other.serve_forever, daemon=True).start()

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
            callers[place].append(peer[0])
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
            if len(data) > 1 and not stuck.is_set():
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


def vpn(on, how="on"):
    phone_peer.clear()
    if on:
        adb("shell", "am", "start", "-n", "t.vpn/.Main", "--es", "do", how)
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


