"""What the computer is told of the phone's VPN and Internet, on a GitHub runner.

Usage (root): status-check.py KITE_APK VPN_APK OUT_DIR PART      PART: vpn, net, dns, old
"""
import sys

PART = sys.argv.pop()
exec(open("exp/world.py", encoding="utf-8").read(), globals())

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
RUNNER = os.environ["SUDO_UID"]
DNS = ("1.1.1.1", "9.9.9.9", "8.8.8.8")
NONE = (False, False, False)
VPN_ON = (True, False, False)
NO_NET = (False, True, False)
STUCK = (True, True, False)
NO_DNS = (False, False, True)
bad = []
wanted = threading.Event()


def wrong(what):
    bad.append(what)
    print("BAD", what, flush=True)


def told():
    s = status()
    return s.get("phone_vpn"), s.get("no_internet"), bool(s["dns_error"])


def phone_net(on, *only):
    """The phone's mobile network on or off: the emulator's sockets belong to its user on this host."""
    owner = ["OUTPUT", "-m", "owner", "--uid-owner", RUNNER]
    for to in [["-d", a] for a in only] or [["!", "-d", "127.0.0.0/8"]]:
        sh("iptables", "-D" if on else "-I", *owner, *to, "-j", "DROP")


def ask_web():
    """A program on the computer that wants something all the time."""
    while True:
        if wanted.is_set():
            pc("curl", "-s", "-o", "/dev/null", "--max-time", "4", f"http://{SITE}:8443/")
        time.sleep(1)


def check(what, want, seconds, since=None, never=None):
    """Waits for `want` and says how long it took; `never` must not be seen on the way."""
    start = since or time.monotonic()
    while True:
        got = told()
        took = time.monotonic() - start
        if never and never(got):
            wrong(f"{what}: saw {got} after {took:.1f} s")
            never = None
        if got == want:
            return note(f"{what}: {want} after {took:.1f} s")
        if took > seconds:
            return wrong(f"{what}: wanted {want}, got {got} after {seconds} s")
        time.sleep(0.2)


def stays(what, want, seconds):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if (got := told()) != want:
            return wrong(f"{what}: {got}")
        time.sleep(0.2)
    print(f"ok: {what}: {want} for {seconds} s", flush=True)


def part_vpn():
    vpn(True)
    check("the VPN is on", VPN_ON, 10)
    window("vpn")
    print(sh("kite", "status", check=False), flush=True)
    stays("the VPN is on", VPN_ON, 10)
    vpn(False)
    check("the VPN is off", NONE, 10)
    for how in ("skip", "few"):
        vpn(True, how)
        stays(f"a VPN that does not carry Kite ({how})", NONE, 6)
        vpn(False)
    vpn(True)
    check("the VPN is on again", VPN_ON, 10)
    stuck.set()
    time.sleep(8)
    stuck.clear()
    stays("stuck for 8 s only", VPN_ON, 15)
    start = time.monotonic()
    stuck.set()
    check("stuck", STUCK, 25, start)
    window("stuck")
    stays("still stuck", STUCK, 15)
    stuck.clear()
    check("it goes on", VPN_ON, 15)
    vpn(False)
    check("the VPN is off", NONE, 15)


def part_net():
    # Names are still answered, as with a used-up data plan.
    start = time.monotonic()
    phone_net(False)
    check("nothing gets through", NO_NET, 25, start)
    agents = adb("shell", "dumpsys", "connectivity").decode().splitlines()
    print("Android says VALIDATED:", sum("NetworkAgentInfo{" in x and "VALIDATED" in x for x in agents), flush=True)
    window("no-internet")
    wanted.clear()
    time.sleep(15)
    phone_net(True)
    wanted.set()
    check("it is back", NONE, 15)
    # One dead server, and nothing else is asked.
    wanted.clear()
    time.sleep(3)
    end = time.monotonic() + 40
    while time.monotonic() < end:
        pc("curl", "-s", "-o", "/dev/null", "--max-time", "3", "http://198.51.99.9:8443/")
        if told() != NONE:
            wrong(f"a dead server: {told()}")
            break
    wanted.set()
    start = time.monotonic()
    if API >= 30:
        adb("shell", "cmd", "connectivity", "airplane-mode", "enable")
    else:
        adb("shell", "svc", "wifi", "disable")
        adb("shell", "svc", "data", "disable")
    check("no network", NO_NET, 25, start)
    if API >= 30:
        adb("shell", "cmd", "connectivity", "airplane-mode", "disable")
    else:
        adb("shell", "svc", "wifi", "enable")
        adb("shell", "svc", "data", "enable")
    check("a network again", NONE, 60)


def part_dns():
    ask("set_encrypted_dns", on=True)
    stop = threading.Event()

    def names():
        while not stop.is_set():
            pc("curl", "-s", "-o", "/dev/null", "--max-time", "4", "http://www.example.com/")
            time.sleep(1)

    threading.Thread(target=names, daemon=True).start()
    stays("encrypted DNS works", NONE, 8)
    phone_net(False, *DNS)
    check("only the DNS servers are cut off", NO_DNS, 45, never=lambda got: got[1])
    window("dns")
    wanted.clear()
    stays("and nothing else is asked", NO_DNS, 40)
    wanted.set()
    phone_net(True, *DNS)
    check("they are back", NONE, 30)
    start = time.monotonic()
    phone_net(False)
    check("no Internet at all", NO_NET, 25, start, never=lambda got: got[2])
    stays("no Internet at all", NO_NET, 30)
    phone_net(True)
    check("it is back", NONE, 30)
    stop.set()


def part_old():
    """One side is from before: everything else works as it did."""
    wanted.clear()
    for kill_switch in (False, True):
        expect("no VPN", PHONE)
        vpn(True)
        expect("the VPN", VPN)
        time.sleep(15)
        print("status:", {k: v for k, v in status().items() if k in ("state", "phone_vpn", "no_internet", "dns_error", "error")}, flush=True)
        if told()[0] or told()[1]:
            wrong(f"said without knowing: {told()}")
        expect("still the VPN", VPN)
        window(f"old-{kill_switch}")
        vpn(False)
        ask("disconnect")
        expect("after Disconnect", HOME)
        if not kill_switch:
            connect(kill_switch=True)


try:
    until("the installed service runs", lambda: os.path.exists(sock), 10)
    time.sleep(1)
    print(f"== Android API {API}, {PART}", flush=True)
    first_run()
    pair()
    connect()
    threading.Thread(target=ask_web, daemon=True).start()
    wanted.set()
    if PART != "old":
        stays("no VPN, all is well", NONE, 8)
    globals()[f"part_{PART}"]()
    if bad:
        sys.exit("\n".join(["BAD:", *bad]))
    print("ALL GOOD", flush=True)
finally:
    cable.set()
    print("\n".join(["-- notes", *notes, "-- bad", *bad]), flush=True)
    print(sh("journalctl", "-u", "kite", "--no-pager", "-n", "40", check=False), flush=True)
    log = adb("logcat", "-d").decode(errors="replace").splitlines()
    print("\n".join([x for x in log if "tvpn" in x or "E AndroidRuntime" in x or PKG in x and " E " in x][-40:]))
