#!/usr/bin/env python3
"""The Android app on a running emulator and a real `kite daemon`, first as over a cable, then over WiFi:
whatever the user ends or starts on one side, the other side follows, and nothing undoes it. Run by
.github/workflows/android-screens.yml after android-screens.sh.

Usage: android-and-computer.py APK KITE OUT_DIR
"""
import json
import os
import re
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
from xml.etree import ElementTree

PKG = "io.github.heidaridev.kite"
apk, kite, out = sys.argv[1:]
os.makedirs(out, exist_ok=True)
folder = tempfile.mkdtemp()
sock = os.path.join(folder, "kite.sock")
# Longer than a lost link is dialled again, and than auto-connect waits before its first tries.
QUIET = 14
# Cleared while the cable is out: the computer then finds no phone.
cable = threading.Event()
cable.set()
carried = []
ADB_PORT = 5038


def answer(client):
    """One connection to the adb server, passed on. The list of devices gets the `usb:` field of a phone
    on a cable: Kite leaves emulators alone, and this one plays such a phone."""
    server = socket.create_connection(("127.0.0.1", ADB_PORT))
    request = client.recv(4, socket.MSG_WAITALL)
    request += client.recv(int(request or b"0", 16), socket.MSG_WAITALL)
    server.sendall(request)
    if request.endswith(b"host:devices-l"):
        reply = b"".join(iter(lambda: server.recv(4096), b""))
        if not cable.is_set():
            reply = reply[:4] + b"0000"
        lines = b"".join(line + b" usb:1-1\n" for line in reply[8:].splitlines() if line)
        client.sendall(reply[:4] + b"%04x" % len(lines) + lines)
        client.close()
        return

    def copy(source, to):
        try:
            while data := source.recv(65536):
                to.sendall(data)
            to.shutdown(socket.SHUT_WR)
        except OSError:
            source.close()
            to.close()

    carried.append(client)
    threading.Thread(target=copy, args=(client, server), daemon=True).start()
    copy(server, client)


def pull_cable():
    """What the computer sees of it: no phone, and every connection over the cable is dead."""
    cable.clear()
    while carried:
        try:
            carried.pop().shutdown(socket.SHUT_RDWR)
        except OSError:
            pass  # it had ended before


def adb_server():
    """Moves the adb server to ADB_PORT and answers in its place."""
    subprocess.run(["adb", "kill-server"], check=True, timeout=60)
    os.environ["ANDROID_ADB_SERVER_PORT"] = str(ADB_PORT)
    listener = socket.create_server(("127.0.0.1", 5037))

    def accept():
        while True:
            threading.Thread(target=answer, args=(listener.accept()[0],), daemon=True).start()

    threading.Thread(target=accept, daemon=True).start()
    subprocess.run(["adb", "wait-for-device"], check=True, timeout=60)


def adb(*args):
    return subprocess.run(["adb", *args], stdout=subprocess.PIPE, check=True, timeout=60).stdout


def screen():
    """What the phone shows: a list of (id, text, middle)."""
    subprocess.run(["adb", "shell", "uiautomator", "dump", "/sdcard/ui.xml"], capture_output=True, timeout=60)
    try:
        root = ElementTree.fromstring(adb("exec-out", "cat", "/sdcard/ui.xml"))
    except ElementTree.ParseError:
        return []  # half written; the callers look again
    nodes = []
    for got in (node.attrib for node in root.iter("node")):
        x1, y1, x2, y2 = map(int, re.findall(r"-?\d+", got["bounds"]))
        nodes.append((got["resource-id"].split("/")[-1], got["text"], ((x1 + x2) // 2, (y1 + y2) // 2)))
    return nodes


def wifi_forward(address):
    """A port here that reaches Kite at its WiFi address on the phone. The emulator's network has no way in,
    and adb forwards only to the phone's own loopback, where Kite does not listen."""
    listener = socket.create_server(("127.0.0.1", 0))

    def pass_on(client):
        # -T: no terminal, so every byte passes as it is.
        phone = subprocess.Popen(
            ["adb", "shell", "-T", "toybox", "nc", address, "47810"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, bufsize=0,
        )

        def up():
            try:
                while data := client.recv(65536):
                    phone.stdin.write(data)
            except OSError:
                pass
            phone.kill()

        threading.Thread(target=up, daemon=True).start()
        try:
            while data := phone.stdout.read(65536):
                client.sendall(data)
            client.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        client.close()

    def accept():
        while True:
            threading.Thread(target=pass_on, args=(listener.accept()[0],), daemon=True).start()

    threading.Thread(target=accept, daemon=True).start()
    return "127.0.0.1:%d" % listener.getsockname()[1]


def shot(name):
    with open(os.path.join(out, f"computer-{name}.png"), "wb") as f:
        f.write(adb("exec-out", "screencap", "-p"))


def fail(why):
    shot("failed")
    sys.exit(f"{why}\nphone: {[t for _, t, _ in screen() if t]}")


def until(what, check, seconds=30):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if check():
            print(f"ok: {what}", flush=True)
            return
        time.sleep(0.3)
    fail(f"not in {seconds} s: {what}; computer: {status()}")


def shows(text):
    return any(line.startswith(text) for _, t, _ in screen() for line in t.split("\n"))


def is_off():
    # Alone. "Tap the kite to turn it off" and "to disconnect" are other states.
    return any(t == "Tap the kite" for _, t, _ in screen())


def offers_connect():
    return any(t == "Connect" for _, t, _ in screen())


def tap(view):
    for name, _, (x, y) in screen():
        if name == view:
            adb("shell", "input", "tap", str(x), str(y))
            return
    fail(f"no view {view} on the phone")


def ask(cmd, wait=30, **fields):
    with socket.socket(socket.AF_UNIX) as s:
        s.settimeout(wait)
        s.connect(sock)
        s.sendall(json.dumps({"cmd": cmd, **fields}).encode() + b"\n")
        reply = json.loads(s.makefile().readline())
    if not reply["ok"]:
        fail(f"{cmd}: {reply}")
    return reply


def status():
    return ask("status")["status"]


def is_state(want):
    return lambda: status()["state"] == want


def stays_idle(why):
    """Not one look in QUIET seconds finds the computer connecting or complaining."""
    end = time.monotonic() + QUIET
    while time.monotonic() < end:
        now = status()
        if now["state"] != "idle" or now["error"]:
            fail(f"{why}: the computer did not stay quiet: {now}")
        time.sleep(0.2)
    print(f"ok: {why}: the computer stays idle", flush=True)


def pair(cmd="pair_display_start", **way):
    """Pairs as the desktop app does: the computer shows a code, the user types it on the phone."""
    shown = ask(cmd, **(way or {"serial": serial}))["display_pairing"]
    until("the phone asks for the code", lambda: any(name == "code_input" for name, _, _ in screen()))
    adb("shell", "input", "text", shown["code"])
    ask("pair_display_wait", attempt=shown["attempt"], wait=60)
    until("the phone says Code accepted", lambda: shows("✓ Code accepted"))
    ask("pair_display_answer", attempt=shown["attempt"], allow=True)
    until("the phone goes on after Done", lambda: shows("Ready to connect") or shows("Waiting for a"), 15)


def connect_from_phone():
    until("the phone offers Connect", offers_connect)
    tap("action")
    until("the computer follows the phone", is_state("connected"), 15)
    until("the phone says Connected", lambda: shows("Connected"), 10)


def open_app():
    adb("shell", "am", "start", "-W", "-n", f"{PKG}/.MainActivity", "--ez", "screenshots", "true")


def first_run():
    """The app as after its first install, turned on."""
    adb("shell", "am", "force-stop", PKG)
    adb("shell", "pm", "clear", PKG)
    adb("shell", "pm", "grant", PKG, "android.permission.POST_NOTIFICATIONS")
    adb("shell", "dumpsys", "deviceidle", "whitelist", f"+{PKG}")
    open_app()
    until("the phone is off", is_off)
    tap("kite")
    until("the phone is on", lambda: shows("USB or WiFi?"))


def killed(connect):
    """The app dies, which is a lost link and not the user's choice: dialled again until it is back."""
    adb("shell", "am", "force-stop", PKG)
    until("a lost link is dialled again", is_state("reconnecting"), 5)
    open_app()
    until("the phone is off", is_off)
    tap("kite")
    until("on again", lambda: not is_off())
    if not is_state("connected")():
        # Android took longer than the computer waits for a lost link.
        until("the link is back or given up", lambda: status()["state"] in ("connected", "idle"), 15)
        # Over WiFi the computer looks for the phone by itself then.
        if is_state("idle")() and not status()["looking"]:
            connect()
    until("connected after the app came back", is_state("connected"), 45)
    until("the phone says Connected", lambda: shows("Connected"), 10)


adb_server()
adb("install", "-r", "-g", apk)
adb("shell", "cmd", "uimode", "night", "no")
serial = adb("get-serialno").decode().strip()
daemon = subprocess.Popen([kite, "daemon", "--state-dir", os.path.join(folder, "state"), "--socket", sock])
try:
    end = time.monotonic() + 10
    while not os.path.exists(sock):
        if time.monotonic() > end:
            sys.exit("the daemon did not start")
        time.sleep(0.1)
    first_run()
    pair()

    # The proxy needs no root. Every later connection repeats this one.
    ask("connect", transport={"type": "usb", "serial": serial}, mode="proxy", listen="127.0.0.1:0")
    until("connected from the computer", is_state("connected"), 15)
    until("the phone says Connected", lambda: shows("Connected"), 10)
    ask("set_auto_connect", on=True)
    time.sleep(5)  # auto-connect has seen the tunnel up

    # The phone loses its Internet: the computer hears it once it lasts, and that it is back.
    if status()["phone_vpn"] or status()["no_internet"]:
        fail(f"wrong about the phone: {status()}")
    adb("shell", "cmd", "connectivity", "airplane-mode", "enable")
    time.sleep(6)
    if status()["no_internet"]:
        fail("a short loss is told")
    until("the computer hears that the phone has no Internet", lambda: status()["no_internet"], 12)
    adb("shell", "cmd", "connectivity", "airplane-mode", "disable")
    until("and that it is back", lambda: not status()["no_internet"], 40)

    ask("disconnect")
    stays_idle("Disconnect on the computer, with auto-connect on")
    connect_from_phone()

    tap("kite")
    until("the phone is off", is_off, 10)
    until("the computer is told", is_state("idle"), 3)
    stays_idle("turned off on the phone, with auto-connect on")
    tap("kite")
    until("the phone is on", lambda: shows("Ready to connect"))
    stays_idle("turned on again on the phone")
    connect_from_phone()
    ask("set_auto_connect", on=False)
    killed(lambda: ask("connect", transport={"type": "usb", "serial": serial}, mode="proxy", listen="127.0.0.1:0"))
    ask("disconnect")

    # The cable is pulled out. A computer that is stopped in the middle stands for it: nothing arrives any
    # more and nothing says so, as on phones where adb leaves its connection open.
    connect_from_phone()
    adb("shell", "dumpsys", "battery", "set", "usb", "1")
    adb("shell", "dumpsys", "battery", "set", "ac", "0")
    daemon.send_signal(signal.SIGSTOP)
    time.sleep(3)
    if not shows("Connected"):
        fail("the phone lost a computer that only went silent, so the cable is not what is tested")
    adb("shell", "dumpsys", "battery", "unplug")
    until("the phone notices the pulled cable", lambda: shows("Waiting for a computer"), 5)
    if offers_connect():
        fail("the phone offers Connect without a cable")
    shot("unplugged")
    daemon.send_signal(signal.SIGCONT)
    adb("shell", "dumpsys", "battery", "reset")
    # The cable was there all the time, so the computer dials again and is let in.
    until("the computer is back", lambda: is_state("connected")() and shows("Connected"), 20)

    # A pulled cable is no Disconnect: with auto-connect on, the next cable connects by itself.
    ask("set_auto_connect", on=True)
    time.sleep(5)  # auto-connect has seen the tunnel up
    pull_cable()
    until("the computer gives up", is_state("idle"), 30)
    time.sleep(5)
    cable.set()
    until("the next cable connects by itself", is_state("connected"), 40)
    until("the phone says Connected", lambda: shows("Connected"), 10)
    # And a Disconnect is no pulled cable, on either side.
    ask("disconnect")
    stays_idle("Disconnect on the computer after a new cable")
    connect_from_phone()
    tap("kite")
    until("the computer is told", is_state("idle"), 5)
    stays_idle("turned off on the phone after a new cable")
    tap("kite")
    until("the phone is on", lambda: not is_off())
    ask("set_auto_connect", on=False)

    # Quick hands: the two sides still agree at the end of each round.
    for _ in range(3):
        connect_from_phone()
        tap("kite")
        until("the computer is told", is_state("idle"), 5)
        until("the phone is off", is_off, 10)
        tap("kite")
    until("the phone is on", lambda: shows("Ready to connect"))

    # Removed on the computer only: the phone knows it already when they pair again.
    ask("remove_peer", key=ask("peers")["peers"][0])
    pair()
    connect_from_phone()
    ask("disconnect")

    ask("set_allow_phone_connect", on=False)
    time.sleep(3)  # the daemon's own last look at the phone is over
    # As the open window does every few seconds.
    ask("probe", transport={"type": "usb", "serial": serial})
    until("no Connect that would do nothing", lambda: shows("Ready to connect") and shows("Open Kite on your computer"), 10)
    if offers_connect():
        fail("the phone still offers Connect")
    shot("connects-there")
    ask("set_allow_phone_connect", on=True)
    until("Connect is back", offers_connect, 15)

    # A cable is in, and the user wants a computer on WiFi: the phone must not pick USB by itself.
    adb("shell", "dumpsys", "battery", "set", "ac", "0")
    adb("shell", "dumpsys", "battery", "set", "usb", "1")
    tap("open_settings")
    until("Settings", lambda: shows("Add another computer"))
    tap("add_computer")
    until("the phone asks which way", lambda: shows("USB or WiFi?"))
    time.sleep(3)
    if not shows("USB or WiFi?"):
        fail("the phone chose the way by itself")
    adb("shell", "dumpsys", "battery", "reset")

    print("== over WiFi", flush=True)
    ask("remove_peer", key=ask("peers")["peers"][0])
    first_run()
    address = re.search(r"inet ([\d.]+)", adb("shell", "ip", "-4", "addr", "show", "wlan0").decode())[1]
    wifi = {"type": "wifi", "addr": wifi_forward(address)}
    tap("choose_wifi")
    until("the phone waits for a computer on WiFi", lambda: shows("Open Kite"))
    time.sleep(3)  # it listens at the next look at its networks

    def connect_over_wifi():
        ask("connect", transport=wifi, mode="proxy", listen="127.0.0.1:0")
        until("connected over WiFi", is_state("connected"), 15)
        until("the phone says WiFi", lambda: shows("Connected") and shows("WiFi ·"), 10)
        until("the phone shows the name of this computer", lambda: shows(socket.gethostname()), 5)

    pair("pair_display_wifi_start", addr=wifi["addr"])
    # The emulator is on a cable too, where the daemon would look for it: only WiFi from here on.
    ask("set_allow_phone_connect", on=False)
    time.sleep(16)  # the phone forgets the computer it saw on the cable
    # As the open window does. The phone has no Connect for WiFi and says where it is.
    until("the phone sees the computer", lambda: ask("probe", transport=wifi) and shows("Click Connect on your computer"))
    if offers_connect():
        fail("the phone offers Connect over WiFi")
    shot("wifi-ready")
    connect_over_wifi()
    shot("wifi-connected")
    ask("disconnect")
    stays_idle("Disconnect on the computer, over WiFi")
    until("the phone agrees", lambda: not shows("Connected"), 5)

    connect_over_wifi()
    tap("kite")
    until("the computer is told", is_state("idle"), 5)
    stays_idle("turned off on the phone, over WiFi")
    tap("kite")
    until("the phone is on", lambda: not is_off())
    stays_idle("turned on again on the phone, over WiFi")
    connect_over_wifi()
    killed(connect_over_wifi)

    # The computer forgets the phone, which still knows it: Kite in front is enough to pair again.
    ask("remove_peer", key=ask("peers")["peers"][0])
    until("the phone is without a computer", lambda: not shows("Connected"), 15)
    pair("pair_display_wifi_start", addr=wifi["addr"])
    connect_over_wifi()

    # Share over WiFi off is the user's choice too.
    tap("open_settings")
    until("Settings", lambda: shows("Share over WiFi"))
    tap("wifi")
    until("the computer is told", is_state("idle"), 5)
    stays_idle("Share over WiFi turned off")

    # The phone's key can be read no more, as after some system updates: it starts as a new phone.
    adb("shell", "am", "force-stop", PKG)
    adb("shell", f"run-as {PKG} sh -c 'head -c 60 /dev/zero > no_backup/relay.key'")
    open_app()
    until("the phone is off", is_off)
    tap("kite")
    until("the phone starts as a new one", lambda: shows("USB or WiFi?"))
    pair()
    print("the phone and the computer agree everywhere", flush=True)
finally:
    daemon.send_signal(signal.SIGCONT)
    daemon.terminate()
    adb("shell", "am", "force-stop", PKG)
