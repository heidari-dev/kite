#!/usr/bin/env python3
"""The Android app on a running emulator and a real `kite daemon`, connected over adb as over a cable:
whatever the user ends or starts on one side, the other side follows, and nothing undoes it. Run by
.github/workflows/android-screens.yml after android-screens.sh.

Usage: android-and-computer.py APK KITE OUT_DIR
"""
import json
import os
import re
import socket
import subprocess
import sys
import tempfile
import threading
import time

PKG = "io.github.heidaridev.kite"
apk, kite, out = sys.argv[1:]
os.makedirs(out, exist_ok=True)
folder = tempfile.mkdtemp()
sock = os.path.join(folder, "kite.sock")
# Longer than a lost link is dialled again, and than auto-connect waits before its first tries.
QUIET = 14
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

    threading.Thread(target=copy, args=(client, server), daemon=True).start()
    copy(server, client)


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
    xml = adb("exec-out", "cat", "/sdcard/ui.xml").decode("utf-8", "replace")
    nodes = []
    for node in re.findall(r"<node [^>]*>", xml):
        got = dict(re.findall(r'([\w-]+)="([^"]*)"', node))
        x1, y1, x2, y2 = map(int, re.findall(r"-?\d+", got["bounds"]))
        nodes.append((got["resource-id"].split("/")[-1], got["text"], ((x1 + x2) // 2, (y1 + y2) // 2)))
    return nodes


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
    return any(t.startswith(text) for _, t, _ in screen())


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


def pair():
    """Pairs as the desktop app does: the computer shows a code, the user types it on the phone."""
    shown = ask("pair_display_start", serial=serial)["display_pairing"]
    until("the phone asks for the code", lambda: any(name == "code_input" for name, _, _ in screen()))
    adb("shell", "input", "text", shown["code"])
    ask("pair_display_wait", attempt=shown["attempt"], wait=60)
    until("the phone says Code accepted", lambda: shows("✓ Code accepted"))
    ask("pair_display_answer", attempt=shown["attempt"], allow=True)
    until("the phone goes on after Done", lambda: shows("Ready to connect"), 15)


def connect_from_phone():
    until("the phone offers Connect", offers_connect)
    tap("action")
    until("the computer follows the phone", is_state("connected"), 15)
    until("the phone says Connected", lambda: shows("Connected"), 10)


adb_server()
adb("install", "-r", "-g", apk)
adb("shell", "am", "force-stop", PKG)
adb("shell", "pm", "clear", PKG)
adb("shell", "pm", "grant", PKG, "android.permission.POST_NOTIFICATIONS")
adb("shell", "dumpsys", "deviceidle", "whitelist", f"+{PKG}")
adb("shell", "cmd", "uimode", "night", "no")
serial = adb("get-serialno").decode().strip()
daemon = subprocess.Popen([kite, "daemon", "--state-dir", os.path.join(folder, "state"), "--socket", sock])
try:
    end = time.monotonic() + 10
    while not os.path.exists(sock):
        if time.monotonic() > end:
            sys.exit("the daemon did not start")
        time.sleep(0.1)
    adb("shell", "am", "start", "-W", "-n", f"{PKG}/.MainActivity", "--ez", "screenshots", "true")
    until("the phone is off", lambda: shows("Tap the kite"))
    tap("kite")
    until("the phone is on", lambda: shows("USB or WiFi?"))
    pair()

    # The proxy needs no root. Every later connection repeats this one.
    ask("connect", transport={"type": "usb", "serial": serial}, mode="proxy", listen="127.0.0.1:0")
    until("connected from the computer", is_state("connected"), 15)
    until("the phone says Connected", lambda: shows("Connected"), 10)
    ask("set_auto_connect", on=True)
    time.sleep(5)  # auto-connect has seen the tunnel up

    ask("disconnect")
    stays_idle("Disconnect on the computer, with auto-connect on")
    connect_from_phone()

    tap("kite")
    until("the phone is off", lambda: shows("Tap the kite"), 10)
    until("the computer is told", is_state("idle"), 3)
    stays_idle("turned off on the phone, with auto-connect on")
    tap("kite")
    until("the phone is on", lambda: shows("Ready to connect"))
    stays_idle("turned on again on the phone")
    connect_from_phone()
    ask("disconnect")

    # Removed on the computer only: the phone knows it already when they pair again.
    ask("remove_peer", key=ask("peers")["peers"][0])
    pair()
    connect_from_phone()
    ask("disconnect")

    ask("set_allow_phone_connect", on=False)
    time.sleep(3)  # the daemon's own last look at the phone is over
    # As the open window does every few seconds.
    ask("probe", transport={"type": "usb", "serial": serial})
    until("no Connect that would do nothing", lambda: shows("Ready to connect") and shows("Click Connect on"), 10)
    if offers_connect():
        fail("the phone still offers Connect")
    shot("connects-there")
finally:
    daemon.terminate()
    adb("shell", "am", "force-stop", PKG)
