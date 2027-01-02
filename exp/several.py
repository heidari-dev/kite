"""Several computers on one relay: its memory, and who gets how much. Usage (root): several.py KITE RELAY_DEV COUNT"""
import os, re, socket, subprocess, sys, threading, time

kite, relay_dev, n = sys.argv[1], sys.argv[2], int(sys.argv[3])
SITE, PORT = "10.9.0.2", 8000
sh = lambda *a: subprocess.run(a, check=True)
# The Internet is another place behind a line of 100 Mbit/s.
for c in ("ip netns add net", "ip link add v0 type veth peer name v1 netns net", "ip addr add 10.9.0.1/24 dev v0", "ip link set v0 up",
          "ip -n net addr add 10.9.0.2/24 dev v1", "ip -n net link set v1 up", "ip -n net link set lo up",
          "tc -n net qdisc add dev v1 root netem rate 100mbit limit 1000", "ip netns exec net ethtool -K v1 tso off gso off"):
    sh(*c.split())
server = '''
import socket, threading
s = socket.create_server(("10.9.0.2", 8000), backlog=2000)
def one(c):
    try:
        while True: c.sendall(bytes(65536))
    except OSError: pass
# Another port takes connections and never reads.
deaf = socket.create_server(("10.9.0.2", 8001), backlog=2000)
kept = []
def keep():
    while True: kept.append(deaf.accept()[0])
threading.Thread(target=keep, daemon=True).start()
while True: threading.Thread(target=one, args=(s.accept()[0],), daemon=True).start()
'''
subprocess.Popen(["ip", "netns", "exec", "net", "python3", "-c", server])
relay = subprocess.Popen([relay_dev, "127.0.0.1:7000"], stdout=subprocess.PIPE, text=True)
lines = []
threading.Thread(target=lambda: [lines.append(x) for x in relay.stdout], daemon=True).start()
time.sleep(1)
env = dict(os.environ, HOME="/tmp/pc", XDG_CONFIG_HOME="/tmp/pc", XDG_DATA_HOME="/tmp/pc", XDG_STATE_HOME="/tmp/pc")
os.makedirs("/tmp/pc", exist_ok=True)
pair = subprocess.Popen([kite, "--foreground", "pair", "--tcp", "127.0.0.1:7000"], stdin=subprocess.PIPE, text=True, env=env)
for _ in range(50):
    code = re.search(r"\b(\d{6})\b", "".join(lines))
    if code: break
    time.sleep(0.2)
pair.communicate(code[1] + "\n", timeout=30)
for i in range(n):
    subprocess.Popen([kite, "--foreground", "connect", "--tcp", "127.0.0.1:7000", "--listen", f"127.0.0.1:{1080 + i}"], env=env, stdout=subprocess.DEVNULL)
time.sleep(3)


direct = [False]


def rss():
    text = open(f"/proc/{relay.pid}/status").read()
    return int(re.search(r"VmRSS:\s+(\d+)", text)[1]) // 1024


def stream(i, port=PORT):
    if direct[0]:
        return socket.create_connection((SITE, port), 20)
    s = socket.create_connection(("127.0.0.1", 1080 + i), 20)
    s.sendall(b"\x05\x01\x00" + b"\x05\x01\x00\x01" + socket.inet_aton(SITE) + port.to_bytes(2))
    got = b""
    while len(got) < 12:
        got += s.recv(12 - len(got))
    return s


def run(name, want, seconds, stalled=(), deaf=()):
    """want[i]: how many downloads computer i has. Those in `stalled` are never read."""
    got, end, opened, most = [0] * n, time.monotonic() + seconds, [], [rss()]
    failed = [0]

    def read(i):
        try:
            s = stream(i, 8001 if i in deaf else PORT)
        except OSError:
            failed[0] += 1
            return
        opened.append(s)
        if i in stalled:
            return
        if i in deaf:
            s.settimeout(3)
            try:
                while True:
                    s.sendall(bytes(65536))
            except OSError:
                return
        s.settimeout(seconds)
        try:
            while time.monotonic() < end:
                got[i] += len(s.recv(65536))
        except OSError:
            pass

    start = time.monotonic()
    for i, k in enumerate(want):
        for _ in range(k):
            threading.Thread(target=read, args=(i,), daemon=True).start()
    while time.monotonic() < end:
        most.append(rss())
        time.sleep(0.25)
    rates = [round(g * 8 / 1e6 / (time.monotonic() - start), 1) for g in got]
    for s in opened:
        s.close()
    time.sleep(4)
    print(f"SEVERAL | {n} computers | {name} | Mbit/s {rates} | relay {most[0]} MiB before, {max(most)} at most, {rss()} after | not opened {failed[0]}", flush=True)


one = [1] * (n - 1)
run("one download each", [1] * n, 10)
run("the first has 16, the others one", [16] + one, 10)
direct[0] = True
run("WITHOUT KITE: one download each", [1] * n, 10)
run("WITHOUT KITE: the first has 16, the others one", [16] + one, 10)
direct[0] = False
run("the first has 200 that it does not read, the others one", [200] + one, 15, stalled={0})
run("the first sends on 200 to a server that does not read, the others load one", [200] + one, 15, deaf={0})
run("each sends on 200 to a server that does not read", [200] * n, 20, deaf=set(range(n)))
relay.kill()
os._exit(0)
