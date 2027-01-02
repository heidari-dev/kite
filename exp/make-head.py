"""Makes exp/world.py, the first half of the older full check with what these checks need on top."""
import sys

s = open(sys.argv[1], encoding="utf-8").read()
head = s.split("phone_peer = world()")[0]


def sub(a, b):
    global head
    assert head.count(a) == 1, a
    head = head.replace(a, b)


sub(
    """    web.daemon_threads = True
    threading.Thread(target=web.serve_forever, daemon=True).start()
""",
    """    web.daemon_threads = True
    threading.Thread(target=web.serve_forever, daemon=True).start()
    # Data from another port than 80 proves to the phone that the Internet works.
    other = http.server.ThreadingHTTPServer((SITE, 8443), Page)
    other.daemon_threads = True
    threading.Thread(target=other.serve_forever, daemon=True).start()
""",
)
# A VPN that is on and carries nothing.
sub("            if len(data) > 1:", "            if len(data) > 1 and not stuck.is_set():")
sub('slept = [""]', 'slept = [""]\nstuck = threading.Event()')
sub("def vpn(on):", 'def vpn(on, how="on"):')
sub('"--es", "do", "on")', '"--es", "do", how)')
open("exp/world.py", "w", encoding="utf-8", newline="\n").write(head)

path = "exp/vpn/src/t/vpn/Vpn.java"
head = open(path, encoding="utf-8").read()
sub(
    """            ParcelFileDescriptor t = new Builder().setSession("test").addAddress("10.99.0.2", 32)
                .addRoute("0.0.0.0", 0).addDnsServer("10.99.0.1").setMtu(1400).setBlocking(true).establish();
""",
    """            Builder make = new Builder().setSession("test").addAddress("10.99.0.2", 32).setMtu(1400).setBlocking(true);
            // "few" takes only its own network, "skip" everything but Kite.
            if ("few".equals(how)) make.addRoute("10.99.0.0", 24);
            else make.addRoute("0.0.0.0", 0).addDnsServer("10.99.0.1");
            if ("skip".equals(how)) make.addDisallowedApplication("io.github.heidaridev.kite");
            ParcelFileDescriptor t = make.establish();
""",
)
sub(
    "        } else if (tun == null) {\n",
    '        } else if (tun == null) {\n            how = intent == null ? "on" : intent.getAction();\n',
)
sub(
    "    private volatile DatagramSocket socket;\n",
    "    private volatile DatagramSocket socket;\n    private volatile String how;\n",
)
open(path, "w", encoding="utf-8", newline="\n").write(head)
