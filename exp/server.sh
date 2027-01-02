#!/bin/bash
# In WSL: VPN servers of every kind in a network namespace of their own, a page and a name server behind them, and room for the
# test phone beside them. server.sh NAME SERVER_IP    Files for the client land in /root/client.
set -e
export DEBIAN_FRONTEND=noninteractive
for i in 1 2 3; do apt-get update -qq >/dev/null 2>&1 && apt-get install -y -qq strongswan strongswan-pki libcharon-extra-plugins iproute2 python3 openssl openvpn wireguard-tools tcpdump iptables >/dev/null 2>&1 && break; sleep 5; done
systemctl stop strongswan-starter openvpn 2>/dev/null || true; ipsec stop >/dev/null 2>&1 || true
C=/root/client; mkdir -p $C
ip netns add srv; ip link add v0 type veth peer name v1 netns srv; ip addr add 10.77.0.1/30 dev v0; ip link set v0 up
S="ip netns exec srv"; ip -n srv addr add 10.77.0.2/30 dev v1; ip -n srv link set v1 up; ip -n srv link set lo up; ip -n srv addr add 10.99.99.1/32 dev lo; ip -n srv route add default via 10.77.0.1
# keys and certificates
cd /etc/ipsec.d; q() { "$@" 2>/dev/null; }
q pki --gen --type rsa --size 2048 --outform pem > private/ca.pem
q pki --self --ca --lifetime 30 --in private/ca.pem --type rsa --dn "CN=Test CA" --outform pem > cacerts/ca.pem
for n in "$1" client; do
  q pki --gen --type rsa --size 2048 --outform pem > private/$n.pem; f=serverAuth; [ $n = client ] && f=clientAuth
  q pki --pub --in private/$n.pem --type rsa | q pki --issue --lifetime 30 --cacert cacerts/ca.pem --cakey private/ca.pem --dn "CN=$n" --san "$n" --flag $f --flag ikeIntermediate --outform pem > certs/$n.pem
done
openssl pkcs12 -export -legacy -inkey private/client.pem -in certs/client.pem -certfile cacerts/ca.pem -passout pass:test-only -out $C/client.p12; cp cacerts/ca.pem $C/ca.crt
# IKEv2
# Windows names every root it trusts in its login: more than the 10000 bytes that are taken without this.
printf 'charon {\n  max_packet = 65000\n}\n' > /etc/strongswan.d/lab.conf
cat > /etc/ipsec.conf <<X
config setup
  uniqueids=no
conn dial
  auto=add
  keyexchange=ikev2
  ike=aes256-sha256-modp2048!
  esp=aes256-sha256,aes256-sha1!
  forceencaps=yes
  dpdaction=none
  left=10.77.0.2
  leftid=@$1
  leftcert=$1.pem
  leftsendcert=always
  leftsubnet=0.0.0.0/0
  right=%any
  rightid=%any
  rightauth=pubkey
  rightca="CN=Test CA"
  rightsourceip=10.99.0.0/24
  rightdns=10.99.99.1
X
echo ": RSA \"$1.pem\"" > /etc/ipsec.secrets
nohup $S ipsec start --nofork > /tmp/charon.log 2>&1 &
# WireGuard
a=$(wg genkey); b=$(wg genkey); echo "$a" > /root/wg.key
ip -n srv link add wg0 type wireguard; $S wg set wg0 listen-port 51820 private-key /root/wg.key peer "$(echo "$b" | wg pubkey)" allowed-ips 10.98.0.2/32; ip -n srv addr add 10.98.0.1/24 dev wg0; ip -n srv link set wg0 up
printf '[Interface]\nPrivateKey = %s\nAddress = 10.98.0.2/24\nDNS = 10.99.99.1\nMTU = 1380\n[Peer]\nPublicKey = %s\nAllowedIPs = 0.0.0.0/0\nEndpoint = %s:51820\nPersistentKeepalive = 15\n' "$b" "$(echo "$a" | wg pubkey)" "$2" > $C/wg.conf
# OpenVPN over UDP and TCP
for p in "udp 1194 1" "tcp 1195 2"; do set -- "$1" "$2" $p
  cat > /root/ovpn-$3.conf <<X
dev tun$5
proto ${3/tcp/tcp-server}
port $4
topology subnet
server 10.97.$5.0 255.255.255.0
ca /etc/ipsec.d/cacerts/ca.pem
cert /etc/ipsec.d/certs/$1.pem
key /etc/ipsec.d/private/$1.pem
dh none
keepalive 10 60
duplicate-cn
data-ciphers AES-256-GCM
push "redirect-gateway def1"
push "dhcp-option DNS 10.99.99.1"
verb 3
X
  nohup $S openvpn --config /root/ovpn-$3.conf > /tmp/ovpn-$3.log 2>&1 &
done
{ printf 'client\ndev tun\nnobind\nremote-cert-eku "TLS Web Server Authentication"\ndata-ciphers AES-256-GCM\nverb 3\nconnect-retry 1\nconnect-timeout 10\nmanagement 127.0.0.1 7505\n<ca>\n'; cat cacerts/ca.pem; printf '</ca>\n<cert>\n'; cat certs/client.pem; printf '</cert>\n<key>\n'; cat private/client.pem; printf '</key>\n'; } > $C/ovpn.conf
# TLS on 443 and WebSocket on 8080, both to OpenVPN over TCP; a proxy for sing-box on 9000
nohup $S python3 /root/tls.py server 10.77.0.2 443 127.0.0.1 1195 /etc/ipsec.d/certs/$1.pem /etc/ipsec.d/private/$1.pem > /tmp/tls.log 2>&1 &
nohup $S /root/wstunnel server --restrict-to 127.0.0.1:1195 ws://10.77.0.2:8080 > /tmp/ws.log 2>&1 &
echo '{"log":{"level":"warn"},"inbounds":[{"type":"shadowsocks","listen":"10.77.0.2","listen_port":9000,"method":"aes-256-gcm","password":"test-only"}],"outbounds":[{"type":"direct"}]}' > /root/sb.json
nohup $S /root/sing-box run -c /root/sb.json > /tmp/sb.log 2>&1 &
cat > /root/behind.py <<'P'
# Behind the VPN: one page that says who asks, and a name server that knows one address for every name. On the server itself: a UDP echo.
import http.server, socket, threading
def names():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("10.99.99.1", 53))
    while True:
        q, a = s.recvfrom(2048); end = q.index(b"\0", 12) + 5; one = q[end - 4:end - 2] == b"\0\1"
        s.sendto(q[:2] + b"\x81\x80\0\1" + (b"\0\1" if one else b"\0\0") + b"\0\0\0\0" + q[12:end] + (b"\xc0\x0c\0\1\0\1\0\0\0\5\0\4" + bytes([10, 99, 99, 1]) if one else b""), a)
def echo():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("10.77.0.2", 7777))
    while True: s.sendto(*s.recvfrom(2048))
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path != "/stream": return self.one()
        import time
        self.send_response(200); self.end_headers(); n = 0
        while True: self.wfile.write(b"%011d\n" % n * 1); self.wfile.write(b"x" * 65536); n += 1; time.sleep(0.03)
    def one(self): b = ("you are " + self.client_address[0]).encode(); self.send_response(200); self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
    def log_message(self, *a): pass
for f in names, echo: threading.Thread(target=f, daemon=True).start()
http.server.ThreadingHTTPServer(("", 80), H).serve_forever()
P
nohup $S python3 /root/behind.py > /tmp/behind.log 2>&1 &
# The phone has no way out but the servers: its own traffic must not come back into the tunnel through Windows.
systemctl stop systemd-timesyncd 2>/dev/null || true; ip route del default 2>/dev/null || true; ip route add blackhole 10.99.0.0/16
sleep 5; $S ss -lntup | awk '{print $1,$5,$7}' | grep -v '127.0.0.53'; $S wg show wg0 | head -4
