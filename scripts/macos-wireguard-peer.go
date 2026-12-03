package main

import (
	"crypto/ecdh"
	"crypto/rand"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

type localBind struct {
	mu     sync.Mutex
	socket *net.UDPConn
}

func (b *localBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(port)})
	if err != nil {
		return nil, 0, err
	}
	b.mu.Lock()
	b.socket = socket
	b.mu.Unlock()
	receive := func(packets [][]byte, sizes []int, endpoints []conn.Endpoint) (int, error) {
		n, addr, err := socket.ReadFromUDPAddrPort(packets[0])
		if err != nil {
			return 0, err
		}
		sizes[0] = n
		endpoints[0] = &conn.StdNetEndpoint{AddrPort: addr}
		return 1, nil
	}
	return []conn.ReceiveFunc{receive}, uint16(socket.LocalAddr().(*net.UDPAddr).Port), nil
}

func (b *localBind) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.socket == nil {
		return nil
	}
	err := b.socket.Close()
	b.socket = nil
	return err
}

func (*localBind) SetMark(uint32) error { return nil }
func (*localBind) BatchSize() int       { return 1 }
func (*localBind) ParseEndpoint(address string) (conn.Endpoint, error) {
	return (&conn.StdNetBind{}).ParseEndpoint(address)
}

func (b *localBind) Send(packets [][]byte, endpoint conn.Endpoint) error {
	address := endpoint.(*conn.StdNetEndpoint).AddrPort
	b.mu.Lock()
	socket := b.socket
	b.mu.Unlock()
	if socket == nil {
		return net.ErrClosed
	}
	for _, packet := range packets {
		if _, err := socket.WriteToUDPAddrPort(packet, address); err != nil {
			return err
		}
	}
	return nil
}

func check(err error) {
	if err != nil {
		log.Fatal(err)
	}
}

func main() {
	dir := os.Args[2]
	logger := device.NewLogger(device.LogLevelError, "")
	switch os.Args[1] {
	case "peer":
		key, err := ecdh.X25519().GenerateKey(rand.Reader)
		check(err)
		client, err := ecdh.X25519().GenerateKey(rand.Reader)
		check(err)
		config := fmt.Sprintf("private_key=%x\npublic_key=%x\nallowed_ip=10.77.0.1/32\nendpoint=203.0.113.8:51820\n",
			client.Bytes(), key.PublicKey().Bytes())
		check(os.WriteFile(filepath.Join(dir, "client.conf"), []byte(config), 0600))
		nic, network, err := netstack.CreateNetTUN([]netip.Addr{netip.MustParseAddr("10.77.0.1")}, nil, 1420)
		check(err)
		peer := device.NewDevice(nic, &localBind{}, logger)
		defer peer.Close()
		check(peer.IpcSet(fmt.Sprintf("private_key=%x\nlisten_port=51820\npublic_key=%x\nallowed_ip=10.77.0.2/32\n",
			key.Bytes(), client.PublicKey().Bytes())))
		check(peer.Up())
		listener, err := network.ListenTCP(&net.TCPAddr{Port: 8080})
		check(err)
		server := &http.Server{ReadHeaderTimeout: time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			fmt.Fprintln(w, "kite-local-wireguard")
		})}
		fmt.Println("local WireGuard peer ready")
		check(server.Serve(listener))
	case "client":
		nic, err := tun.CreateTUN("utun", 1420)
		check(err)
		client := device.NewDevice(nic, conn.NewDefaultBind(), logger)
		defer client.Close()
		config, err := os.ReadFile(filepath.Join(dir, "client.conf"))
		check(err)
		check(client.IpcSet(string(config)))
		check(client.Up())
		name, err := nic.Name()
		check(err)
		fmt.Println(name)
		<-client.Wait()
	default:
		log.Fatal("expected peer or client")
	}
}
