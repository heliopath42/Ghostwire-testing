package nat

import (
	"net"
	"testing"
	"time"
)

func TestStartTraversalSendsPunchPacket(t *testing.T) {
	receiver, err := net.ListenUDP("udp", &net.UDPAddr{
		IP:   net.ParseIP("127.0.0.1"),
		Port: 0,
	})
	if err != nil {
		t.Fatalf("failed to create UDP receiver: %v", err)
	}
	defer receiver.Close()

	p, err := NewProxy(
		"127.0.0.1:0",
		"127.0.0.1:0",
		"127.0.0.1:51820",
		&Peer{
			DeviceID:   "device-b",
			PublicAddr: receiver.LocalAddr().(*net.UDPAddr),
		},
	)
	if err != nil {
		t.Fatalf("NewProxy() returned error: %v", err)
	}
	defer p.Close()

	if err := p.StartTraversal(); err != nil {
		t.Fatalf("StartTraversal() returned error: %v", err)
	}

	if err := receiver.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatalf("failed to set read deadline: %v", err)
	}

	buffer := make([]byte, 1024)
	n, _, err := receiver.ReadFromUDP(buffer)
	if err != nil {
		t.Fatalf("did not receive punch packet: %v", err)
	}

	if got := string(buffer[:n]); got != "ghostwire-punch" {
		t.Fatalf("unexpected punch packet: %q", got)
	}
}

func TestProxyLearnsEndpointFromPeerPunch(t *testing.T) {
	proxyA, err := NewProxy("127.0.0.1:0", "127.0.0.1:0", "127.0.0.1:51820", nil)
	if err != nil {
		t.Fatalf("create proxy A: %v", err)
	}
	defer proxyA.Close()
	proxyB, err := NewProxy("127.0.0.1:0", "127.0.0.1:0", "127.0.0.1:51821", &Peer{DeviceID: "device-a", PublicAddr: proxyA.PublicAddr()})
	if err != nil {
		t.Fatalf("create proxy B: %v", err)
	}
	defer proxyB.Close()
	proxyA.UpdatePeer(&Peer{DeviceID: "device-b", PublicAddr: proxyB.PublicAddr()})
	proxyA.Start()
	proxyB.Start()
	if err := proxyA.StartTraversalBurst(1, 0); err != nil {
		t.Fatalf("send punch packet: %v", err)
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		learned, err := proxyB.PeerAddress()
		if err == nil && learned.String() == proxyA.PublicAddr().String() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("proxy B did not learn A's observed UDP endpoint")
}

func TestProxyForwardsIncomingPeerPacketToWireGuard(t *testing.T) {
	wireGuard, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatalf("listen as WireGuard receiver: %v", err)
	}
	defer wireGuard.Close()
	proxy, err := NewProxy("127.0.0.1:0", "127.0.0.1:0", wireGuard.LocalAddr().String(), nil)
	if err != nil {
		t.Fatalf("create proxy: %v", err)
	}
	defer proxy.Close()
	sender, err := net.DialUDP("udp", nil, proxy.PublicAddr())
	if err != nil {
		t.Fatalf("dial proxy public socket: %v", err)
	}
	defer sender.Close()
	proxy.UpdatePeer(&Peer{DeviceID: "test-peer", PublicAddr: sender.LocalAddr().(*net.UDPAddr)})
	proxy.Start()
	if err := wireGuard.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatalf("set read deadline: %v", err)
	}
	const payload = "encrypted-wireguard-datagram"
	if _, err := sender.Write([]byte(payload)); err != nil {
		t.Fatalf("send datagram to proxy: %v", err)
	}
	buffer := make([]byte, 1024)
	n, _, err := wireGuard.ReadFromUDP(buffer)
	if err != nil {
		t.Fatalf("read forwarded datagram: %v", err)
	}
	if string(buffer[:n]) != payload {
		t.Fatalf("forwarded payload = %q, want %q", buffer[:n], payload)
	}
}
