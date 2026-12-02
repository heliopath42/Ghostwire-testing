package main

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/devlup-labs/Ghostwire/client-backend/coordination"
	"github.com/devlup-labs/Ghostwire/client-backend/nat"
	"github.com/devlup-labs/Ghostwire/client-backend/wireguard"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func TestRelayFallbackAfterDirectTimeoutAndDirectRecovery(t *testing.T) {
	now := time.Now()
	started := now.Add(-35 * time.Second)
	timeout := 30 * time.Second
	if shouldUseRelay(false, started, now, timeout) != true {
		t.Fatal("expected relay after unsuccessful direct timeout")
	}
	if shouldUseRelay(false, now.Add(-time.Second), now, timeout) {
		t.Fatal("enabled relay before direct timeout")
	}
	if shouldUseRelay(true, started, now, timeout) {
		t.Fatal("did not prefer a usable direct connection")
	}
}

func TestPeerWireGuardConfig(t *testing.T) {
	privateKey, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	publicKey := privateKey.PublicKey()
	peer := coordination.Peer{
		DeviceID:         "peer-device",
		PublicKey:        append([]byte(nil), publicKey[:]...),
		VirtualIP:        "10.77.0.3",
		Endpoint:         "192.168.10.3:51820",
		AllowedIPs:       []string{"10.77.0.3/32"},
		KeepaliveSeconds: 25,
		Online:           true,
	}
	localProxyEndpoint := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 42000}
	config, err := peerWireGuardConfig(peer, localProxyEndpoint)
	if err != nil {
		t.Fatalf("peerWireGuardConfig() error: %v", err)
	}
	if config.PublicKey != publicKey {
		t.Fatal("converted public key differs")
	}
	if config.Endpoint.String() != localProxyEndpoint.String() {
		t.Fatalf("endpoint = %s", config.Endpoint)
	}
	if len(config.AllowedIPs) != 1 || config.AllowedIPs[0].String() != "10.77.0.3/32" {
		t.Fatalf("allowed IPs = %v", config.AllowedIPs)
	}
	if config.PersistentKeepaliveInterval == nil || config.PersistentKeepaliveInterval.Seconds() != 25 {
		t.Fatalf("keepalive = %v", config.PersistentKeepaliveInterval)
	}
}

func TestPeerWireGuardConfigAllowsRelayOnlyPeer(t *testing.T) {
	privateKey, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	publicKey := privateKey.PublicKey()
	peer := coordination.Peer{
		DeviceID:         "relay-peer",
		PublicKey:        append([]byte(nil), publicKey[:]...),
		VirtualIP:        "10.77.0.3",
		AllowedIPs:       []string{"10.77.0.3/32"},
		KeepaliveSeconds: 25,
		Online:           true,
		Relay:            &coordination.RelayConfig{RelayID: "relay-1", Endpoint: "relay.example:443", Ticket: "short-lived-ticket"},
	}
	localProxy := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 42000}
	config, err := peerWireGuardConfig(peer, localProxy)
	if err != nil {
		t.Fatalf("relay-only peer rejected: %v", err)
	}
	if config.Endpoint.String() != localProxy.String() {
		t.Fatalf("WireGuard endpoint = %s, want local proxy %s", config.Endpoint, localProxy)
	}
}

func TestPeerConfigsSupportIndependentProxyEndpointsForMultiplePeers(t *testing.T) {
	addresses := []string{"10.77.0.11", "10.77.0.12", "10.77.0.13"}
	localPorts := []int{41001, 41002, 41003}
	seen := map[string]bool{}
	for i, ip := range addresses {
		privateKey, err := wgtypes.GeneratePrivateKey()
		if err != nil {
			t.Fatal(err)
		}
		publicKey := privateKey.PublicKey()
		peer := coordination.Peer{DeviceID: fmt.Sprintf("peer-%d", i), PublicKey: append([]byte(nil), publicKey[:]...), VirtualIP: ip, Endpoint: fmt.Sprintf("198.51.100.%d:51820", i+10), AllowedIPs: []string{ip + "/32"}, KeepaliveSeconds: 25, Online: true}
		local := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: localPorts[i]}
		config, err := peerWireGuardConfig(peer, local)
		if err != nil {
			t.Fatalf("peer %d: %v", i, err)
		}
		if config.Endpoint.Port != localPorts[i] || seen[config.Endpoint.String()] {
			t.Fatalf("peer %d did not get an independent proxy endpoint: %s", i, config.Endpoint)
		}
		seen[config.Endpoint.String()] = true
	}
}

func TestGeneratePrivateKeyFileIsPrivateAndDoesNotOverwrite(t *testing.T) {
	path := filepath.Join(t.TempDir(), "device.key")
	if err := generatePrivateKeyFile(path); err != nil {
		t.Fatalf("generatePrivateKeyFile() error: %v", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat private key: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("private key mode = %o, want 600", info.Mode().Perm())
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read private key: %v", err)
	}
	if strings.TrimSpace(string(data)) == "" {
		t.Fatal("private key file is empty")
	}
	if err := generatePrivateKeyFile(path); err == nil {
		t.Fatal("generatePrivateKeyFile() overwrote an existing key")
	}
}

func TestDiscoverOrOverrideEndpointUsesExplicitTestEndpoint(t *testing.T) {
	proxy, err := nat.NewProxy("127.0.0.1:0", "127.0.0.1:0", "127.0.0.1:0", nil)
	if err != nil {
		t.Fatalf("NewProxy() error: %v", err)
	}
	defer proxy.Close()
	endpointOverride := fmt.Sprintf("10.203.0.2:%d", proxy.PublicAddr().Port)
	t.Setenv("GHOSTWIRE_WG_ENDPOINT", endpointOverride)
	endpoint, usedSTUN, err := discoverOrOverrideEndpoint(proxy, "unused.invalid:3478")
	if err != nil {
		t.Fatalf("discoverOrOverrideEndpoint() error: %v", err)
	}
	if usedSTUN || endpoint.String() != endpointOverride {
		t.Fatalf("endpoint=%v usedSTUN=%t", endpoint, usedSTUN)
	}
}

func TestPeerProxyOverrideUsesIndependentSocketPort(t *testing.T) {
	proxy, err := nat.NewProxy("127.0.0.1:0", ":0", "127.0.0.1:0", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer proxy.Close()
	t.Setenv("GHOSTWIRE_WG_ENDPOINT", "10.203.0.2:51820")
	candidate, err := discoverPeerProxyEndpoint(proxy, "unused.invalid:3478")
	if err != nil {
		t.Fatal(err)
	}
	if candidate.IP.String() != "10.203.0.2" || candidate.Port != proxy.PublicAddr().Port {
		t.Fatalf("candidate=%s public-socket=%s", candidate, proxy.PublicAddr())
	}
}

func TestPeerWireGuardConfigRejectsUnsafePeerData(t *testing.T) {
	privateKey, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	publicKey := privateKey.PublicKey()
	base := coordination.Peer{
		PublicKey:        append([]byte(nil), publicKey[:]...),
		VirtualIP:        "10.77.0.3",
		Endpoint:         "192.168.10.3:51820",
		AllowedIPs:       []string{"10.77.0.3/32"},
		KeepaliveSeconds: 25,
		Online:           true,
	}
	tests := []struct {
		name   string
		mutate func(*coordination.Peer)
	}{
		{"offline peer", func(peer *coordination.Peer) { peer.Online = false }},
		{"missing endpoint", func(peer *coordination.Peer) { peer.Endpoint = "" }},
		{"broad allowed IP", func(peer *coordination.Peer) { peer.AllowedIPs = []string{"0.0.0.0/0"} }},
		{"mismatched tunnel IP", func(peer *coordination.Peer) { peer.VirtualIP = "10.77.0.4" }},
		{"loopback endpoint", func(peer *coordination.Peer) { peer.Endpoint = "127.0.0.1:51820" }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			peer := base
			peer.AllowedIPs = append([]string(nil), base.AllowedIPs...)
			test.mutate(&peer)
			if _, err := peerWireGuardConfig(peer, &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 42000}); err == nil {
				t.Fatal("peerWireGuardConfig() accepted unsafe data")
			}
		})
	}
}

func TestSamePeerConfigDetectsEndpointChange(t *testing.T) {
	key, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	allowed := net.IPNet{IP: net.ParseIP("10.77.0.3").To4(), Mask: net.CIDRMask(32, 32)}
	keepalive := 25 * time.Second
	left := wireguard.PeerConfig{
		PublicKey:                   key.PublicKey(),
		Endpoint:                    &net.UDPAddr{IP: net.ParseIP("192.168.10.3"), Port: 51820},
		AllowedIPs:                  []net.IPNet{allowed},
		PersistentKeepaliveInterval: &keepalive,
	}
	right := left
	right.Endpoint = &net.UDPAddr{IP: net.ParseIP("192.168.10.4"), Port: 51820}
	if samePeerConfig(left, right) {
		t.Fatal("endpoint change was not detected")
	}
}
