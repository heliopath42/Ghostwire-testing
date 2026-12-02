//go:build linux

package wireguard

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func TestLoadDemoConfig(t *testing.T) {
	directory := t.TempDir()
	privateKey, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatalf("generate private key: %v", err)
	}
	peerKey, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatalf("generate peer key: %v", err)
	}
	privateKeyPath := filepath.Join(directory, "device.key")
	if err := os.WriteFile(privateKeyPath, []byte(privateKey.String()+"\n"), 0o600); err != nil {
		t.Fatalf("write private key: %v", err)
	}

	configPath := filepath.Join(directory, "device.json")
	writeDemoTestConfig(t, configPath, demoFileConfig{
		DeviceLabel:                "A",
		InterfaceName:              "gw-demo-a",
		PrivateKeyFile:             "device.key",
		ListenPort:                 51820,
		TunnelAddress:              "10.77.0.1/32",
		PeerPublicKey:              peerKey.PublicKey().String(),
		PeerEndpoint:               "192.168.1.22:51820",
		PeerAllowedIP:              "10.77.0.2/32",
		PersistentKeepaliveSeconds: 25,
	})

	config, label, err := LoadDemoConfig(configPath)
	if err != nil {
		t.Fatalf("LoadDemoConfig() error: %v", err)
	}
	if label != "A" || config.InterfaceName != "gw-demo-a" {
		t.Fatalf("loaded demo identity = %q/%q", label, config.InterfaceName)
	}
	if config.PrivateKey != privateKey || config.Peers[0].PublicKey != peerKey.PublicKey() {
		t.Fatal("loaded key material does not match the test keys")
	}
	if config.GhostwireIP.String() != "10.77.0.1/32" || config.Peers[0].AllowedIPs[0].String() != "10.77.0.2/32" {
		t.Fatalf("unexpected tunnel addressing: local=%s peer=%s", config.GhostwireIP, config.Peers[0].AllowedIPs[0])
	}
	if config.Peers[0].Endpoint.String() != "192.168.1.22:51820" {
		t.Fatalf("peer endpoint = %s", config.Peers[0].Endpoint)
	}
}

func TestLoadDemoConfigRejectsUnsafeOrInvalidInputs(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*demoFileConfig)
		mode   os.FileMode
	}{
		{
			name: "broad tunnel network",
			mutate: func(config *demoFileConfig) {
				config.PeerAllowedIP = "10.77.0.0/24"
			},
			mode: 0o600,
		},
		{
			name: "non-demo interface name",
			mutate: func(config *demoFileConfig) {
				config.InterfaceName = "wg0"
			},
			mode: 0o600,
		},
		{
			name:   "private key accessible to other users",
			mutate: func(*demoFileConfig) {},
			mode:   0o644,
		},
		{
			name: "non-numeric peer host",
			mutate: func(config *demoFileConfig) {
				config.PeerEndpoint = "peer.local:51820"
			},
			mode: 0o600,
		},
		{
			name: "loopback peer endpoint",
			mutate: func(config *demoFileConfig) {
				config.PeerEndpoint = "127.0.0.1:51820"
			},
			mode: 0o600,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			directory := t.TempDir()
			privateKey, err := wgtypes.GeneratePrivateKey()
			if err != nil {
				t.Fatalf("generate private key: %v", err)
			}
			peerKey, err := wgtypes.GeneratePrivateKey()
			if err != nil {
				t.Fatalf("generate peer key: %v", err)
			}
			keyPath := filepath.Join(directory, "device.key")
			if err := os.WriteFile(keyPath, []byte(privateKey.String()+"\n"), test.mode); err != nil {
				t.Fatalf("write private key: %v", err)
			}
			if err := os.Chmod(keyPath, test.mode); err != nil {
				t.Fatalf("set private key permissions: %v", err)
			}
			config := demoFileConfig{
				DeviceLabel:                "A",
				InterfaceName:              "gw-demo-a",
				PrivateKeyFile:             "device.key",
				ListenPort:                 51820,
				TunnelAddress:              "10.77.0.1/32",
				PeerPublicKey:              peerKey.PublicKey().String(),
				PeerEndpoint:               "192.168.1.22:51820",
				PeerAllowedIP:              "10.77.0.2/32",
				PersistentKeepaliveSeconds: 25,
			}
			test.mutate(&config)
			configPath := filepath.Join(directory, "device.json")
			writeDemoTestConfig(t, configPath, config)

			if _, _, err := LoadDemoConfig(configPath); err == nil {
				t.Fatal("LoadDemoConfig() succeeded for invalid input")
			}
		})
	}
}

func writeDemoTestConfig(t *testing.T, path string, config demoFileConfig) {
	t.Helper()
	data, err := json.Marshal(config)
	if err != nil {
		t.Fatalf("marshal demo config: %v", err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("write demo config: %v", err)
	}
}
