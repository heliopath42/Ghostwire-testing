//go:build linux

package wireguard

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/vishvananda/netlink"
	"golang.zx2c4.com/wireguard/wgctrl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

const demoSubnet = "10.77.0.0/24"

type demoFileConfig struct {
	DeviceLabel                string `json:"deviceLabel"`
	InterfaceName              string `json:"interfaceName"`
	PrivateKeyFile             string `json:"privateKeyFile"`
	ListenPort                 int    `json:"listenPort"`
	TunnelAddress              string `json:"tunnelAddress"`
	PeerPublicKey              string `json:"peerPublicKey"`
	PeerEndpoint               string `json:"peerEndpoint"`
	PeerAllowedIP              string `json:"peerAllowedIp"`
	PersistentKeepaliveSeconds int    `json:"persistentKeepaliveSeconds"`
}

type Status struct {
	InterfaceName string       `json:"interfaceName"`
	PublicKey     string       `json:"publicKey"`
	ListenPort    int          `json:"listenPort"`
	Peers         []PeerStatus `json:"peers"`
}

type PeerStatus struct {
	PublicKey         string     `json:"publicKey"`
	Endpoint          string     `json:"endpoint,omitempty"`
	AllowedIPs        []string   `json:"allowedIPs"`
	LastHandshakeTime *time.Time `json:"lastHandshakeTime,omitempty"`
	ReceiveBytes      int64      `json:"receiveBytes"`
	TransmitBytes     int64      `json:"transmitBytes"`
}

// LoadDemoConfig reads a demo JSON file and a separately protected private key.
// Relative private-key paths are resolved relative to the JSON file.
func LoadDemoConfig(filename string) (Config, string, error) {
	var result Config
	contents, err := os.ReadFile(filename)
	if err != nil {
		return result, "", fmt.Errorf("reading demo config: %w", err)
	}

	decoder := json.NewDecoder(bytes.NewReader(contents))
	decoder.DisallowUnknownFields()
	var raw demoFileConfig
	if err := decoder.Decode(&raw); err != nil {
		return result, "", fmt.Errorf("decoding demo config: %w", err)
	}
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		return result, "", errors.New("demo config must contain exactly one JSON object")
	}

	if raw.DeviceLabel == "" {
		return result, "", errors.New("deviceLabel is required")
	}
	if !strings.HasPrefix(raw.InterfaceName, "gw-demo-") || len(raw.InterfaceName) > 15 {
		return result, "", errors.New("interfaceName must start with gw-demo- and be at most 15 characters")
	}
	if raw.ListenPort < 1 || raw.ListenPort > 65535 {
		return result, "", errors.New("listenPort must be between 1 and 65535")
	}

	tunnelIP, err := parseDemoTunnelIP(raw.TunnelAddress)
	if err != nil {
		return result, "", fmt.Errorf("invalid tunnelAddress: %w", err)
	}
	peerAllowedIP, err := parseDemoTunnelIP(raw.PeerAllowedIP)
	if err != nil {
		return result, "", fmt.Errorf("invalid peerAllowedIp: %w", err)
	}
	if tunnelIP.IP.Equal(peerAllowedIP.IP) {
		return result, "", errors.New("tunnelAddress and peerAllowedIp must be different")
	}

	peerEndpoint, err := parseDemoEndpoint(raw.PeerEndpoint)
	if err != nil {
		return result, "", fmt.Errorf("invalid peerEndpoint: %w", err)
	}
	peerPublicKey, err := wgtypes.ParseKey(raw.PeerPublicKey)
	if err != nil {
		return result, "", fmt.Errorf("invalid peerPublicKey: %w", err)
	}

	configPath, err := filepath.Abs(filename)
	if err != nil {
		return result, "", fmt.Errorf("resolving demo config path: %w", err)
	}
	privateKeyPath := raw.PrivateKeyFile
	if !filepath.IsAbs(privateKeyPath) {
		privateKeyPath = filepath.Join(filepath.Dir(configPath), privateKeyPath)
	}
	privateKeyPath, err = filepath.Abs(privateKeyPath)
	if err != nil {
		return result, "", fmt.Errorf("resolving private key path: %w", err)
	}
	keyInfo, err := os.Lstat(privateKeyPath)
	if err != nil {
		return result, "", fmt.Errorf("reading private key file metadata: %w", err)
	}
	if !keyInfo.Mode().IsRegular() || keyInfo.Mode().Perm()&0o077 != 0 {
		return result, "", errors.New("private key file must be regular and have no group/other permissions")
	}
	keyBytes, err := os.ReadFile(privateKeyPath)
	if err != nil {
		return result, "", fmt.Errorf("reading private key file: %w", err)
	}
	privateKey, err := wgtypes.ParseKey(strings.TrimSpace(string(keyBytes)))
	if err != nil {
		return result, "", fmt.Errorf("parsing private key file: %w", err)
	}
	if privateKey.PublicKey() == peerPublicKey {
		return result, "", errors.New("peerPublicKey must not be this device's own public key")
	}

	keepaliveSeconds := raw.PersistentKeepaliveSeconds
	if keepaliveSeconds == 0 {
		keepaliveSeconds = 25
	}
	if keepaliveSeconds < 1 || keepaliveSeconds > 65535 {
		return result, "", errors.New("persistentKeepaliveSeconds must be between 1 and 65535")
	}
	keepalive := time.Duration(keepaliveSeconds) * time.Second

	result = Config{
		InterfaceName: raw.InterfaceName,
		PrivateKey:    privateKey,
		ListenPort:    raw.ListenPort,
		GhostwireIP:   tunnelIP,
		Peers: []PeerConfig{{
			PublicKey:                   peerPublicKey,
			Endpoint:                    peerEndpoint,
			AllowedIPs:                  []net.IPNet{peerAllowedIP},
			PersistentKeepaliveInterval: &keepalive,
		}},
	}
	if err := result.validate(); err != nil {
		return Config{}, "", err
	}
	return result, raw.DeviceLabel, nil
}

func parseDemoTunnelIP(value string) (net.IPNet, error) {
	ip, network, err := net.ParseCIDR(value)
	if err != nil {
		return net.IPNet{}, err
	}
	maskBits, addressBits := network.Mask.Size()
	_, subnet, _ := net.ParseCIDR(demoSubnet)
	if addressBits != 32 || maskBits != 32 || !subnet.Contains(ip) {
		return net.IPNet{}, fmt.Errorf("address must be an IPv4 /32 inside %s", demoSubnet)
	}
	network.IP = ip
	return *network, nil
}

func parseDemoEndpoint(value string) (*net.UDPAddr, error) {
	host, portText, err := net.SplitHostPort(value)
	if err != nil {
		return nil, err
	}
	ip := net.ParseIP(host)
	if ip == nil || ip.To4() == nil || !ip.IsGlobalUnicast() {
		return nil, errors.New("endpoint host must be a specific unicast IPv4 address")
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 {
		return nil, errors.New("endpoint port must be between 1 and 65535")
	}
	return &net.UDPAddr{IP: ip.To4(), Port: port}, nil
}

func (m *Manager) Status() (Status, error) {
	var status Status
	if m.closed {
		return status, ErrClosed
	}
	device, err := m.client.Device(m.cfg.InterfaceName)
	if err != nil {
		return status, fmt.Errorf("wireguard: reading interface status: %w", err)
	}
	status = Status{
		InterfaceName: device.Name,
		PublicKey:     device.PublicKey.String(),
		ListenPort:    device.ListenPort,
		Peers:         make([]PeerStatus, 0, len(device.Peers)),
	}
	for _, peer := range device.Peers {
		peerStatus := PeerStatus{
			PublicKey:     peer.PublicKey.String(),
			ReceiveBytes:  peer.ReceiveBytes,
			TransmitBytes: peer.TransmitBytes,
			AllowedIPs:    make([]string, 0, len(peer.AllowedIPs)),
		}
		if !peer.LastHandshakeTime.IsZero() {
			lastHandshake := peer.LastHandshakeTime
			peerStatus.LastHandshakeTime = &lastHandshake
		}
		if peer.Endpoint != nil {
			peerStatus.Endpoint = peer.Endpoint.String()
		}
		for _, allowedIP := range peer.AllowedIPs {
			peerStatus.AllowedIPs = append(peerStatus.AllowedIPs, allowedIP.String())
		}
		status.Peers = append(status.Peers, peerStatus)
	}
	return status, nil
}

// CleanupInterfaceIfOwned deletes only a WireGuard interface whose public key
// matches the private key in the supplied demo config. It does not touch routes,
// interfaces, or firewall rules that belong to anything else.
func CleanupInterfaceIfOwned(interfaceName string, expectedPublicKey wgtypes.Key) error {
	links, err := netlink.LinkList()
	if err != nil {
		return fmt.Errorf("listing network interfaces: %w", err)
	}
	var link netlink.Link
	for _, candidate := range links {
		if candidate.Attrs().Name == interfaceName {
			link = candidate
			break
		}
	}
	if link == nil {
		return nil
	}
	if link.Type() != "wireguard" {
		return fmt.Errorf("refusing to delete %q: it is not a WireGuard interface", interfaceName)
	}
	client, err := wgctrl.New()
	if err != nil {
		return fmt.Errorf("opening WireGuard control interface: %w", err)
	}
	defer client.Close()
	device, err := client.Device(interfaceName)
	if err != nil {
		return fmt.Errorf("reading WireGuard interface: %w", err)
	}
	if device.PublicKey != expectedPublicKey {
		return fmt.Errorf("refusing to delete %q: its public key does not match this demo config", interfaceName)
	}
	if err := netlink.LinkDel(link); err != nil {
		return fmt.Errorf("deleting owned WireGuard interface %q: %w", interfaceName, err)
	}
	return nil
}
