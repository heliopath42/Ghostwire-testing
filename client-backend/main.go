package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/devlup-labs/Ghostwire/client-backend/coordination"
	"github.com/devlup-labs/Ghostwire/client-backend/firewall"
	"github.com/devlup-labs/Ghostwire/client-backend/nat"
	"github.com/devlup-labs/Ghostwire/client-backend/relay"
	"github.com/devlup-labs/Ghostwire/client-backend/wireguard"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func main() {
	wireguardConfig := flag.String("wg-config", "", "start WireGuard from a local demo config")
	wireguardStatus := flag.String("wg-status", "", "read status for the interface in a local demo config")
	wireguardCleanup := flag.String("wg-cleanup", "", "remove only the demo interface matching a local demo config")
	wireguardValidate := flag.String("wg-validate", "", "validate a local demo config without changing networking")
	wireguardKeygen := flag.String("wg-keygen", "", "generate a new private key file without overwriting an existing file")
	wireguardPublicKey := flag.String("wg-public-key", "", "print only the public key for a protected private-key file")
	flag.Parse()

	selectedModes := 0
	for _, value := range []*string{wireguardConfig, wireguardStatus, wireguardCleanup, wireguardValidate, wireguardKeygen, wireguardPublicKey} {
		if *value != "" {
			selectedModes++
		}
	}
	if selectedModes > 1 {
		log.Fatal("choose only one WireGuard demo/keygen flag")
	}
	if *wireguardConfig != "" {
		if err := runWireGuardDemo(*wireguardConfig); err != nil {
			log.Fatal(err)
		}
		return
	}
	if *wireguardStatus != "" {
		if err := showWireGuardStatus(*wireguardStatus); err != nil {
			log.Fatal(err)
		}
		return
	}
	if *wireguardCleanup != "" {
		if err := cleanupWireGuardDemo(*wireguardCleanup); err != nil {
			log.Fatal(err)
		}
		return
	}
	if *wireguardValidate != "" {
		if err := validateWireGuardDemoConfig(*wireguardValidate); err != nil {
			log.Fatal(err)
		}
		return
	}
	if *wireguardKeygen != "" {
		if err := generatePrivateKeyFile(*wireguardKeygen); err != nil {
			log.Fatal(err)
		}
		return
	}
	if *wireguardPublicKey != "" {
		key, err := loadPrivateKey(*wireguardPublicKey)
		if err != nil {
			log.Fatal(err)
		}
		fmt.Println(key.PublicKey().String())
		return
	}

	if err := runCoordinationAgent(); err != nil {
		log.Fatal(err)
	}
}

func generatePrivateKeyFile(filename string) error {
	key, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		return fmt.Errorf("generating WireGuard private key: %w", err)
	}
	file, err := os.OpenFile(filename, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("creating private key file without overwriting: %w", err)
	}
	if _, err := fmt.Fprintln(file, key.String()); err != nil {
		file.Close()
		return fmt.Errorf("writing private key file: %w", err)
	}
	if err := file.Sync(); err != nil {
		file.Close()
		return fmt.Errorf("syncing private key file: %w", err)
	}
	if err := file.Close(); err != nil {
		return fmt.Errorf("closing private key file: %w", err)
	}
	if err := os.Chmod(filename, 0o600); err != nil {
		return fmt.Errorf("setting private key permissions: %w", err)
	}
	publicKey := key.PublicKey()
	fmt.Println(publicKey.String())
	return nil
}

func runCoordinationAgent() error {
	deviceID := os.Getenv("GHOSTWIRE_DEVICE_ID")
	refreshTokenPath := os.Getenv("GHOSTWIRE_REFRESH_TOKEN_FILE")
	virtualIP := os.Getenv("GHOSTWIRE_GW_IP")
	privateKeyPath := os.Getenv("GHOSTWIRE_WG_PRIVATE_KEY_FILE")
	if deviceID == "" || refreshTokenPath == "" || virtualIP == "" || privateKeyPath == "" {
		return fmt.Errorf("GHOSTWIRE_DEVICE_ID, GHOSTWIRE_REFRESH_TOKEN_FILE, GHOSTWIRE_GW_IP, and GHOSTWIRE_WG_PRIVATE_KEY_FILE are required")
	}
	serverURL := os.Getenv("GHOSTWIRE_COORDINATION_URL")
	if serverURL == "" {
		serverURL = "http://127.0.0.1:8000"
	}
	serverURL = strings.TrimRight(serverURL, "/")
	refreshToken, err := loadPrivateCredential(refreshTokenPath)
	if err != nil {
		return fmt.Errorf("loading refresh token: %w", err)
	}
	session, err := coordination.RefreshSession(serverURL, deviceID, refreshToken)
	if err != nil {
		return err
	}
	accessToken, refreshToken := session.AccessToken, session.RefreshToken
	if err := writePrivateCredential(refreshTokenPath, refreshToken); err != nil {
		return fmt.Errorf("persisting rotated refresh token: %w", err)
	}

	privateKey, err := loadPrivateKey(privateKeyPath)
	if err != nil {
		return err
	}
	tunnelAddress, err := parseTunnelAddress(virtualIP)
	if err != nil {
		return err
	}
	listenPort, err := configuredPort("GHOSTWIRE_WG_LISTEN_PORT", 51820)
	if err != nil {
		return err
	}
	natBindAddress := os.Getenv("GHOSTWIRE_NAT_BIND_ADDRESS")
	if natBindAddress == "" {
		natBindAddress = ":0"
	}
	proxy, err := nat.NewProxy("127.0.0.1:0", natBindAddress, net.JoinHostPort("127.0.0.1", strconv.Itoa(listenPort)), nil)
	if err != nil {
		return err
	}
	defer proxy.Close()
	publicEndpoint, usedSTUN, err := discoverOrOverrideEndpoint(proxy, "stun.l.google.com:19302")
	if err != nil {
		if os.Getenv("GHOSTWIRE_WG_ENDPOINT") != "" {
			return err
		}
		log.Printf("[NAT] STUN discovery failed; continuing without a direct endpoint so relay-only connectivity can be used: %v", err)
		publicEndpoint = nil
	}
	log.Printf("[NAT] Local proxy endpoint: %s", proxy.LocalAddr())
	if publicEndpoint == nil {
		log.Printf("[NAT] No public UDP endpoint is available; direct NAT traversal is disabled")
	} else if usedSTUN {
		log.Printf("[NAT] External endpoint discovered: %s", publicEndpoint)
	} else {
		log.Printf("[NAT] Using explicit test endpoint override: %s (STUN skipped)", publicEndpoint)
	}
	proxy.Start()

	interfaceName := os.Getenv("GHOSTWIRE_WG_INTERFACE")
	if interfaceName == "" {
		interfaceName = demoInterfaceName(deviceID)
	}
	if _, err := exec.LookPath("conntrack"); err != nil {
		return fmt.Errorf("conntrack utility is required for safe policy revocation; install conntrack-tools: %w", err)
	}
	manager, err := wireguard.New(wireguard.Config{
		InterfaceName: interfaceName,
		PrivateKey:    privateKey,
		ListenPort:    listenPort,
		GhostwireIP:   tunnelAddress,
	})
	if err != nil {
		return err
	}
	if err := manager.Up(); err != nil {
		manager.Close()
		return err
	}
	fw, err := firewall.New(interfaceName, tunnelAddress.IP.String())
	if err != nil {
		manager.Close()
		return fmt.Errorf("starting Ghostwire firewall enforcement (install nftables and conntrack): %w", err)
	}
	if err := fw.Reconcile(context.Background(), nil); err != nil {
		if closeErr := manager.Close(); closeErr == nil {
			fw.Close(context.Background())
		} else {
			log.Printf("failed to close WireGuard after firewall setup error; leaving firewall in place: %v", closeErr)
		}
		return fmt.Errorf("installing fail-closed Ghostwire firewall: %w", err)
	}
	defer func() {
		_ = fw.Reconcile(context.Background(), nil)
		if err := manager.Close(); err != nil {
			log.Printf("failed to close WireGuard; leaving fail-closed firewall in place: %v", err)
			return
		}
		if err := fw.Close(context.Background()); err != nil {
			log.Printf("firewall cleanup failed: %v", err)
		}
	}()
	log.Printf("device %s started WireGuard interface %s at %s", deviceID, interfaceName, tunnelAddress.String())

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	refreshTicker := time.NewTicker(12 * time.Hour)
	defer refreshTicker.Stop()
	activePeers := make(map[string]managedPeer)
	checkinEndpoint := ""
	checkinPort := listenPort
	if publicEndpoint != nil {
		checkinEndpoint = publicEndpoint.String()
		checkinPort = publicEndpoint.Port
	}
	refresh := func() {
		if err := refreshPeers(manager, fw, proxy, activePeers, serverURL, deviceID, accessToken, virtualIP, checkinEndpoint, checkinPort, privateKey.PublicKey()); err != nil {
			log.Printf("peer refresh failed: %v", err)
			var statusErr *coordination.HTTPStatusError
			if errors.As(err, &statusErr) && (statusErr.StatusCode == 401 || statusErr.StatusCode == 403) {
				// A revoked account/device must not keep stale peers in the kernel.
				for key, peer := range activePeers {
					if removeErr := manager.RemovePeer(peer.config); removeErr != nil {
						log.Printf("failed to remove peer %s after authorization denial: %v", key, removeErr)
					}
					if peer.relayClient != nil {
						_ = peer.relayClient.Close()
					}
					if peer.proxy != nil {
						_ = peer.proxy.Close()
					}
					delete(activePeers, key)
				}
				proxy.SetRelayEnabled(false)
				proxy.AttachRelay(nil)
				proxy.UpdatePeer(nil)
				if err := fw.Reconcile(context.Background(), nil); err != nil {
					log.Printf("failed to clear firewall peer authorization: %v", err)
				}
			}
		}
	}
	refresh()
	for {
		select {
		case <-ctx.Done():
			log.Printf("stopping WireGuard interface %s", interfaceName)
			for _, peer := range activePeers {
				if peer.relayClient != nil {
					_ = peer.relayClient.Close()
				}
				if peer.proxy != nil {
					_ = peer.proxy.Close()
				}
			}
			return nil
		case <-ticker.C:
			refresh()
		case <-refreshTicker.C:
			next, err := coordination.RefreshSession(serverURL, deviceID, refreshToken)
			if err != nil {
				log.Printf("device session refresh failed: %v", err)
				continue
			}
			accessToken, refreshToken = next.AccessToken, next.RefreshToken
			if err := writePrivateCredential(refreshTokenPath, refreshToken); err != nil {
				log.Printf("failed to persist rotated refresh token: %v", err)
			}
		}
	}
}

func loadPrivateCredential(filename string) (string, error) {
	info, err := os.Lstat(filename)
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 {
		return "", fmt.Errorf("credential file must be regular and have no group/other permissions")
	}
	data, err := os.ReadFile(filename)
	if err != nil {
		return "", err
	}
	value := strings.TrimSpace(string(data))
	if value == "" {
		return "", fmt.Errorf("credential file is empty")
	}
	return value, nil
}

func writePrivateCredential(filename, value string) error {
	dir := filepath.Dir(filename)
	temp, err := os.CreateTemp(dir, ".ghostwire-refresh-*")
	if err != nil {
		return err
	}
	tempName := temp.Name()
	defer os.Remove(tempName)
	if err := temp.Chmod(0o600); err != nil {
		temp.Close()
		return err
	}
	if _, err := temp.WriteString(value + "\n"); err != nil {
		temp.Close()
		return err
	}
	if err := temp.Sync(); err != nil {
		temp.Close()
		return err
	}
	if err := temp.Close(); err != nil {
		return err
	}
	return os.Rename(tempName, filename)
}

func discoverOrOverrideEndpoint(proxy *nat.Proxy, stunServer string) (*net.UDPAddr, bool, error) {
	if override := os.Getenv("GHOSTWIRE_WG_ENDPOINT"); override != "" {
		endpoint, err := parsePeerEndpoint(override)
		if err != nil {
			return nil, false, fmt.Errorf("invalid GHOSTWIRE_WG_ENDPOINT: %w", err)
		}
		local := proxy.PublicAddr()
		if local == nil || local.Port != endpoint.Port {
			return nil, false, fmt.Errorf("GHOSTWIRE_WG_ENDPOINT port must match the NAT socket port")
		}
		return endpoint, false, nil
	}
	log.Printf("[NAT] Discovering external endpoint...")
	endpoint, err := proxy.DiscoverPublicAddr(stunServer)
	if err != nil {
		return nil, false, fmt.Errorf("STUN endpoint discovery failed: %w", err)
	}
	return endpoint, true, nil
}

// discoverPeerProxyEndpoint preserves the explicit test endpoint host while
// using this peer's independent UDP port. Ordinary operation still uses STUN.
func discoverPeerProxyEndpoint(proxy *nat.Proxy, stunServer string) (*net.UDPAddr, error) {
	if override := os.Getenv("GHOSTWIRE_WG_ENDPOINT"); override != "" {
		base, err := parsePeerEndpoint(override)
		if err != nil {
			return nil, fmt.Errorf("invalid GHOSTWIRE_WG_ENDPOINT: %w", err)
		}
		local := proxy.PublicAddr()
		if local == nil {
			return nil, fmt.Errorf("peer proxy UDP socket is unavailable")
		}
		return &net.UDPAddr{IP: base.IP, Port: local.Port}, nil
	}
	return proxy.DiscoverPublicAddr(stunServer)
}

type managedPeer struct {
	deviceID         string
	config           wireguard.PeerConfig
	proxy            *nat.Proxy
	publicEndpoint   string
	remoteEndpoint   string
	punchAttempts    int
	lastPunch        time.Time
	lastHandshake    time.Time
	directStartedAt  time.Time
	relayConfig      *coordination.RelayConfig
	relayClient      *relay.Client
	relayConnectedAt time.Time
	directConfirmed  bool
	ingress          firewall.Flow
	egress           firewall.Flow
}

const wireGuardHandshakeFreshness = 3 * time.Minute
const relayTicketReconnectInterval = 60 * time.Second

func shouldUseRelay(directUsable bool, directStartedAt, now time.Time, timeout time.Duration) bool {
	return !directUsable && !directStartedAt.IsZero() && now.Sub(directStartedAt) >= timeout
}

func sameRelaySession(a, b *coordination.RelayConfig) bool {
	return a == nil && b == nil || a != nil && b != nil && a.RelayID == b.RelayID && a.Endpoint == b.Endpoint && a.SessionID == b.SessionID
}

func configuredRelayFallbackTimeout() time.Duration {
	v := strings.TrimSpace(os.Getenv("GHOSTWIRE_RELAY_FALLBACK_TIMEOUT"))
	if v == "" {
		return 30 * time.Second
	}
	d, err := time.ParseDuration(v)
	if err != nil || d < 5*time.Second || d > 10*time.Minute {
		return 30 * time.Second
	}
	return d
}

func refreshPeers(manager *wireguard.Manager, fw *firewall.Manager, proxy *nat.Proxy, active map[string]managedPeer, serverURL, deviceID, accessToken, virtualIP, endpoint string, endpointPort int, publicKey wgtypes.Key) error {
	type provisionalPeer struct {
		key   string
		proxy *nat.Proxy
	}
	createdProxies := []provisionalPeer{}
	committed := false
	defer func() {
		if committed {
			return
		}
		for _, candidate := range createdProxies {
			if current, ok := active[candidate.key]; ok && current.proxy == candidate.proxy {
				_ = manager.RemovePeer(current.config)
				delete(active, candidate.key)
			}
			_ = candidate.proxy.Close()
		}
	}()
	if endpoint == "" {
		log.Printf("[NAT] No public endpoint to report; checking in for relay-capable peer discovery")
	} else {
		log.Printf("[NAT] Reporting endpoint to coordination server: %s", endpoint)
	}
	request := coordination.CheckinRequest{
		DeviceID:      deviceID,
		GwIp:          virtualIP,
		GwPort:        endpointPort,
		PublicIp:      endpoint,
		PublicKey:     append([]byte(nil), publicKey[:]...),
		IsHealthy:     true,
		AccessToken:   accessToken,
		PeerEndpoints: make(map[string]string, len(active)),
	}
	for _, peer := range active {
		if peer.publicEndpoint != "" {
			request.PeerEndpoints[peer.deviceID] = peer.publicEndpoint
		}
	}
	if _, err := coordination.Checkin(serverURL, request); err != nil {
		return err
	}
	peerResponse, err := coordination.FetchPeers(serverURL, accessToken)
	if err != nil {
		return err
	}
	if peerResponse.DeviceID != deviceID {
		return fmt.Errorf("peer response device ID does not match this agent")
	}
	if len(peerResponse.Peers) > 256 {
		return fmt.Errorf("coordination server returned more than the configured 256-peer limit")
	}

	desired := make(map[string]managedPeer)
	for _, peer := range peerResponse.Peers {
		if !peer.Online || (peer.Endpoint == "" && peer.Relay == nil) {
			continue
		}
		var remoteEndpoint *net.UDPAddr
		if peer.Endpoint != "" {
			remoteEndpoint, err = parsePeerEndpoint(peer.Endpoint)
			if err != nil {
				return fmt.Errorf("invalid endpoint for peer %s: %w", peer.DeviceID, err)
			}
		}
		if len(peer.PublicKey) != wgtypes.KeyLen {
			return fmt.Errorf("invalid public key for peer %s", peer.DeviceID)
		}
		var publicKey wgtypes.Key
		copy(publicKey[:], peer.PublicKey)
		key := publicKey.String()
		if _, alreadySeen := desired[key]; alreadySeen {
			return fmt.Errorf("duplicate online peer key %s", key)
		}
		previous, exists := active[key]
		peerProxy := previous.proxy
		publicCandidate := previous.publicEndpoint
		if peerProxy == nil {
			listenPort, portErr := configuredPort("GHOSTWIRE_WG_LISTEN_PORT", 51820)
			if portErr != nil {
				return portErr
			}
			wgAddress := net.JoinHostPort("127.0.0.1", strconv.Itoa(listenPort))
			natBind := os.Getenv("GHOSTWIRE_NAT_BIND_ADDRESS")
			if natBind == "" {
				natBind = ":0"
			}
			bindHost, _, splitErr := net.SplitHostPort(natBind)
			if splitErr != nil {
				return fmt.Errorf("invalid GHOSTWIRE_NAT_BIND_ADDRESS: %w", splitErr)
			}
			// Every peer proxy needs an independent UDP socket; preserve the
			// configured bind address and let the OS allocate a unique port.
			natBind = net.JoinHostPort(bindHost, "0")
			peerProxy, err = nat.NewProxy("127.0.0.1:0", natBind, wgAddress, &nat.Peer{DeviceID: peer.DeviceID, PublicAddr: remoteEndpoint})
			if err != nil {
				return fmt.Errorf("create NAT proxy for %s: %w", peer.DeviceID, err)
			}
			if candidate, stunErr := discoverPeerProxyEndpoint(peerProxy, "stun.l.google.com:19302"); stunErr == nil {
				publicCandidate = candidate.String()
			} else {
				log.Printf("[NAT] endpoint discovery for %s failed; relay fallback remains available: %v", peer.DeviceID, stunErr)
			}
			peerProxy.Start()
			createdProxies = append(createdProxies, provisionalPeer{key: key, proxy: peerProxy})
		}
		config, err := peerWireGuardConfig(peer, peerProxy.LocalAddr())
		if err != nil {
			if !exists && peerProxy != nil {
				peerProxy.Close()
			}
			return fmt.Errorf("invalid peer configuration for %s: %w", peer.DeviceID, err)
		}
		remoteEndpointString := ""
		if remoteEndpoint != nil {
			remoteEndpointString = remoteEndpoint.String()
		}
		desired[key] = managedPeer{deviceID: peer.DeviceID, config: config, proxy: peerProxy, publicEndpoint: publicCandidate, remoteEndpoint: remoteEndpointString, relayConfig: peer.Relay, ingress: peer.Ingress, egress: peer.Egress}
	}
	// Apply the new authorization state before configuring any new WireGuard
	// peer, so a stale or newly granted route cannot bypass the host policy.
	if fw != nil {
		firewallPeers := make([]firewall.Peer, 0, len(desired))
		for _, peer := range desired {
			if len(peer.config.AllowedIPs) != 1 || peer.config.AllowedIPs[0].IP.To4() == nil {
				return fmt.Errorf("peer %s has invalid tunnel address for firewall", peer.deviceID)
			}
			firewallPeers = append(firewallPeers, firewall.Peer{IP: peer.config.AllowedIPs[0].IP.To4(), Ingress: peer.ingress, Egress: peer.egress})
		}
		if err := fw.Reconcile(context.Background(), firewallPeers); err != nil {
			return fmt.Errorf("enforcing peer access policy: %w", err)
		}
	}
	for key, next := range desired {
		previous, exists := active[key]
		if exists {
			next.proxy = previous.proxy
			next.publicEndpoint = previous.publicEndpoint
			next.directStartedAt = previous.directStartedAt
			next.relayClient = previous.relayClient
			next.relayConnectedAt = previous.relayConnectedAt
			next.lastHandshake = previous.lastHandshake
			if next.directStartedAt.IsZero() {
				next.directStartedAt = time.Now()
			}
		} else {
			next.directStartedAt = time.Now()
		}
		remoteChanged := !exists || previous.remoteEndpoint != next.remoteEndpoint
		if exists && remoteChanged {
			next.directConfirmed = false
			next.directStartedAt = time.Now()
			next.lastHandshake = time.Time{}
			next.proxy.ResetDirectObservation()
		}
		if exists && !sameRelaySession(previous.relayConfig, next.relayConfig) {
			if previous.relayClient != nil {
				_ = previous.relayClient.Close()
			}
			next.relayClient = nil
			next.relayConnectedAt = time.Time{}
			next.proxy.SetRelayEnabled(false)
			next.proxy.AttachRelay(nil)
		}
		if !exists || !samePeerConfig(previous.config, next.config) {
			if err := manager.AddPeer(next.config); err != nil {
				return fmt.Errorf("configuring WireGuard peer %s: %w", key, err)
			}
			log.Printf("[WG] Configured peer %s via local proxy %s", key, next.config.Endpoint)
		}
		if remoteChanged {
			var addr *net.UDPAddr
			if next.remoteEndpoint != "" {
				addr, err = net.ResolveUDPAddr("udp4", next.remoteEndpoint)
				if err != nil {
					return fmt.Errorf("resolving peer %s endpoint: %w", next.deviceID, err)
				}
			}
			next.proxy.UpdatePeer(&nat.Peer{DeviceID: next.deviceID, PublicAddr: addr})
			next.punchAttempts = 0
			next.lastPunch = time.Time{}
			if next.remoteEndpoint == "" {
				log.Printf("[PEER] Peer %s has no direct endpoint; relay will be used", next.deviceID)
			} else {
				log.Printf("[PEER] Peer discovered/endpoint updated: %s at %s", next.deviceID, next.remoteEndpoint)
			}
		}
		active[key] = next
	}
	for key, peer := range active {
		if _, present := desired[key]; present {
			continue
		}
		if err := manager.RemovePeer(peer.config); err != nil {
			return fmt.Errorf("removing changed WireGuard peer %s: %w", key, err)
		}
		if peer.relayClient != nil {
			_ = peer.relayClient.Close()
		}
		if peer.proxy != nil {
			_ = peer.proxy.Close()
		}
		delete(active, key)
	}
	status, err := manager.Status()
	if err != nil {
		return err
	}
	for key, peer := range active {
		p := peer.proxy
		handshake := peerHandshakeTime(status, key)
		if !handshake.IsZero() && handshake.After(peer.lastHandshake) {
			log.Printf("[WG] Handshake established with peer %s", peer.deviceID)
			peer.lastHandshake = handshake
			peer.punchAttempts = 0
		}
		directPacketAt := p.LastDirectHandshakePacket()
		directHandshakeVerified := !directPacketAt.IsZero() && time.Since(directPacketAt) <= wireGuardHandshakeFreshness && !handshake.IsZero() && time.Since(handshake) <= wireGuardHandshakeFreshness && !handshake.Before(directPacketAt.Add(-2*time.Second))
		if directHandshakeVerified {
			peer.directConfirmed = true
		}
		directUsable := peer.directConfirmed && time.Since(p.LastDirectInbound()) <= 90*time.Second
		if directUsable {
			peer.punchAttempts = 0
			p.SetRelayEnabled(false)
			if peer.relayClient != nil {
				_ = peer.relayClient.Close()
				peer.relayClient = nil
				p.AttachRelay(nil)
			}
			active[key] = peer
			continue
		}
		if peer.remoteEndpoint != "" && peer.punchAttempts < 3 && (peer.lastPunch.IsZero() || time.Since(peer.lastPunch) >= 10*time.Second) {
			log.Printf("[NAT] Initiating hole-punch attempt %d/3 to %s", peer.punchAttempts+1, peer.remoteEndpoint)
			if err := p.StartTraversalBurst(12, 250*time.Millisecond); err != nil {
				return err
			}
			peer.punchAttempts++
			peer.lastPunch = time.Now()
		}
		if (peer.remoteEndpoint == "" || shouldUseRelay(directUsable, peer.directStartedAt, time.Now(), configuredRelayFallbackTimeout())) && peer.relayConfig != nil {
			if peer.relayClient == nil || peer.relayClient.Closed() || time.Since(peer.relayConnectedAt) >= relayTicketReconnectInterval {
				client, dialErr := relay.Dial(peer.relayConfig.Endpoint, peer.relayConfig.Ticket)
				if dialErr != nil {
					log.Printf("[RELAY] connection attempt failed: %v", dialErr)
				} else {
					peer.relayClient = client
					peer.relayConnectedAt = time.Now()
					p.AttachRelay(client)
					log.Printf("[RELAY] connected for authorized peer %s", peer.deviceID)
				}
			}
			p.SetRelayEnabled(peer.relayClient != nil && !peer.relayClient.Closed())
		}
		active[key] = peer
	}
	committed = true
	return nil
}

func peerWireGuardConfig(peer coordination.Peer, localProxyEndpoint *net.UDPAddr) (wireguard.PeerConfig, error) {
	if !peer.Online {
		return wireguard.PeerConfig{}, fmt.Errorf("peer is offline")
	}
	if peer.Endpoint == "" && peer.Relay == nil {
		return wireguard.PeerConfig{}, fmt.Errorf("peer has neither a direct endpoint nor an authorized relay")
	}
	if peer.Endpoint != "" {
		if _, err := parsePeerEndpoint(peer.Endpoint); err != nil {
			return wireguard.PeerConfig{}, fmt.Errorf("invalid remote endpoint: %w", err)
		}
	}
	if len(peer.PublicKey) != wgtypes.KeyLen {
		return wireguard.PeerConfig{}, fmt.Errorf("public key must be %d bytes", wgtypes.KeyLen)
	}
	var publicKey wgtypes.Key
	copy(publicKey[:], peer.PublicKey)
	if publicKey == (wgtypes.Key{}) {
		return wireguard.PeerConfig{}, fmt.Errorf("public key is empty")
	}
	if len(peer.AllowedIPs) != 1 {
		return wireguard.PeerConfig{}, fmt.Errorf("exactly one allowed tunnel IP is required")
	}
	allowedIP, allowedNetwork, err := net.ParseCIDR(peer.AllowedIPs[0])
	if err != nil {
		return wireguard.PeerConfig{}, fmt.Errorf("invalid allowed IP: %w", err)
	}
	maskBits, addressBits := allowedNetwork.Mask.Size()
	peerIP := net.ParseIP(peer.VirtualIP)
	if addressBits != 32 || maskBits != 32 || peerIP == nil || peerIP.To4() == nil || !peerIP.Equal(allowedIP) {
		return wireguard.PeerConfig{}, fmt.Errorf("allowed IP must be the peer virtual IPv4 /32")
	}
	if localProxyEndpoint == nil {
		return wireguard.PeerConfig{}, fmt.Errorf("local NAT proxy endpoint is unavailable")
	}
	keepaliveSeconds := peer.KeepaliveSeconds
	if keepaliveSeconds < 1 || keepaliveSeconds > 65535 {
		return wireguard.PeerConfig{}, fmt.Errorf("invalid persistent keepalive")
	}
	keepalive := time.Duration(keepaliveSeconds) * time.Second
	allowedNetwork.IP = peerIP
	return wireguard.PeerConfig{
		PublicKey:                   publicKey,
		Endpoint:                    localProxyEndpoint,
		AllowedIPs:                  []net.IPNet{*allowedNetwork},
		PersistentKeepaliveInterval: &keepalive,
	}, nil
}

func peerHandshakeTime(status wireguard.Status, publicKey string) time.Time {
	for _, peer := range status.Peers {
		if peer.PublicKey == publicKey {
			if peer.LastHandshakeTime != nil {
				return *peer.LastHandshakeTime
			}
			return time.Time{}
		}
	}
	return time.Time{}
}

func samePeerConfig(left, right wireguard.PeerConfig) bool {
	if left.PublicKey != right.PublicKey || left.Endpoint.String() != right.Endpoint.String() || len(left.AllowedIPs) != len(right.AllowedIPs) {
		return false
	}
	for index := range left.AllowedIPs {
		if left.AllowedIPs[index].String() != right.AllowedIPs[index].String() {
			return false
		}
	}
	if left.PersistentKeepaliveInterval == nil || right.PersistentKeepaliveInterval == nil {
		return left.PersistentKeepaliveInterval == right.PersistentKeepaliveInterval
	}
	return *left.PersistentKeepaliveInterval == *right.PersistentKeepaliveInterval
}

func loadPrivateKey(filename string) (wgtypes.Key, error) {
	info, err := os.Lstat(filename)
	if err != nil {
		return wgtypes.Key{}, fmt.Errorf("reading WireGuard private key metadata: %w", err)
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 {
		return wgtypes.Key{}, fmt.Errorf("WireGuard private key file must be regular and have no group/other permissions")
	}
	data, err := os.ReadFile(filename)
	if err != nil {
		return wgtypes.Key{}, fmt.Errorf("reading WireGuard private key: %w", err)
	}
	key, err := wgtypes.ParseKey(strings.TrimSpace(string(data)))
	if err != nil {
		return wgtypes.Key{}, fmt.Errorf("parsing WireGuard private key: %w", err)
	}
	return key, nil
}

func parseTunnelAddress(value string) (net.IPNet, error) {
	if !strings.Contains(value, "/") {
		value += "/32"
	}
	ip, network, err := net.ParseCIDR(value)
	if err != nil {
		return net.IPNet{}, fmt.Errorf("invalid GHOSTWIRE_GW_IP: %w", err)
	}
	maskBits, addressBits := network.Mask.Size()
	if addressBits != 32 || maskBits != 32 || ip.To4() == nil {
		return net.IPNet{}, fmt.Errorf("GHOSTWIRE_GW_IP must be an IPv4 /32")
	}
	network.IP = ip
	return *network, nil
}

func configuredPort(name string, defaultPort int) (int, error) {
	value := os.Getenv(name)
	if value == "" {
		return defaultPort, nil
	}
	port, err := strconv.Atoi(value)
	if err != nil || port < 1 || port > 65535 {
		return 0, fmt.Errorf("%s must be between 1 and 65535", name)
	}
	return port, nil
}

func demoInterfaceName(deviceID string) string {
	var safe strings.Builder
	for _, char := range strings.ToLower(deviceID) {
		if char >= 'a' && char <= 'z' || char >= '0' && char <= '9' {
			safe.WriteRune(char)
		}
		if safe.Len() == 12 {
			break
		}
	}
	name := "gw-" + safe.String()
	if len(name) < 4 {
		return "gw-device"
	}
	return name
}

func parsePeerEndpoint(value string) (*net.UDPAddr, error) {
	host, portText, err := net.SplitHostPort(value)
	if err != nil {
		return nil, fmt.Errorf("endpoint must be a numeric unicast IPv4 address and valid port")
	}
	ip := net.ParseIP(host)
	port, portErr := strconv.Atoi(portText)
	if ip == nil || ip.To4() == nil || !ip.IsGlobalUnicast() || ip.IsLoopback() || portErr != nil || port < 1 || port > 65535 {
		return nil, fmt.Errorf("endpoint must be a unicast IPv4 address and valid UDP port")
	}
	return &net.UDPAddr{IP: ip.To4(), Port: port}, nil
}

func runWireGuardDemo(configPath string) error {
	config, label, err := wireguard.LoadDemoConfig(configPath)
	if err != nil {
		return err
	}
	manager, err := wireguard.New(config)
	if err != nil {
		return err
	}
	defer manager.Close()
	if err := manager.Up(); err != nil {
		return err
	}
	log.Printf("demo device %s is up on %s at %s", label, config.InterfaceName, config.GhostwireIP.String())
	if err := writeWireGuardStatus(manager); err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	<-ctx.Done()
	log.Printf("stopping demo interface %s", config.InterfaceName)
	return nil
}

func showWireGuardStatus(configPath string) error {
	config, _, err := wireguard.LoadDemoConfig(configPath)
	if err != nil {
		return err
	}
	manager, err := wireguard.New(config)
	if err != nil {
		return err
	}
	defer manager.Close()
	return writeWireGuardStatus(manager)
}

func writeWireGuardStatus(manager *wireguard.Manager) error {
	status, err := manager.Status()
	if err != nil {
		return err
	}
	encoder := json.NewEncoder(os.Stdout)
	encoder.SetIndent("", "  ")
	return encoder.Encode(status)
}

func cleanupWireGuardDemo(configPath string) error {
	config, label, err := wireguard.LoadDemoConfig(configPath)
	if err != nil {
		return err
	}
	if err := wireguard.CleanupInterfaceIfOwned(config.InterfaceName, config.PrivateKey.PublicKey()); err != nil {
		return err
	}
	log.Printf("demo interface %s for %s is absent", config.InterfaceName, label)
	return nil
}

func validateWireGuardDemoConfig(configPath string) error {
	config, label, err := wireguard.LoadDemoConfig(configPath)
	if err != nil {
		return err
	}
	fmt.Printf("valid demo config for %s: interface=%s local=%s listenPort=%d peer=%s endpoint=%s\n",
		label,
		config.InterfaceName,
		config.GhostwireIP.String(),
		config.ListenPort,
		config.Peers[0].AllowedIPs[0].String(),
		config.Peers[0].Endpoint.String(),
	)
	return nil
}
