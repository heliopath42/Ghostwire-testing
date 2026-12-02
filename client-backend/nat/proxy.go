package nat

import (
	"encoding/binary"
	"errors"
	"fmt"
	"log"
	"net"
	"sync"
	"time"

	"github.com/devlup-labs/Ghostwire/client-backend/relay"
)

const punchMessage = "ghostwire-punch"

// Proxy keeps one stable local endpoint for WireGuard while using one public
// UDP socket for STUN discovery, peer punching, and encrypted packet forwarding.
// This implementation deliberately supports one active peer per proxy instance.
type Proxy struct {
	localConn     *net.UDPConn
	publicConn    *net.UDPConn
	wireGuardAddr *net.UDPAddr

	mu                        sync.RWMutex
	peer                      *Peer
	started                   bool
	closed                    bool
	traversalActive           bool
	relayClient               *relay.Client
	relayEnabled              bool
	lastDirectInbound         time.Time
	lastDirectHandshakePacket time.Time
}

func NewProxy(localAddr, publicAddr, wireGuardAddr string, peer *Peer) (*Proxy, error) {
	localUDPAddr, err := net.ResolveUDPAddr("udp", localAddr)
	if err != nil {
		return nil, fmt.Errorf("invalid local address: %w", err)
	}
	localConn, err := net.ListenUDP("udp", localUDPAddr)
	if err != nil {
		return nil, fmt.Errorf("failed to listen locally: %w", err)
	}

	publicUDPAddr, err := net.ResolveUDPAddr("udp", publicAddr)
	if err != nil {
		localConn.Close()
		return nil, fmt.Errorf("invalid public address: %w", err)
	}
	publicConn, err := net.ListenUDP("udp", publicUDPAddr)
	if err != nil {
		localConn.Close()
		return nil, fmt.Errorf("failed to listen publicly: %w", err)
	}

	wgAddr, err := net.ResolveUDPAddr("udp", wireGuardAddr)
	if err != nil {
		localConn.Close()
		publicConn.Close()
		return nil, fmt.Errorf("invalid WireGuard address: %w", err)
	}

	proxy := &Proxy{localConn: localConn, publicConn: publicConn, wireGuardAddr: wgAddr}
	proxy.UpdatePeer(peer)
	return proxy, nil
}

// LocalAddr is the endpoint to configure on the local WireGuard peer. Packets
// sent there are forwarded through publicConn to the learned remote endpoint.
func (p *Proxy) LocalAddr() *net.UDPAddr {
	if p.localConn == nil {
		return nil
	}
	addr, _ := net.ResolveUDPAddr("udp", p.localConn.LocalAddr().String())
	return addr
}

// PublicAddr returns the local socket used for STUN and peer traffic. STUN's
// mapped address is not necessarily the same when a NAT uses endpoint-dependent
// mappings, so treat it as an initial candidate only.
func (p *Proxy) PublicAddr() *net.UDPAddr {
	if p.publicConn == nil {
		return nil
	}
	addr, _ := net.ResolveUDPAddr("udp", p.publicConn.LocalAddr().String())
	return addr
}

func (p *Proxy) Start() {
	p.mu.Lock()
	if p.started || p.closed {
		p.mu.Unlock()
		return
	}
	p.started = true
	p.mu.Unlock()
	go p.forwardToPeer()
	go p.forwardToWireGuard()
}

// AttachRelay connects the relay stream to this proxy's stable WireGuard UDP
// endpoint. Relay packets remain opaque WireGuard datagrams end to end.
func (p *Proxy) AttachRelay(client *relay.Client) {
	p.mu.Lock()
	old := p.relayClient
	p.relayClient = client
	p.mu.Unlock()
	if old != nil && old != client {
		_ = old.Close()
	}
	if client != nil {
		go p.forwardFromRelay(client)
	}
}
func (p *Proxy) SetRelayEnabled(enabled bool) { p.mu.Lock(); p.relayEnabled = enabled; p.mu.Unlock() }
func (p *Proxy) RelayClientClosed() bool {
	p.mu.RLock()
	client := p.relayClient
	p.mu.RUnlock()
	return client == nil || client.Closed()
}
func (p *Proxy) LastDirectInbound() time.Time {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.lastDirectInbound
}

func (p *Proxy) LastDirectHandshakePacket() time.Time {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.lastDirectHandshakePacket
}

func (p *Proxy) ResetDirectObservation() {
	p.mu.Lock()
	p.lastDirectInbound = time.Time{}
	p.lastDirectHandshakePacket = time.Time{}
	p.mu.Unlock()
}

func (p *Proxy) forwardFromRelay(client *relay.Client) {
	for {
		payload, err := client.ReadPacket()
		if err != nil {
			if !errors.Is(err, net.ErrClosed) {
				log.Printf("[RELAY] stream ended: %v", err)
			}
			return
		}
		if _, err := p.localConn.WriteToUDP(payload, p.wireGuardAddr); err != nil {
			log.Printf("[RELAY] forwarding packet to WireGuard failed: %v", err)
			return
		}
	}
}

func (p *Proxy) forwardToPeer() {
	buffer := make([]byte, 65535)
	for {
		n, _, err := p.localConn.ReadFromUDP(buffer)
		if err != nil {
			return
		}
		peer := p.currentPeer()
		if peer == nil || peer.PublicAddr == nil {
			continue
		}
		if _, err := p.publicConn.WriteToUDP(buffer[:n], peer.PublicAddr); err != nil {
			log.Printf("[NAT] forwarding WireGuard packet to peer failed: %v", err)
		}
		p.mu.RLock()
		relayClient, relayEnabled := p.relayClient, p.relayEnabled
		p.mu.RUnlock()
		if relayEnabled && relayClient != nil {
			if err := relayClient.WritePacket(buffer[:n]); err != nil {
				log.Printf("[RELAY] forwarding WireGuard packet failed: %v", err)
				p.SetRelayEnabled(false)
			}
		}
	}
}

func (p *Proxy) forwardToWireGuard() {
	buffer := make([]byte, 65535)
	for {
		n, addr, err := p.publicConn.ReadFromUDP(buffer)
		if err != nil {
			return
		}
		peer := p.currentPeer()
		if peer == nil || peer.PublicAddr == nil || !peer.PublicAddr.IP.Equal(addr.IP) {
			continue
		}
		if n == len(punchMessage) && string(buffer[:n]) == punchMessage {
			p.learnPeerAddress(addr)
			log.Printf("[NAT] received peer punch from %s", addr)
			continue
		}

		// Use the observed source for replies. WireGuard authenticates the
		// encrypted packet; unauthenticated traffic cannot establish a tunnel.
		p.learnPeerAddress(addr)
		p.mu.Lock()
		p.lastDirectInbound = time.Now()
		if n >= 4 {
			typ := binary.LittleEndian.Uint32(buffer[:4])
			if typ == 1 || typ == 2 {
				p.lastDirectHandshakePacket = p.lastDirectInbound
			}
		}
		p.mu.Unlock()
		if _, err := p.localConn.WriteToUDP(buffer[:n], p.wireGuardAddr); err != nil {
			log.Printf("[NAT] forwarding peer packet to WireGuard failed: %v", err)
		}
	}
}

func (p *Proxy) currentPeer() *Peer {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if p.peer == nil {
		return nil
	}
	peer := *p.peer
	if p.peer.PublicAddr != nil {
		addr := *p.peer.PublicAddr
		addr.IP = append(net.IP(nil), p.peer.PublicAddr.IP...)
		peer.PublicAddr = &addr
	}
	return &peer
}

func (p *Proxy) learnPeerAddress(addr *net.UDPAddr) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.peer == nil || addr == nil {
		return
	}
	learned := *addr
	learned.IP = append(net.IP(nil), addr.IP...)
	p.peer.PublicAddr = &learned
}

func (p *Proxy) Close() error {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return nil
	}
	p.closed = true
	relayClient := p.relayClient
	p.relayClient = nil
	p.mu.Unlock()

	var firstErr error
	if relayClient != nil {
		if err := relayClient.Close(); err != nil {
			firstErr = err
		}
	}
	if p.localConn != nil {
		if err := p.localConn.Close(); err != nil {
			firstErr = err
		}
	}
	if p.publicConn != nil {
		if err := p.publicConn.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func (p *Proxy) setTraversalDone() {
	p.mu.Lock()
	p.traversalActive = false
	p.mu.Unlock()
}

var errProxyClosed = errors.New("NAT proxy is closed")

// ensureCanTraverse is shared by the bounded traversal entry point.
func (p *Proxy) ensureCanTraverse() (*Peer, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return nil, errProxyClosed
	}
	if p.peer == nil {
		return nil, errors.New("peer is not set")
	}
	if p.peer.PublicAddr == nil {
		return nil, errors.New("peer public address is not set")
	}
	if p.traversalActive {
		return nil, nil
	}
	p.traversalActive = true
	peer := *p.peer
	addr := *p.peer.PublicAddr
	addr.IP = append(net.IP(nil), p.peer.PublicAddr.IP...)
	peer.PublicAddr = &addr
	return &peer, nil
}

// punchTo sends a bounded number of packets. The agent schedules a new burst
// only when peer metadata changes or its WireGuard handshake remains stale.
func (p *Proxy) punchTo(peer *Peer, attempts int, interval time.Duration) {
	defer p.setTraversalDone()
	for attempt := 0; attempt < attempts; attempt++ {
		if _, err := p.publicConn.WriteToUDP([]byte(punchMessage), peer.PublicAddr); err != nil {
			log.Printf("[NAT] punch attempt %d failed: %v", attempt+1, err)
			return
		}
		log.Printf("[NAT] punch attempt %d/%d sent to %s", attempt+1, attempts, peer.PublicAddr)
		if attempt+1 < attempts {
			time.Sleep(interval)
		}
	}
}
