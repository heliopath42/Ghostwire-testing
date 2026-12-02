package nat

import (
	"errors"
	"fmt"
	"net"
	"time"
)

// StartTraversal starts the default bounded UDP hole-punch burst.
func (p *Proxy) StartTraversal() error {
	return p.StartTraversalBurst(10, 500*time.Millisecond)
}

// StartTraversalBurst sends a finite number of punch packets. Repeated calls
// while a burst is active do not start parallel retry loops.
func (p *Proxy) StartTraversalBurst(attempts int, interval time.Duration) error {
	if attempts < 1 || attempts > 20 {
		return errors.New("punch attempts must be between 1 and 20")
	}
	if interval < 0 || interval > 2*time.Second {
		return errors.New("punch interval must be between 0 and 2 seconds")
	}
	peer, err := p.ensureCanTraverse()
	if err != nil {
		return err
	}
	if peer == nil {
		return nil
	}
	go p.punchTo(peer, attempts, interval)
	return nil
}

// UpdatePeer replaces the currently targeted peer. A nil peer clears it.
func (p *Proxy) UpdatePeer(peer *Peer) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if peer == nil {
		p.peer = nil
		return
	}
	copyPeer := *peer
	if peer.PublicAddr != nil {
		addr := *peer.PublicAddr
		addr.IP = append(net.IP(nil), peer.PublicAddr.IP...)
		copyPeer.PublicAddr = &addr
	}
	p.peer = &copyPeer
}

// PeerAddress returns the endpoint most recently learned from the peer's
// punch packet or incoming WireGuard traffic.
func (p *Proxy) PeerAddress() (*net.UDPAddr, error) {
	peer := p.currentPeer()
	if peer == nil || peer.PublicAddr == nil {
		return nil, fmt.Errorf("peer endpoint is not known")
	}
	return peer.PublicAddr, nil
}
