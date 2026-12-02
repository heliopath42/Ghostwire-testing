package nat

import (
	"fmt"
	"net"
	"time"

	"github.com/pion/stun"
)

// DiscoverPublicAddr asks a STUN server for the public
// IP address and port associated with publicConn.
func (p *Proxy) DiscoverPublicAddr(stunServer string) (*net.UDPAddr, error) {
	serverAddr, err := net.ResolveUDPAddr("udp", stunServer)
	if err != nil {
		return nil, fmt.Errorf("invalid STUN server address: %w", err)
	}

	// Create a STUN Binding Request.
	message := stun.MustBuild(stun.TransactionID, stun.BindingRequest)

	// Send the request using the SAME public UDP socket.
	if _, err := p.publicConn.WriteToUDP(message.Raw, serverAddr); err != nil {
		return nil, fmt.Errorf("failed to send STUN request: %w", err)
	}
	if err := p.publicConn.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		return nil, fmt.Errorf("failed to set STUN read deadline: %w", err)
	}
	defer p.publicConn.SetReadDeadline(time.Time{})

	buffer := make([]byte, 1500)
	for {
		n, _, err := p.publicConn.ReadFromUDP(buffer)
		if err != nil {
			return nil, fmt.Errorf("failed to receive STUN response: %w", err)
		}
		response := new(stun.Message)
		if err := response.UnmarshalBinary(buffer[:n]); err != nil {
			continue
		}
		if response.TransactionID != message.TransactionID {
			continue
		}
		var xorAddr stun.XORMappedAddress
		if err := xorAddr.GetFrom(response); err != nil {
			continue
		}
		if xorAddr.IP == nil || xorAddr.Port < 1 {
			return nil, fmt.Errorf("STUN server returned an invalid mapped endpoint")
		}
		return &net.UDPAddr{IP: xorAddr.IP, Port: xorAddr.Port}, nil
	}
}
