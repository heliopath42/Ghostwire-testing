package general

import (
	"crypto/ed25519"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/devlup-labs/Ghostwire/coordination-server/database"
	"github.com/devlup-labs/Ghostwire/shared/relayticket"
)

const peerOnlineWindow = 90 * time.Second

type peerResponse struct {
	DeviceID         string              `json:"deviceId"`
	PublicKey        []byte              `json:"publicKey"`
	VirtualIP        string              `json:"virtualIp"`
	Endpoint         string              `json:"endpoint,omitempty"`
	AllowedIPs       []string            `json:"allowedIPs"`
	KeepaliveSeconds int                 `json:"persistentKeepaliveSeconds"`
	Online           bool                `json:"online"`
	LastSeen         time.Time           `json:"lastSeen"`
	Relay            *relayPeerConfig    `json:"relay,omitempty"`
	Ingress          database.FlowPolicy `json:"ingress"`
	Egress           database.FlowPolicy `json:"egress"`
}

type peersResponse struct {
	DeviceID string         `json:"deviceId"`
	Peers    []peerResponse `json:"peers"`
}
type relayPeerConfig struct {
	RelayID   string `json:"relayId"`
	Endpoint  string `json:"endpoint"`
	SessionID string `json:"sessionId"`
	Ticket    string `json:"ticket"`
}

func PeersHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		json.NewEncoder(w).Encode(map[string]string{"message": "Method Not Allowed"})
		return
	}

	device, status, err := authorizedDeviceFromBearer(r)
	if err != nil {
		w.WriteHeader(status)
		json.NewEncoder(w).Encode(map[string]string{"message": err.Error()})
		return
	}
	user, err := database.GetUser(device.UserId)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && user.IsRevoked) {
		w.WriteHeader(http.StatusForbidden)
		json.NewEncoder(w).Encode(map[string]string{"message": "User is not authorized"})
		return
	}
	if err != nil {
		http.Error(w, "Failed to load user", http.StatusInternalServerError)
		return
	}

	devices, err := database.AuthorizedPeerAuthorizations(device)
	if err != nil {
		http.Error(w, "Failed to load authorized peers", http.StatusInternalServerError)
		return
	}
	response := peersResponse{DeviceID: device.DeviceId, Peers: make([]peerResponse, 0, len(devices))}
	signer := relaySigningKey()
	for _, authorization := range devices {
		peer := authorization.Device
		peerUser, err := database.GetUser(peer.UserId)
		if errors.Is(err, sql.ErrNoRows) || (err == nil && peerUser.IsRevoked) {
			continue
		}
		if err != nil {
			http.Error(w, "Failed to verify peer authorization", http.StatusInternalServerError)
			return
		}
		if !validWireGuardPublicKey(peer.PublicKey) {
			continue
		}
		virtualIP := net.ParseIP(peer.GwIp)
		if virtualIP == nil || virtualIP.To4() == nil {
			continue
		}
		endpoint, _ := validPeerEndpoint(peer.PublicIp)
		online := !peer.LastAccessTime.IsZero() && time.Since(peer.LastAccessTime) <= peerOnlineWindow
		if candidate, candidateErr := database.GetDevicePeerEndpoint(peer.DeviceId, device.DeviceId); candidateErr == nil {
			if validCandidate, ok := validPeerEndpoint(candidate); ok {
				endpoint, online = validCandidate, true
			}
		}
		if peer.LastAccessTime.IsZero() || time.Since(peer.LastAccessTime) > peerOnlineWindow {
			online = false
		}
		if !online {
			endpoint = ""
		}
		out := peerResponse{
			DeviceID:         peer.DeviceId,
			PublicKey:        append([]byte(nil), peer.PublicKey...),
			VirtualIP:        peer.GwIp,
			Endpoint:         endpoint,
			AllowedIPs:       []string{peer.GwIp + "/32"},
			KeepaliveSeconds: 25,
			Online:           online,
			LastSeen:         peer.LastAccessTime,
			Ingress:          authorization.Ingress,
			Egress:           authorization.Egress,
		}
		if online && len(signer) == ed25519.PrivateKeySize {
			relay, relayErr := database.SelectRelayForPair(device.DeviceId, peer.DeviceId)
			if relayErr != nil && !errors.Is(relayErr, sql.ErrNoRows) {
				http.Error(w, "Failed to select relay", http.StatusInternalServerError)
				return
			}
			if relayErr == nil {
				sessionID := relayticket.SessionID(relay.RelayID, device.DeviceId, peer.DeviceId)
				ticket, err := relayticket.Sign(relayticket.Claims{RelayID: relay.RelayID, DeviceID: device.DeviceId, PeerID: peer.DeviceId, SessionID: sessionID, Expires: time.Now().Add(100 * time.Second).Unix()}, signer)
				if err == nil {
					out.Relay = &relayPeerConfig{RelayID: relay.RelayID, Endpoint: relay.Endpoint, SessionID: sessionID, Ticket: ticket}
				}
			}
		}
		response.Peers = append(response.Peers, out)
	}

	if err := json.NewEncoder(w).Encode(response); err != nil {
		return
	}
}

func relaySigningKey() ed25519.PrivateKey {
	v := strings.TrimSpace(os.Getenv("GHOSTWIRE_RELAY_SIGNING_KEY"))
	if v == "" {
		return nil
	}
	b, err := base64.StdEncoding.DecodeString(v)
	if err != nil {
		b, err = base64.RawStdEncoding.DecodeString(v)
	}
	if err != nil || len(b) != ed25519.PrivateKeySize {
		log.Printf("relay signing key is invalid; relays disabled for peer discovery")
		return nil
	}
	return ed25519.PrivateKey(b)
}

func validWireGuardPublicKey(value []byte) bool {
	if len(value) != 32 {
		return false
	}
	for _, octet := range value {
		if octet != 0 {
			return true
		}
	}
	return false
}

func validPeerEndpoint(value string) (string, bool) {
	host, portText, err := net.SplitHostPort(strings.TrimSpace(value))
	if err != nil {
		return "", false
	}
	ip := net.ParseIP(host)
	port, err := strconv.Atoi(portText)
	if ip == nil || ip.To4() == nil || !ip.IsGlobalUnicast() || ip.IsLoopback() || ip.IsUnspecified() || ip.IsMulticast() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || err != nil || port < 1 || port > 65535 {
		return "", false
	}
	return net.JoinHostPort(ip.To4().String(), strconv.Itoa(port)), true
}
