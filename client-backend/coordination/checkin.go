package coordination

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"time"

	"github.com/devlup-labs/Ghostwire/client-backend/firewall"
)

var coordinationHTTPClient = &http.Client{Timeout: 10 * time.Second}

type ACLEntry struct {
	UserID        string `json:"UserID"`
	Name          string `json:"Name"`
	GwIp          string `json:"GwIp"`
	PublicKey     []byte `json:"PublicKey"`
	PublicAddress string `json:"PublicAddress"`
}

type ACL map[string]ACLEntry

type CheckinRequest struct {
	DeviceID    string `json:"deviceId"`
	GwIp        string `json:"gwIp"`
	GwPort      int    `json:"gwPort"`
	PublicIp    string `json:"publicIp"`
	PublicKey   []byte `json:"publicKey,omitempty"`
	IsHealthy   bool   `json:"isHealthy"`
	AccessToken string `json:"-"`

	AllowlistHashes map[string]string `json:"allowlistHashes"`
	BlocklistHashes map[string]string `json:"blocklistHashes"`
	PeerEndpoints   map[string]string `json:"peerEndpoints,omitempty"`
}

type CheckinResponse struct {
	Allowlist ACL `json:"allowlist"`
	Blocklist ACL `json:"blocklist"`
}

// HTTPStatusError preserves authorization failures so the agent can fail closed.
type HTTPStatusError struct {
	StatusCode int
	Endpoint   string
}

func (e *HTTPStatusError) Error() string {
	return fmt.Sprintf("%s failed with status %d", e.Endpoint, e.StatusCode)
}

type Peer struct {
	DeviceID         string        `json:"deviceId"`
	PublicKey        []byte        `json:"publicKey"`
	VirtualIP        string        `json:"virtualIp"`
	Endpoint         string        `json:"endpoint"`
	AllowedIPs       []string      `json:"allowedIPs"`
	KeepaliveSeconds int           `json:"persistentKeepaliveSeconds"`
	Online           bool          `json:"online"`
	Relay            *RelayConfig  `json:"relay,omitempty"`
	Ingress          firewall.Flow `json:"ingress"`
	Egress           firewall.Flow `json:"egress"`
}

type RelayConfig struct {
	RelayID   string `json:"relayId"`
	Endpoint  string `json:"endpoint"`
	SessionID string `json:"sessionId"`
	Ticket    string `json:"ticket"`
}

type PeersResponse struct {
	DeviceID string `json:"deviceId"`
	Peers    []Peer `json:"peers"`
}

type RefreshResponse struct {
	AccessToken  string `json:"accessToken"`
	RefreshToken string `json:"refreshToken"`
}

func RefreshSession(serverURL, deviceID, refreshToken string) (*RefreshResponse, error) {
	body, err := json.Marshal(map[string]any{"deviceId": deviceID, "refreshToken": refreshToken, "isHealthy": true})
	if err != nil {
		return nil, fmt.Errorf("encode session refresh: %w", err)
	}
	req, err := http.NewRequest(http.MethodPost, serverURL+"/api/v1/login", bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("create session refresh request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := coordinationHTTPClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("send session refresh request: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("session refresh failed with status: %s", resp.Status)
	}
	var result RefreshResponse
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return nil, fmt.Errorf("decode session refresh: %w", err)
	}
	if result.AccessToken == "" || result.RefreshToken == "" {
		return nil, fmt.Errorf("session refresh response omitted tokens")
	}
	return &result, nil
}

func Checkin(
	serverURL string,
	request CheckinRequest,
) (*CheckinResponse, error) {

	body, err := json.Marshal(request)
	if err != nil {
		return nil, fmt.Errorf("failed to encode checkin request: %w", err)
	}

	req, err := http.NewRequest(http.MethodPost, serverURL+"/api/v1/checkin", bytes.NewBuffer(body))
	if err != nil {
		return nil, fmt.Errorf("failed to create checkin request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	if request.AccessToken != "" {
		req.Header.Set("Authorization", "Bearer "+request.AccessToken)
	}
	resp, err := coordinationHTTPClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("failed to send checkin request: %w", err)
	}

	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, &HTTPStatusError{StatusCode: resp.StatusCode, Endpoint: "checkin"}
	}

	var response CheckinResponse

	if err := json.NewDecoder(resp.Body).Decode(&response); err != nil {
		return nil, fmt.Errorf(
			"failed to decode checkin response: %w",
			err,
		)
	}

	return &response, nil
}

const CheckinInterval = 60 * time.Second

func StartCheckinLoop(serverURL string, request CheckinRequest) {
	ticker := time.NewTicker(CheckinInterval)
	defer ticker.Stop()

	log.Println("[Agent] Check-in loop started")

	// Perform initial check-in
	performCheckin(serverURL, request)

	for range ticker.C {
		performCheckin(serverURL, request)
	}
}

func performCheckin(serverURL string, request CheckinRequest) {
	log.Println("[Agent] Sending periodic check-in...")

	// TODO: Send check-in request to Coordination Server
	// TODO: Update device status
	// TODO: Process allowlist/blocklist response

	_, err := Checkin(serverURL, request)

	if err != nil {
		log.Printf("[Agent] Check-in failed: %v", err)
		return
	}

	log.Println("[Agent] Check-in completed")
}

func FetchPeers(serverURL, accessToken string) (*PeersResponse, error) {
	req, err := http.NewRequest(http.MethodGet, serverURL+"/api/v1/peers", nil)
	if err != nil {
		return nil, fmt.Errorf("failed to create peer request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)
	resp, err := coordinationHTTPClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("failed to fetch authorized peers: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, &HTTPStatusError{StatusCode: resp.StatusCode, Endpoint: "peer discovery"}
	}
	var response PeersResponse
	if err := json.NewDecoder(resp.Body).Decode(&response); err != nil {
		return nil, fmt.Errorf("failed to decode peer response: %w", err)
	}
	return &response, nil
}
