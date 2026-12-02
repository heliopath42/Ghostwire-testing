package general

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"strconv"
	"time"

	"github.com/devlup-labs/Ghostwire/coordination-server/database"
)

type ACLEntry struct {
	UserID        string
	Name          string
	GwIp          string
	PublicKey     []byte
	PublicAddress string
}

type ACL map[string]ACLEntry
type ACLHashes map[string]string

type CheckinRequest struct {
	DeviceId        string            `json:"deviceId"`
	GwIp            string            `json:"gwIp"`
	GwPort          int               `json:"gwPort"`
	PublicIp        string            `json:"publicIp"`
	PublicKey       []byte            `json:"publicKey"`
	IsHealthy       *bool             `json:"isHealthy"`
	AllowlistHashes ACLHashes         `json:"allowlistHashes"`
	BlocklistHashes ACLHashes         `json:"blocklistHashes"`
	PeerEndpoints   map[string]string `json:"peerEndpoints,omitempty"`
}

func GetACL(deviceID string) (ACL, error) {
	source, err := database.GetDevice(deviceID)
	if err != nil {
		return nil, err
	}
	peers, err := database.AuthorizedPeerDevices(source)
	if err != nil {
		return nil, err
	}
	result := make(ACL, len(peers))
	for _, peer := range peers {
		owner, err := database.GetUser(peer.UserId)
		if err != nil {
			return nil, err
		}
		result[peer.DeviceId] = ACLEntry{
			UserID:        peer.UserId,
			Name:          owner.UserName,
			GwIp:          peer.GwIp,
			PublicKey:     append([]byte(nil), peer.PublicKey...),
			PublicAddress: peer.PublicIp,
		}
	}
	return result, nil
}

func CheckinHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		_ = json.NewEncoder(w).Encode(map[string]string{"message": "Method Not Allowed"})
		return
	}
	defer r.Body.Close()
	decoder := json.NewDecoder(io.LimitReader(r.Body, 1<<20))
	decoder.DisallowUnknownFields()
	var req CheckinRequest
	if err := decoder.Decode(&req); err != nil {
		writeCheckinError(w, http.StatusBadRequest, "Invalid JSON")
		return
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		writeCheckinError(w, http.StatusBadRequest, "Invalid JSON")
		return
	}
	if req.DeviceId == "" || req.GwIp == "" || req.IsHealthy == nil || req.GwPort < 1 || req.GwPort > 65535 || !validWireGuardPublicKey(req.PublicKey) {
		writeCheckinError(w, http.StatusBadRequest, "deviceId, gwIp, valid gwPort, publicKey, and isHealthy are required")
		return
	}
	if !*req.IsHealthy {
		writeCheckinError(w, http.StatusNotAcceptable, "Device reported unhealthy")
		return
	}
	endpoint := ""
	if req.PublicIp != "" {
		var valid bool
		endpoint, valid = validPeerEndpoint(req.PublicIp)
		if !valid {
			writeCheckinError(w, http.StatusBadRequest, "publicIp must be a valid UDP endpoint")
			return
		}
		_, portText, _ := net.SplitHostPort(endpoint)
		endpointPort, _ := strconv.Atoi(portText)
		if endpointPort != req.GwPort {
			writeCheckinError(w, http.StatusBadRequest, "publicIp port must match gwPort")
			return
		}
	}
	if len(req.PeerEndpoints) > 256 {
		writeCheckinError(w, http.StatusBadRequest, "too many peer endpoints")
		return
	}
	for peerID, candidate := range req.PeerEndpoints {
		if peerID == "" || peerID == req.DeviceId {
			writeCheckinError(w, http.StatusBadRequest, "invalid peer endpoint entry")
			return
		}
		if _, ok := validPeerEndpoint(candidate); !ok {
			writeCheckinError(w, http.StatusBadRequest, "invalid peer endpoint")
			return
		}
	}

	device, status, err := authorizedDevice(r, req.DeviceId)
	if err != nil {
		writeCheckinError(w, status, err.Error())
		return
	}
	if device.GwIp != req.GwIp || string(device.PublicKey) != string(req.PublicKey) {
		writeCheckinError(w, http.StatusForbidden, "device address or public key does not match registration")
		return
	}
	if err := device.UpdatePublicEndpoint(endpoint, time.Now().UTC()); err != nil {
		http.Error(w, "Failed to update device", http.StatusInternalServerError)
		return
	}
	if err := database.ReplaceDevicePeerEndpoints(device.DeviceId, req.PeerEndpoints); err != nil {
		http.Error(w, "Failed to update peer endpoints", http.StatusInternalServerError)
		return
	}
	allowlist, err := GetACL(device.DeviceId)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			writeCheckinError(w, http.StatusNotFound, "Device not found")
		} else {
			http.Error(w, "Failed to resolve authorized peers", http.StatusInternalServerError)
		}
		return
	}
	for peerID, hash := range req.AllowlistHashes {
		if entry, exists := allowlist[peerID]; exists && hash == createACLEntryHash(entry) {
			delete(allowlist, peerID)
		}
	}
	_ = json.NewEncoder(w).Encode(map[string]ACL{"allowlist": allowlist, "blocklist": {}})
}

func writeCheckinError(w http.ResponseWriter, status int, message string) {
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"message": message})
}

func createACLEntryHash(entry ACLEntry) string {
	body, _ := json.Marshal(entry)
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:])
}
