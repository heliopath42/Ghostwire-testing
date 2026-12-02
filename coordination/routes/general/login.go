package general

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/devlup-labs/Ghostwire/coordination-server/database"
)

type LoginRequest struct {
	DeviceID     string `json:"deviceId"`
	RefreshToken string `json:"refreshToken"`
	IsHealthy    *bool  `json:"isHealthy"`
}

type LoginResponse struct {
	AccessToken  string   `json:"accessToken"`
	RefreshToken string   `json:"refreshToken"`
	AllowList    []string `json:"allowList"`
	BlockList    []string `json:"blockList"`
}

const refreshTokenLifetime = 30 * 24 * time.Hour
const accessTokenLifetime = 24 * time.Hour
const reauthBaseURL = "https://ghostwire.example.com/enroll"

func LoginHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")

	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		json.NewEncoder(w).Encode(map[string]string{"message": "Method Not Allowed"})
		return
	}
	defer r.Body.Close()

	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	var req LoginRequest
	if err := decoder.Decode(&req); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		json.NewEncoder(w).Encode(map[string]string{"message": "Invalid JSON"})
		return
	}
	if req.DeviceID == "" || req.RefreshToken == "" || req.IsHealthy == nil {
		w.WriteHeader(http.StatusBadRequest)
		json.NewEncoder(w).Encode(map[string]string{"message": "deviceId, refreshToken, and isHealthy are required"})
		return
	}
	if !*req.IsHealthy {
		w.WriteHeader(http.StatusNotAcceptable)
		json.NewEncoder(w).Encode(map[string]string{"message": "Device reported unhealthy"})
		return
	}

	device, err := database.GetDevice(req.DeviceID)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && subtle.ConstantTimeCompare([]byte(hashToken(req.RefreshToken)), []byte(device.RefreshTokenHash)) != 1) {
		w.WriteHeader(http.StatusUnauthorized)
		json.NewEncoder(w).Encode(map[string]string{"message": "Invalid refresh token"})
		return
	}
	if err != nil {
		http.Error(w, "Failed to load device", http.StatusInternalServerError)
		return
	}
	if refreshTokenExpired(req.RefreshToken) {
		w.WriteHeader(http.StatusUnauthorized)
		json.NewEncoder(w).Encode(map[string]string{
			"message":   "Refresh token expired",
			"reauthUrl": reauthBaseURL + "?device=" + req.DeviceID,
		})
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

	accessToken, err := generateToken()
	if err != nil {
		http.Error(w, "Failed to create access token", http.StatusInternalServerError)
		return
	}
	refreshToken, err := generateToken()
	if err != nil {
		http.Error(w, "Failed to create refresh token", http.StatusInternalServerError)
		return
	}
	if err := device.Update(database.Device{
		LastAccessTime:   time.Now().UTC(),
		RefreshTokenHash: hashToken(refreshToken),
		AccessTokenHash:  hashToken(accessToken),
	}); err != nil {
		http.Error(w, "Failed to update device tokens", http.StatusInternalServerError)
		return
	}

	json.NewEncoder(w).Encode(LoginResponse{
		AccessToken:  accessToken,
		RefreshToken: refreshToken,
		AllowList:    []string{},
		BlockList:    []string{},
	})
}

func generateToken() (string, error) {
	b := make([]byte, 40)
	binary.BigEndian.PutUint64(b[:8], uint64(time.Now().Unix()))
	if _, err := rand.Read(b[8:]); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func refreshTokenExpired(token string) bool {
	b, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil || len(b) != 40 {
		return true
	}
	issuedAt := time.Unix(int64(binary.BigEndian.Uint64(b[:8])), 0)
	return issuedAt.After(time.Now()) || time.Since(issuedAt) > refreshTokenLifetime
}

func accessTokenExpired(token string) bool { return tokenExpired(token, accessTokenLifetime) }

func tokenExpired(token string, lifetime time.Duration) bool {
	b, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil || len(b) != 40 {
		return true
	}
	issuedAt := time.Unix(int64(binary.BigEndian.Uint64(b[:8])), 0)
	return issuedAt.After(time.Now()) || time.Since(issuedAt) > lifetime
}

func hashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}
