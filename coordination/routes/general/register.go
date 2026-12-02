package general

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/devlup-labs/Ghostwire/coordination-server/database"
)

type RegisterRequest struct {
	DeviceID  string `json:"deviceId"`
	IDToken   string `json:"idToken"`
	PublicKey []byte `json:"publicKey"`
	IsHealthy bool   `json:"isHealthy"`
}

type RegisterResponse struct {
	DeviceID     string   `json:"deviceId"`
	VirtualIP    string   `json:"virtualIp"`
	AccessToken  string   `json:"accessToken"`
	RefreshToken string   `json:"refreshToken"`
	AllowList    []string `json:"allowList"`
}

const browserDemoPublicKey = "GHOSTWIRE_DEMO_ONLY_NOT_A_WIREGUARD_KEY"

var oidcVerifier *oidc.IDTokenVerifier
var virtualIPAllocationMu sync.Mutex

// InitializeOIDC initializes the Google OIDC provider and creates the
// verifier used by the registration endpoint.
// The OAuth authorization flow itself is handled by enroll.go.
// This function only initializes the OIDC provider/verifier and passes
// the provider to the enrollment code so it can configure OAuth.
func InitializeOIDC(clientID string) error {
	ctx := context.Background()

	provider, err := oidc.NewProvider(
		ctx,
		"https://accounts.google.com",
	)
	if err != nil {
		return err
	}

	oidcVerifier = provider.Verifier(&oidc.Config{
		ClientID: clientID,
	})

	InitializeOAuth(provider, clientID)

	return nil
}

func RegisterHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")

	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	defer r.Body.Close()

	var req RegisterRequest

	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()

	if err := decoder.Decode(&req); err != nil {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}

	if req.IDToken == "" {
		http.Error(w, "idToken is required", http.StatusBadRequest)
		return
	}

	if len(req.PublicKey) == 0 {
		http.Error(w, "publicKey is required", http.StatusBadRequest)
		return
	}

	if !req.IsHealthy {
		http.Error(w, "device is unhealthy", http.StatusNotAcceptable)
		return
	}

	// Verify the ID token that was obtained through the enrollment flow.
	idToken, err := oidcVerifier.Verify(
		r.Context(),
		req.IDToken,
	)
	if err != nil {
		http.Error(w, "invalid ID token", http.StatusUnauthorized)
		return
	}

	// Extract identity claims from the verified token.
	var claims struct {
		Subject       string `json:"sub"`
		Email         string `json:"email"`
		Name          string `json:"name"`
		EmailVerified bool   `json:"email_verified"`
	}

	if err := idToken.Claims(&claims); err != nil {
		http.Error(w, "invalid ID token claims", http.StatusUnauthorized)
		return
	}

	if claims.Subject == "" {
		http.Error(w, "missing subject in ID token", http.StatusUnauthorized)
		return
	}

	if !claims.EmailVerified {
		http.Error(w, "email is not verified", http.StatusUnauthorized)
		return
	}

	// Check whether the authenticated Google user exists in Ghostwire.
	// Authentication by Google and authorization by Ghostwire are
	// separate things. A valid Google identity does not automatically
	// mean that the user is allowed to use Ghostwire.
	user, err := database.GetUserByOAuth("google", claims.Subject)

	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			http.Error(
				w,
				"user is awaiting admin approval",
				http.StatusForbidden,
			)
			return
		}

		http.Error(
			w,
			"failed to lookup user",
			http.StatusInternalServerError,
		)
		return
	}

	// A user may exist in the database but still be revoked by an admin.
	if user.IsRevoked {
		http.Error(
			w,
			"user has been revoked",
			http.StatusForbidden,
		)
		return
	}

	// If the client supplied a DeviceID, this is an existing device
	// registration/re-registration.
	var device database.Device
	// The browser dashboard currently uses one fixed placeholder key because
	// it is not a WireGuard agent. Recover its existing per-user demo record if
	// browser storage was cleared or the app was opened on localhost vs
	// 127.0.0.1, which have separate localStorage namespaces. Real agent keys
	// never take this path.
	if req.DeviceID == "" && string(req.PublicKey) == browserDemoPublicKey {
		if existing, lookupErr := database.GetDeviceByPublicKeyForUser(user.UserId, req.PublicKey); lookupErr == nil {
			req.DeviceID = existing.DeviceId
		} else if !errors.Is(lookupErr, sql.ErrNoRows) {
			http.Error(w, "failed to lookup browser demo device", http.StatusInternalServerError)
			return
		}
	}

	if req.DeviceID != "" {
		device, err = database.GetDevice(req.DeviceID)

		if err == nil {
			// Make sure the device actually belongs to the authenticated user.
			if device.UserId != user.UserId {
				http.Error(
					w,
					"device does not belong to user",
					http.StatusForbidden,
				)
				return
			}

			// Update information supplied by the device.
			accessToken, err := generateToken()
			if err != nil {
				http.Error(w, "failed to create access token", http.StatusInternalServerError)
				return
			}
			refreshToken, err := generateToken()
			if err != nil {
				http.Error(w, "failed to create refresh token", http.StatusInternalServerError)
				return
			}
			if err := device.Update(database.Device{
				PublicKey:        req.PublicKey,
				LastAccessTime:   time.Now().UTC(),
				UserAgent:        r.UserAgent(),
				RefreshTokenHash: hashToken(refreshToken),
				AccessTokenHash:  hashToken(accessToken),
			}); err != nil {
				http.Error(
					w,
					"failed to update device",
					http.StatusInternalServerError,
				)
				return
			}
			_ = database.InsertAudit(user.UserId, database.NormalizeRole(user.UserType), "device.registered", "device", device.DeviceId, map[string]bool{"reused": true})

			allowList := BuildAllowList(claims.Email)

			response := RegisterResponse{
				DeviceID:     device.DeviceId,
				VirtualIP:    device.GwIp,
				AccessToken:  accessToken,
				RefreshToken: refreshToken,
				AllowList:    allowList,
			}

			w.WriteHeader(http.StatusOK)

			if err := json.NewEncoder(w).Encode(response); err != nil {
				return
			}

			return
		}

		if !errors.Is(err, sql.ErrNoRows) {
			http.Error(
				w,
				"failed to lookup device",
				http.StatusInternalServerError,
			)
			return
		}

		// sql.ErrNoRows means the supplied DeviceID does not exist,
		// so registration continues as a new device.
	}

	// Generate device authentication tokens.
	//
	// Only their hashes are stored in the database. The raw tokens
	// are returned to the client and can subsequently be used by
	// the login flow.
	accessToken, err := generateToken()
	if err != nil {
		http.Error(w, "failed to create access token", http.StatusInternalServerError)
		return
	}
	refreshToken, err := generateToken()
	if err != nil {
		http.Error(w, "failed to create refresh token", http.StatusInternalServerError)
		return
	}

	accessTokenHash := hashToken(accessToken)
	refreshTokenHash := hashToken(refreshToken)

	// Allocate a unique virtual IP and create the device while holding the
	// process-local allocator lock. The coordination server currently runs
	// as a single process; persisted devices reserve their addresses across restarts.
	device, err = createDeviceWithAllocatedIP(user,
		req.PublicKey,
		refreshTokenHash,
		accessTokenHash,
		r.UserAgent(),
	)

	if err != nil {
		http.Error(
			w,
			"failed to create device",
			http.StatusInternalServerError,
		)
		return
	}
	_ = database.InsertAudit(user.UserId, database.NormalizeRole(user.UserType), "device.registered", "device", device.DeviceId, map[string]bool{"reused": false})

	// Build the initial access-control list for the device.
	allowList := BuildAllowList(claims.Email)

	response := RegisterResponse{
		DeviceID:     device.DeviceId,
		VirtualIP:    device.GwIp,
		AccessToken:  accessToken,
		RefreshToken: refreshToken,
		AllowList:    allowList,
	}

	w.WriteHeader(http.StatusCreated)

	if err := json.NewEncoder(w).Encode(response); err != nil {
		return
	}
}

func createDeviceWithAllocatedIP(user database.User, publicKey []byte, refreshTokenHash, accessTokenHash, userAgent string) (database.Device, error) {
	virtualIPAllocationMu.Lock()
	defer virtualIPAllocationMu.Unlock()

	devices, err := database.ListAllDevices()
	if err != nil {
		return database.Device{}, err
	}
	used := make(map[string]struct{}, len(devices))
	for _, device := range devices {
		if ip := net.ParseIP(device.GwIp); ip != nil && ip.To4() != nil {
			used[ip.To4().String()] = struct{}{}
		}
	}
	for lastOctet := 2; lastOctet <= 254; lastOctet++ {
		candidate := fmt.Sprintf("10.77.0.%d", lastOctet)
		if _, exists := used[candidate]; exists {
			continue
		}
		return user.CreateDevice(publicKey, candidate, refreshTokenHash, accessTokenHash, userAgent)
	}
	return database.Device{}, errors.New("Ghostwire virtual IP pool 10.77.0.2-10.77.0.254 is exhausted")
}

// BuildAllowList currently returns a placeholder ACL.
//
// The actual implementation will eventually derive this from
// Ghostwire groups/policies.
func BuildAllowList(email string) []string {
	return []string{}
}
