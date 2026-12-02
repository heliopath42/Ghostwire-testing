package general

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/devlup-labs/Ghostwire/coordination-server/database"
	"github.com/gorilla/mux"
)

func createTestDevice(t *testing.T) (database.Device, string, string) {
	t.Helper()
	if err := database.InitializeDatabase("file::memory:?_foreign_keys=on"); err != nil {
		t.Fatalf("initialize database: %v", err)
	}
	userID, err := database.CreateUser("test-user", "regular", "google", "test-subject")
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	user, err := database.GetUser(userID)
	if err != nil {
		t.Fatalf("load user: %v", err)
	}
	refreshToken, err := generateToken()
	if err != nil {
		t.Fatalf("generate refresh token: %v", err)
	}
	accessToken, err := generateToken()
	if err != nil {
		t.Fatalf("generate access token: %v", err)
	}
	device, err := user.CreateDevice(
		testPublicKeyBytes(t),
		"10.0.0.5",
		hashToken(refreshToken),
		hashToken(accessToken),
		"test-agent",
	)
	if err != nil {
		t.Fatalf("create device: %v", err)
	}
	return device, refreshToken, accessToken
}

func TestLoginHandlerRotatesPersistedDeviceTokens(t *testing.T) {
	device, refreshToken, _ := createTestDevice(t)
	body := `{"deviceId":"` + device.DeviceId + `","refreshToken":"` + refreshToken + `","isHealthy":true}`
	req := httptest.NewRequest(http.MethodPost, "/api/v1/login", strings.NewReader(body))
	rec := httptest.NewRecorder()

	LoginHandler(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("login status = %d, want %d: %s", rec.Code, http.StatusOK, rec.Body.String())
	}

	var response LoginResponse
	if err := json.NewDecoder(rec.Body).Decode(&response); err != nil {
		t.Fatalf("decode login response: %v", err)
	}
	updated, err := database.GetDevice(device.DeviceId)
	if err != nil {
		t.Fatalf("load updated device: %v", err)
	}
	if updated.RefreshTokenHash != hashToken(response.RefreshToken) || updated.AccessTokenHash != hashToken(response.AccessToken) {
		t.Fatal("rotated token hashes were not persisted")
	}
	if !updated.FirstAccessTime.Equal(device.FirstAccessTime) {
		t.Fatalf("first access time changed: got %v, want %v", updated.FirstAccessTime, device.FirstAccessTime)
	}
}

func TestExpiredAndMalformedDeviceTokensAreRejected(t *testing.T) {
	device, _, accessToken := createTestDevice(t)
	issued, err := generateToken()
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := base64.RawURLEncoding.DecodeString(issued)
	if err != nil {
		t.Fatal(err)
	}
	// Set the embedded issue time beyond the access-token lifetime.
	binary.BigEndian.PutUint64(decoded[:8], 1)
	expired := base64.RawURLEncoding.EncodeToString(decoded)
	req := httptest.NewRequest(http.MethodGet, "/api/v1/me", nil)
	req.Header.Set("Authorization", "Bearer "+accessToken)
	if _, status, authErr := authorizedDevice(req, device.DeviceId); authErr != nil || status != http.StatusOK {
		t.Fatalf("fresh token rejected: status=%d err=%v", status, authErr)
	}
	if err := device.Update(database.Device{AccessTokenHash: hashToken(expired)}); err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+expired)
	if _, status, authErr := authorizedDevice(req, device.DeviceId); authErr == nil || status != http.StatusUnauthorized {
		t.Fatalf("expired token accepted: status=%d err=%v", status, authErr)
	}
	if !accessTokenExpired(expired) || !refreshTokenExpired("malformed") {
		t.Fatal("expired or malformed token was accepted")
	}
}

func TestCheckinHandlerPersistsPublicEndpointForAuthorizedDevice(t *testing.T) {
	device, _, accessToken := createTestDevice(t)
	publicKey := device.PublicKey
	body := `{"deviceId":"` + device.DeviceId + `","gwIp":"10.0.0.5","gwPort":51820,"publicIp":"192.168.10.5:51820","publicKey":"` + base64.StdEncoding.EncodeToString(publicKey) + `","isHealthy":true,"allowlistHashes":{},"blocklistHashes":{}}`
	req := httptest.NewRequest(http.MethodPost, "/api/v1/checkin", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+accessToken)
	rec := httptest.NewRecorder()

	CheckinHandler(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("check-in status = %d, want %d: %s", rec.Code, http.StatusOK, rec.Body.String())
	}

	updated, err := database.GetDevice(device.DeviceId)
	if err != nil {
		t.Fatalf("load checked-in device: %v", err)
	}
	if updated.PublicIp != "192.168.10.5:51820" {
		t.Fatalf("public IP = %q, want %q", updated.PublicIp, "192.168.10.5:51820")
	}
	if string(updated.PublicKey) != string(publicKey) {
		t.Fatalf("public key was not persisted: got %q", updated.PublicKey)
	}
	if updated.LastAccessTime.Before(device.LastAccessTime) || updated.LastAccessTime.After(time.Now().Add(time.Second)) {
		t.Fatalf("unexpected last access time: %v", updated.LastAccessTime)
	}
	if !updated.FirstAccessTime.Equal(device.FirstAccessTime) {
		t.Fatalf("first access time changed: got %v, want %v", updated.FirstAccessTime, device.FirstAccessTime)
	}
}

func TestCheckinHandlerAcceptsMissingPublicEndpointForRelayOnlyDevice(t *testing.T) {
	device, _, accessToken := createTestDevice(t)
	publicKey := device.PublicKey
	body := `{"deviceId":"` + device.DeviceId + `","gwIp":"` + device.GwIp + `","gwPort":51820,"publicIp":"","publicKey":"` + base64.StdEncoding.EncodeToString(publicKey) + `","isHealthy":true,"allowlistHashes":{},"blocklistHashes":{}}`
	req := httptest.NewRequest(http.MethodPost, "/api/v1/checkin", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+accessToken)
	rec := httptest.NewRecorder()

	CheckinHandler(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("relay-only check-in status = %d, want %d: %s", rec.Code, http.StatusOK, rec.Body.String())
	}
	updated, err := database.GetDevice(device.DeviceId)
	if err != nil {
		t.Fatalf("load checked-in device: %v", err)
	}
	if updated.PublicIp != "" {
		t.Fatalf("public endpoint = %q, want empty", updated.PublicIp)
	}
	if updated.LastAccessTime.Before(device.LastAccessTime) {
		t.Fatalf("check-in did not refresh online status: %v < %v", updated.LastAccessTime, device.LastAccessTime)
	}
}

func TestCheckinHandlerRejectsMissingDeviceToken(t *testing.T) {
	device, _, _ := createTestDevice(t)
	publicKey := base64.StdEncoding.EncodeToString([]byte("01234567890123456789012345678901"))
	body := `{"deviceId":"` + device.DeviceId + `","gwIp":"10.0.0.5","gwPort":51820,"publicIp":"192.168.10.8:51820","publicKey":"` + publicKey + `","isHealthy":true}`
	req := httptest.NewRequest(http.MethodPost, "/api/v1/checkin", strings.NewReader(body))
	rec := httptest.NewRecorder()

	CheckinHandler(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("check-in status = %d, want %d", rec.Code, http.StatusUnauthorized)
	}
}

func TestConnectHandlerReturnsPersistedDeviceAddress(t *testing.T) {
	device, _, accessToken := createTestDevice(t)
	body := `{"deviceId":"` + device.DeviceId + `","isHealthy":true}`
	req := httptest.NewRequest(http.MethodPost, "/api/v1/connect", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+accessToken)
	rec := httptest.NewRecorder()

	ConnectHandler(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("connect status = %d, want %d: %s", rec.Code, http.StatusOK, rec.Body.String())
	}
	var response connectResponse
	if err := json.NewDecoder(rec.Body).Decode(&response); err != nil {
		t.Fatalf("decode connect response: %v", err)
	}
	if response.GWIP != device.GwIp || response.GWPort != 51820 {
		t.Fatalf("connect response = %#v, want address %s and port 51820", response, device.GwIp)
	}
}

func TestVirtualIPAllocationIsUnique(t *testing.T) {
	if err := database.InitializeDatabase("file::memory:?_foreign_keys=on"); err != nil {
		t.Fatalf("initialize database: %v", err)
	}
	userID, err := database.CreateUser("allocator", "regular", "google", "allocator-subject")
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	user, err := database.GetUser(userID)
	if err != nil {
		t.Fatalf("load user: %v", err)
	}
	first, err := createDeviceWithAllocatedIP(user, []byte("public-key-1"), hashToken("refresh-1"), hashToken("access-1"), "test")
	if err != nil {
		t.Fatalf("create first allocated device: %v", err)
	}
	second, err := createDeviceWithAllocatedIP(user, []byte("public-key-2"), hashToken("refresh-2"), hashToken("access-2"), "test")
	if err != nil {
		t.Fatalf("create second allocated device: %v", err)
	}
	if first.GwIp != "10.77.0.2" || second.GwIp != "10.77.0.3" {
		t.Fatalf("allocated addresses = %q and %q, want .2 and .3", first.GwIp, second.GwIp)
	}
}

func TestDeviceRevocationIsLimitedToSameOwner(t *testing.T) {
	requester, _, token := createTestDevice(t)
	targetOwner, err := database.GetUser(requester.UserId)
	if err != nil {
		t.Fatal(err)
	}
	target, err := targetOwner.CreateDevice([]byte("second-key"), "10.0.0.6", hashToken("second-refresh"), hashToken("second-access"), "test")
	if err != nil {
		t.Fatal(err)
	}
	foreignUserID, err := database.CreateUser("foreign", "regular", "google", "foreign-subject")
	if err != nil {
		t.Fatal(err)
	}
	foreignUser, err := database.GetUser(foreignUserID)
	if err != nil {
		t.Fatal(err)
	}
	foreignDevice, err := foreignUser.CreateDevice([]byte("foreign-key"), "10.0.0.7", hashToken("foreign-refresh"), hashToken("foreign-access"), "test")
	if err != nil {
		t.Fatal(err)
	}
	foreignReq := httptest.NewRequest(http.MethodDelete, "/api/v1/devices/"+foreignDevice.DeviceId, nil)
	foreignReq = mux.SetURLVars(foreignReq, map[string]string{"deviceID": foreignDevice.DeviceId})
	foreignReq.Header.Set("Authorization", "Bearer "+token)
	foreignRec := httptest.NewRecorder()
	RevokeDeviceHandler(foreignRec, foreignReq)
	if foreignRec.Code != http.StatusNotFound {
		t.Fatalf("foreign device revoke status = %d, want 404", foreignRec.Code)
	}
	req := httptest.NewRequest(http.MethodDelete, "/api/v1/devices/"+target.DeviceId, nil)
	req = mux.SetURLVars(req, map[string]string{"deviceID": target.DeviceId})
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	RevokeDeviceHandler(rec, req)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("owner revoke status = %d, want %d", rec.Code, http.StatusNoContent)
	}
	if _, err := database.GetDevice(target.DeviceId); err == nil {
		t.Fatal("revoked device still exists")
	}
}
