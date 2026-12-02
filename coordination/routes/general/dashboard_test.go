package general

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/devlup-labs/Ghostwire/coordination-server/database"
)

func TestDashboardHandlerRequiresBearerToken(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/api/v1/me", nil)
	rec := httptest.NewRecorder()

	DashboardHandler(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected status %d, got %d", http.StatusUnauthorized, rec.Code)
	}
}

func TestDashboardHandlerMethodNotAllowed(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, "/api/v1/me", nil)
	req.Header.Set("Authorization", "Bearer token")
	rec := httptest.NewRecorder()

	DashboardHandler(rec, req)

	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected status %d, got %d", http.StatusMethodNotAllowed, rec.Code)
	}
}

func TestDashboardHandlerUsesDeviceAccessToken(t *testing.T) {
	device, _, accessToken := createTestDevice(t)
	req := httptest.NewRequest(http.MethodGet, "/api/v1/me", nil)
	req.Header.Set("Authorization", "Bearer "+accessToken)
	rec := httptest.NewRecorder()

	DashboardHandler(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected status %d, got %d: %s", http.StatusOK, rec.Code, rec.Body.String())
	}
	var response dashboardResponse
	if err := json.NewDecoder(rec.Body).Decode(&response); err != nil {
		t.Fatalf("decode dashboard response: %v", err)
	}
	if response.User.Name != "test-user" {
		t.Fatalf("user name = %q, want %q", response.User.Name, "test-user")
	}
	if response.User.Email != "" {
		t.Fatalf("user email = %q, want empty because it is not stored", response.User.Email)
	}
	if len(response.Devices) != 1 || response.Devices[0].DeviceID != device.DeviceId {
		t.Fatalf("dashboard devices = %#v, want device %q", response.Devices, device.DeviceId)
	}
}

func TestDashboardHandlerRejectsUnknownAccessToken(t *testing.T) {
	createTestDevice(t)
	req := httptest.NewRequest(http.MethodGet, "/api/v1/me", nil)
	req.Header.Set("Authorization", "Bearer unknown-token")
	rec := httptest.NewRecorder()

	DashboardHandler(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected status %d, got %d", http.StatusUnauthorized, rec.Code)
	}
}

func TestDashboardHandlerRejectsRevokedUser(t *testing.T) {
	device, _, accessToken := createTestDevice(t)
	user, err := database.GetUser(device.UserId)
	if err != nil {
		t.Fatalf("load user: %v", err)
	}
	err = database.SetUserEnabled(user.UserId, false)
	if err != nil {
		t.Fatalf("revoke user: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "/api/v1/me", nil)
	req.Header.Set("Authorization", "Bearer "+accessToken)
	rec := httptest.NewRecorder()
	DashboardHandler(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected status %d, got %d: %s", http.StatusUnauthorized, rec.Code, strings.TrimSpace(rec.Body.String()))
	}
}

func TestDashboardHandlerRejectsMalformedBearerHeader(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/api/v1/me", nil)
	req.Header.Set("Authorization", "Bearer   ")
	rec := httptest.NewRecorder()

	DashboardHandler(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected status %d, got %d", http.StatusUnauthorized, rec.Code)
	}
}
