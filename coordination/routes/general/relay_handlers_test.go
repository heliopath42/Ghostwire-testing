package general

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/devlup-labs/Ghostwire/coordination-server/database"
	"github.com/devlup-labs/Ghostwire/shared/relayticket"
)

func TestRelayAdminRBACAndAuthenticatedHeartbeat(t *testing.T) {
	device, _, token := createTestDevice(t)
	user, err := database.GetUser(device.UserId)
	if err != nil {
		t.Fatal(err)
	}
	if err = database.SetUserRole(user.UserId, database.RoleAdmin); err != nil {
		t.Fatal(err)
	}
	h := RequireAdmin(http.HandlerFunc(AdminRelaysHandler))
	req := httptest.NewRequest(http.MethodPost, "/api/v1/admin/relays", strings.NewReader(`{"relayId":"relay-1","name":"Edge","endpoint":"relay.example.test:8443","enabled":true}`))
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("relay create status=%d body=%s", rec.Code, rec.Body.String())
	}
	t.Setenv("GHOSTWIRE_RELAY_HEARTBEAT_TOKEN", "a-long-test-heartbeat-secret")
	beat := httptest.NewRequest(http.MethodPost, "/api/v1/relay/heartbeat", strings.NewReader(`{"relayId":"relay-1","endpoint":"relay.example.test:8443","sessions":2}`))
	beat.Header.Set("Authorization", "Bearer wrong")
	out := httptest.NewRecorder()
	RelayHeartbeatHandler(out, beat)
	if out.Code != http.StatusUnauthorized {
		t.Fatalf("wrong heartbeat token status=%d", out.Code)
	}
	beat = httptest.NewRequest(http.MethodPost, "/api/v1/relay/heartbeat", strings.NewReader(`{"relayId":"relay-1","endpoint":"relay.example.test:8443","sessions":2}`))
	beat.Header.Set("Authorization", "Bearer a-long-test-heartbeat-secret")
	out = httptest.NewRecorder()
	RelayHeartbeatHandler(out, beat)
	if out.Code != http.StatusNoContent {
		t.Fatalf("heartbeat status=%d body=%s", out.Code, out.Body.String())
	}
	get := httptest.NewRequest(http.MethodGet, "/api/v1/admin/relays", nil)
	get.Header.Set("Authorization", "Bearer "+token)
	out = httptest.NewRecorder()
	h.ServeHTTP(out, get)
	if out.Code != http.StatusOK || !strings.Contains(out.Body.String(), `"healthy"`) {
		t.Fatalf("relay status listing = %d %s", out.Code, out.Body.String())
	}
	if err = database.SetUserRole(user.UserId, database.RoleUser); err != nil {
		t.Fatal(err)
	}
	get = httptest.NewRequest(http.MethodGet, "/api/v1/admin/relays", nil)
	get.Header.Set("Authorization", "Bearer "+token)
	out = httptest.NewRecorder()
	h.ServeHTTP(out, get)
	if out.Code != http.StatusForbidden {
		t.Fatalf("USER relay access status=%d want 403", out.Code)
	}
}

func TestAuthorizedPeerResponseCarriesDeviceBoundRelayTicket(t *testing.T) {
	device, _, token := createTestDevice(t)
	user, err := database.GetUser(device.UserId)
	if err != nil {
		t.Fatal(err)
	}
	keyA := make([]byte, 32)
	keyA[0] = 1
	if err := device.Update(database.Device{PublicKey: keyA, GwIp: "10.77.0.5", PublicIp: "8.8.8.8:51820", LastAccessTime: time.Now(), UserAgent: "agent-a"}); err != nil {
		t.Fatal(err)
	}
	refresh, err := generateToken()
	if err != nil {
		t.Fatal(err)
	}
	access, err := generateToken()
	if err != nil {
		t.Fatal(err)
	}
	peer, err := user.CreateDevice(append([]byte{2}, make([]byte, 31)...), "10.77.0.6", hashToken(refresh), hashToken(access), "agent-b")
	if err != nil {
		t.Fatal(err)
	}
	if err := peer.Update(database.Device{GwIp: "10.77.0.6", PublicIp: "1.1.1.1:51820", LastAccessTime: time.Now()}); err != nil {
		t.Fatal(err)
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("GHOSTWIRE_RELAY_SIGNING_KEY", base64.StdEncoding.EncodeToString(priv))
	if _, err = database.SaveAdminRelay(database.AdminRelay{RelayID: "relay-1", Name: "Edge", Endpoint: "relay.example.test:8443", Enabled: true}, user.UserId, database.RoleAdmin); err != nil {
		t.Fatal(err)
	}
	if err = database.UpdateRelayHeartbeat("relay-1", "relay.example.test:8443", 0); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "/api/v1/peers", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	out := httptest.NewRecorder()
	PeersHandler(out, req)
	if out.Code != http.StatusOK {
		t.Fatalf("peer response status=%d body=%s", out.Code, out.Body.String())
	}
	var response peersResponse
	if err = json.NewDecoder(out.Body).Decode(&response); err != nil {
		t.Fatal(err)
	}
	if len(response.Peers) != 1 || response.Peers[0].DeviceID != peer.DeviceId || response.Peers[0].Relay == nil {
		t.Fatalf("peer response missing relay ticket: %+v", response)
	}
	claims, err := relayticket.Verify(response.Peers[0].Relay.Ticket, pub, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if claims.DeviceID != device.DeviceId || claims.PeerID != peer.DeviceId || claims.RelayID != "relay-1" {
		t.Fatalf("ticket claims=%+v", claims)
	}
}
