package general

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/devlup-labs/Ghostwire/coordination-server/database"
	"github.com/gorilla/mux"
)

func TestAdminMiddlewareUsesPersistedRoleAndIgnoresBodyRole(t *testing.T) {
	device, _, token := createTestDevice(t)
	user, err := database.GetUser(device.UserId)
	if err != nil {
		t.Fatal(err)
	}
	adminHandler := RequireAdmin(http.HandlerFunc(AdminOverviewHandler))
	superHandler := RequireSuperAdmin(http.HandlerFunc(AdminUserRoleHandler))
	request := func(handler http.Handler, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPut, "/api/v1/admin/users/target/role", strings.NewReader(body))
		req = mux.SetURLVars(req, map[string]string{"userID": "target"})
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}
	overviewReq := httptest.NewRequest(http.MethodGet, "/api/v1/admin/overview", nil)
	overviewReq.Header.Set("Authorization", "Bearer "+token)
	overviewRec := httptest.NewRecorder()
	adminHandler.ServeHTTP(overviewRec, overviewReq)
	if overviewRec.Code != http.StatusForbidden {
		t.Fatalf("USER overview status=%d, want 403", overviewRec.Code)
	}
	if got := request(superHandler, `{"role":"SUPERADMIN"}`).Code; got != http.StatusForbidden {
		t.Fatalf("USER superadmin status=%d, want 403", got)
	}
	if err := database.SetUserRole(user.UserId, database.RoleAdmin); err != nil {
		t.Fatal(err)
	}
	overviewReq = httptest.NewRequest(http.MethodGet, "/api/v1/admin/overview", nil)
	overviewReq.Header.Set("Authorization", "Bearer "+token)
	overviewRec = httptest.NewRecorder()
	adminHandler.ServeHTTP(overviewRec, overviewReq)
	if overviewRec.Code != http.StatusOK {
		t.Fatalf("ADMIN overview status=%d, want 200", overviewRec.Code)
	}
	if got := request(superHandler, `{"role":"SUPERADMIN"}`).Code; got != http.StatusForbidden {
		t.Fatalf("ADMIN superadmin status=%d, want 403", got)
	}
	current, err := database.GetUser(user.UserId)
	if err != nil {
		t.Fatal(err)
	}
	if database.NormalizeRole(current.UserType) != database.RoleAdmin {
		t.Fatalf("request-body role elevated user to %q", current.UserType)
	}

	targetID, err := database.CreateUser("target", "USER", "google", "target-subject")
	if err != nil {
		t.Fatal(err)
	}
	if err := database.SetUserRole(user.UserId, database.RoleSuperadmin); err != nil {
		t.Fatal(err)
	}
	requestBody := `{"role":"ADMIN"}`
	req := httptest.NewRequest(http.MethodPut, "/api/v1/admin/users/"+targetID+"/role", strings.NewReader(requestBody))
	req = mux.SetURLVars(req, map[string]string{"userID": targetID})
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	superHandler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("SUPERADMIN role update status=%d: %s", rec.Code, rec.Body.String())
	}
	target, err := database.GetUser(targetID)
	if err != nil {
		t.Fatal(err)
	}
	if database.NormalizeRole(target.UserType) != database.RoleAdmin {
		t.Fatalf("target role=%q, want ADMIN", target.UserType)
	}
}

func TestAdminGroupMembershipPersistsAndAudits(t *testing.T) {
	device, _, token := createTestDevice(t)
	owner, err := database.GetUser(device.UserId)
	if err != nil {
		t.Fatal(err)
	}
	if err := database.SetUserRole(owner.UserId, database.RoleAdmin); err != nil {
		t.Fatal(err)
	}
	h := RequireAdmin(http.HandlerFunc(AdminGroupsHandler))
	req := httptest.NewRequest(http.MethodPost, "/api/v1/admin/groups", strings.NewReader(`{"name":"engineering","description":"staff"}`))
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create group status=%d: %s", rec.Code, rec.Body.String())
	}
	var group database.AdminGroup
	if err := json.NewDecoder(rec.Body).Decode(&group); err != nil {
		t.Fatal(err)
	}
	member := RequireAdmin(http.HandlerFunc(AdminGroupMemberHandler))
	req = httptest.NewRequest(http.MethodPut, "/api/v1/admin/groups/engineering/user/"+owner.UserId, strings.NewReader(`{}`))
	req = mux.SetURLVars(req, map[string]string{"groupID": group.GroupID, "memberType": "user", "memberID": owner.UserId})
	req.Header.Set("Authorization", "Bearer "+token)
	rec = httptest.NewRecorder()
	member.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("add group member status=%d: %s", rec.Code, rec.Body.String())
	}
	groups, err := database.ListAdminGroups()
	if err != nil {
		t.Fatal(err)
	}
	if len(groups) != 1 || len(groups[0].Users) != 1 || groups[0].Users[0].UserID != owner.UserId {
		t.Fatalf("persisted group members=%#v", groups)
	}
	events, err := database.ListAudit(100)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, e := range events {
		if e.Action == "group.member_added" {
			found = true
		}
	}
	if !found {
		t.Fatal("group membership change was not audited")
	}
}

func TestPolicyEndpointPersistsEffectiveAdminPolicy(t *testing.T) {
	device, _, token := createTestDevice(t)
	owner, err := database.GetUser(device.UserId)
	if err != nil {
		t.Fatal(err)
	}
	if err := database.SetUserRole(owner.UserId, database.RoleAdmin); err != nil {
		t.Fatal(err)
	}
	peerOwnerID, err := database.CreateUser("peer", "USER", "google", "policy-peer")
	if err != nil {
		t.Fatal(err)
	}
	peerOwner, err := database.GetUser(peerOwnerID)
	if err != nil {
		t.Fatal(err)
	}
	peer, err := peerOwner.CreateDevice(testPublicKeyBytes(t), "10.77.0.8", hashToken("policy-refresh"), hashToken("policy-access"), "test")
	if err != nil {
		t.Fatal(err)
	}
	h := RequireAdmin(http.HandlerFunc(AdminPoliciesHandler))
	body := map[string]any{"name": "cross-account allow", "description": "explicit access", "enabled": true, "priority": 5, "action": "allow", "sourceType": "user", "sourceId": owner.UserId, "destinationType": "device", "destinationId": peer.DeviceId, "bidirectional": false}
	encoded, _ := json.Marshal(body)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/admin/policies", strings.NewReader(string(encoded)))
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create policy status=%d: %s", rec.Code, rec.Body.String())
	}
	peers, err := database.AuthorizedPeerDevices(device)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, p := range peers {
		if p.DeviceId == peer.DeviceId {
			found = true
		}
	}
	if !found {
		t.Fatal("saved active policy was not applied to peer selection")
	}
	var saved database.AdminPolicy
	if err := json.NewDecoder(rec.Body).Decode(&saved); err != nil {
		t.Fatal(err)
	}
	if saved.PolicyID == "" || saved.CreatedBy != owner.UserId {
		t.Fatalf("policy audit metadata missing: %#v", saved)
	}
}

func TestAdminEndpointsRejectMissingAndExpiredSessions(t *testing.T) {
	device, _, token := createTestDevice(t)
	handler := RequireAdmin(http.HandlerFunc(AdminOverviewHandler))
	missing := httptest.NewRecorder()
	handler.ServeHTTP(missing, httptest.NewRequest(http.MethodGet, "/api/v1/admin/overview", nil))
	if missing.Code != http.StatusUnauthorized {
		t.Fatalf("missing token status=%d", missing.Code)
	}
	userHandlers := []struct {
		name    string
		handler http.Handler
	}{
		{"session", RequireAdmin(http.HandlerFunc(AdminSessionHandler))},
		{"users", RequireAdmin(http.HandlerFunc(AdminUsersHandler))},
		{"devices", RequireAdmin(http.HandlerFunc(AdminDevicesHandler))},
		{"groups", RequireAdmin(http.HandlerFunc(AdminGroupsHandler))},
		{"policies", RequireAdmin(http.HandlerFunc(AdminPoliciesHandler))},
		{"audit", RequireAdmin(http.HandlerFunc(AdminAuditHandler))},
		{"relays", RequireSuperAdmin(http.HandlerFunc(AdminRelaysHandler))},
		{"system", RequireSuperAdmin(http.HandlerFunc(AdminSystemHandler))},
	}
	for _, item := range userHandlers {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/admin/"+item.name, nil)
		req.Header.Set("Authorization", "Bearer "+token)
		denied := httptest.NewRecorder()
		item.handler.ServeHTTP(denied, req)
		if denied.Code != http.StatusForbidden {
			t.Errorf("USER access to %s returned %d, want 403", item.name, denied.Code)
		}
	}
	expired, err := generateToken()
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := base64.RawURLEncoding.DecodeString(expired)
	if err != nil {
		t.Fatal(err)
	}
	binary.BigEndian.PutUint64(decoded[:8], 1)
	expired = base64.RawURLEncoding.EncodeToString(decoded)
	if err := device.Update(database.Device{AccessTokenHash: hashToken(expired)}); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "/api/v1/admin/overview", nil)
	req.Header.Set("Authorization", "Bearer "+expired)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expired token status=%d, want 401", rec.Code)
	}
	events, err := database.ListAudit(100)
	if err != nil {
		t.Fatal(err)
	}
	failed := 0
	for _, event := range events {
		if event.Action == "admin.auth_failed" {
			failed++
		}
	}
	if failed < len(userHandlers)+1 {
		t.Fatalf("failed authorization events=%d, want at least %d", failed, len(userHandlers)+1)
	}
}
