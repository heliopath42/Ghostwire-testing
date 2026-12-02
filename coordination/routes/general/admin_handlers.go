package general

import (
	"crypto/subtle"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"os"
	"strconv"
	"strings"

	"github.com/devlup-labs/Ghostwire/coordination-server/database"
	"github.com/gorilla/mux"
)

func AdminOverviewHandler(w http.ResponseWriter, r *http.Request) {
	if !adminMethod(w, r, http.MethodGet) {
		return
	}
	v, err := database.AdminOverview()
	if err != nil {
		adminJSONError(w, 500, "could not load overview")
		return
	}
	adminJSON(w, 200, v)
}
func AdminUsersHandler(w http.ResponseWriter, r *http.Request) {
	actor := AdminActorFromContext(r)
	switch r.Method {
	case http.MethodGet:
		users, err := database.ListAdminUsers()
		if err != nil {
			adminJSONError(w, 500, "could not load users")
			return
		}
		adminJSON(w, 200, map[string]any{"users": users})
	case http.MethodPatch:
		id := mux.Vars(r)["userID"]
		target, err := database.GetUser(id)
		if err != nil {
			adminJSONError(w, 404, "user not found")
			return
		}
		if target.UserType == database.RoleSuperadmin && actor.Role != database.RoleSuperadmin {
			adminJSONError(w, 403, "only a superadmin may modify a superadmin")
			return
		}
		var req struct {
			Enabled *bool `json:"enabled"`
		}
		if !decodeAdminJSON(w, r, &req) {
			return
		}
		if req.Enabled == nil {
			adminJSONError(w, 400, "enabled is required")
			return
		}
		if err := database.SetUserEnabled(id, *req.Enabled, actor.User.UserId, actor.Role); err != nil {
			adminJSONError(w, 500, "could not update user")
			return
		}
		adminJSON(w, 200, map[string]string{"status": "updated"})
	case http.MethodDelete:
		id := mux.Vars(r)["userID"]
		target, err := database.GetUser(id)
		if err != nil {
			adminJSONError(w, 404, "user not found")
			return
		}
		if database.NormalizeRole(target.UserType) == database.RoleSuperadmin && actor.Role != database.RoleSuperadmin {
			adminJSONError(w, 403, "only a superadmin may remove a superadmin")
			return
		}
		if err := database.DeleteAdminUser(id, actor.User.UserId, actor.Role); err != nil {
			if strings.Contains(err.Error(), "last superadmin") {
				adminJSONError(w, 409, err.Error())
			} else {
				adminJSONError(w, 500, "could not remove user")
			}
			return
		}
		w.WriteHeader(http.StatusNoContent)
	default:
		adminJSONError(w, 405, "method not allowed")
	}
}
func AdminUserDetailHandler(w http.ResponseWriter, r *http.Request) {
	if !adminMethod(w, r, http.MethodGet) {
		return
	}
	id := mux.Vars(r)["userID"]
	user, err := database.GetUser(id)
	if err != nil {
		adminJSONError(w, 404, "user not found")
		return
	}
	devices, err := database.ListAdminDevices()
	if err != nil {
		adminJSONError(w, 500, "could not load devices")
		return
	}
	owned := []database.AdminDevice{}
	for _, d := range devices {
		if d.UserID == id {
			owned = append(owned, d)
		}
	}
	adminJSON(w, 200, map[string]any{"user": map[string]any{"userId": user.UserId, "name": user.UserName, "role": database.NormalizeRole(user.UserType), "enabled": !user.IsRevoked}, "devices": owned})
}
func AdminUserRoleHandler(w http.ResponseWriter, r *http.Request) {
	actor := AdminActorFromContext(r)
	if !adminMethod(w, r, http.MethodPut) {
		return
	}
	id := mux.Vars(r)["userID"]
	var req struct {
		Role string `json:"role"`
	}
	if !decodeAdminJSON(w, r, &req) {
		return
	}
	role := strings.ToUpper(strings.TrimSpace(req.Role))
	if role != database.RoleSuperadmin && role != database.RoleAdmin && role != database.RoleUser {
		adminJSONError(w, 400, "role must be ADMIN, USER, or SUPERADMIN")
		return
	}
	if err := database.SetUserRole(id, role, actor.User.UserId, actor.Role); err != nil {
		if strings.Contains(err.Error(), "last superadmin") {
			adminJSONError(w, 409, err.Error())
		} else {
			adminJSONError(w, 500, "could not update role")
		}
		return
	}
	adminJSON(w, 200, map[string]string{"role": role})
}
func AdminRevokeSessionsHandler(w http.ResponseWriter, r *http.Request) {
	actor := AdminActorFromContext(r)
	if !adminMethod(w, r, http.MethodPost) {
		return
	}
	id := mux.Vars(r)["userID"]
	u, err := database.GetUser(id)
	if err != nil {
		adminJSONError(w, 404, "user not found")
		return
	}
	if database.NormalizeRole(u.UserType) == database.RoleSuperadmin && actor.Role != database.RoleSuperadmin {
		adminJSONError(w, 403, "only a superadmin may modify a superadmin")
		return
	}
	if err := database.RevokeUserSessions(id, actor.User.UserId, actor.Role); err != nil {
		adminJSONError(w, 500, "could not revoke sessions")
		return
	}
	adminJSON(w, 200, map[string]string{"status": "revoked"})
}

func AdminDevicesHandler(w http.ResponseWriter, r *http.Request) {
	actor := AdminActorFromContext(r)
	if r.Method == http.MethodGet {
		v, err := database.ListAdminDevices()
		if err != nil {
			adminJSONError(w, 500, "could not load devices")
			return
		}
		adminJSON(w, 200, map[string]any{"devices": v})
		return
	}
	if r.Method == http.MethodDelete {
		id := mux.Vars(r)["deviceID"]
		if err := database.DeleteAdminDevice(id, actor.User.UserId, actor.Role); err != nil {
			adminJSONError(w, 404, "device not found")
			return
		}
		w.WriteHeader(http.StatusNoContent)
		return
	}
	adminJSONError(w, 405, "method not allowed")
}

func AdminGroupsHandler(w http.ResponseWriter, r *http.Request) {
	actor := AdminActorFromContext(r)
	switch r.Method {
	case http.MethodGet:
		groups, err := database.ListAdminGroups()
		if err != nil {
			adminJSONError(w, 500, "could not load groups")
			return
		}
		adminJSON(w, 200, map[string]any{"groups": groups})
	case http.MethodPost:
		var req struct {
			Name        string `json:"name"`
			Description string `json:"description"`
		}
		if !decodeAdminJSON(w, r, &req) {
			return
		}
		g, err := database.CreateAdminGroup(req.Name, req.Description, actor.User.UserId, actor.Role)
		if err != nil {
			adminJSONError(w, 400, err.Error())
			return
		}
		adminJSON(w, 201, g)
	case http.MethodPut:
		id := mux.Vars(r)["groupID"]
		var req struct {
			Name        string `json:"name"`
			Description string `json:"description"`
		}
		if !decodeAdminJSON(w, r, &req) {
			return
		}
		if err := database.UpdateAdminGroup(id, req.Name, req.Description, actor.User.UserId, actor.Role); err != nil {
			adminJSONError(w, 400, "could not update group")
			return
		}
		adminJSON(w, 200, map[string]string{"status": "updated"})
	case http.MethodDelete:
		id := mux.Vars(r)["groupID"]
		if err := database.DeleteAdminGroup(id, actor.User.UserId, actor.Role); err != nil {
			adminJSONError(w, 404, "group not found")
			return
		}
		w.WriteHeader(http.StatusNoContent)
	default:
		adminJSONError(w, 405, "method not allowed")
	}
}
func AdminGroupMemberHandler(w http.ResponseWriter, r *http.Request) {
	actor := AdminActorFromContext(r)
	if r.Method != http.MethodPut && r.Method != http.MethodDelete {
		adminJSONError(w, 405, "method not allowed")
		return
	}
	groupID := mux.Vars(r)["groupID"]
	kind := mux.Vars(r)["memberType"]
	memberID := mux.Vars(r)["memberID"]
	add := r.Method == http.MethodPut
	if err := database.ChangeGroupMember(groupID, kind, memberID, add, actor.User.UserId, actor.Role); err != nil {
		log.Printf("admin group membership change failed for group %q member type %q: %v", groupID, kind, err)
		adminJSONError(w, 400, "invalid group membership")
		return
	}
	adminJSON(w, 200, map[string]string{"status": "updated"})
}

func AdminPoliciesHandler(w http.ResponseWriter, r *http.Request) {
	actor := AdminActorFromContext(r)
	switch r.Method {
	case http.MethodGet:
		items, err := database.ListAdminPolicies()
		if err != nil {
			adminJSONError(w, 500, "could not load policies")
			return
		}
		adminJSON(w, 200, map[string]any{"policies": items})
	case http.MethodPost, http.MethodPut:
		var p database.AdminPolicy
		if !decodeAdminJSON(w, r, &p) {
			return
		}
		if r.Method == http.MethodPut {
			p.PolicyID = mux.Vars(r)["policyID"]
		}
		saved, err := database.SaveAdminPolicy(p, actor.User.UserId, actor.Role)
		if err != nil {
			adminJSONError(w, 400, err.Error())
			return
		}
		status := 200
		if r.Method == http.MethodPost {
			status = 201
		}
		adminJSON(w, status, saved)
	case http.MethodDelete:
		id := mux.Vars(r)["policyID"]
		if err := database.DeleteAdminPolicy(id, actor.User.UserId, actor.Role); err != nil {
			adminJSONError(w, 404, "policy not found")
			return
		}
		w.WriteHeader(http.StatusNoContent)
	default:
		adminJSONError(w, 405, "method not allowed")
	}
}
func AdminTargetsHandler(w http.ResponseWriter, r *http.Request) {
	if !adminMethod(w, r, http.MethodGet) {
		return
	}
	users, err := database.ListAdminUsers()
	if err != nil {
		adminJSONError(w, 500, "could not load targets")
		return
	}
	devices, err := database.ListAdminDevices()
	if err != nil {
		adminJSONError(w, 500, "could not load targets")
		return
	}
	groups, err := database.ListAdminGroups()
	if err != nil {
		adminJSONError(w, 500, "could not load targets")
		return
	}
	adminJSON(w, 200, map[string]any{"users": users, "devices": devices, "groups": groups})
}
func AdminAuditHandler(w http.ResponseWriter, r *http.Request) {
	if !adminMethod(w, r, http.MethodGet) {
		return
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	items, err := database.ListAudit(limit)
	if err != nil {
		adminJSONError(w, 500, "could not load audit log")
		return
	}
	adminJSON(w, 200, map[string]any{"events": items})
}
func AdminRelaysHandler(w http.ResponseWriter, r *http.Request) {
	actor := AdminActorFromContext(r)
	switch r.Method {
	case http.MethodGet:
		items, err := database.ListAdminRelays()
		if err != nil {
			adminJSONError(w, 500, "could not load relays")
			return
		}
		adminJSON(w, 200, map[string]any{"relays": items})
	case http.MethodPost, http.MethodPut:
		var req struct {
			RelayID  string `json:"relayId"`
			Name     string `json:"name"`
			Endpoint string `json:"endpoint"`
			Enabled  *bool  `json:"enabled"`
		}
		if !decodeAdminJSON(w, r, &req) {
			return
		}
		if r.Method == http.MethodPut {
			req.RelayID = mux.Vars(r)["relayID"]
		}
		enabled := true
		if req.Enabled != nil {
			enabled = *req.Enabled
		}
		item, err := database.SaveAdminRelay(database.AdminRelay{RelayID: req.RelayID, Name: req.Name, Endpoint: req.Endpoint, Enabled: enabled}, actor.User.UserId, actor.Role)
		if err != nil {
			adminJSONError(w, 400, err.Error())
			return
		}
		status := 200
		if r.Method == http.MethodPost {
			status = 201
		}
		adminJSON(w, status, item)
	case http.MethodDelete:
		id := mux.Vars(r)["relayID"]
		if err := database.DeleteAdminRelay(id, actor.User.UserId, actor.Role); err != nil {
			adminJSONError(w, 404, "relay not found")
			return
		}
		w.WriteHeader(http.StatusNoContent)
	default:
		adminJSONError(w, 405, "method not allowed")
	}
}

func RelayHeartbeatHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		adminJSONError(w, 405, "method not allowed")
		return
	}
	configured := strings.TrimSpace(os.Getenv("GHOSTWIRE_RELAY_HEARTBEAT_TOKEN"))
	parts := strings.Fields(r.Header.Get("Authorization"))
	if configured == "" || len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") || len(parts[1]) != len(configured) || subtle.ConstantTimeCompare([]byte(parts[1]), []byte(configured)) != 1 {
		adminJSONError(w, 401, "relay authentication required")
		return
	}
	var req struct {
		RelayID  string `json:"relayId"`
		Endpoint string `json:"endpoint"`
		Sessions int    `json:"sessions"`
	}
	if !decodeAdminJSON(w, r, &req) {
		return
	}
	if err := database.UpdateRelayHeartbeat(req.RelayID, req.Endpoint, req.Sessions); err != nil {
		adminJSONError(w, 403, "relay is not registered or endpoint does not match")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
func AdminSystemHandler(w http.ResponseWriter, r *http.Request) {
	if !adminMethod(w, r, http.MethodGet) {
		return
	}
	listen := os.Getenv("GHOSTWIRE_LISTEN_ADDR")
	if listen == "" {
		listen = "127.0.0.1:8000"
	}
	dbPath := os.Getenv("GHOSTWIRE_DATABASE_PATH")
	if dbPath == "" {
		dbPath = "test.db (relative to server working directory)"
	}
	adminJSON(w, 200, map[string]any{"listenAddress": listen, "databasePath": dbPath, "bootstrapConfigured": os.Getenv("GHOSTWIRE_BOOTSTRAP_ADMIN_EMAIL") != "", "https": "provided by reverse proxy", "mutableAtRuntime": false})
}

func adminMethod(w http.ResponseWriter, r *http.Request, method string) bool {
	if r.Method != method {
		adminJSONError(w, 405, "method not allowed")
		return false
	}
	return true
}
func decodeAdminJSON(w http.ResponseWriter, r *http.Request, dst any) bool {
	defer r.Body.Close()
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		adminJSONError(w, 400, "invalid request body")
		return false
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		adminJSONError(w, 400, "request must contain one JSON object")
		return false
	}
	return true
}
