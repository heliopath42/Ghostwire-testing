package general

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"

	"github.com/devlup-labs/Ghostwire/coordination-server/database"
)

type adminContextKey int

const adminActorKey adminContextKey = iota

type AdminActor struct {
	Device database.Device
	User   database.User
	Role   string
}

func AdminActorFromContext(r *http.Request) AdminActor {
	actor, _ := r.Context().Value(adminActorKey).(AdminActor)
	return actor
}

func RequireAdmin(next http.Handler) http.Handler      { return requireRole(false, next) }
func RequireSuperAdmin(next http.Handler) http.Handler { return requireRole(true, next) }

func requireRole(superadminOnly bool, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		device, status, err := authorizedDeviceFromBearer(r)
		if err != nil {
			_ = database.InsertAudit("", "", "admin.auth_failed", "admin_api", r.URL.Path, map[string]string{"reason": "invalid_credentials"})
			adminJSONError(w, status, err.Error())
			return
		}
		user, err := database.GetUser(device.UserId)
		if err != nil && err != sql.ErrNoRows {
			adminJSONError(w, http.StatusInternalServerError, "could not verify administrator role")
			return
		}
		if err == sql.ErrNoRows || user.IsRevoked {
			_ = database.InsertAudit(user.UserId, database.NormalizeRole(user.UserType), "admin.auth_failed", "admin_api", r.URL.Path, map[string]string{"reason": "revoked_or_missing_user"})
			adminJSONError(w, http.StatusForbidden, "administrative access denied")
			return
		}
		role := database.NormalizeRole(user.UserType)
		if role != database.RoleAdmin && role != database.RoleSuperadmin {
			_ = database.InsertAudit(user.UserId, role, "admin.auth_failed", "admin_api", r.URL.Path, map[string]string{"reason": "insufficient_role"})
			adminJSONError(w, http.StatusForbidden, "administrative access denied")
			return
		}
		if superadminOnly && role != database.RoleSuperadmin {
			_ = database.InsertAudit(user.UserId, role, "admin.auth_failed", "admin_api", r.URL.Path, map[string]string{"reason": "superadmin_required"})
			adminJSONError(w, http.StatusForbidden, "superadmin access required")
			return
		}
		actor := AdminActor{Device: device, User: user, Role: role}
		ctx := context.WithValue(r.Context(), adminActorKey, actor)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func AdminSessionHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		adminJSONError(w, 405, "method not allowed")
		return
	}
	actor := AdminActorFromContext(r)
	_ = database.InsertAudit(actor.User.UserId, actor.Role, "admin.login", "session", actor.User.UserId, map[string]string{"deviceId": actor.Device.DeviceId})
	adminJSON(w, http.StatusOK, map[string]any{"role": actor.Role, "userId": actor.User.UserId, "name": actor.User.UserName})
}
func adminJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}
func adminJSONError(w http.ResponseWriter, status int, message string) {
	adminJSON(w, status, map[string]string{"message": message})
}
