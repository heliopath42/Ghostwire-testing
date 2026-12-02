package general

import (
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"

	"github.com/devlup-labs/Ghostwire/coordination-server/database"
	"github.com/gorilla/mux"
)

func RevokeDeviceHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodDelete {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	requester, status, err := authorizedDeviceFromBearer(r)
	if err != nil {
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(map[string]string{"message": err.Error()})
		return
	}
	owner, err := database.GetUser(requester.UserId)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && owner.IsRevoked) {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	if err != nil {
		http.Error(w, "failed to verify device owner", http.StatusInternalServerError)
		return
	}
	deviceID := mux.Vars(r)["deviceID"]
	if deviceID == "" {
		http.Error(w, "device ID is required", http.StatusBadRequest)
		return
	}
	target, err := database.GetDevice(deviceID)
	if err != nil || target.UserId != requester.UserId {
		http.Error(w, "device not found", http.StatusNotFound)
		return
	}
	if err := database.DeleteAdminDevice(deviceID, requester.UserId, database.RoleUser); err != nil {
		http.Error(w, "failed to revoke device", http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
