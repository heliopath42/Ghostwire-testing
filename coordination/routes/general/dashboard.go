package general

import (
	"encoding/json"
	"net/http"
	"time"

	"github.com/devlup-labs/Ghostwire/coordination-server/database"
)

type dashboardDevice struct {
	DeviceID      string    `json:"deviceId"`
	VirtualIP     string    `json:"virtualIp"`
	PublicIP      string    `json:"publicIp,omitempty"`
	FirstAccessAt time.Time `json:"firstAccessAt"`
	LastAccessAt  time.Time `json:"lastAccessAt"`
	UserAgent     string    `json:"userAgent"`
}

type dashboardResponse struct {
	User struct {
		Name  string `json:"name"`
		Email string `json:"email"`
		Role  string `json:"role"`
	} `json:"user"`
	Devices []dashboardDevice `json:"devices"`
}

func DashboardHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")

	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		json.NewEncoder(w).Encode(map[string]string{"message": "Method Not Allowed"})
		return
	}

	device, status, authErr := authorizedDeviceFromBearer(r)
	if authErr != nil {
		w.WriteHeader(status)
		json.NewEncoder(w).Encode(map[string]string{"message": authErr.Error()})
		return
	}
	user, err := database.GetUser(device.UserId)
	if err != nil || user.IsRevoked {
		w.WriteHeader(http.StatusForbidden)
		json.NewEncoder(w).Encode(map[string]string{"message": "User is not authorized"})
		return
	}

	devices, err := user.GetDevices()
	if err != nil {
		http.Error(w, "Failed to load devices", http.StatusInternalServerError)
		return
	}

	response := dashboardResponse{Devices: make([]dashboardDevice, 0, len(devices))}
	response.User.Name = user.UserName
	response.User.Email = ""
	response.User.Role = database.NormalizeRole(user.UserType)
	for _, device := range devices {
		response.Devices = append(response.Devices, dashboardDevice{
			DeviceID:      device.DeviceId,
			VirtualIP:     device.GwIp,
			PublicIP:      device.PublicIp,
			FirstAccessAt: device.FirstAccessTime,
			LastAccessAt:  device.LastAccessTime,
			UserAgent:     device.UserAgent,
		})
	}

	if err := json.NewEncoder(w).Encode(response); err != nil {
		return
	}
}
