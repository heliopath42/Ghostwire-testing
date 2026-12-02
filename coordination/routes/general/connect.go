package general

import (
	"encoding/json"
	"net/http"
	"time"
)

type connectReq struct {
	DeviceID  string `json:"deviceId"`
	IsHealthy bool   `json:"isHealthy"`
}

type connectResponse struct {
	GWIP      string   `json:"gwIp"`
	GWPort    int      `json:"gwPort"`
	AllowList []string `json:"allowList"`
	BlockList []string `json:"blockList"`
}

func ConnectHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")

	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		json.NewEncoder(w).Encode(map[string]string{"message": "Method Not Allowed"})
		return
	}

	var req connectReq
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&req); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		json.NewEncoder(w).Encode(map[string]string{"message": "Invalid JSON"})
		return
	}
	if req.DeviceID == "" {
		w.WriteHeader(http.StatusBadRequest)
		json.NewEncoder(w).Encode(map[string]string{"message": "deviceId is required"})
		return
	}
	if !req.IsHealthy {
		w.WriteHeader(http.StatusNotAcceptable)
		json.NewEncoder(w).Encode(map[string]string{"message": "Device reported unhealthy"})
		return
	}

	device, status, err := authorizedDevice(r, req.DeviceID)
	if err != nil {
		w.WriteHeader(status)
		json.NewEncoder(w).Encode(map[string]string{"message": err.Error()})
		return
	}
	if err := device.UpdateLastAccessTime(time.Now()); err != nil {
		http.Error(w, "Failed to update device", http.StatusInternalServerError)
		return
	}

	json.NewEncoder(w).Encode(connectResponse{
		GWIP:      device.GwIp,
		GWPort:    51820,
		AllowList: []string{},
		BlockList: []string{},
	})
}
