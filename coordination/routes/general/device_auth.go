package general

import (
	"database/sql"
	"errors"
	"net/http"
	"strings"

	"github.com/devlup-labs/Ghostwire/coordination-server/database"
)

func authorizedDevice(r *http.Request, deviceID string) (database.Device, int, error) {
	device, status, err := authorizedDeviceFromBearer(r)
	if err != nil {
		return database.Device{}, status, err
	}
	if device.DeviceId != deviceID {
		return database.Device{}, http.StatusUnauthorized, errors.New("invalid device credentials")
	}

	user, err := database.GetUser(device.UserId)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && user.IsRevoked) {
		return database.Device{}, http.StatusForbidden, errors.New("user is not authorized")
	}
	if err != nil {
		return database.Device{}, http.StatusInternalServerError, errors.New("failed to load user")
	}
	return device, http.StatusOK, nil
}

func authorizedDeviceFromBearer(r *http.Request) (database.Device, int, error) {
	parts := strings.Fields(r.Header.Get("Authorization"))
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
		return database.Device{}, http.StatusUnauthorized, errors.New("bearer token required")
	}
	if accessTokenExpired(parts[1]) {
		return database.Device{}, http.StatusUnauthorized, errors.New("device access token expired")
	}
	device, err := database.GetDeviceByAccessTokenHash(hashToken(parts[1]))
	if errors.Is(err, sql.ErrNoRows) {
		return database.Device{}, http.StatusUnauthorized, errors.New("invalid device credentials")
	}
	if err != nil {
		return database.Device{}, http.StatusInternalServerError, errors.New("failed to load device")
	}
	return device, http.StatusOK, nil
}
