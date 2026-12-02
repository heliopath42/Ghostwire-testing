package database

import (
	"database/sql"
	"errors"
	"strings"
	"sync"

	"github.com/google/uuid"
	"gorm.io/gorm"
)

var bootstrapAdminMu sync.Mutex

// EnsureBootstrapAdmin promotes the configured, verified first administrator
// exactly once. Enrollment validates the configured email before calling this.
func EnsureBootstrapAdmin(email, subject string) (User, error) {
	bootstrapAdminMu.Lock()
	defer bootstrapAdminMu.Unlock()
	users, err := ListUsers()
	if err != nil {
		return User{}, err
	}
	for _, user := range users {
		if NormalizeRole(user.UserType) == RoleSuperadmin {
			return User{}, sql.ErrNoRows
		}
	}
	user, err := GetUserByOAuth("google", subject)
	if err == nil {
		if err := SetUserRole(user.UserId, RoleSuperadmin); err != nil {
			return User{}, err
		}
		return GetUser(user.UserId)
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return User{}, err
	}
	userID, err := CreateUser(strings.TrimSpace(email), RoleSuperadmin, "google", subject)
	if err != nil {
		return User{}, err
	}
	return GetUser(userID)
}

func (u User) GetGroups() ([]Group, error) {
	var groups []Group
	err := db.Model(&u).Association("Groups").Find(&groups)
	return groups, err
}

func (u User) CreateDevice(publicKey []byte, gwIP, refreshTokenHash, accessTokenHash, userAgent string) (Device, error) {
	deviceID := uuid.NewString()
	d := Device{
		DeviceId:         deviceID,
		UserId:           u.UserId,
		PublicKey:        publicKey,
		GwIp:             gwIP,
		RefreshTokenHash: refreshTokenHash,
		AccessTokenHash:  accessTokenHash,
		UserAgent:        userAgent,
	}
	if err := gorm.G[Device](db).Create(ctx, &d); err != nil {
		return Device{}, err
	}
	return GetDevice(deviceID)
}

func (u User) GetDevices() ([]Device, error) {
	var devices []Device
	err := db.Model(&u).Association("Devices").Find(&devices)
	return devices, err
}

func normalizeRoleForStorage(role string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(role)) {
	case "", "user", "regular":
		return RoleUser, nil
	case "admin":
		return RoleAdmin, nil
	case "superadmin":
		return RoleSuperadmin, nil
	default:
		return "", errors.New("userType must be USER, ADMIN, or SUPERADMIN")
	}
}

// CreateUser stores canonical role names. Callers that can assign privileged
// roles must first pass the server-side authorization or bootstrap checks.
func CreateUser(userName, userType, oauthProvider, oauthID string) (string, error) {
	role, err := normalizeRoleForStorage(userType)
	if err != nil {
		return "", err
	}
	userID := uuid.NewString()
	user := User{
		UserId:        userID,
		UserName:      userName,
		UserType:      role,
		OAuthProvider: oauthProvider,
		OAuthId:       oauthID,
	}
	if err := gorm.G[User](db).Create(ctx, &user); err != nil {
		return "", err
	}
	return userID, nil
}

func GetUser(userID string) (User, error) {
	u, err := gorm.G[User](db).Where("userId = ?", userID).Take(ctx)
	return u, normalizeNotFound(err)
}

func GetUserByOAuth(provider, oauthID string) (User, error) {
	u, err := gorm.G[User](db).Where("oAuthProvider = ? AND oAuthId = ?", provider, oauthID).Take(ctx)
	return u, normalizeNotFound(err)
}

func GetUsersByUserName(userName string) ([]User, error) {
	return gorm.G[User](db).Where("userName = ?", userName).Order("userId").Find(ctx)
}

func ListUsers() ([]User, error) {
	return gorm.G[User](db).Order("userId").Find(ctx)
}

func DeleteUser(userID string) (int, error) {
	return gorm.G[User](db).Where("userId = ?", userID).Delete(ctx)
}

func ErrUserNotFound() error { return sql.ErrNoRows }
