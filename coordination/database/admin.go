package database

import (
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
)

const (
	RoleSuperadmin = "SUPERADMIN"
	RoleAdmin      = "ADMIN"
	RoleUser       = "USER"
)

type AdminUser struct {
	UserID      string `json:"userId"`
	Name        string `json:"name"`
	Role        string `json:"role"`
	Enabled     bool   `json:"enabled"`
	DeviceCount int    `json:"deviceCount"`
}
type AdminDevice struct {
	DeviceID    string    `json:"deviceId"`
	UserID      string    `json:"userId"`
	Owner       string    `json:"owner"`
	PublicKey   []byte    `json:"publicKey"`
	VirtualIP   string    `json:"virtualIp"`
	Endpoint    string    `json:"endpoint,omitempty"`
	Online      bool      `json:"online"`
	LastCheckin time.Time `json:"lastCheckin"`
	UserAgent   string    `json:"userAgent"`
	Groups      []string  `json:"groups"`
}
type AdminGroup struct {
	GroupID     string        `json:"groupId"`
	Name        string        `json:"name"`
	Description string        `json:"description"`
	Users       []AdminUser   `json:"users"`
	Devices     []AdminDevice `json:"devices"`
}
type AdminPolicy struct {
	PolicyID        string    `json:"policyId"`
	Name            string    `json:"name"`
	Description     string    `json:"description"`
	Enabled         bool      `json:"enabled"`
	Priority        int       `json:"priority"`
	Action          string    `json:"action"`
	SourceType      string    `json:"sourceType"`
	SourceID        string    `json:"sourceId"`
	DestinationType string    `json:"destinationType"`
	DestinationID   string    `json:"destinationId"`
	Bidirectional   bool      `json:"bidirectional"`
	Protocol        string    `json:"protocol,omitempty"`
	Port            int       `json:"port,omitempty"`
	CreatedAt       time.Time `json:"createdAt"`
	UpdatedAt       time.Time `json:"updatedAt"`
	CreatedBy       string    `json:"createdBy"`
}
type AuditEntry struct {
	AuditID      string          `json:"auditId"`
	Timestamp    time.Time       `json:"timestamp"`
	ActorUserID  string          `json:"actorUserId,omitempty"`
	ActorRole    string          `json:"actorRole"`
	Action       string          `json:"action"`
	ResourceType string          `json:"resourceType"`
	ResourceID   string          `json:"resourceId"`
	Details      json.RawMessage `json:"details"`
}

func NormalizeRole(role string) string {
	switch strings.ToUpper(strings.TrimSpace(role)) {
	case RoleSuperadmin:
		return RoleSuperadmin
	case RoleAdmin:
		return RoleAdmin
	default:
		return RoleUser
	}
}

func ListAdminUsers() ([]AdminUser, error) {
	rows, err := RawDB.Query(`SELECT u.userId,u.userName,u.userType,u.isRevoked,COUNT(d.deviceId) FROM users u LEFT JOIN devices d ON d.userId=u.userId GROUP BY u.userId ORDER BY u.userName`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := make([]AdminUser, 0)
	for rows.Next() {
		var x AdminUser
		var revoked bool
		if err := rows.Scan(&x.UserID, &x.Name, &x.Role, &revoked, &x.DeviceCount); err != nil {
			return nil, err
		}
		x.Role = NormalizeRole(x.Role)
		x.Enabled = !revoked
		result = append(result, x)
	}
	return result, rows.Err()
}

func ListAdminDevices() ([]AdminDevice, error) {
	rows, err := RawDB.Query(`SELECT d.deviceId,d.userId,u.userName,d.publicKey,d.gwIp,COALESCE(d.publicIp,''),d.lastAccessTime,d.userAgent,u.isRevoked FROM devices d JOIN users u ON u.userId=d.userId ORDER BY u.userName,d.deviceId`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := make([]AdminDevice, 0)
	for rows.Next() {
		var x AdminDevice
		var revoked bool
		if err := rows.Scan(&x.DeviceID, &x.UserID, &x.Owner, &x.PublicKey, &x.VirtualIP, &x.Endpoint, &x.LastCheckin, &x.UserAgent, &revoked); err != nil {
			return nil, err
		}
		x.Online = !revoked && !x.LastCheckin.IsZero() && time.Since(x.LastCheckin) <= 90*time.Second
		groups, err := deviceGroupNames(x.DeviceID)
		if err != nil {
			return nil, err
		}
		x.Groups = groups
		result = append(result, x)
	}
	return result, rows.Err()
}
func deviceGroupNames(deviceID string) ([]string, error) {
	rows, err := RawDB.Query(`SELECT DISTINCT g.groupName FROM groups g LEFT JOIN group_devices gd ON gd.group_id=g.groupId LEFT JOIN group_users gu ON gu.group_id=g.groupId LEFT JOIN devices d ON d.userId=gu.user_id WHERE gd.device_id=? OR d.deviceId=? ORDER BY g.groupName`, deviceID, deviceID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	a := []string{}
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			return nil, err
		}
		a = append(a, s)
	}
	return a, rows.Err()
}

func ListAdminGroups() ([]AdminGroup, error) {
	rows, err := RawDB.Query(`SELECT groupId,groupName,COALESCE(groupDesc,'') FROM groups ORDER BY groupName`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	groups := []AdminGroup{}
	for rows.Next() {
		var g AdminGroup
		if err := rows.Scan(&g.GroupID, &g.Name, &g.Description); err != nil {
			return nil, err
		}
		groups = append(groups, g)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for i := range groups {
		groups[i].Users = []AdminUser{}
		groups[i].Devices = []AdminDevice{}
		urows, e := RawDB.Query(`SELECT u.userId,u.userName,u.userType,u.isRevoked FROM users u JOIN group_users gu ON gu.user_id=u.userId WHERE gu.group_id=? ORDER BY u.userName`, groups[i].GroupID)
		if e != nil {
			return nil, e
		}
		for urows.Next() {
			var u AdminUser
			var revoked bool
			if e = urows.Scan(&u.UserID, &u.Name, &u.Role, &revoked); e != nil {
				urows.Close()
				return nil, e
			}
			u.Role = NormalizeRole(u.Role)
			u.Enabled = !revoked
			groups[i].Users = append(groups[i].Users, u)
		}
		if e = urows.Close(); e != nil {
			return nil, e
		}
		drows, e := RawDB.Query(`SELECT d.deviceId,d.userId,u.userName,d.publicKey,d.gwIp,COALESCE(d.publicIp,''),d.lastAccessTime,d.userAgent,u.isRevoked FROM devices d JOIN users u ON u.userId=d.userId JOIN group_devices gd ON gd.device_id=d.deviceId WHERE gd.group_id=? ORDER BY d.deviceId`, groups[i].GroupID)
		if e != nil {
			return nil, e
		}
		for drows.Next() {
			var d AdminDevice
			var revoked bool
			if e = drows.Scan(&d.DeviceID, &d.UserID, &d.Owner, &d.PublicKey, &d.VirtualIP, &d.Endpoint, &d.LastCheckin, &d.UserAgent, &revoked); e != nil {
				drows.Close()
				return nil, e
			}
			d.Online = !revoked && time.Since(d.LastCheckin) <= 90*time.Second
			groups[i].Devices = append(groups[i].Devices, d)
		}
		if e = drows.Close(); e != nil {
			return nil, e
		}
	}
	return groups, nil
}

func SetUserEnabled(userID string, enabled bool, actor ...string) error {
	tx, err := RawDB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	revoked := !enabled
	if revoked {
		var role string
		var alreadyRevoked bool
		if err := tx.QueryRow(`SELECT userType,isRevoked FROM users WHERE userId=?`, userID).Scan(&role, &alreadyRevoked); err != nil {
			return err
		}
		if NormalizeRole(role) == RoleSuperadmin && !alreadyRevoked {
			var count int
			if err := tx.QueryRow(`SELECT COUNT(*) FROM users WHERE userType='SUPERADMIN' AND isRevoked=0`).Scan(&count); err != nil {
				return err
			}
			if count <= 1 {
				return errors.New("cannot disable the last active superadmin")
			}
		}
	}
	result, err := tx.Exec(`UPDATE users SET isRevoked=? WHERE userId=?`, revoked, userID)
	if err != nil {
		return err
	}
	n, _ := result.RowsAffected()
	if n == 0 {
		return sql.ErrNoRows
	}
	if revoked {
		access, err := randomHash()
		if err != nil {
			return err
		}
		refresh, err := randomHash()
		if err != nil {
			return err
		}
		if _, err = tx.Exec(`UPDATE devices SET accessTokenHash=?,refreshTokenHash=? WHERE userId=?`, access, refresh, userID); err != nil {
			return err
		}
	}
	if len(actor) >= 2 {
		if err := insertAudit(tx, actor[0], actor[1], "user.enabled_changed", "user", userID, map[string]any{"enabled": enabled}); err != nil {
			return err
		}
	}
	return tx.Commit()
}
func SetUserRole(userID, role string, actor ...string) error {
	role = strings.ToUpper(strings.TrimSpace(role))
	if role != RoleSuperadmin && role != RoleAdmin && role != RoleUser {
		return errors.New("invalid role")
	}
	tx, err := RawDB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var current string
	if err = tx.QueryRow(`SELECT userType FROM users WHERE userId=?`, userID).Scan(&current); err != nil {
		return err
	}
	oldRole := NormalizeRole(current)
	if NormalizeRole(current) == RoleSuperadmin && role != RoleSuperadmin {
		var count int
		if err = tx.QueryRow(`SELECT COUNT(*) FROM users WHERE userType='SUPERADMIN' AND isRevoked=0`).Scan(&count); err != nil {
			return err
		}
		var active bool
		if err = tx.QueryRow(`SELECT isRevoked=0 FROM users WHERE userId=?`, userID).Scan(&active); err != nil {
			return err
		}
		if active && count <= 1 {
			return errors.New("cannot remove the last superadmin")
		}
	}
	res, err := tx.Exec(`UPDATE users SET userType=? WHERE userId=?`, role, userID)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return sql.ErrNoRows
	}
	if len(actor) >= 2 {
		if err := insertAudit(tx, actor[0], actor[1], "user.role_changed", "user", userID, map[string]string{"oldRole": oldRole, "newRole": role}); err != nil {
			return err
		}
	}
	return tx.Commit()
}
func RevokeUserSessions(userID string, actor ...string) error {
	access, err := randomHash()
	if err != nil {
		return err
	}
	refresh, err := randomHash()
	if err != nil {
		return err
	}
	tx, err := RawDB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	_, err = tx.Exec(`UPDATE devices SET accessTokenHash=?,refreshTokenHash=? WHERE userId=?`, access, refresh, userID)
	if err != nil {
		return err
	}
	if len(actor) >= 2 {
		if err := insertAudit(tx, actor[0], actor[1], "user.sessions_revoked", "user", userID, map[string]string{}); err != nil {
			return err
		}
	}
	return tx.Commit()
}
func randomHash() (string, error) {
	v := make([]byte, 32)
	if _, err := rand.Read(v); err != nil {
		return "", err
	}
	h := sha256.Sum256(v)
	return hex.EncodeToString(h[:]), nil
}

func DeleteAdminDevice(deviceID string, actor ...string) error {
	tx, err := RawDB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	res, err := tx.Exec(`DELETE FROM devices WHERE deviceId=?`, deviceID)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return sql.ErrNoRows
	}
	if len(actor) >= 2 {
		if err := insertAudit(tx, actor[0], actor[1], "device.revoked", "device", deviceID, map[string]string{}); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func DeleteAdminUser(userID, actorID, actorRole string) error {
	tx, err := RawDB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var role string
	if err = tx.QueryRow(`SELECT userType FROM users WHERE userId=?`, userID).Scan(&role); err != nil {
		return err
	}
	if NormalizeRole(role) == RoleSuperadmin {
		var count int
		if err = tx.QueryRow(`SELECT COUNT(*) FROM users WHERE userType='SUPERADMIN' AND isRevoked=0`).Scan(&count); err != nil {
			return err
		}
		var active bool
		if err = tx.QueryRow(`SELECT isRevoked=0 FROM users WHERE userId=?`, userID).Scan(&active); err != nil {
			return err
		}
		if active && count <= 1 {
			return errors.New("cannot remove the last superadmin")
		}
	}
	if err = insertAudit(tx, actorID, actorRole, "user.deleted", "user", userID, map[string]string{"role": NormalizeRole(role)}); err != nil {
		return err
	}
	res, err := tx.Exec(`DELETE FROM users WHERE userId=?`, userID)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return sql.ErrNoRows
	}
	return tx.Commit()
}
func CreateAdminGroup(name, description string, actor ...string) (AdminGroup, error) {
	name = strings.TrimSpace(name)
	if name == "" || len(name) > 100 || len(description) > 500 {
		return AdminGroup{}, errors.New("invalid group name or description")
	}
	id := uuid.NewString()
	tx, err := RawDB.Begin()
	if err != nil {
		return AdminGroup{}, err
	}
	defer tx.Rollback()
	_, err = tx.Exec(`INSERT INTO groups(groupId,groupName,groupDesc) VALUES(?,?,?)`, id, name, description)
	if err == nil && len(actor) >= 2 {
		err = insertAudit(tx, actor[0], actor[1], "group.created", "group", id, map[string]string{"name": name, "description": description})
	}
	if err != nil {
		return AdminGroup{}, err
	}
	err = tx.Commit()
	return AdminGroup{GroupID: id, Name: name, Description: description, Users: []AdminUser{}, Devices: []AdminDevice{}}, err
}
func UpdateAdminGroup(id, name, description string, actor ...string) error {
	if strings.TrimSpace(name) == "" || len(name) > 100 || len(description) > 500 {
		return errors.New("invalid group name or description")
	}
	tx, err := RawDB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	res, err := tx.Exec(`UPDATE groups SET groupName=?,groupDesc=? WHERE groupId=?`, strings.TrimSpace(name), description, id)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return sql.ErrNoRows
	}
	if len(actor) >= 2 {
		if err := insertAudit(tx, actor[0], actor[1], "group.updated", "group", id, map[string]string{"name": strings.TrimSpace(name), "description": description}); err != nil {
			return err
		}
	}
	return tx.Commit()
}
func DeleteAdminGroup(id string, actor ...string) error {
	tx, err := RawDB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	res, err := tx.Exec(`DELETE FROM groups WHERE groupId=?`, id)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return sql.ErrNoRows
	}
	if len(actor) >= 2 {
		if err := insertAudit(tx, actor[0], actor[1], "group.deleted", "group", id, map[string]string{}); err != nil {
			return err
		}
	}
	return tx.Commit()
}
func ChangeGroupMember(groupID, memberType, memberID string, add bool, actor ...string) error {
	if _, err := GetGroup(groupID); err != nil {
		return err
	}
	table, column := "group_users", "user_id"
	if memberType == "device" {
		table, column = "group_devices", "device_id"
	} else if memberType != "user" {
		return errors.New("member type must be user or device")
	}
	if memberType == "user" {
		if _, err := GetUser(memberID); err != nil {
			return err
		}
	} else {
		if _, err := GetDevice(memberID); err != nil {
			return err
		}
	}
	verb := "INSERT OR IGNORE"
	if !add {
		verb = "DELETE"
	}
	tx, err := RawDB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	_, err = tx.Exec(fmt.Sprintf(`%s INTO %s(group_id,%s) VALUES(?,?)`, verb, table, column), groupID, memberID)
	if err != nil {
		return err
	}
	if len(actor) >= 2 {
		action := "group.member_removed"
		if add {
			action = "group.member_added"
		}
		if err := insertAudit(tx, actor[0], actor[1], action, "group", groupID, map[string]string{"memberType": memberType, "memberId": memberID}); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func ListAdminPolicies() ([]AdminPolicy, error) {
	rows, err := RawDB.Query(`SELECT policyId,policyName,COALESCE(policyDesc,''),active,priority,policyType,senderType,senderId,receiverType,receiverId,bidirectional,protocol,port,createdTimestamp,updatedTimestamp,createdBy FROM policies ORDER BY priority,policyName`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AdminPolicy{}
	for rows.Next() {
		var p AdminPolicy
		if err := rows.Scan(&p.PolicyID, &p.Name, &p.Description, &p.Enabled, &p.Priority, &p.Action, &p.SourceType, &p.SourceID, &p.DestinationType, &p.DestinationID, &p.Bidirectional, &p.Protocol, &p.Port, &p.CreatedAt, &p.UpdatedAt, &p.CreatedBy); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}
func SaveAdminPolicy(p AdminPolicy, actorID, actorRole string) (AdminPolicy, error) {
	if err := validateAdminPolicy(p); err != nil {
		return p, err
	}
	now := time.Now().UTC()
	isNew := p.PolicyID == ""
	var oldValue any
	if isNew {
		p.PolicyID = uuid.NewString()
		p.CreatedAt = now
		p.CreatedBy = actorID
	} else {
		old, err := GetAdminPolicy(p.PolicyID)
		if err != nil {
			return p, err
		}
		p.CreatedAt = old.CreatedAt
		p.CreatedBy = old.CreatedBy
		oldValue = old
	}
	p.UpdatedAt = now
	tx, err := RawDB.Begin()
	if err != nil {
		return p, err
	}
	defer tx.Rollback()
	if isNew {
		_, err = tx.Exec(`INSERT INTO policies(policyId,policyType,policyName,policyDesc,senderType,senderId,receiverType,receiverId,bidirectional,active,createdTimestamp,createdBy,priority,protocol,port,updatedTimestamp) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`, p.PolicyID, p.Action, p.Name, p.Description, p.SourceType, p.SourceID, p.DestinationType, p.DestinationID, p.Bidirectional, p.Enabled, p.CreatedAt, p.CreatedBy, p.Priority, p.Protocol, p.Port, p.UpdatedAt)
	} else {
		_, err = tx.Exec(`UPDATE policies SET policyType=?,policyName=?,policyDesc=?,senderType=?,senderId=?,receiverType=?,receiverId=?,bidirectional=?,active=?,priority=?,protocol=?,port=?,updatedTimestamp=? WHERE policyId=?`, p.Action, p.Name, p.Description, p.SourceType, p.SourceID, p.DestinationType, p.DestinationID, p.Bidirectional, p.Enabled, p.Priority, p.Protocol, p.Port, p.UpdatedAt, p.PolicyID)
	}
	if err != nil {
		return p, err
	}
	details := map[string]any{"old": oldValue, "new": p}
	if err = insertAudit(tx, actorID, actorRole, "policy.save", "policy", p.PolicyID, details); err != nil {
		return p, err
	}
	return p, tx.Commit()
}
func GetAdminPolicy(id string) (AdminPolicy, error) {
	var p AdminPolicy
	err := RawDB.QueryRow(`SELECT policyId,policyName,COALESCE(policyDesc,''),active,priority,policyType,senderType,senderId,receiverType,receiverId,bidirectional,protocol,port,createdTimestamp,updatedTimestamp,createdBy FROM policies WHERE policyId=?`, id).Scan(&p.PolicyID, &p.Name, &p.Description, &p.Enabled, &p.Priority, &p.Action, &p.SourceType, &p.SourceID, &p.DestinationType, &p.DestinationID, &p.Bidirectional, &p.Protocol, &p.Port, &p.CreatedAt, &p.UpdatedAt, &p.CreatedBy)
	return p, err
}
func validateAdminPolicy(p AdminPolicy) error {
	if strings.TrimSpace(p.Name) == "" || len(p.Name) > 120 || len(p.Description) > 1000 {
		return errors.New("invalid policy name or description")
	}
	if p.Action != "allow" && p.Action != "block" {
		return errors.New("action must be allow or block")
	}
	if p.Priority < 0 || p.Priority > 100000 {
		return errors.New("priority must be between 0 and 100000")
	}
	validScope := func(v string) bool { return v == "user" || v == "group" || v == "device" }
	if !validScope(p.SourceType) || !validScope(p.DestinationType) || p.SourceID == "" || p.DestinationID == "" {
		return errors.New("source and destination must identify a user, group, or device")
	}
	p.Protocol = strings.ToLower(strings.TrimSpace(p.Protocol))
	if p.Protocol != "" && p.Protocol != "tcp" && p.Protocol != "udp" {
		return errors.New("protocol must be tcp or udp")
	}
	if p.Port < 0 || p.Port > 65535 {
		return errors.New("port must be 0 (any) or between 1 and 65535")
	}
	if p.Port != 0 && p.Protocol == "" {
		return errors.New("a port restriction requires tcp or udp")
	}
	if err := scopeExists(p.SourceType, p.SourceID); err != nil {
		return fmt.Errorf("invalid source: %w", err)
	}
	return scopeExists(p.DestinationType, p.DestinationID)
}
func scopeExists(kind, id string) error {
	var query string
	switch kind {
	case "user":
		query = `SELECT 1 FROM users WHERE userId=?`
	case "device":
		query = `SELECT 1 FROM devices WHERE deviceId=?`
	case "group":
		query = `SELECT 1 FROM groups WHERE groupId=?`
	}
	var one int
	return RawDB.QueryRow(query, id).Scan(&one)
}
func DeleteAdminPolicy(id, actorID, actorRole string) error {
	old, err := GetAdminPolicy(id)
	if err != nil {
		return err
	}
	tx, err := RawDB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.Exec(`DELETE FROM policies WHERE policyId=?`, id); err != nil {
		return err
	}
	if err = insertAudit(tx, actorID, actorRole, "policy.delete", "policy", id, old); err != nil {
		return err
	}
	return tx.Commit()
}

func InsertAudit(actorID, actorRole, action, resourceType, resourceID string, details any) error {
	return insertAudit(RawDB, actorID, actorRole, action, resourceType, resourceID, details)
}

type auditInserter interface {
	Exec(string, ...any) (sql.Result, error)
}

func insertAudit(q auditInserter, actorID, actorRole, action, resourceType, resourceID string, details any) error {
	encoded, err := json.Marshal(details)
	if err != nil {
		return err
	}
	_, err = q.Exec(`INSERT INTO audit_logs(auditId,timestamp,actorUserId,actorRole,action,resourceType,resourceId,details) VALUES(?,?,?,?,?,?,?,?)`, uuid.NewString(), time.Now().UTC(), actorID, actorRole, action, resourceType, resourceID, string(encoded))
	return err
}
func ListAudit(limit int) ([]AuditEntry, error) {
	if limit < 1 || limit > 500 {
		limit = 200
	}
	rows, err := RawDB.Query(`SELECT auditId,timestamp,COALESCE(actorUserId,''),actorRole,action,resourceType,resourceId,details FROM audit_logs ORDER BY timestamp DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AuditEntry{}
	for rows.Next() {
		var e AuditEntry
		var raw string
		if err := rows.Scan(&e.AuditID, &e.Timestamp, &e.ActorUserID, &e.ActorRole, &e.Action, &e.ResourceType, &e.ResourceID, &raw); err != nil {
			return nil, err
		}
		e.Details = json.RawMessage(raw)
		out = append(out, e)
	}
	return out, rows.Err()
}

func AdminOverview() (map[string]any, error) {
	var total, active, devices, online, policies int
	var dbOK int
	if err := RawDB.QueryRow(`SELECT COUNT(*),COALESCE(SUM(CASE WHEN isRevoked=0 THEN 1 ELSE 0 END),0) FROM users`).Scan(&total, &active); err != nil {
		return nil, err
	}
	if err := RawDB.QueryRow(`SELECT COUNT(*),COALESCE(SUM(CASE WHEN u.isRevoked=0 AND d.lastAccessTime>=? THEN 1 ELSE 0 END),0) FROM devices d JOIN users u ON u.userId=d.userId`, time.Now().Add(-90*time.Second)).Scan(&devices, &online); err != nil {
		return nil, err
	}
	if err := RawDB.QueryRow(`SELECT COUNT(*) FROM policies WHERE active=1`).Scan(&policies); err != nil {
		return nil, err
	}
	if err := RawDB.QueryRow(`SELECT 1`).Scan(&dbOK); err != nil {
		return nil, err
	}
	var relayTotal, relayHealthy int
	if err := RawDB.QueryRow(`SELECT COUNT(*),COALESCE(SUM(CASE WHEN enabled=1 AND lastHeartbeat>=? THEN 1 ELSE 0 END),0) FROM relays`, time.Now().UTC().Add(-45*time.Second)).Scan(&relayTotal, &relayHealthy); err != nil {
		return nil, err
	}
	relayStatus := "not_configured"
	if relayTotal > 0 {
		relayStatus = "offline"
		if relayHealthy > 0 {
			relayStatus = "healthy"
		}
	}
	return map[string]any{"totalUsers": total, "activeUsers": active, "registeredDevices": devices, "onlineDevices": online, "offlineDevices": devices - online, "activePolicies": policies, "blockedConnections": nil, "relayStatus": relayStatus, "database": "healthy"}, nil
}
