package database

import (
	"database/sql"
	"errors"
	"sort"
	"time"

	"gorm.io/gorm"
)

type ProtocolPort struct {
	Protocol string `json:"protocol,omitempty"`
	Port     int    `json:"port,omitempty"`
}

type FlowPolicy struct {
	AllowAll bool           `json:"allowAll"`
	Allow    []ProtocolPort `json:"allow,omitempty"`
	Deny     []ProtocolPort `json:"deny,omitempty"`
}

type PeerAuthorization struct {
	Device  Device
	Ingress FlowPolicy `json:"ingress"`
	Egress  FlowPolicy `json:"egress"`
}

func (d Device) GetGroups() (res []Group, err error) {
	err = db.Model(&d).Association("Groups").Find(&res)
	return
}

// Update applies only non-zero fields, matching the original GORM API.
// Use UpdatePublicEndpoint when an empty endpoint must clear a stale value.
func (d Device) Update(updated Device) error {
	values := make(map[string]any)
	if updated.PublicKey != nil {
		values["publicKey"] = updated.PublicKey
	}
	if updated.GwIp != "" {
		values["gwIp"] = updated.GwIp
	}
	if updated.PublicIp != "" {
		values["publicIp"] = updated.PublicIp
	}
	if !updated.FirstAccessTime.IsZero() {
		values["firstAccessTime"] = updated.FirstAccessTime
	}
	if !updated.LastAccessTime.IsZero() {
		values["lastAccessTime"] = updated.LastAccessTime
	}
	if updated.UserAgent != "" {
		values["userAgent"] = updated.UserAgent
	}
	if updated.RefreshTokenHash != "" {
		values["refreshTokenHash"] = updated.RefreshTokenHash
	}
	if updated.AccessTokenHash != "" {
		values["accessTokenHash"] = updated.AccessTokenHash
	}
	if len(values) == 0 {
		return nil
	}
	result := db.WithContext(ctx).Model(&Device{}).Where("deviceId = ?", d.DeviceId).Updates(values)
	if result.Error != nil {
		return normalizeNotFound(result.Error)
	}
	if result.RowsAffected == 0 {
		return sql.ErrNoRows
	}
	return nil
}

func (d Device) UpdatePublicEndpoint(endpoint string, checkedAt time.Time) error {
	result := db.WithContext(ctx).Model(&Device{}).Where("deviceId = ?", d.DeviceId).Updates(map[string]any{
		"publicIp":       endpoint,
		"lastAccessTime": checkedAt,
	})
	if result.Error != nil {
		return normalizeNotFound(result.Error)
	}
	if result.RowsAffected == 0 {
		return sql.ErrNoRows
	}
	return nil
}

func (d Device) UpdateLastAccessTime(checkedAt time.Time) error {
	return d.Update(Device{LastAccessTime: checkedAt})
}

func GetDevice(deviceID string) (Device, error) {
	d, err := gorm.G[Device](db).Where("deviceId = ?", deviceID).Take(ctx)
	return d, normalizeNotFound(err)
}

func GetDeviceByPublicKeyForUser(userID string, publicKey []byte) (Device, error) {
	d, err := gorm.G[Device](db).Where("userId = ? AND publicKey = ?", userID, publicKey).Order("lastAccessTime DESC").Take(ctx)
	return d, normalizeNotFound(err)
}

func GetDeviceByAccessTokenHash(accessTokenHash string) (Device, error) {
	d, err := gorm.G[Device](db).Where("accessTokenHash = ?", accessTokenHash).Take(ctx)
	return d, normalizeNotFound(err)
}

func ListAllDevices() ([]Device, error) {
	return gorm.G[Device](db).Order("deviceId").Find(ctx)
}

// AuthorizedPeerDevices applies owner/group sharing and the central policy
// evaluator. Revoked users are excluded even if old group or allow rules remain.
func AuthorizedPeerDevices(source Device) ([]Device, error) {
	authorizations, err := AuthorizedPeerAuthorizations(source)
	if err != nil {
		return nil, err
	}
	peers := make([]Device, 0, len(authorizations))
	for _, authorization := range authorizations {
		peers = append(peers, authorization.Device)
	}
	return peers, nil
}

func AuthorizedPeerAuthorizations(source Device) ([]PeerAuthorization, error) {
	sourceUser, err := GetUser(source.UserId)
	if err != nil {
		return nil, err
	}
	if sourceUser.IsRevoked {
		return nil, sql.ErrNoRows
	}
	groups, err := sourceUser.GetGroups()
	if err != nil {
		return nil, err
	}
	groupDeviceIDs := make(map[string]struct{})
	for _, group := range groups {
		devices, err := group.ListDevices()
		if err != nil {
			return nil, err
		}
		for _, device := range devices {
			groupDeviceIDs[device.DeviceId] = struct{}{}
		}
	}

	allDevices, err := ListAllDevices()
	if err != nil {
		return nil, err
	}
	policies, err := ListAdminPolicies()
	if err != nil {
		return nil, err
	}
	sort.SliceStable(policies, func(i, j int) bool { return policies[i].Priority < policies[j].Priority })
	peers := make([]PeerAuthorization, 0)
	for _, device := range allDevices {
		if device.DeviceId == source.DeviceId {
			continue
		}
		owner, err := GetUser(device.UserId)
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				continue
			}
			return nil, err
		}
		if owner.IsRevoked {
			continue
		}
		_, inSharedGroup := groupDeviceIDs[device.DeviceId]
		base := device.UserId == source.UserId || inSharedGroup
		forward, reverse := evaluatePeerFlows(source, device, policies, base)
		if forward.permitsAnything() || reverse.permitsAnything() {
			peers = append(peers, PeerAuthorization{Device: device, Egress: forward.export(), Ingress: reverse.export()})
		}
	}
	sort.Slice(peers, func(i, j int) bool { return peers[i].Device.DeviceId < peers[j].Device.DeviceId })
	return peers, nil
}

type internalFlow struct {
	all, denyAll bool
	allow, deny  []ProtocolPort
}

func (f internalFlow) permitsAnything() bool {
	if f.denyAll {
		return false
	}
	if f.all {
		return true
	}
	for _, candidate := range f.allow {
		covered := false
		for _, denied := range f.deny {
			if ruleCovers(denied, candidate) {
				covered = true
				break
			}
		}
		if !covered {
			return true
		}
	}
	return false
}

func (f internalFlow) export() FlowPolicy {
	allow := f.allow
	if f.denyAll {
		allow = nil
	}
	return FlowPolicy{AllowAll: f.all && !f.denyAll, Allow: allow, Deny: f.deny}
}

func ruleCovers(deny, allow ProtocolPort) bool {
	if deny.Protocol != "" && deny.Protocol != allow.Protocol {
		return false
	}
	if deny.Port != 0 && deny.Port != allow.Port {
		return false
	}
	if allow.Protocol == "" && deny.Protocol != "" {
		return false
	}
	if allow.Port == 0 && deny.Port != 0 {
		return false
	}
	return true
}

func evaluatePeerFlows(source, target Device, policies []AdminPolicy, base bool) (internalFlow, internalFlow) {
	forward := internalFlow{all: base}
	reverse := internalFlow{all: base}
	for _, p := range policies {
		if !p.Enabled {
			continue
		}
		matches := func(a, b Device) bool {
			return policyScopeMatches(p.SourceType, p.SourceID, a) && policyScopeMatches(p.DestinationType, p.DestinationID, b)
		}
		if matches(source, target) {
			addFlowPolicy(&forward, p)
		}
		if p.Bidirectional && matches(target, source) {
			addFlowPolicy(&forward, p)
		}
		if matches(target, source) {
			addFlowPolicy(&reverse, p)
		}
		if p.Bidirectional && matches(source, target) {
			addFlowPolicy(&reverse, p)
		}
	}
	return forward, reverse
}

func addFlowPolicy(flow *internalFlow, p AdminPolicy) {
	rule := ProtocolPort{Protocol: p.Protocol, Port: p.Port}
	if p.Action == "allow" {
		if p.Protocol == "" && p.Port == 0 {
			flow.all = true
		} else {
			flow.allow = append(flow.allow, rule)
		}
	} else if p.Action == "block" {
		if p.Protocol == "" && p.Port == 0 {
			flow.denyAll = true
			flow.allow = nil
		} else {
			flow.deny = append(flow.deny, rule)
		}
	}
}

func policyScopeMatches(scopeType, scopeID string, device Device) bool {
	switch scopeType {
	case "device":
		return device.DeviceId == scopeID
	case "user":
		return device.UserId == scopeID
	case "group":
		group, err := GetGroup(scopeID)
		if err != nil {
			return false
		}
		members, err := group.ListDevices()
		if err != nil {
			return false
		}
		for _, member := range members {
			if member.DeviceId == device.DeviceId {
				return true
			}
		}
	}
	return false
}

func DeleteDevice(deviceID string) (int, error) {
	var affected int64
	err := db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if err := tx.Exec(`DELETE FROM device_peer_endpoints WHERE deviceId = ? OR peerDeviceId = ?`, deviceID, deviceID).Error; err != nil {
			return err
		}
		result := tx.Where("deviceId = ?", deviceID).Delete(&Device{})
		affected = result.RowsAffected
		return result.Error
	})
	return int(affected), normalizeNotFound(err)
}

// ReplaceDevicePeerEndpoints atomically replaces a device's per-peer NAT
// candidates. An empty map removes stale candidates.
func ReplaceDevicePeerEndpoints(deviceID string, endpoints map[string]string) error {
	tx, err := RawDB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, `DELETE FROM device_peer_endpoints WHERE deviceId=?`, deviceID); err != nil {
		return err
	}
	for peerID, endpoint := range endpoints {
		if peerID == "" || peerID == deviceID || endpoint == "" {
			return errors.New("invalid peer endpoint entry")
		}
		if _, err = tx.ExecContext(ctx, `INSERT INTO device_peer_endpoints(deviceId,peerDeviceId,endpoint,updatedAt) VALUES(?,?,?,?)`, deviceID, peerID, endpoint, time.Now().UTC()); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func GetDevicePeerEndpoint(deviceID, peerDeviceID string) (string, error) {
	var endpoint string
	err := RawDB.QueryRowContext(ctx, `SELECT endpoint FROM device_peer_endpoints WHERE deviceId=? AND peerDeviceId=?`, deviceID, peerDeviceID).Scan(&endpoint)
	return endpoint, normalizeNotFound(err)
}
