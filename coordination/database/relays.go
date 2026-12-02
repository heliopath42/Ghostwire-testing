package database

import (
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"
)

type AdminRelay struct {
	RelayID       string     `json:"relayId"`
	Name          string     `json:"name"`
	Endpoint      string     `json:"endpoint"`
	Enabled       bool       `json:"enabled"`
	Status        string     `json:"status"`
	LastHeartbeat *time.Time `json:"lastHeartbeat,omitempty"`
	Sessions      int        `json:"sessions"`
	CreatedAt     time.Time  `json:"createdAt"`
	CreatedBy     string     `json:"createdBy"`
}

func validateRelay(relayID, name, endpoint string) error {
	if strings.TrimSpace(relayID) == "" || len(relayID) > 100 || strings.TrimSpace(name) == "" || len(name) > 120 {
		return errors.New("relay ID and name are required")
	}
	host, portText, err := net.SplitHostPort(strings.TrimSpace(endpoint))
	if err != nil || host == "" {
		return errors.New("endpoint must be host:port")
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 {
		return errors.New("endpoint port must be from 1 to 65535")
	}
	return nil
}

func ListAdminRelays() ([]AdminRelay, error) {
	rows, err := RawDB.Query(`SELECT relayId,name,endpoint,enabled,lastHeartbeat,sessionCount,createdAt,createdBy FROM relays ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AdminRelay{}
	now := time.Now().UTC()
	for rows.Next() {
		var r AdminRelay
		var hb sql.NullTime
		if err := rows.Scan(&r.RelayID, &r.Name, &r.Endpoint, &r.Enabled, &hb, &r.Sessions, &r.CreatedAt, &r.CreatedBy); err != nil {
			return nil, err
		}
		if hb.Valid {
			t := hb.Time
			r.LastHeartbeat = &t
		}
		switch {
		case !r.Enabled:
			r.Status = "disabled"
		case !hb.Valid || now.Sub(hb.Time) > 45*time.Second:
			r.Status = "offline"
		default:
			r.Status = "healthy"
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func AvailableRelay() (AdminRelay, error) {
	var r AdminRelay
	var hb sql.NullTime
	err := RawDB.QueryRow(`SELECT relayId,name,endpoint,enabled,lastHeartbeat,sessionCount,createdAt,createdBy FROM relays WHERE enabled=1 AND lastHeartbeat>=? ORDER BY sessionCount,relayId LIMIT 1`, time.Now().UTC().Add(-45*time.Second)).Scan(&r.RelayID, &r.Name, &r.Endpoint, &r.Enabled, &hb, &r.Sessions, &r.CreatedAt, &r.CreatedBy)
	if err != nil {
		return r, err
	}
	if hb.Valid {
		t := hb.Time
		r.LastHeartbeat = &t
	}
	r.Status = "healthy"
	return r, nil
}

// SelectRelayForPair uses deterministic hashing so both devices receive the
// same relay even as load counters change between their check-ins.
func SelectRelayForPair(deviceA, deviceB string) (AdminRelay, error) {
	rows, err := RawDB.Query(`SELECT relayId,name,endpoint,enabled,lastHeartbeat,sessionCount,createdAt,createdBy FROM relays WHERE enabled=1 AND lastHeartbeat>=? ORDER BY relayId`, time.Now().UTC().Add(-45*time.Second))
	if err != nil {
		return AdminRelay{}, err
	}
	defer rows.Close()
	items := []AdminRelay{}
	for rows.Next() {
		var r AdminRelay
		var hb sql.NullTime
		if err := rows.Scan(&r.RelayID, &r.Name, &r.Endpoint, &r.Enabled, &hb, &r.Sessions, &r.CreatedAt, &r.CreatedBy); err != nil {
			return AdminRelay{}, err
		}
		if hb.Valid {
			v := hb.Time
			r.LastHeartbeat = &v
		}
		r.Status = "healthy"
		items = append(items, r)
	}
	if err := rows.Err(); err != nil {
		return AdminRelay{}, err
	}
	if len(items) == 0 {
		return AdminRelay{}, sql.ErrNoRows
	}
	if deviceB < deviceA {
		deviceA, deviceB = deviceB, deviceA
	}
	digest := sha256.Sum256([]byte(deviceA + "\x00" + deviceB))
	index := binary.BigEndian.Uint64(digest[:8]) % uint64(len(items))
	return items[index], nil
}

func SaveAdminRelay(r AdminRelay, actorID, actorRole string) (AdminRelay, error) {
	if err := validateRelay(r.RelayID, r.Name, r.Endpoint); err != nil {
		return r, err
	}
	r.RelayID = strings.TrimSpace(r.RelayID)
	r.Name = strings.TrimSpace(r.Name)
	r.Endpoint = strings.TrimSpace(r.Endpoint)
	now := time.Now().UTC()
	var old any
	var exists int
	err := RawDB.QueryRow(`SELECT COUNT(*) FROM relays WHERE relayId=?`, r.RelayID).Scan(&exists)
	if err != nil {
		return r, err
	}
	tx, err := RawDB.Begin()
	if err != nil {
		return r, err
	}
	defer tx.Rollback()
	if exists > 0 {
		var previous AdminRelay
		var previousHB sql.NullTime
		if err = tx.QueryRow(`SELECT relayId,name,endpoint,enabled,lastHeartbeat,sessionCount,createdAt,createdBy FROM relays WHERE relayId=?`, r.RelayID).Scan(&previous.RelayID, &previous.Name, &previous.Endpoint, &previous.Enabled, &previousHB, &previous.Sessions, &previous.CreatedAt, &previous.CreatedBy); err != nil {
			return r, err
		}
		if previousHB.Valid {
			t := previousHB.Time
			previous.LastHeartbeat = &t
		}
		old = previous
		r.CreatedAt = previous.CreatedAt
		r.CreatedBy = previous.CreatedBy
		if _, err = tx.Exec(`UPDATE relays SET name=?,endpoint=?,enabled=? WHERE relayId=?`, r.Name, r.Endpoint, r.Enabled, r.RelayID); err != nil {
			return r, err
		}
	} else {
		r.CreatedAt = now
		r.CreatedBy = actorID
		if _, err = tx.Exec(`INSERT INTO relays(relayId,name,endpoint,enabled,createdAt,createdBy) VALUES(?,?,?,?,?,?)`, r.RelayID, r.Name, r.Endpoint, r.Enabled, r.CreatedAt, r.CreatedBy); err != nil {
			return r, err
		}
	}
	if err = insertAudit(tx, actorID, actorRole, "relay.save", "relay", r.RelayID, map[string]any{"old": old, "new": r}); err != nil {
		return r, err
	}
	return r, tx.Commit()
}

func DeleteAdminRelay(id, actorID, actorRole string) error {
	var old AdminRelay
	if err := RawDB.QueryRow(`SELECT relayId,name,endpoint,enabled,sessionCount,createdAt,createdBy FROM relays WHERE relayId=?`, id).Scan(&old.RelayID, &old.Name, &old.Endpoint, &old.Enabled, &old.Sessions, &old.CreatedAt, &old.CreatedBy); err != nil {
		return err
	}
	tx, err := RawDB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.Exec(`DELETE FROM relays WHERE relayId=?`, id); err != nil {
		return err
	}
	if err = insertAudit(tx, actorID, actorRole, "relay.delete", "relay", id, old); err != nil {
		return err
	}
	return tx.Commit()
}

func UpdateRelayHeartbeat(id, endpoint string, sessions int) error {
	if sessions < 0 || sessions > 100000 {
		return errors.New("invalid session count")
	}
	result, err := RawDB.Exec(`UPDATE relays SET lastHeartbeat=?,sessionCount=? WHERE relayId=? AND endpoint=?`, time.Now().UTC(), sessions, id, endpoint)
	if err != nil {
		return err
	}
	n, _ := result.RowsAffected()
	if n == 0 {
		return fmt.Errorf("unknown relay or endpoint mismatch")
	}
	return nil
}
