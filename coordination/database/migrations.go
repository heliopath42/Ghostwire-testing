package database

import (
	"context"
	"database/sql"
	"fmt"
)

func migrateDatabase(db *sql.DB) error {
	ctx := context.Background()
	// GORM's many-to-many join tables use snake_case columns. Older schema.sql
	// snapshots used camelCase, so rename those columns in place when upgrading.
	for _, column := range []struct{ table, old, current string }{
		{"group_users", "groupId", "group_id"},
		{"group_users", "userId", "user_id"},
		{"group_devices", "groupId", "group_id"},
		{"group_devices", "deviceId", "device_id"},
	} {
		if err := renameColumnIfPresent(db, column.table, column.old, column.current); err != nil {
			return err
		}
	}
	if _, err := db.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (version INTEGER PRIMARY KEY, appliedAt timestamp NOT NULL DEFAULT CURRENT_TIMESTAMP)`); err != nil {
		return err
	}
	var rolesDone int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM schema_migrations WHERE version=1`).Scan(&rolesDone); err != nil {
		return err
	}
	if rolesDone == 0 {
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		if _, err = tx.ExecContext(ctx, `UPDATE users SET userType='USER'`); err != nil {
			tx.Rollback()
			return err
		}
		if _, err = tx.ExecContext(ctx, `INSERT INTO schema_migrations(version) VALUES (1)`); err != nil {
			tx.Rollback()
			return err
		}
		if err = tx.Commit(); err != nil {
			return err
		}
	}
	for _, column := range []struct{ name, definition string }{
		{"policyType", "TEXT NOT NULL DEFAULT 'allow'"},
		{"bidirectional", "INTEGER NOT NULL DEFAULT 0"},
		{"priority", "INTEGER NOT NULL DEFAULT 100"},
		{"protocol", "TEXT NOT NULL DEFAULT ''"},
		{"port", "INTEGER NOT NULL DEFAULT 0"},
		{"updatedTimestamp", "timestamp NOT NULL DEFAULT ''"},
	} {
		if err := ensureColumn(db, "policies", column.name, column.definition); err != nil {
			return err
		}
	}
	if _, err := db.ExecContext(ctx, `UPDATE policies SET updatedTimestamp=createdTimestamp WHERE updatedTimestamp='' OR updatedTimestamp IS NULL`); err != nil {
		return err
	}
	if _, err := db.ExecContext(ctx, `INSERT OR IGNORE INTO schema_migrations(version) VALUES (2)`); err != nil {
		return err
	}
	if _, err := db.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS relays (
		relayId TEXT PRIMARY KEY, name TEXT NOT NULL, endpoint TEXT NOT NULL,
		enabled INTEGER NOT NULL DEFAULT 1, lastHeartbeat timestamp,
		sessionCount INTEGER NOT NULL DEFAULT 0, createdAt timestamp NOT NULL,
		createdBy TEXT NOT NULL DEFAULT ''
	)`); err != nil {
		return err
	}
	if _, err := db.ExecContext(ctx, `CREATE INDEX IF NOT EXISTS relays_enabled_heartbeat ON relays(enabled,lastHeartbeat)`); err != nil {
		return err
	}
	if _, err := db.ExecContext(ctx, `INSERT OR IGNORE INTO schema_migrations(version) VALUES (3)`); err != nil {
		return err
	}
	if _, err := db.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS device_peer_endpoints (
		deviceId TEXT NOT NULL, peerDeviceId TEXT NOT NULL, endpoint TEXT NOT NULL,
		updatedAt timestamp NOT NULL, PRIMARY KEY(deviceId,peerDeviceId),
		FOREIGN KEY(deviceId) REFERENCES devices(deviceId) ON DELETE CASCADE
	)`); err != nil {
		return err
	}
	if _, err := db.ExecContext(ctx, `CREATE INDEX IF NOT EXISTS device_peer_endpoints_peer ON device_peer_endpoints(peerDeviceId)`); err != nil {
		return err
	}
	if _, err := db.ExecContext(ctx, `INSERT OR IGNORE INTO schema_migrations(version) VALUES (4)`); err != nil {
		return err
	}
	if _, err := db.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS audit_logs (
		auditId TEXT PRIMARY KEY, timestamp timestamp NOT NULL, actorUserId TEXT,
		actorRole TEXT NOT NULL DEFAULT '', action TEXT NOT NULL,
		resourceType TEXT NOT NULL, resourceId TEXT NOT NULL DEFAULT '',
		details TEXT NOT NULL DEFAULT '{}'
	)`); err != nil {
		return err
	}
	if _, err := db.ExecContext(ctx, `CREATE INDEX IF NOT EXISTS audit_logs_timestamp_idx ON audit_logs(timestamp)`); err != nil {
		return err
	}
	if _, err := db.ExecContext(ctx, `INSERT OR IGNORE INTO schema_migrations(version) VALUES (5)`); err != nil {
		return err
	}
	return nil
}

func renameColumnIfPresent(db *sql.DB, table, oldName, newName string) error {
	rows, err := db.Query(`PRAGMA table_info(` + table + `)`)
	if err != nil {
		return err
	}
	defer rows.Close()
	oldFound, newFound := false, false
	for rows.Next() {
		var cid, notnull, pk int
		var name, kind string
		var defaultValue any
		if err := rows.Scan(&cid, &name, &kind, &notnull, &defaultValue, &pk); err != nil {
			return err
		}
		oldFound = oldFound || name == oldName
		newFound = newFound || name == newName
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if oldFound && !newFound {
		_, err = db.Exec(`ALTER TABLE ` + table + ` RENAME COLUMN ` + oldName + ` TO ` + newName)
	}
	return err
}

func ensureColumn(db *sql.DB, table, name, definition string) error {
	rows, err := db.Query(`PRAGMA table_info(` + table + `)`)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var cid int
		var column, kind string
		var notnull, pk int
		var defaultValue any
		if err := rows.Scan(&cid, &column, &kind, &notnull, &defaultValue, &pk); err != nil {
			return err
		}
		if column == name {
			return rows.Err()
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if _, err := db.Exec(`ALTER TABLE ` + table + ` ADD COLUMN ` + name + ` ` + definition); err != nil {
		return fmt.Errorf("add %s.%s: %w", table, name, err)
	}
	return nil
}
