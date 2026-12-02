package database

import (
	"context"
	"database/sql"
	"log"
	"os"
	"time"

	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
	_ "modernc.org/sqlite"
)

var ctx = context.Background()
var db *gorm.DB
var RawDB *sql.DB

// InitializeDatabase opens SQLite through GORM, keeps the underlying SQL
// handle for the coordination features that use explicit transactions, and
// applies additive schema migrations for older database files.
func InitializeDatabase(filename string) (err error) {
	if RawDB != nil {
		_ = RawDB.Close()
		RawDB = nil
	}

	newLogger := logger.New(
		log.New(os.Stdout, "\n", log.LstdFlags),
		logger.Config{
			SlowThreshold:             time.Second,
			LogLevel:                  logger.Silent,
			IgnoreRecordNotFoundError: false,
			ParameterizedQueries:      true,
			Colorful:                  false,
		},
	)

	db, err = gorm.Open(sqlite.Open(filename), &gorm.Config{Logger: newLogger})
	if err != nil {
		return err
	}
	RawDB, err = db.DB()
	if err != nil {
		return err
	}
	// Single-process SQLite is the supported deployment model. A single
	// connection also keeps PRAGMA settings and in-memory test databases stable.
	RawDB.SetMaxOpenConns(1)
	RawDB.SetMaxIdleConns(1)
	if _, err = RawDB.ExecContext(ctx, "PRAGMA foreign_keys = ON"); err != nil {
		_ = RawDB.Close()
		return err
	}
	if err = db.AutoMigrate(&User{}, &Device{}, &Policy{}, &Group{}); err != nil {
		_ = RawDB.Close()
		return err
	}
	if err = migrateDatabase(RawDB); err != nil {
		_ = RawDB.Close()
		return err
	}
	return nil
}

func normalizeNotFound(err error) error {
	if err == nil {
		return nil
	}
	if err == gorm.ErrRecordNotFound {
		return sql.ErrNoRows
	}
	return err
}
