// Package storage owns the database connection and ordered, transactional schema migrations.
package storage

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"embed"
	"errors"
	"fmt"
	_ "github.com/jackc/pgx/v5/stdlib"
	_ "modernc.org/sqlite"
	"net/url"
	"os"
	"path/filepath"
	"strings"
)

//go:embed *.sql
var migrations embed.FS

func Open(ctx context.Context, path, dsn string) (*sql.DB, error) {
	driver := "pgx"
	if dsn == "" {
		driver = "sqlite"
		if path == "" {
			return nil, errors.New("sqlite path required")
		}
		if path == ":memory:" {
			dsn = path
		} else {
			p, err := filepath.Abs(path)
			if err != nil {
				return nil, err
			}
			f, err := os.OpenFile(p, os.O_CREATE|os.O_RDWR, 0600)
			if err != nil {
				return nil, err
			}
			if err = f.Close(); err != nil {
				return nil, err
			}
			u := url.URL{Scheme: "file", Path: p}
			dsn = u.String() + "?_pragma=busy_timeout(5000)&_pragma=foreign_keys(1)&_pragma=journal_mode(WAL)"
		}
	} else if strings.TrimSpace(dsn) == "" {
		return nil, errors.New("empty PostgreSQL DSN")
	}
	db, err := sql.Open(driver, dsn)
	if err != nil {
		return nil, errors.New("invalid database configuration")
	}
	db.SetMaxOpenConns(10)
	if driver == "sqlite" {
		db.SetMaxOpenConns(1)
	}
	if err = db.PingContext(ctx); err != nil {
		_ = db.Close()
		return nil, errors.New("database unavailable")
	}
	if err = migrate(ctx, db, driver); err != nil {
		_ = db.Close()
		return nil, err
	}
	return db, nil
}

func migrate(ctx context.Context, db *sql.DB, driver string) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if driver == "pgx" {
		if _, err = tx.ExecContext(ctx, "SELECT pg_advisory_xact_lock(293865128)"); err != nil {
			return err
		}
	}
	if _, err = tx.ExecContext(ctx, "CREATE TABLE IF NOT EXISTS schema_versions (name TEXT PRIMARY KEY, checksum TEXT NOT NULL)"); err != nil {
		return err
	}
	entries, err := migrations.ReadDir(".")
	if err != nil {
		return err
	}
	for _, f := range entries {
		b, e := migrations.ReadFile(f.Name())
		if e != nil {
			return e
		}
		sum := fmt.Sprintf("%x", sha256.Sum256(b))
		var old string
		err = tx.QueryRowContext(ctx, "SELECT checksum FROM schema_versions WHERE name=$1", f.Name()).Scan(&old)
		if err == nil {
			if old != sum {
				return fmt.Errorf("changed migration %s", f.Name())
			}
			continue
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if _, err = tx.ExecContext(ctx, string(b)); err != nil {
			return fmt.Errorf("migration %s: %w", f.Name(), err)
		}
		if _, err = tx.ExecContext(ctx, "INSERT INTO schema_versions(name,checksum) VALUES($1,$2)", f.Name(), sum); err != nil {
			return err
		}
	}
	return tx.Commit()
}
