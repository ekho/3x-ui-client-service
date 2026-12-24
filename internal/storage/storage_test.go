package storage

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestMigrations(t *testing.T) {
	for _, engine := range []string{"sqlite", "postgres"} {
		t.Run(engine, func(t *testing.T) {
			dsn := ""
			if engine == "postgres" {
				dsn = os.Getenv("TEST_POSTGRES_DSN")
				if dsn == "" {
					t.Skip("no PostgreSQL fixture")
				}
			}
			file := filepath.Join(t.TempDir(), "test.db")
			for i := 0; i < 2; i++ {
				db, err := Open(t.Context(), file, dsn)
				if err != nil {
					t.Fatal(err)
				}
				var n int
				if e := db.QueryRow("SELECT COUNT(*) FROM schema_versions").Scan(&n); e != nil || n < 6 {
					t.Fatalf("missing migrations %v count %d", e, n)
				}
				if e := db.Close(); e != nil {
					t.Fatal(e)
				}
			}
		})
	}
}
func TestNoFallback(t *testing.T) {
	f := filepath.Join(t.TempDir(), "missing.db")
	if db, err := Open(context.Background(), f, "postgres://127.0.0.1:1/db?connect_timeout=1"); err == nil {
		db.Close()
		t.Fatal("unexpected fallback")
	}
	if _, err := os.Stat(f); !os.IsNotExist(err) {
		t.Fatal("unexpected SQLite file")
	}
}
