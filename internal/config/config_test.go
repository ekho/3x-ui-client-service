package config

import (
	"os"
	"strings"
	"testing"
	"time"
)

func TestSecretFiles(t *testing.T) {
	f := t.TempDir() + "/key"
	if e := os.WriteFile(f, []byte("sample\n"), 0600); e != nil {
		t.Fatal(e)
	}
	t.Setenv(prefix+"DB_DSN_FILE", f)
	c, e := Load()
	if e != nil || c.Secrets["DB_DSN"] != "sample" {
		t.Fatal(e)
	}
	t.Setenv(prefix+"DB_DSN", "another")
	if _, e = Load(); e == nil {
		t.Fatal("ambiguous DB accepted")
	}
}
func TestInvalidGrace(t *testing.T) {
	t.Setenv(prefix+"PREVIOUS_ADMIN_API_TOKEN", strings.Repeat("x", 32))
	t.Setenv(prefix+"PREVIOUS_ADMIN_API_TOKEN_UNTIL", time.Now().Add(25*time.Hour).Format(time.RFC3339))
	if _, e := Load(); e == nil {
		t.Fatal("overlong token grace")
	}
}
