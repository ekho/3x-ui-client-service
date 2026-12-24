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

func TestRotationVersions(t *testing.T) {
	for k, v := range map[string]string{
		"ROTATION_ENABLED": "true", "CABINET_ENABLED": "true", "USER_GROUPS": "test", "PANEL_URL": "https://panel.test", "XUI_API_TOKEN": "test",
		"SESSION_KEY": strings.Repeat("x", 32), "PIN_PEPPER": strings.Repeat("y", 32),
	} {
		t.Setenv(prefix+k, v)
	}
	if _, e := Load(); e == nil {
		t.Fatal("missing rotation key")
	}
	t.Setenv(prefix+"ROTATION_KEY", strings.Repeat("z", 32))
	c, e := Load()
	if e != nil || c.RotationVersion != "v1" || !c.Rotation {
		t.Fatal(e)
	}
	t.Setenv(prefix+"PREVIOUS_ROTATION_KEY", strings.Repeat("p", 32))
	t.Setenv(prefix+"PREVIOUS_ROTATION_VERSION", "v1")
	if _, e = Load(); e == nil {
		t.Fatal("ambiguous versions")
	}
	t.Setenv(prefix+"ROTATION_VERSION", "v2")
	if _, e = Load(); e != nil {
		t.Fatal(e)
	}
}
