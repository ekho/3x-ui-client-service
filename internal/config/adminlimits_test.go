package config

import (
	"github.com/ekho/3x-ui-client-service/internal/adminlimits"
	"testing"
)

func TestAdminLimitEnvironment(t *testing.T) {
	t.Setenv(prefix+"ADMIN_ENFORCE_LIMITS", "true")
	t.Setenv(prefix+"ADMIN_LIMITS", `{"readPerMinute":1}`)
	c, e := Load()
	if e != nil {
		t.Fatal(e)
	}
	l := adminlimits.New(c.AdminLimits)
	if l.Allow("accounts/get", "") != 0 || l.Allow("accounts/find", "") == 0 {
		t.Fatal("custom quota not applied")
	}
	for _, bad := range []string{"", "null", "[]", `{"typo":1}`, `{"perSecond":-2}`, `{"readPerHour":0}`, `{"banSeconds":100001}`} {
		t.Setenv(prefix+"ADMIN_LIMITS", bad)
		if _, e := Load(); e == nil {
			t.Fatal("accepted", bad)
		}
	}
}
