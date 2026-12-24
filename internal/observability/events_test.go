package observability

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/ekho/3x-ui-client-service/internal/storage"
)

func TestEventMinimizationAndExpiry(t *testing.T) {
	db, e := storage.Open(t.Context(), ":memory:", "")
	if e != nil {
		t.Fatal(e)
	}
	defer db.Close()
	h := Audit(db, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(403) }))
	for _, path := range []string{"/api/auth/login?never-record", "/api/auth/private", "/sub/sensitive"} {
		h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("POST", path, nil))
	}
	_, e = db.Exec(insert, time.Now().Add(-91*24*time.Hour).Unix(), "expired", 200)
	if e != nil {
		t.Fatal(e)
	}
	if e = Expire(t.Context(), db); e != nil {
		t.Fatal(e)
	}
	var n, status int
	var name string
	if e = db.QueryRow("SELECT COUNT(*),MIN(outcome),MIN(event) FROM security_events").Scan(&n, &status, &name); e != nil || n != 1 || name != "/api/auth/login" || status != 403 {
		t.Fatalf("events %d, status %d, error %v", n, status, e)
	}
}
