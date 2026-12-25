package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ekho/3x-ui-client-service/internal/config"
)

func v1(a *app, path, body, key string) *httptest.ResponseRecorder {
	method := "POST"
	if body == "" {
		method = "GET"
	}
	r := httptest.NewRequest(method, "/admin/v1/"+path, strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Authorization", "Bearer "+a.c.Secrets["ADMIN_API_TOKEN"])
	if key != "" {
		r.Header.Set("Idempotency-Key", key)
	}
	w := httptest.NewRecorder()
	a.admin(w, r)
	return w
}
func TestDiagnosticsOffline(t *testing.T) {
	a, e := newApp(config.Config{Admin: true, Secrets: map[string]string{"ADMIN_API_TOKEN": strings.Repeat("x", 36)}})
	if e != nil {
		t.Fatal(e)
	}
	for path, fields := range map[string][]string{
		"metrics": {"feedErrors", "slowSeries", "requests", "admin", "gateway"},
		"health":  {"database", "panel", "syncFailures", "lastSyncAt", "pendingOperations", "manualReviewOperations"},
	} {
		w := v1(a, path, "", "")
		var result struct {
			Success bool
			Data    map[string]any
		}
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &result) != nil || !result.Success {
			t.Fatal(w.Code, w.Body.String())
		}
		for _, f := range fields {
			if _, ok := result.Data[f]; !ok {
				t.Errorf("missing %s", f)
			}
		}
	}
	w := httptest.NewRecorder()
	a.admin(w, httptest.NewRequest(http.MethodGet, "/admin/v1/health", nil))
	if w.Code != 401 || !strings.Contains(w.Body.String(), "UNAUTHORIZED") {
		t.Fatal(w.Code)
	}
}
func TestAdminV1Durable(t *testing.T) {
	for _, engine := range []string{"sqlite", "postgres"} {
		t.Run(engine, func(t *testing.T) {
			dsn := ""
			if engine == "postgres" {
				dsn = rotationDSN(t)
			}
			f := newRotationFixture(t, dsn)
			a := f.app
			a.c.Activation = false
			h := a.private.Load()
			if err := h.syncAccounts(t.Context()); err != nil {
				t.Fatal(err)
			}
			if w := v1(a, "health", "", ""); w.Code != 200 || !strings.Contains(w.Body.String(), `"panel":true`) {
				t.Fatal(w.Code, w.Body.String())
			}
			w := httptest.NewRecorder()
			a.ServeHTTP(w, httptest.NewRequest("GET", "/api/account", nil))
			if w.Code != 404 {
				t.Fatal(w.Code)
			}
			key := "550e8400-e29b-41d4-a716-446655440000"
			body := `{"account":"` + f.id + `"}`
			var operation string
			for i := 0; i < 2; i++ {
				resp := v1(a, "cache/invalidate", body, key)
				var result struct{ Data struct{ OperationID string } }
				if resp.Code != 200 || json.Unmarshal(resp.Body.Bytes(), &result) != nil || result.Data.OperationID == "" || i == 1 && result.Data.OperationID != operation {
					t.Fatal(resp.Code, resp.Body.String())
				}
				operation = result.Data.OperationID
			}
			if w := v1(a, "operations/get", `{"operationId":"`+operation+`"}`, ""); w.Code != 200 || !strings.Contains(w.Body.String(), "completed") {
				t.Fatal(w.Code, w.Body.String())
			}
			if w := v1(a, "events/list", "{}", ""); w.Code != 200 || strings.Contains(w.Body.String(), key) {
				t.Fatal(w.Code)
			}
			if w := v1(a, "sync/run", "{}", key); w.Code != 409 {
				t.Fatal(w.Code)
			}
			if w := v1(a, "subscriptions/rotate", `{"account":"`+f.id+`","acknowledge":true}`, "650e8400-e29b-41d4-a716-446655440000"); w.Code != 202 {
				t.Fatal(w.Code, w.Body.String())
			}
			if w := v1(a, "operations/list", "{}", ""); w.Code != 200 {
				t.Fatal(w.Code)
			}
		})
	}
}
