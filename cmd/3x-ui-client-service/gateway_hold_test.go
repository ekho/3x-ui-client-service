package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/ekho/3x-ui-client-service/internal/config"
)

// The panel may return the actual configuration even when its client record
// is disabled. Prove the gateway never fetches that feed during a DB outage.
func TestPanelDisabledWithoutCabinetDatabase(t *testing.T) {
	var leaked atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/panel/api/clients/list/paged":
			fmt.Fprint(w, `{"success":true,"obj":{"page":1,"total":1,"filtered":1,"pageSize":200,"items":[{"email":"fixture","subId":"disabled","createdAt":123}]}}`)
		case "/panel/api/clients/get/fixture":
			fmt.Fprint(w, `{"success":true,"obj":{"client":{"id":7,"email":"fixture","subId":"disabled","enable":false,"uuid":"synthetic","createdAt":123}}}`)
		default:
			leaked.Add(1)
			fmt.Fprint(w, "sensitive configuration")
		}
	}))
	defer server.Close()
	c, e := config.Load()
	if e != nil {
		t.Fatal(e)
	}
	c.Cabinet = true
	c.PanelURL, c.Upstream = server.URL, server.URL
	c.Secrets["XUI_API_TOKEN"] = "test"
	a, e := newApp(c)
	if e != nil {
		t.Fatal(e)
	}
	for _, path := range []string{"/sub/disabled", "/sub/disabled?html=1", "/json/disabled", "/clash/disabled", "/sub/disabled?format=singbox"} {
		for _, method := range []string{"GET", "HEAD"} {
			w := httptest.NewRecorder()
			a.ServeHTTP(w, httptest.NewRequest(method, path, nil))
			if w.Code != 404 || leaked.Load() != 0 {
				t.Fatalf("%s %s got %d or fetched the feed", method, path, w.Code)
			}
		}
	}
}
