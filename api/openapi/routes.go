// Command routes exercises documented requests against the actual admin parser.
// It runs in CI, outside the service binary. Nothing is sent to a listener.
package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"strings"

	"github.com/ekho/3x-ui-client-service/internal/admin"
)

type example struct {
	Route  string
	Method string
	Key    bool
	Body   json.RawMessage
	Valid  bool
}

func main() {
	var checks []example
	if err := json.NewDecoder(os.Stdin).Decode(&checks); err != nil {
		panic(err)
	}
	covered := map[string]bool{}
	for _, c := range checks {
		req := httptest.NewRequest(c.Method, "/admin/v1/"+c.Route, bytes.NewReader(c.Body))
		req.Header.Set("Content-Type", "application/json")
		if c.Key {
			req.Header.Set("Idempotency-Key", "00000000-0000-4000-8000-000000000001")
		}
		q := admin.NewRequest(c.Route)
		result := q.Parse(req)
		if (result.HTTPStatus() == 200) != c.Valid {
			panic(fmt.Sprintf("%s %s: expected valid=%t, received %d (%s)", c.Method, c.Route, c.Valid, result.HTTPStatus(), result.Code))
		}
		if c.Valid {
			covered[c.Route] = true
		}
	}
	inputs := map[string][]string{}
	for path, spec := range admin.Routes {
		if !covered[path] {
			panic("missing admin route: " + path)
		}
		fields := strings.Fields(spec.Fields)
		if spec.Confirm {
			fields = append(fields, "acknowledge")
		}
		if path != "metrics" && path != "health" {
			fields = append(fields, "initiator")
		}
		inputs[path] = fields
	}
	responses := map[string]json.RawMessage{}
	for name, res := range map[string]admin.Result{
		"Error":            admin.Limited(10),
		"MutationResponse": {Status: 202, Data: map[string]string{"operationId": "op_demo", "status": "pending"}},
	} {
		recorder := httptest.NewRecorder()
		res.Send(recorder, "req_demo")
		responses[name] = recorder.Body.Bytes()
	}
	if err := json.NewEncoder(os.Stdout).Encode(map[string]any{"fields": inputs, "responses": responses}); err != nil {
		panic(err)
	}
}
