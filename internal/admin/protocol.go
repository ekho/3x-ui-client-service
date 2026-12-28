package admin

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

var (
	accountID = regexp.MustCompile("^[0-9A-HJKMNP-TV-Z]{4}(-[0-9A-HJKMNP-TV-Z]{4}){2}$")
	actor     = regexp.MustCompile("^[A-Za-z0-9_.:-]{1,64}$")
	keyID     = regexp.MustCompile("^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$")
)

func Error(status int, code string) Result { return Result{Status: status, Code: code} }
func Limited(seconds int) Result {
	return Result{Status: 429, Code: "RATE_LIMIT_EXCEEDED", RetryAfter: seconds}
}
func Unavailable() Result { return Error(503, "DATABASE_UNAVAILABLE") }
func (v Result) HTTPStatus() int {
	if v.Status != 0 {
		return v.Status
	}
	if v.Code != "" {
		return 409
	}
	return 200
}
func (v Result) Send(w http.ResponseWriter, id string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "private, no-store")
	code := v.HTTPStatus()
	out := map[string]any{"success": code < 400, "requestId": id}
	if code < 400 {
		out["data"] = v.Data
	} else {
		e := map[string]any{"code": v.Code, "message": strings.ReplaceAll(strings.ToLower(v.Code), "_", " "), "retryable": code == 429 || code == 503}
		switch v.Code {
		case "PROFILE_TOO_LARGE":
			e["message"] = "При текущем числе подключений правила превышают допустимый размер профиля. Сократите списки маршрутизации."
		case "CLASH_DNS_CONFLICT":
			e["domain"] = v.Domain
			e["message"] = "В смешанном профиле Clash политика DNS общая. Для этого домена прямое и обратное направления требуют разных DNS-серверов."
		}
		if v.RetryAfter > 0 {
			e["retryAfter"] = v.RetryAfter
			w.Header().Set("Retry-After", strconv.Itoa(v.RetryAfter))
		}
		out["error"] = e
	}
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(out)
}

type Request struct {
	Input
	Route, ID, Key string
}

func NewRequest(route string) Request { return Request{Route: route, ID: "req_" + rand.Text()} }

func (q *Request) Parse(r *http.Request) Result {
	spec, ok := Routes[q.Route]
	if !ok {
		return Error(404, "NOT_FOUND")
	}
	method := "POST"
	if q.Route == "metrics" || q.Route == "health" {
		method = "GET"
	}
	if r.Method != method {
		return Error(405, "METHOD_NOT_ALLOWED")
	}
	bad := Error(400, "INVALID_REQUEST")
	if r.URL.RawQuery != "" || r.URL.RawPath != "" {
		return bad
	}
	if method == "GET" {
		return Result{}
	}
	if typ, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || typ != "application/json" {
		return Error(415, "UNSUPPORTED_MEDIA_TYPE")
	}
	limit := 8192
	switch q.Route {
	case "routing/import", "routing/preview", "routing/apply":
		limit = 4 << 20
	}
	b, err := io.ReadAll(io.LimitReader(r.Body, int64(limit+1)))
	if err != nil || len(b) > limit || !utf8.Valid(b) {
		return bad
	}
	// Require an object with exact field names and no duplicate or null values.
	d := json.NewDecoder(bytes.NewReader(b))
	if t, err := d.Token(); err != nil || t != json.Delim('{') {
		return bad
	}
	seen := map[string]bool{}
	for d.More() {
		t, err := d.Token()
		k, ok := t.(string)
		allowed := k == "initiator" || spec.Confirm && k == "acknowledge" || slices.Contains(strings.Fields(spec.Fields), k)
		if err != nil || !ok || seen[k] || !allowed {
			return bad
		}
		var v json.RawMessage
		if d.Decode(&v) != nil || string(v) == "null" || k == "rules" && !validRuleFields(v, false) {
			return bad
		}
		seen[k] = true
	}
	if json.Unmarshal(b, &q.Input) != nil {
		return bad
	}
	invalid := Error(422, "INVALID_PARAMETERS")
	if q.Revision != nil && *q.Revision < 0 || q.ExpectedRevision != nil && *q.ExpectedRevision < 0 ||
		strings.HasPrefix(q.Route, "routing/") && !q.validRouting(seen) {
		return invalid
	}
	if seen["initiator"] && !actor.MatchString(q.Initiator) {
		return invalid
	}
	if seen["account"] && !accountID.MatchString(q.Account) {
		return invalid
	}
	if strings.HasPrefix(spec.Fields, "account") && !seen["account"] && q.Route != "events/list" && q.Route != "operations/list" {
		return invalid
	}
	if q.Route == "accounts/find" && (seen["email"] == seen["clientId"] || seen["clientId"] && q.ClientID <= 0 || seen["email"] && q.Email == "") {
		return invalid
	}
	if seen["limit"] && (q.Limit < 1 || q.Limit > 200) {
		return invalid
	}
	if q.Limit == 0 && strings.Contains(spec.Fields, "limit") {
		q.Limit = 50
	}
	if q.Route == "devices/rename" && !seen["name"] || strings.Contains(spec.Fields, "device") && q.Device == "" || q.Route == "operations/get" && q.OperationID == "" || q.Route == "subscriptions/exclude" && (!q.Decommissioned || q.Node == "") {
		return invalid
	}
	if spec.Confirm && !q.Acknowledge {
		return Error(422, "CONFIRMATION_REQUIRED")
	}
	if spec.Write {
		q.Key = strings.ToLower(r.Header.Get("Idempotency-Key"))
		if len(r.Header.Values("Idempotency-Key")) != 1 || !keyID.MatchString(q.Key) {
			return Error(400, "INVALID_IDEMPOTENCY_KEY")
		}
	}
	return Result{}
}
func hash(s string) string { return fmt.Sprintf("%x", sha256.Sum256([]byte(s))) }

// encoding/json accepts case-insensitive keys, duplicates and nulls by default.
// Keep nested exceptions as strict as the outer request.
func validRuleFields(raw json.RawMessage, direction bool) bool {
	d := json.NewDecoder(bytes.NewReader(raw))
	if t, err := d.Token(); err != nil || t != json.Delim('{') {
		return false
	}
	seen := map[string]bool{}
	for d.More() {
		k, err := d.Token()
		name, ok := k.(string)
		if err != nil || !ok || seen[name] {
			return false
		}
		seen[name] = true
		switch name {
		case "fwd", "rev":
			var child json.RawMessage
			if direction || d.Decode(&child) != nil || !validRuleFields(child, true) {
				return false
			}
			continue
		case "forceDirect", "forceProxy":
		case "block", "ruDomains", "ruIps", "foreignDomains", "foreignIps":
			if direction {
				return false
			}
		default:
			return false
		}
		var items []*string
		if d.Decode(&items) != nil || items == nil || slices.Contains(items, nil) {
			return false
		}
	}
	return true
}
