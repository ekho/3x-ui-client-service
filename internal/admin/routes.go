// Package admin defines the private, versioned administrator API.
package admin

import "github.com/ekho/3x-ui-client-service/internal/profiles"

type Input struct {
	Revision         *int64          `json:"revision,omitempty"`
	ExpectedRevision *int64          `json:"expectedRevision,omitempty"`
	Rules            *profiles.Rules `json:"rules,omitempty"`
	Account          string          `json:"account"`
	Email            string          `json:"email"`
	ClientID         int64           `json:"clientId"`
	Device           string          `json:"device"`
	Name             string          `json:"name"`
	Node             string          `json:"node"`
	Initiator        string          `json:"initiator"`
	OperationID      string          `json:"operationId"`
	Cursor           string          `json:"cursor"`
	Limit            int             `json:"limit"`
	Acknowledge      bool            `json:"acknowledge"`
	Decommissioned   bool            `json:"decommissioned"`
}
type Result struct {
	Data       any
	Code       string
	Status     int
	RetryAfter int
}
type Route struct {
	Fields         string
	Write, Confirm bool
}

var Routes = map[string]Route{
	"routing/get":             {"revision", false, false},
	"routing/list":            {"limit cursor", false, false},
	"routing/apply":           {"expectedRevision rules", true, true},
	"routing/rollback":        {"expectedRevision revision", true, true},
	"accounts/get":            {"account", false, false},
	"accounts/find":           {"email clientId", false, false},
	"accounts/sync":           {"account", true, false},
	"accounts/block":          {"account", true, true},
	"accounts/unblock":        {"account", true, true},
	"devices/list":            {"account limit cursor", false, false},
	"devices/rename":          {"account device name", true, false},
	"devices/unlink":          {"account device", true, true},
	"devices/block":           {"account device", true, true},
	"devices/unblock":         {"account device", true, true},
	"subscriptions/status":    {"account", false, false},
	"subscriptions/rotate":    {"account", true, true},
	"subscriptions/emergency": {"account", true, true},
	"subscriptions/protect":   {"account", true, true},
	"subscriptions/restore":   {"account", true, true},
	"subscriptions/exclude":   {"account node decommissioned", true, true},
	"subscriptions/link":      {"account", false, false},
	"operations/get":          {"operationId", false, false},
	"operations/list":         {"account limit cursor", false, false},
	"events/list":             {"account limit cursor", false, false},
	"metrics":                 {"", false, false},
	"health":                  {"", false, false},
	"cache/invalidate":        {"account", true, false},
	"sync/status":             {"", false, false},
	"sync/run":                {"", true, false},
}
