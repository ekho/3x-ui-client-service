// Package admin defines the private, versioned administrator API.
package admin

import "github.com/ekho/3x-ui-client-service/internal/profiles"

type Input struct {
	Target           string          `json:"target,omitempty"`
	Targets          []string        `json:"targets,omitempty"`
	List             string          `json:"list,omitempty"`
	Entries          []RuleInput     `json:"entries,omitempty"`
	Previous         string          `json:"previous,omitempty"`
	Search           string          `json:"search,omitempty"`
	Format           string          `json:"format,omitempty"`
	Mode             string          `json:"mode,omitempty"`
	Content          string          `json:"content,omitempty"`
	Operation        string          `json:"operation,omitempty"`
	FromRevision     *int64          `json:"fromRevision,omitempty"`
	Description      string          `json:"description,omitempty"`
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
	Domain     string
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
	"routing/apply":           {"expectedRevision rules description", true, true},
	"routing/rollback":        {"expectedRevision revision list description", true, true},
	"routing/add":             {"expectedRevision entries description", true, true},
	"routing/remove":          {"expectedRevision entries description", true, true},
	"routing/update":          {"expectedRevision previous entries description", true, true},
	"routing/import":          {"expectedRevision format mode list entries content description", true, true},
	"routing/export":          {"revision list format", false, false},
	"routing/entries":         {"revision list search limit cursor", false, false},
	"routing/diff":            {"fromRevision revision", false, false},
	"routing/preview":         {"expectedRevision operation revision list rules previous entries format mode content description", false, false},
	"routing/check":           {"target targets", false, false},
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
