package admin

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/ekho/3x-ui-client-service/internal/profiles"
)

type RuleInput struct {
	List    string  `json:"list"`
	Value   string  `json:"value"`
	Comment *string `json:"comment,omitempty"`
}

var errEntry = errors.New("invalid routing entry")

// Match the exact-field, no-duplicate contract of the top-level request.
func (e *RuleInput) UnmarshalJSON(raw []byte) error {
	d := json.NewDecoder(bytes.NewReader(raw))
	if t, err := d.Token(); err != nil || t != json.Delim('{') {
		return errEntry
	}
	seen := map[string]bool{}
	for d.More() {
		k, err := d.Token()
		name, ok := k.(string)
		if err != nil || !ok || seen[name] {
			return errEntry
		}
		seen[name] = true
		var v *string
		if d.Decode(&v) != nil || v == nil {
			return errEntry
		}
		switch name {
		case "list":
			e.List = *v
		case "value":
			e.Value = *v
		case "comment":
			e.Comment = v
		default:
			return errEntry
		}
	}
	if e.Value == "" || e.List == "" {
		return errEntry
	}
	return nil
}

func ruleLists(r *profiles.Rules) map[string]*[]string {
	return map[string]*[]string{
		"block": &r.Block, "forceDirect": &r.ForceDirect, "forceProxy": &r.ForceProxy,
		"ruDomains": &r.RUDomains, "ruIps": &r.RUIPs, "foreignDomains": &r.ForeignDomains, "foreignIps": &r.ForeignIPs,
		"fwd.forceDirect": &r.Fwd.ForceDirect, "fwd.forceProxy": &r.Fwd.ForceProxy,
		"rev.forceDirect": &r.Rev.ForceDirect, "rev.forceProxy": &r.Rev.ForceProxy,
	}
}

func (q Request) validRouting(seen map[string]bool) bool {
	if seen["list"] && ruleLists(&profiles.Rules{})[q.List] == nil ||
		utf8.RuneCountInString(q.Description) > 500 || strings.ContainsRune(q.Description, 0) ||
		seen["format"] && !slices.Contains([]string{"json", "csv", "txt"}, q.Format) ||
		seen["mode"] && !slices.Contains([]string{"merge", "replace", "remove"}, q.Mode) ||
		len(q.Entries) > 4096 {
		return false
	}
	route := q.Route
	if route == "routing/preview" {
		route = "routing/" + q.Operation
		spec, ok := Routes[route]
		if !ok || !spec.Write {
			return false
		}
		for k := range seen {
			if k != "operation" && k != "initiator" && !slices.Contains(strings.Fields(spec.Fields), k) {
				return false
			}
		}
	}
	if Routes[route].Write && q.ExpectedRevision == nil {
		return false
	}
	switch route {
	case "routing/check":
		if seen["target"] == seen["targets"] || len(q.Targets) > 100 {
			return false
		}
		if seen["target"] {
			return q.Target != ""
		}
		return len(q.Targets) > 0 && !slices.Contains(q.Targets, "")
	case "routing/entries":
		return q.List != ""
	case "routing/diff":
		return q.FromRevision != nil && *q.FromRevision >= 0
	case "routing/apply":
		return q.Rules != nil
	case "routing/rollback":
		return q.Revision != nil
	case "routing/update":
		return q.Previous != "" && len(q.Entries) == 1
	case "routing/add", "routing/remove":
		return len(q.Entries) > 0
	case "routing/export":
		return q.Format != "txt" || q.List != ""
	case "routing/import":
		if q.Mode == "replace" && q.List == "" {
			return false
		}
		switch q.Format {
		case "json":
			return seen["entries"] && !seen["content"]
		case "txt", "csv":
			return (q.Format != "txt" || q.List != "") && seen["content"] && !seen["entries"]
		default:
			return false
		}
	}
	return true
}

func parseImport(q Request) ([]RuleInput, error) {
	if q.Format == "json" {
		return q.Entries, nil
	}
	rows := []RuleInput{}
	source := strings.TrimPrefix(q.Content, "\ufeff")
	if q.Format == "txt" {
		for line := range strings.SplitSeq(source, "\n") {
			if v := strings.TrimSpace(line); v != "" {
				if len(rows) >= 4096 {
					return nil, errEntry
				}
				rows = append(rows, RuleInput{List: q.List, Value: v})
			}
		}
		return rows, nil
	}
	d := csv.NewReader(strings.NewReader(source))
	hdr, err := d.Read()
	if err != nil || !slices.Equal(hdr, []string{"list", "value", "comment"}) {
		return nil, errEntry
	}
	for {
		row, err := d.Read()
		if err == io.EOF {
			return rows, nil
		}
		if err != nil || len(rows) >= 4096 || row[0] == "" {
			return nil, errEntry
		}
		rows = append(rows, RuleInput{List: row[0], Value: row[1], Comment: &row[2]})
	}
}

// CSV and TXT travel in the JSON envelope, JSON rows can go directly into import.
func exportRules(q Request, revision int64, items []ruleEntry) Result {
	data := map[string]any{"revision": revision, "format": q.Format}
	var b strings.Builder
	switch q.Format {
	case "txt":
		for _, e := range items {
			b.WriteString(e.Value)
			b.WriteByte('\n')
		}
		data["list"] = q.List
	case "csv":
		w := csv.NewWriter(&b)
		_ = w.Write([]string{"list", "value", "comment"})
		for _, e := range items {
			_ = w.Write([]string{e.List, e.Value, e.Comment})
		}
		w.Flush()
	default:
		rows := make([]RuleInput, 0, len(items))
		for _, e := range items {
			rows = append(rows, RuleInput{e.List, e.Value, &e.Comment})
		}
		data["format"] = "json"
		data["entries"] = rows
		return Result{Data: data}
	}
	data["content"] = b.String()
	return Result{Data: data}
}
