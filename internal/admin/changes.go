package admin

import (
	"context"
	"database/sql"
	"errors"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/ekho/3x-ui-client-service/internal/profiles"
)

type entryMeta struct {
	Comment   string `json:"comment"`
	CreatedAt string `json:"createdAt"`
	CreatedBy string `json:"createdBy"`
	UpdatedAt string `json:"updatedAt"`
	UpdatedBy string `json:"updatedBy"`
}

type ruleEntry struct {
	List  string `json:"list"`
	Value string `json:"value"`
	entryMeta
}

type entries map[string]ruleEntry

func (v revision) items() entries {
	out := entries{}
	for list, values := range ruleLists(&v.Rules) {
		for _, value := range *values {
			name, _, _ := profiles.NormalizeDestination(value)
			k := list + ":" + name
			m, ok := v.metadata[k]
			if !ok {
				m = entryMeta{CreatedAt: instant(v.createdAt), UpdatedAt: instant(v.createdAt)}
			}
			out[k] = ruleEntry{list, name, m}
		}
	}
	return out
}

func (all entries) selectList(list, search string) []ruleEntry {
	keys := slices.Sorted(maps.Keys(all))
	out := []ruleEntry{}
	search = strings.ToLower(search)
	for _, k := range keys {
		e := all[k]
		if (list == "" || list == e.List) && (search == "" || strings.Contains(e.Value, search) || strings.Contains(strings.ToLower(e.Comment), search)) {
			out = append(out, e)
		}
	}
	return out
}

func (all entries) clearList(list string) {
	for k, e := range all {
		if list == "" || list == e.List {
			delete(all, k)
		}
	}
}

func difference(a, b revision) map[string]any {
	before, after := a.items(), b.items()
	added, removed := entries{}, entries{}
	changed := []map[string]ruleEntry{}
	for _, k := range slices.Sorted(maps.Keys(after)) {
		e := after[k]
		if old, ok := before[k]; !ok {
			added[k] = e
		} else if old != e {
			changed = append(changed, map[string]ruleEntry{"before": old, "after": e})
		}
	}
	for k, e := range before {
		if _, ok := after[k]; !ok {
			removed[k] = e
		}
	}
	return map[string]any{"fromRevision": a.Number, "revision": b.Number, "added": added.selectList("", ""), "removed": removed.selectList("", ""), "updated": changed}
}

func revisionFailure(err error) Result {
	if errors.Is(err, sql.ErrNoRows) {
		return Error(404, "REVISION_NOT_FOUND")
	}
	return Unavailable()
}

func (r *Routing) candidate(ctx context.Context, db rowQuery, cur revision, q Request) (revision, profiles.Config, Result) {
	var cfg profiles.Config
	v := revision{Number: cur.Number + 1, createdAt: time.Now().UnixMilli(), metadata: map[string]entryMeta{}}
	invalid := Error(422, "INVALID_RULES")
	if q.ExpectedRevision == nil || cur.Number != r.revision || cur.Number != *q.ExpectedRevision {
		return v, cfg, Error(409, "REVISION_CONFLICT")
	}
	all := cur.items()
	old := maps.Clone(all)
	lists := ruleLists(&v.Rules)
	action := strings.TrimPrefix(q.Route, "routing/")
	if action == "preview" {
		action = q.Operation
	}
	rows := q.Entries
	remove := action == "remove"
	switch action {
	case "apply":
		if q.Rules == nil || q.Rules.Validate() != nil {
			return v, cfg, invalid
		}
		clear(all)
		for list, values := range ruleLists(q.Rules) {
			for _, val := range *values {
				rows = append(rows, RuleInput{List: list, Value: val})
			}
		}
	case "rollback":
		src, err := loadRevision(ctx, db, q.Revision)
		if err != nil {
			return v, cfg, revisionFailure(err)
		}
		all.clearList(q.List)
		for k, e := range src.items() {
			if q.List == "" || q.List == e.List {
				all[k] = e
			}
		}
	case "import":
		var err error
		rows, err = parseImport(q)
		if err != nil || len(rows) == 0 && q.Mode != "replace" {
			return v, cfg, invalid
		}
		if q.Mode == "replace" {
			all.clearList(q.List)
		}
		remove = q.Mode == "remove"
	case "add", "update", "remove":
	default:
		return v, cfg, invalid
	}
	seen := map[string]bool{}
	now := instant(v.createdAt)
	for _, row := range rows {
		name, _, err := profiles.NormalizeDestination(row.Value)
		if err != nil || lists[row.List] == nil || q.List != "" && q.List != row.List ||
			row.Comment != nil && (utf8.RuneCountInString(*row.Comment) > 500 || strings.ContainsRune(*row.Comment, 0)) {
			return v, cfg, invalid
		}
		k := row.List + ":" + name
		if seen[k] {
			return v, cfg, invalid
		}
		seen[k] = true
		existing, ok := old[k]
		if remove {
			if !ok && action == "remove" {
				return v, cfg, Error(404, "ENTRY_NOT_FOUND")
			}
			delete(all, k)
			continue
		}
		if action == "update" {
			prev, _, err := profiles.NormalizeDestination(q.Previous)
			if err != nil {
				return v, cfg, invalid
			}
			previousKey := row.List + ":" + prev
			if ok && previousKey != k {
				return v, cfg, Error(409, "ENTRY_EXISTS")
			}
			existing, ok = old[previousKey]
			if !ok {
				return v, cfg, Error(404, "ENTRY_NOT_FOUND")
			}
			delete(all, previousKey)
		} else if ok {
			if action == "add" {
				return v, cfg, Error(409, "ENTRY_EXISTS")
			}
			if action == "import" && q.Mode != "replace" {
				continue
			}
		}
		m := existing.entryMeta
		if !ok {
			m.CreatedAt = now
			m.CreatedBy = q.Initiator
		}
		if row.Comment != nil {
			m.Comment = *row.Comment
		}
		if !ok || existing.Value != name || existing.Comment != m.Comment {
			m.UpdatedAt = now
			m.UpdatedBy = q.Initiator
		}
		all[k] = ruleEntry{row.List, name, m}
	}
	if len(all) > 4096 {
		return v, cfg, invalid
	}
	for _, k := range slices.Sorted(maps.Keys(all)) {
		e := all[k]
		values := lists[e.List]
		*values = append(*values, e.Value)
		v.metadata[k] = e.entryMeta
	}
	cfg, err := r.base.WithRules(v.Rules)
	if err != nil {
		if errors.Is(err, profiles.ErrProfileTooLarge) {
			return v, cfg, Error(422, "PROFILE_TOO_LARGE")
		}
		var conflict *profiles.ClashDNSConflict
		if errors.As(err, &conflict) {
			return v, cfg, Result{Status: 422, Code: "CLASH_DNS_CONFLICT", Domain: conflict.Domain}
		}
		return v, cfg, invalid
	}
	return v, cfg, Result{}
}

func (s Store) inspectRules(ctx context.Context, q Request) Result {
	n := q.Revision
	if q.Route == "routing/preview" {
		n = nil
	}
	v, err := loadRevision(ctx, s.DB, n)
	if err != nil {
		return revisionFailure(err)
	}
	switch q.Route {
	case "routing/get":
		return Result{Data: v}
	case "routing/export":
		return exportRules(q, v.Number, v.items().selectList(q.List, ""))
	case "routing/preview":
		next, _, out := s.Routing.candidate(ctx, s.DB, v, q)
		if out.Code != "" {
			return out
		}
		return Result{Data: difference(v, next)}
	case "routing/diff":
		old, err := loadRevision(ctx, s.DB, q.FromRevision)
		if err != nil {
			return revisionFailure(err)
		}
		return Result{Data: difference(old, v)}
	}
	items := v.items().selectList(q.List, q.Search)
	offset := 0
	if q.Cursor != "" {
		ver, start, _ := strings.Cut(q.Cursor, ":")
		offset, err = strconv.Atoi(start)
		if err != nil || offset <= 0 {
			return Error(422, "INVALID_PARAMETERS")
		}
		if ver != strconv.FormatInt(v.Number, 10) {
			return Error(409, "REVISION_CONFLICT")
		}
		if offset >= len(items) {
			return Error(422, "INVALID_PARAMETERS")
		}
	}
	end := min(offset+q.Limit, len(items))
	var next any
	if end < len(items) {
		next = strconv.FormatInt(v.Number, 10) + ":" + strconv.Itoa(end)
	}
	return Result{Data: map[string]any{"revision": v.Number, "items": items[offset:end], "nextCursor": next}}
}
