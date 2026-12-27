package profiles

import (
	"cmp"
	"errors"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

var usageSuffix = regexp.MustCompile(`^(📊([0-9]+([.,][0-9]+)? ?([KMGTPE]?i?B)?|∞)(\||$))?(⏳([0-9]+D?|∞))?$`)

// DisplayName replaces only an exact inventory name. Never copy arbitrary
// remark fields (e.g. subscriber emails) into a mapped label.
func DisplayName(names map[string]string, remark string) string {
	name, suffix, _ := strings.Cut(remark, "|")
	label := names[strings.TrimSpace(name)]
	if label == "" {
		return remark
	}
	if suffix != "" && usageSuffix.MatchString(suffix) {
		return label + "|" + suffix
	}
	return label
}

func displayParts(remark string) (string, int, bool) {
	label, _, _ := strings.Cut(remark, "|")
	i := strings.LastIndexByte(label, ' ')
	if i < 0 {
		return label, 0, false
	}
	if label[i+1:] == "⚡" {
		return label[:i], 0, false
	}
	n, err := strconv.Atoi(label[i+1:])
	if err != nil || n <= 0 || strconv.Itoa(n) != label[i+1:] {
		return label, 0, false
	}
	title, exp := strings.CutSuffix(label[:i], " 🧪")
	return title, n, exp
}

// SortDisplay groups manual paths in first-country order after automatic
// profiles. Numbers come from inventory and may have gaps.
func SortDisplay[T any](items []T, name func(T) string) {
	type rank struct{ group, country, number int }
	ranks := make(map[string]rank, len(items))
	countries := map[string]int{}
	for _, item := range items {
		label := name(item)
		title, n, exp := displayParts(label)
		if _, ok := countries[title]; !ok {
			countries[title] = len(countries)
		}
		group := 1
		if n == 0 {
			group = 0
		} else if exp {
			group = 2
		}
		ranks[label] = rank{group, countries[title], n}
	}
	slices.SortStableFunc(items, func(a, b T) int {
		x, y := ranks[name(a)], ranks[name(b)]
		return cmp.Or(cmp.Compare(x.group, y.group), cmp.Compare(x.country, y.country), cmp.Compare(x.number, y.number))
	})
}

// Old aliases and the new technical name share one display label.
// Require a single canonical target before inferring routing from an alias.
func (c Config) displayIndex() (map[string]string, error) {
	if len(c.DisplayNames) == 0 {
		return nil, nil
	}
	invalid := errors.New("invalid or ambiguous profile display names")
	index := map[string]string{}
	for name, label := range c.DisplayNames {
		if name == "" || strings.ContainsAny(name+label, "|\r\n") {
			return nil, invalid
		}
		key, _ := parseName(name)
		if key.purpose == "" {
			if purposeMarker.MatchString(name) {
				return nil, invalid
			}
			continue
		}
		title, n, exp := displayParts(label)
		if index[label] != "" || title != key.title || n == 0 || exp != (key.purpose == "exp") {
			return nil, invalid
		}
		index[label] = name
	}
	for _, label := range c.DisplayNames {
		if index[label] == "" {
			return nil, invalid
		}
	}
	return index, nil
}
