package auth

import (
	"context"
	"net/http"
	"strings"
)

// Only the product family and platform are retained. The label is for
// display and must never be treated as evidence of ownership.
type browserKey struct{}

func WithBrowser(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		label := browser(r.UserAgent())
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), browserKey{}, label)))
	})
}
func browser(ua string) string {
	choose := func(groups ...string) string {
		for i := 0; i < len(groups); i += 2 {
			if strings.Contains(ua, groups[i]) {
				return groups[i+1]
			}
		}
		return ""
	}
	name := choose("Edg/", "Edge", "Firefox/", "Firefox", "FxiOS/", "Firefox", "OPR/", "Opera", "CriOS/", "Chrome", "Chrome/", "Chrome", "Safari/", "Safari")
	os := choose("iPhone", "iPhone", "iPad", "iPad", "Android", "Android", "Windows", "Windows", "Macintosh", "macOS", "Linux", "Linux")
	if name == "" {
		return os
	}
	if os == "" {
		return name
	}
	return name + " · " + os
}
