package subscriptions

import (
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"regexp"
)

var publicID = regexp.MustCompile(`^[0-9A-HJKMNP-TV-Z]{4}(-[0-9A-HJKMNP-TV-Z]{4}){2}$`)

// AdminHandler must only be installed behind the authenticated administrator
// listener. Account references belong in the body, not the URL or logs.
func (s *Service) AdminHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "private, no-store")
		w.Header().Set("Content-Type", "application/json")
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "POST")
			w.WriteHeader(405)
			return
		}
		if mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || mt != "application/json" {
			w.WriteHeader(415)
			return
		}
		var input struct {
			Account        string `json:"account"`
			Acknowledge    bool   `json:"acknowledge"`
			Node           string `json:"node"`
			Decommissioned bool   `json:"decommissioned"`
		}
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2048))
		dec.DisallowUnknownFields()
		if dec.Decode(&input) != nil || dec.Decode(new(any)) != io.EOF || !publicID.MatchString(input.Account) || (r.URL.Path != "/admin/subscriptions/status" && !input.Acknowledge) {
			w.WriteHeader(400)
			return
		}
		if !s.available() {
			w.WriteHeader(503)
			return
		}
		ctx, id := r.Context(), input.Account
		var err error
		switch r.URL.Path {
		case "/admin/subscriptions/protect":
			err = s.Protect(ctx, id)
		case "/admin/subscriptions/emergency":
			err = s.StartAdmin(ctx, id, "emergency")
		case "/admin/subscriptions/restore":
			err = s.Restore(ctx, id)
		case "/admin/subscriptions/exclude":
			if !input.Decommissioned || input.Node == "" {
				w.WriteHeader(400)
				return
			}
			err = s.Exclude(ctx, id, input.Node)
		case "/admin/subscriptions/status":
			status, started, e := s.Status(ctx, id)
			var protection string
			if e != nil || s.DB.QueryRowContext(ctx, `SELECT COALESCE((SELECT protection_status FROM protection_history WHERE account_id=$1 AND restored_at=0),'none') FROM accounts WHERE id=$1`, id).Scan(&protection) != nil {
				w.WriteHeader(409)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"rotation": status, "startedAt": started, "protection": protection})
			return
		default:
			w.WriteHeader(404)
			return
		}
		if err != nil {
			w.WriteHeader(409)
			return
		}
		w.WriteHeader(202)
		_ = json.NewEncoder(w).Encode(map[string]string{"status": "pending"})
	})
}
