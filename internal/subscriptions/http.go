package subscriptions

import (
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
)

// ServeHTTP is mounted behind the application's same-origin middleware.
// No link is ever returned here. The authenticated account view obtains a
// fresh link only once the coordinator has persisted successful verification.
func (s *Service) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("Content-Type", "application/json")
	var started int64
	send := func(code int, status string) {
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(struct {
			Status  string `json:"status"`
			Started int64  `json:"started_at,omitempty"`
		}{status, started})
	}
	c, err := r.Cookie("cs_session")
	if err != nil {
		send(401, "unauthorized")
		return
	}
	ctx := r.Context()
	identity, err := s.Sessions.Verify(ctx, c.Value)
	if err != nil || identity.AccountID == "" || identity.SessionID == "" {
		send(401, "unauthorized")
		return
	}
	if !s.available() {
		send(503, "unavailable")
		return
	}
	switch r.Method {
	case http.MethodGet:
	case http.MethodPost:
		media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if err != nil || media != "application/json" {
			send(415, "invalid")
			return
		}
		var data struct {
			Acknowledge bool `json:"acknowledge"`
		}
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 256))
		dec.DisallowUnknownFields()
		if dec.Decode(&data) != nil || dec.Decode(new(any)) != io.EOF || !data.Acknowledge {
			send(400, "invalid")
			return
		}
		err = s.begin(ctx, identity)
		if errors.Is(err, errConfirm) {
			send(403, "confirm")
			return
		}
		if err != nil {
			send(503, "unavailable")
			return
		}
	default:
		w.Header().Set("Allow", "GET, POST")
		send(405, "invalid")
		return
	}
	var status string
	status, started, err = s.Status(ctx, identity.AccountID)
	if err != nil {
		send(503, "unavailable")
		return
	}
	if r.Method == http.MethodPost && status == "pending" {
		send(202, status)
		return
	}
	send(200, status)
}
