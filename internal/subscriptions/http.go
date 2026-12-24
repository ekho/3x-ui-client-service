package subscriptions

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"time"
)

// ServeHTTP is mounted behind the application's same-origin middleware.
// No link is ever returned here. The authenticated account view obtains a
// fresh link only once the coordinator has persisted successful verification.
func (s *Service) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("Content-Type", "application/json")
	send := func(code int, status string) {
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(map[string]string{"status": status})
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
		var status string
		err = s.DB.QueryRowContext(ctx, "SELECT COALESCE((SELECT status FROM subscription_operations WHERE account_id=$1),'idle')", identity.AccountID).Scan(&status)
		if err != nil {
			send(503, "unavailable")
			return
		}
		send(200, status)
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
		send(202, "pending")
	default:
		w.Header().Set("Allow", "GET, POST")
		send(405, "invalid")
	}
}

// Run resumes persisted operations on startup. A failed stage leaves an
// encrypted pending row, with the original credentials never restored.
func (s *Service) Run(ctx context.Context) {
	if !s.available() {
		return
	}
	tick := time.NewTicker(30 * time.Second)
	defer tick.Stop()
	for {
		if err := s.retry(ctx); err != nil && ctx.Err() == nil {
			slog.Warn("subscription rotation awaiting reconciliation")
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		case <-s.wake:
		}
	}
}
func (s *Service) retry(ctx context.Context) error {
	rows, err := s.DB.QueryContext(ctx, "SELECT account_id FROM subscription_operations WHERE status='pending' ORDER BY started_at")
	if err != nil {
		return err
	}
	var ids []string
	for rows.Next() {
		var id string
		if e := rows.Scan(&id); e != nil {
			_ = rows.Close()
			return e
		}
		ids = append(ids, id)
	}
	if e := rows.Close(); e != nil {
		return e
	}
	if e := rows.Err(); e != nil {
		return e
	}
	for _, id := range ids {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		scoped, cancel := context.WithTimeout(ctx, 60*time.Second)
		if s.resume(scoped, id) != nil {
			err = errPending
		}
		cancel()
	}
	return err
}
