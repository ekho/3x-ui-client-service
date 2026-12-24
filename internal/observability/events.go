// Package observability records only operation names and statuses, never
// request data, account identifiers, tokens or client addresses.
package observability

import (
	"context"
	"database/sql"
	"log"
	"net/http"
	"time"
)

const insert = "INSERT INTO security_events(occurred_at,event,outcome) VALUES($1,$2,$3)"

func Lifecycle(ctx context.Context, tx *sql.Tx, event string) error {
	_, err := tx.ExecContext(ctx, insert, time.Now().Unix(), event, 200)
	return err
}
func Expire(ctx context.Context, db *sql.DB) error {
	_, err := db.ExecContext(ctx, "DELETE FROM security_events WHERE occurred_at<$1", time.Now().Add(-90*24*time.Hour).Unix())
	return err
}

type record struct {
	http.ResponseWriter
	code int
}

func (r *record) WriteHeader(code int) {
	if r.code == 0 {
		r.code = code
		r.ResponseWriter.WriteHeader(code)
	}
}
func (r *record) Write(b []byte) (int, error) { r.WriteHeader(200); return r.ResponseWriter.Write(b) }
func Audit(db *sql.DB, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" {
			next.ServeHTTP(w, r)
			return
		}
		switch r.URL.Path {
		case "/admin/issue", "/admin/revoke", "/api/auth/activate", "/api/auth/login", "/api/auth/recover", "/api/auth/change", "/api/auth/trust", "/api/auth/revoke", "/api/auth/logout", "/api/devices/unlink", "/api/devices/block", "/api/devices/unblock", "/api/passkeys/remove", "/api/passkeys/register/finish", "/api/passkeys/recover/finish", "/api/subscriptions/rotate", "/admin/subscriptions/protect", "/admin/subscriptions/restore", "/admin/subscriptions/emergency", "/admin/subscriptions/exclude":
		default:
			next.ServeHTTP(w, r)
			return
		}
		out := &record{ResponseWriter: w}
		next.ServeHTTP(out, r)
		if out.code == 0 {
			out.code = 200
		}
		if out.code == 429 {
			return
		}
		ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 2*time.Second)
		defer cancel()
		if _, err := db.ExecContext(ctx, insert, time.Now().Unix(), r.URL.Path, out.code); err != nil {
			log.Print("security event persistence unavailable")
		}
	})
}
