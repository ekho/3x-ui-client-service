// Package devices exposes the authenticated device list and individual actions.
// Mount behind the service's same-origin middleware. No raw HWIDs, panel IDs or
// credentials are returned to clients.
package devices

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/ekho/3x-ui-client-service/internal/model"
)

// UserBlocking is optional. Only adapters that distinguish user and admin
// blocks and enforce ownership at write time may implement this capability.
type UserBlocking interface {
	UserBlocked(context.Context, model.Client, model.Device) (bool, error)
	SetUserBlocked(context.Context, model.Client, model.Device, bool) error
}

// RotationGuard serializes device operations with a subscription reissue.
type RotationGuard struct {
	Lock    func(string) func()
	Pending func(context.Context, *sql.DB, string) (bool, error)
}

type service struct {
	db       *sql.DB
	panel    model.Panel
	sessions model.Sessions
	live     func(context.Context, string) (model.Client, error)
	key      []byte
	guard    RotationGuard
}

func New(db *sql.DB, panel model.Panel, sessions model.Sessions, live func(context.Context, string) (model.Client, error), key []byte, guards ...RotationGuard) (http.Handler, error) {
	if db == nil || panel == nil || sessions == nil || live == nil || len(key) < 32 || len(guards) > 1 {
		return nil, errors.New("invalid device configuration")
	}
	s := &service{db: db, panel: panel, sessions: sessions, live: live, key: append([]byte(nil), key...)}
	if len(guards) > 0 {
		s.guard = guards[0]
		if s.guard.Lock == nil || s.guard.Pending == nil {
			return nil, errors.New("incomplete device rotation guard")
		}
	}
	return s, nil
}

func OnLifecycle(ctx context.Context, tx *sql.Tx, id, event string) error {
	if event != "deleted" && event != "rotated" {
		return nil
	}
	_, err := tx.ExecContext(ctx, "DELETE FROM device_names WHERE account_id=$1", id)
	return err
}

type item struct {
	Ref      string `json:"ref"`
	Name     string `json:"name"`
	App      string `json:"app"`
	OS       string `json:"os"`
	Model    string `json:"model"`
	LastSeen int64  `json:"lastSeen"`
	Blocked  bool   `json:"blocked"`
	binding  string
	device   model.Device
}
type list struct {
	Devices  []item `json:"devices"`
	Limit    int64  `json:"limit"`
	CanBlock bool   `json:"canBlock"`
}

func (s *service) names(ctx context.Context, id string) (map[string]string, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT binding_hash,nickname FROM device_names WHERE account_id=$1", id)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	names := map[string]string{}
	for rows.Next() {
		var h, n string
		if err := rows.Scan(&h, &n); err != nil {
			return nil, err
		}
		names[h] = n
	}
	return names, rows.Err()
}

func (s *service) load(ctx context.Context, id string, c model.Client) (list, error) {
	return s.registrations(ctx, id, c, false)
}

func (s *service) registrations(ctx context.Context, id string, c model.Client, admin bool) (list, error) {
	rows, err := s.panel.Devices(ctx, c.Email)
	if err != nil {
		return list{}, err
	}
	names, err := s.names(ctx, id)
	if err != nil {
		return list{}, err
	}
	blocker, canBlock := s.panel.(UserBlocking)
	out := list{Devices: []item{}, Limit: c.LimitHWID, CanBlock: canBlock}
	seen := make(map[int64]bool)
	for _, d := range rows {
		if d.ID <= 0 || seen[d.ID] {
			return list{}, errors.New("ambiguous device identity")
		}
		seen[d.ID] = true
		if d.Blocked && !admin {
			if !canBlock {
				continue
			}
			owned, err := blocker.UserBlocked(ctx, c, d)
			if err != nil {
				return list{}, err
			}
			if !owned {
				continue
			}
		}
		// The private name key identifies this registration, not a row number
		// that can be reused. Public references additionally expire on reissue.
		h := sha256.Sum256([]byte(fmt.Sprintf("%d:%d:%d:%s", c.ID, d.ID, d.FirstSeen, d.Fingerprint)))
		binding := hex.EncodeToString(h[:])
		mac := hmac.New(sha256.New, s.key)
		_, _ = fmt.Fprintf(mac, "device:v1:%s:%s:%t:%s", id, binding, d.Blocked, c.SubID)
		app := ""
		switch {
		case strings.Contains(strings.ToLower(d.App), "happ"):
			app = "Happ"
		case strings.Contains(strings.ToLower(d.App), "incy"):
			app = "INCY"
		}
		last := d.LastSeen
		if last > 1e11 {
			last /= 1000
		}
		out.Devices = append(out.Devices, item{Ref: hex.EncodeToString(mac.Sum(nil)), Name: names[binding], App: app, OS: d.OS, Model: d.Model, LastSeen: last, Blocked: d.Blocked, binding: binding, device: d})
	}
	return out, nil
}

type command struct {
	Ref  string  `json:"ref"`
	Name *string `json:"name"`
}

func parse(w http.ResponseWriter, r *http.Request, action string) (command, bool) {
	var cmd command
	ct, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || ct != "application/json" {
		return cmd, false
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2048))
	dec.DisallowUnknownFields()
	if dec.Decode(&cmd) != nil || dec.Decode(new(any)) != io.EOF || len(cmd.Ref) != 64 {
		return cmd, false
	}
	if action != "rename" {
		return cmd, cmd.Name == nil
	}
	if cmd.Name == nil {
		return cmd, false
	}
	name := strings.TrimSpace(*cmd.Name)
	if !validName(name) {
		return cmd, false
	}
	cmd.Name = &name
	return cmd, true
}

func validName(name string) bool {
	return utf8.RuneCountInString(name) <= 64 && strings.IndexFunc(name, func(r rune) bool { return unicode.IsControl(r) || unicode.In(r, unicode.Cf) }) < 0
}

func (s *service) apply(ctx context.Context, id string, c model.Client, action string, cmd command, current list) int {
	for _, row := range current.Devices {
		if !hmac.Equal([]byte(row.Ref), []byte(cmd.Ref)) {
			continue
		}
		if row.Blocked != (action == "unblock") {
			return http.StatusConflict
		}
		switch action {
		case "block", "unblock":
			b, ok := s.panel.(UserBlocking)
			if !ok {
				return http.StatusNotImplemented
			}
			if b.SetUserBlocked(ctx, c, row.device, action == "block") != nil {
				return http.StatusBadGateway
			}
			return 0
		case "unlink":
			if s.panel.Unlink(ctx, c.Email, row.device.ID) != nil {
				return http.StatusBadGateway
			}
		case "rename":
			if *cmd.Name != "" {
				_, err := s.db.ExecContext(ctx, `INSERT INTO device_names(account_id,binding_hash,nickname) VALUES ($1,$2,$3)
 ON CONFLICT(account_id,binding_hash) DO UPDATE SET nickname=excluded.nickname`, id, row.binding, *cmd.Name)
				if err != nil {
					return http.StatusServiceUnavailable
				}
				return 0
			}
		}
		if _, err := s.db.ExecContext(ctx, "DELETE FROM device_names WHERE account_id=$1 AND binding_hash=$2", id, row.binding); err != nil {
			return http.StatusServiceUnavailable
		}
		return 0
	}
	return http.StatusConflict
}

func (s *service) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("Content-Type", "application/json")
	action := strings.TrimPrefix(r.URL.Path, "/api/devices")
	var cmd command
	switch action {
	case "":
		if r.Method != "GET" {
			w.WriteHeader(405)
			return
		}
	case "/rename", "/unlink", "/block", "/unblock":
		action = action[1:]
		if r.Method != "POST" {
			w.WriteHeader(405)
			return
		}
		var ok bool
		if cmd, ok = parse(w, r, action); !ok {
			w.WriteHeader(400)
			return
		}
	default:
		w.WriteHeader(404)
		return
	}
	cookie, err := r.Cookie("cs_session")
	if err != nil || cookie.Value == "" {
		w.WriteHeader(401)
		return
	}
	ctx := r.Context()
	user, err := s.sessions.Verify(ctx, cookie.Value)
	if err != nil || user.AccountID == "" {
		w.WriteHeader(401)
		return
	}
	id := user.AccountID
	if s.guard.Lock != nil {
		unlock := s.guard.Lock(id)
		defer unlock()
		pending, err := s.guard.Pending(ctx, s.db, id)
		if err != nil || pending {
			w.WriteHeader(503)
			return
		}
		// A reissue may have revoked this session while we waited.
		user, err = s.sessions.Verify(ctx, cookie.Value)
		if err != nil || user.AccountID != id {
			w.WriteHeader(401)
			return
		}
	}
	if action != "" {
		age := time.Since(user.ConfirmedAt)
		if age < 0 || age > 5*time.Minute {
			w.WriteHeader(403)
			return
		}
	}
	c, err := s.live(ctx, id)
	if err != nil || !c.Enabled || c.ID <= 0 || c.Email == "" || c.SubID == "" {
		w.WriteHeader(403)
		return
	}
	current, err := s.load(ctx, id, c)
	if err != nil {
		w.WriteHeader(502)
		return
	}
	if action != "" {
		if status := s.apply(ctx, id, c, action, cmd, current); status != 0 {
			w.WriteHeader(status)
			return
		}
		current, err = s.load(ctx, id, c)
		if err != nil {
			w.WriteHeader(502)
			return
		}
	}
	_ = json.NewEncoder(w).Encode(current)
}
