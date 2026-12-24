// Package support mediates the browser/n8n boundary. The browser never supplies
// workflow credentials, history identifiers or authorization metadata.
package support

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/ekho/3x-ui-client-service/internal/model"
)

type ChatLimiter interface {
	ChatDialog(*http.Request, string, string, bool) (func(), int, int)
}
type Config struct {
	URL, Username, Password      string
	ContractV1                   bool
	TicketKey, PreviousTicketKey []byte
	PreviousUntil                time.Time
	Lookup                       model.Lookup
	Sessions                     model.Sessions
	Resolve                      func(context.Context, string) (model.Client, error)
	Check                        func(context.Context, string) error
	Limit                        ChatLimiter
}
type Service struct {
	db     *sql.DB
	cfg    Config
	client *http.Client
}

func New(db *sql.DB, cfg Config) (*Service, error) {
	u, e := url.Parse(cfg.URL)
	if len(cfg.PreviousTicketKey) > 0 && (len(cfg.PreviousTicketKey) < 32 || cfg.PreviousUntil.IsZero() || cfg.PreviousUntil.After(time.Now().Add(time.Hour))) {
		return nil, errors.New("invalid support rotation window")
	}
	if !cfg.ContractV1 || e != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Fragment != "" ||
		cfg.Username == "" || strings.Contains(cfg.Username, ":") || cfg.Password == "" || len(cfg.TicketKey) < 32 ||
		db == nil || cfg.Lookup == nil || cfg.Check == nil || cfg.Resolve == nil || cfg.Sessions == nil || cfg.Limit == nil {
		return nil, errors.New("support requires a verified v1 workflow, HTTPS credentials and all access controls")
	}
	return &Service{db: db, cfg: cfg, client: &http.Client{Timeout: 30 * time.Second, CheckRedirect: noRedirect}}, nil
}
func noRedirect(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

const (
	temporary  = "temporary"
	appendOnly = "append"
	full       = "full"
	contract   = "support.v1"
	send       = "sendMessage"
	history    = "loadPreviousSession"
)

type input struct {
	Key       string `json:"key,omitempty"`
	Account   string `json:"account,omitempty"`
	Context   string `json:"context,omitempty"`
	Action    string `json:"action"`
	ChatInput string `json:"chatInput,omitempty"`
}
type message struct {
	Role            string `json:"role"`
	Text            string `json:"text"`
	Unauthenticated bool   `json:"unauthenticated,omitempty"`
}
type response struct {
	Mode     string    `json:"mode"`
	Context  string    `json:"context,omitempty"`
	Output   string    `json:"output,omitempty"`
	Messages []message `json:"messages,omitempty"`
}
type request struct {
	Contract  string `json:"contract"`
	Action    string `json:"action"`
	Mode      string `json:"mode,omitempty"`
	SessionID string `json:"sessionId,omitempty"`
	HistoryID string `json:"historyId,omitempty"`
	ChatInput string `json:"chatInput,omitempty"`
}
type reply struct {
	Contract string    `json:"contract"`
	Mode     string    `json:"mode,omitempty"`
	Deleted  bool      `json:"deleted,omitempty"`
	Output   string    `json:"output,omitempty"`
	Messages []message `json:"messages,omitempty"`
}
type access struct{ mode, account, session, historyID, linkHash string }

func digest(key string) string {
	sum := sha256.Sum256([]byte(key))
	return hex.EncodeToString(sum[:])
}

func (s *Service) authorize(r *http.Request, in input) (access, bool) {
	ctx := r.Context()
	var a model.Account
	var err error
	switch {
	case in.Key != "":
		c, e := s.cfg.Resolve(ctx, in.Key)
		if e != nil || c.SubID != in.Key || c.ID <= 0 {
			return access{}, false
		}
		a, err = s.cfg.Lookup.ByClient(ctx, c.ID)
		if err != nil || a.ClientID != c.ID || a.SubIDHash != digest(in.Key) {
			return access{}, false
		}
	case in.Account != "":
		a, err = s.cfg.Lookup.ByID(ctx, in.Account)
		if err != nil || a.ID != in.Account {
			return access{}, false
		}
	default:
		return access{mode: temporary}, true
	}
	if a.ID == "" || s.cfg.Check(ctx, a.ID) != nil {
		return access{}, false
	}
	if a.State == "pending" && in.Key != "" {
		return access{mode: temporary, account: a.ID}, true
	}
	if a.State != "active" {
		return access{}, false
	}
	acc := access{mode: appendOnly, account: a.ID, linkHash: a.SubIDHash}
	if cookie, e := r.Cookie("cs_session"); e == nil && cookie.Value != "" {
		id, e := s.cfg.Sessions.Verify(ctx, cookie.Value)
		if e == nil && id.AccountID == a.ID && id.SessionID != "" {
			acc.mode = full
			acc.session = id.SessionID
		}
	}
	if in.Account != "" && acc.mode != full {
		return access{}, false
	}
	if err = s.db.QueryRowContext(ctx, "SELECT chat_id FROM accounts WHERE id=$1 AND state='active'", a.ID).Scan(&acc.historyID); err != nil || acc.historyID == "" {
		return access{}, false
	}
	return acc, true
}

// The signed handle only selects an ephemeral conversation, never a history.
// Binding it to the browser's current access prevents replay across sign-outs.
func (s *Service) ticket(acc access, key, token string) (string, string, bool) {
	now := time.Now().Unix()
	issue := token == ""
	if issue {
		token = strconv.FormatInt(now+3600, 10) + "." + rand.Text() + "."
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 || len(parts[1]) != 26 {
		return "", "", false
	}
	until, e := strconv.ParseInt(parts[0], 10, 64)
	if e != nil || until <= now || until > now+3600 {
		return "", "", false
	}
	payload, _ := json.Marshal([]string{contract, parts[0], parts[1], acc.mode, acc.account, acc.session, acc.linkHash, digest(key)})
	sign := func(secret []byte) string {
		mac := hmac.New(sha256.New, secret)
		mac.Write(payload)
		return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	}
	sig := sign(s.cfg.TicketKey)
	if issue {
		token += sig
	} else if !hmac.Equal([]byte(sig), []byte(parts[2])) {
		if len(s.cfg.PreviousTicketKey) == 0 || !time.Now().Before(s.cfg.PreviousUntil) || !hmac.Equal([]byte(sign(s.cfg.PreviousTicketKey)), []byte(parts[2])) {
			return "", "", false
		}
	}
	return token, digest(token), true
}

func (s *Service) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "private, no-store")
	if r.URL.Path != "/api/support/chat" {
		w.WriteHeader(404)
		return
	}
	if r.Method != http.MethodPost {
		w.WriteHeader(405)
		return
	}
	if media, _, e := mime.ParseMediaType(r.Header.Get("Content-Type")); e != nil || media != "application/json" {
		w.WriteHeader(415)
		return
	}
	var in input
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10))
	d.DisallowUnknownFields()
	if d.Decode(&in) != nil || d.Decode(&struct{}{}) != io.EOF ||
		(in.Action != send && in.Action != history) || (in.Account != "" && in.Key != "") ||
		len(in.Key) > 64 || len(in.Account) > 32 ||
		(in.Action == send && strings.TrimSpace(in.ChatInput) == "") || (in.Action == history && in.ChatInput != "") {
		w.WriteHeader(400)
		return
	}
	acc, ok := s.authorize(r, in)
	if !ok {
		w.WriteHeader(403)
		return
	}
	ticket, session, ok := s.ticket(acc, in.Key, in.Context)
	if !ok {
		w.WriteHeader(403)
		return
	}
	if acc.mode == full {
		session = acc.historyID
	}
	done, status, delay := s.cfg.Limit.ChatDialog(r, acc.account, session, in.Action == send)
	if status != 0 {
		w.Header().Set("Retry-After", strconv.Itoa(delay))
		w.WriteHeader(status)
		return
	}
	defer done()
	out := response{Mode: acc.mode, Context: ticket}
	if in.Action == send || acc.mode == full {
		result, e := s.call(r.Context(), request{Contract: contract, Action: in.Action, Mode: acc.mode, SessionID: session, HistoryID: acc.historyID, ChatInput: in.ChatInput})
		if e != nil || result.Mode != acc.mode || result.Deleted {
			w.WriteHeader(502)
			return
		}
		if in.Action == history {
			for _, m := range result.Messages {
				if m.Role != "user" && m.Role != "assistant" {
					w.WriteHeader(502)
					return
				}
			}
			out.Messages = result.Messages
		} else {
			if result.Output == "" || len(result.Messages) > 0 {
				w.WriteHeader(502)
				return
			}
			out.Output = result.Output
		}
		if acc.mode == full {
			current, valid := s.authorize(r, in)
			if !valid || current != acc {
				w.WriteHeader(403)
				return
			}
		}
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(out)
}

var errWorkflow = errors.New("support workflow unavailable or incompatible")

func (s *Service) call(ctx context.Context, data request) (reply, error) {
	body, err := json.Marshal(data)
	if err != nil {
		return reply{}, errWorkflow
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.cfg.URL, bytes.NewReader(body))
	if err != nil {
		return reply{}, errWorkflow
	}
	req.Header.Set("Content-Type", "application/json")
	req.SetBasicAuth(s.cfg.Username, s.cfg.Password)
	res, err := s.client.Do(req)
	if err != nil {
		return reply{}, errWorkflow
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusOK {
		return reply{}, errWorkflow
	}
	raw, err := io.ReadAll(io.LimitReader(res.Body, (1<<20)+1))
	var result reply
	if err != nil || len(raw) > 1<<20 || json.Unmarshal(raw, &result) != nil || result.Contract != contract {
		return reply{}, errWorkflow
	}
	return result, nil
}

// Lifecycle queues history erasure in the same transaction as account deletion.
func Lifecycle(ctx context.Context, tx *sql.Tx, id, event string) error {
	if event != "deleted" {
		return nil
	}
	_, err := tx.ExecContext(ctx, "INSERT INTO support_deletions(chat_id) SELECT chat_id FROM accounts WHERE id=$1 ON CONFLICT(chat_id) DO NOTHING", id)
	return err
}

// Flush retries idempotent deletes. A missing acknowledgement leaves the
// opaque ID queued; no network calls run inside a database transaction.
func (s *Service) Flush(ctx context.Context) error {
	rows, e := s.db.QueryContext(ctx, "SELECT chat_id FROM support_deletions ORDER BY chat_id LIMIT 100")
	if e != nil {
		return e
	}
	var ids []string
	for rows.Next() {
		var id string
		if e = rows.Scan(&id); e != nil {
			_ = rows.Close()
			return e
		}
		ids = append(ids, id)
	}
	_ = rows.Close()
	if e = rows.Err(); e != nil {
		return e
	}
	var failed bool
	for _, id := range ids {
		result, e := s.call(ctx, request{Contract: contract, Action: "deleteHistory", HistoryID: id})
		if e != nil || !result.Deleted {
			failed = true
			continue
		}
		if _, e = s.db.ExecContext(ctx, "DELETE FROM support_deletions WHERE chat_id=$1", id); e != nil {
			return e
		}
	}
	if failed {
		return errWorkflow
	}
	return nil
}
