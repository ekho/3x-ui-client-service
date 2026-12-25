// Package xui adapts the 3x-ui clients API. Errors never contain tokens,
// upstream response bodies, personal URLs or account identifiers.
package xui

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/ekho/3x-ui-client-service/internal/model"
)

var (
	ErrMissing     = errors.New("subscription absent from complete panel search")
	ErrUnavailable = errors.New("panel unavailable or invalid response")
	ErrConflict    = errors.New("panel record ambiguous or changed")
	ErrInvalid     = errors.New("invalid panel configuration or parameter")
	keyPattern     = regexp.MustCompile(`^[A-Za-z0-9_@-]{4,64}$`)
)

type Client struct {
	base  string
	token string
	http  *http.Client
}

var _ model.Panel = (*Client)(nil)

// New accepts a URL including the panel's optional web prefix, without /panel/api.
// Use HTTPS outside an isolated network. No redirects or cookie-based fallback.
func New(baseURL, token string, hc *http.Client) (*Client, error) {
	u, err := url.Parse(baseURL)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.ContainsAny(u.Path, "\\\r\n") || token == "" || strings.ContainsAny(token, " \r\n\t") {
		return nil, ErrInvalid
	}
	for part := range strings.SplitSeq(u.Path, "/") {
		if part == "." || part == ".." {
			return nil, ErrInvalid
		}
	}
	client := &http.Client{Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	if hc != nil {
		client.Transport = hc.Transport
		if hc.Timeout > 0 {
			client.Timeout = hc.Timeout
		}
	}
	return &Client{strings.TrimRight(u.String(), "/") + "/panel/api/", token, client}, nil
}

func (c *Client) request(ctx context.Context, method, path string, body, into any) error {
	return c.master(ctx, method, "clients/"+path, body, into)
}

func (c *Client) master(ctx context.Context, method, path string, body, into any) error {
	var b io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return ErrInvalid
		}
		b = bytes.NewReader(data)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, b)
	if err != nil {
		return ErrInvalid
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	res, err := c.http.Do(req)
	if err != nil {
		return ErrUnavailable
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusOK {
		return ErrUnavailable
	}
	const maxSize = 8 << 20
	data, err := io.ReadAll(io.LimitReader(res.Body, maxSize+1))
	var reply struct {
		Success bool
		Obj     json.RawMessage
	}
	if err != nil || len(data) > maxSize || json.Unmarshal(data, &reply) != nil || !reply.Success {
		return ErrUnavailable
	}
	if into != nil && (bytes.Equal(reply.Obj, []byte("null")) || json.Unmarshal(reply.Obj, into) != nil) {
		return ErrUnavailable
	}
	return nil
}

func validEmail(s string) bool {
	if strings.TrimSpace(s) == "" || len(s) > 512 || s == "." || s == ".." || strings.ContainsAny(s, "/\\%") {
		return false
	}
	for _, r := range s {
		if r < 32 || r == 127 {
			return false
		}
	}
	return true
}

type record struct {
	ID                                                           int64
	Email, SubID, UUID, Group                                    string
	CreatedAt, ExpiryTime, Up, Down, TotalGB, LimitHWID, LimitIP int64
	Enable                                                       *bool
}
type detail struct {
	Client      json.RawMessage
	UsedTraffic *int64
	InboundIDs  []int64
}

func (c *Client) read(ctx context.Context, email string) (model.Client, detail, error) {
	var d detail
	if !validEmail(email) {
		return model.Client{}, d, ErrInvalid
	}
	if err := c.request(ctx, http.MethodGet, "get/"+url.PathEscape(email), nil, &d); err != nil {
		return model.Client{}, d, err
	}
	var v record
	if json.Unmarshal(d.Client, &v) != nil || v.Email != email || v.ID <= 0 || v.Enable == nil || v.Up < 0 || v.Down < 0 || v.TotalGB < 0 {
		return model.Client{}, d, ErrUnavailable
	}
	// This panel version may only provide aggregate usage. Never infer separate
	// traffic directions from this aggregate in the UI.
	if d.UsedTraffic != nil {
		if *d.UsedTraffic < 0 {
			return model.Client{}, d, ErrUnavailable
		}
		if v.Up+v.Down != *d.UsedTraffic {
			v.Up, v.Down = 0, *d.UsedTraffic
		}
	}
	return model.Client{ID: v.ID, Email: v.Email, SubID: v.SubID, UUID: v.UUID, Group: v.Group, Enabled: *v.Enable, CreatedAt: v.CreatedAt, Expiry: v.ExpiryTime, Upload: v.Up, Download: v.Down, Total: v.TotalGB, LimitHWID: v.LimitHWID, LimitIP: v.LimitIP}, d, nil
}
func (c *Client) Get(ctx context.Context, email string) (model.Client, error) {
	v, _, err := c.read(ctx, email)
	return v, err
}

type summary struct {
	Email, SubID string
	CreatedAt    int64
}
type page struct {
	Items           []summary
	Total, Filtered *int
	Page, PageSize  int
}

// A failed or partial inventory is never equivalent to zero subscriptions.
// The paged view omits numeric IDs. Match a detail read to every selected row.
func (c *Client) search(ctx context.Context, key string) ([]summary, error) {
	const size = 200
	seen := map[string]bool{}
	expected, total := -1, -1
	var rows []summary
	for n := 1; ; n++ {
		q := url.Values{"page": {strconv.Itoa(n)}, "pageSize": {strconv.Itoa(size)}}
		if key != "" {
			q.Set("search", key)
		}
		var p page
		if err := c.request(ctx, http.MethodGet, "list/paged?"+q.Encode(), nil, &p); err != nil {
			return nil, err
		}
		if p.Items == nil || p.Total == nil || p.Filtered == nil || p.Page != n || p.PageSize != size || *p.Filtered < 0 || *p.Total < *p.Filtered || (key == "" && *p.Total != *p.Filtered) {
			return nil, ErrUnavailable
		}
		if n == 1 {
			expected, total = *p.Filtered, *p.Total
		}
		if expected != *p.Filtered || total != *p.Total || len(p.Items) != min(size, expected-len(seen)) {
			return nil, ErrUnavailable
		}
		for _, row := range p.Items {
			if !validEmail(row.Email) || seen[row.Email] {
				return nil, ErrConflict
			}
			seen[row.Email] = true
			if key == "" || row.SubID == key {
				rows = append(rows, row)
			}
		}
		if len(seen) == expected {
			return rows, nil
		}
	}
}

func (c *Client) hydrate(ctx context.Context, r summary) (model.Client, error) {
	client, err := c.Get(ctx, r.Email)
	if err != nil {
		return model.Client{}, err
	}
	if client.SubID != r.SubID || client.CreatedAt != r.CreatedAt {
		return model.Client{}, ErrConflict
	}
	return client, nil
}
func (c *Client) List(ctx context.Context) ([]model.Client, error) {
	rows, err := c.search(ctx, "")
	if err != nil {
		return nil, err
	}
	result := make([]model.Client, 0, len(rows))
	ids := map[int64]bool{}
	for _, r := range rows {
		v, err := c.hydrate(ctx, r)
		if err != nil {
			return nil, err
		}
		if ids[v.ID] {
			return nil, ErrConflict
		}
		ids[v.ID] = true
		result = append(result, v)
	}
	return result, nil
}

// Resolve returns disabled records too. The caller must enforce eligibility.
func (c *Client) Resolve(ctx context.Context, key string) (model.Client, error) {
	if !keyPattern.MatchString(key) {
		return model.Client{}, ErrInvalid
	}
	rows, err := c.search(ctx, key)
	if err != nil {
		return model.Client{}, err
	}
	if len(rows) == 0 {
		return model.Client{}, ErrMissing
	}
	if len(rows) != 1 {
		return model.Client{}, ErrConflict
	}
	return c.hydrate(ctx, rows[0])
}

func (c *Client) Devices(ctx context.Context, email string) ([]model.Device, error) {
	if !validEmail(email) {
		return nil, ErrInvalid
	}
	var rows []struct {
		ID, FirstSeen, LastSeen                       int64
		Fingerprint, UserAgent, DeviceOs, DeviceModel string
		Blocked                                       *bool
	}
	if err := c.request(ctx, http.MethodPost, "hwids/"+url.PathEscape(email), nil, &rows); err != nil {
		return nil, err
	}
	result := make([]model.Device, 0, len(rows))
	seen := map[int64]bool{}
	for _, r := range rows {
		if r.ID <= 0 || r.Blocked == nil || seen[r.ID] {
			return nil, ErrUnavailable
		}
		seen[r.ID] = true
		app := ""
		ua := strings.ToLower(r.UserAgent)
		switch {
		case strings.Contains(ua, "happ"):
			app = "Happ"
		case strings.Contains(ua, "incy"):
			app = "INCY"
		}
		result = append(result, model.Device{ID: r.ID, FirstSeen: r.FirstSeen, LastSeen: r.LastSeen, Fingerprint: r.Fingerprint, App: app, OS: r.DeviceOs, Model: r.DeviceModel, Blocked: *r.Blocked})
	}
	return result, nil
}

// Unlink can address a single registration only. Recheck administrative block
// status even when a caller has already selected the device.
func (c *Client) Unlink(ctx context.Context, email string, id int64) error {
	if id <= 0 {
		return ErrInvalid
	}
	rows, err := c.Devices(ctx, email)
	if err != nil {
		return err
	}
	for _, v := range rows {
		if v.ID == id && !v.Blocked {
			return c.request(ctx, http.MethodDelete, "hwids/"+url.PathEscape(email)+"/"+strconv.FormatInt(id, 10), nil, nil)
		}
	}
	return ErrConflict
}

// SetDeviceBlocked uses the v3.13 administrative endpoint only. A stale
// registration must never be treated as permission to edit its replacement.
func (c *Client) SetDeviceBlocked(ctx context.Context, owner model.Client, selected model.Device, blocked bool) error {
	if selected.ID <= 0 || selected.Fingerprint == "" || selected.FirstSeen <= 0 || owner.ID <= 0 {
		return ErrInvalid
	}
	current, err := c.Get(ctx, owner.Email)
	if err != nil {
		return err
	}
	if current.ID != owner.ID || current.CreatedAt != owner.CreatedAt || current.SubID != owner.SubID || current.UUID != owner.UUID {
		return ErrConflict
	}
	check := func(expected bool) error {
		rows, err := c.Devices(ctx, owner.Email)
		if err != nil {
			return err
		}
		for _, d := range rows {
			if d.ID == selected.ID && d.FirstSeen == selected.FirstSeen && d.Fingerprint == selected.Fingerprint && d.Blocked == expected {
				return nil
			}
		}
		return ErrConflict
	}
	if err = check(selected.Blocked); err != nil || selected.Blocked == blocked {
		return err
	}
	path := "hwids/" + url.PathEscape(owner.Email) + "/" + strconv.FormatInt(selected.ID, 10) + "/block"
	if err = c.request(ctx, http.MethodPost, path, map[string]bool{"blocked": blocked}, nil); err != nil {
		return err
	}
	return check(blocked)
}
