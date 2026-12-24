package xui

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"slices"

	"github.com/ekho/3x-ui-client-service/internal/model"
)

var (
	uuidPattern   = regexp.MustCompile(`^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$`)
	newKeyPattern = regexp.MustCompile(`^[a-f0-9]{32,64}$`)
)

// VerifyLink checks the master only. Node synchronization is a separate step.
func (c *Client) VerifyLink(ctx context.Context, key string) error {
	_, err := c.Resolve(ctx, key)
	if errors.Is(err, ErrMissing) {
		return nil
	}
	if err == nil {
		return ErrConflict
	}
	return err
}
func (c *Client) ReplaceLink(ctx context.Context, before model.Client, key string) error {
	if !newKeyPattern.MatchString(key) || key == before.SubID {
		return ErrInvalid
	}
	if err := c.VerifyLink(ctx, key); err != nil {
		return err
	}
	return c.replace(ctx, before, key, before.UUID, before.Enabled)
}
func (c *Client) ReplaceKeys(ctx context.Context, before model.Client, uuid string) error {
	if !uuidPattern.MatchString(uuid) || uuid == before.UUID {
		return ErrInvalid
	}
	return c.replace(ctx, before, before.SubID, uuid, before.Enabled)
}

// SetEnabled changes only the enable flag of a freshly revalidated record.
func (c *Client) SetEnabled(ctx context.Context, before model.Client, enabled bool) error {
	return c.replace(ctx, before, before.SubID, before.UUID, enabled)
}

func sameSettings(a, b model.Client) bool {
	a.Download, a.Upload, b.Download, b.Upload = 0, 0, 0, 0
	return a == b
}

// clients/update replaces the whole DTO. Preserve fields not managed here,
// including unknown panel extensions, without converting integers to floats.
// No write retries: callers must reconcile ambiguous results through Get.
func (c *Client) replace(ctx context.Context, before model.Client, key, uuid string, enabled bool) error {
	current, details, err := c.read(ctx, before.Email)
	if err != nil {
		return err
	}
	if current.UUID == "" || current.SubID == "" || !sameSettings(current, before) {
		return ErrConflict
	}
	body, err := updateBody(details)
	if err != nil {
		return err
	}
	for _, k := range []string{"up", "down", "created_at", "updated_at", "createdAt", "updatedAt", "uuid"} {
		delete(body, k)
	}
	for _, k := range []string{"allowedIPs", "forwardedPorts"} {
		if string(body[k]) == `""` {
			delete(body, k)
		}
	}
	body["enable"], _ = json.Marshal(enabled)
	body["subId"], _ = json.Marshal(key)
	body["id"], _ = json.Marshal(uuid)
	protocols := []string{"auth", "password", "secret"}
	for _, k := range protocols {
		var value string
		if raw, ok := body[k]; ok && json.Unmarshal(raw, &value) != nil {
			return ErrUnavailable
		}
		if value != "" && uuid != before.UUID {
			var b [32]byte
			rand.Read(b[:])
			body[k], _ = json.Marshal(hex.EncodeToString(b[:]))
		}
	}
	if err := c.request(ctx, http.MethodPost, "update/"+url.PathEscape(before.Email), body, nil); err != nil {
		return err
	}
	got, fresh, err := c.read(ctx, before.Email)
	if err != nil {
		return err
	}
	current.SubID, current.UUID, current.Enabled = key, uuid, enabled
	if !sameSettings(got, current) || !slices.Equal(details.InboundIDs, fresh.InboundIDs) {
		return ErrConflict
	}
	var readback map[string]json.RawMessage
	if json.Unmarshal(fresh.Client, &readback) != nil {
		return ErrUnavailable
	}
	for _, k := range protocols {
		if string(body[k]) != string(readback[k]) {
			return ErrConflict
		}
	}
	return nil
}

func updateBody(details detail) (map[string]json.RawMessage, error) {
	var body map[string]json.RawMessage
	if json.Unmarshal(details.Client, &body) != nil {
		return nil, ErrUnavailable
	}
	// This adapter cannot rotate WireGuard per-device credentials. Do not start
	// a partial replacement when the record includes them.
	for _, k := range []string{"privateKey", "publicKey", "preSharedKey", "wireguardDevices"} {
		switch string(body[k]) {
		case "", "null", `""`, "[]":
		default:
			return nil, ErrConflict
		}
	}
	return body, nil
}
