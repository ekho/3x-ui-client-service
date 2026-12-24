package xui

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"strconv"
	"time"

	"github.com/ekho/3x-ui-client-service/internal/model"
)

// Only the master is contacted. A fresh, clean node report is evidence of
// synchronization, not proof of a protocol-level connection refusal.
type node struct {
	ID                int64
	GUID              string
	Status, XrayState string
	ConfigDirty       *bool
	LastHeartbeat     int64
}

func (n node) ready(after int64) bool {
	return n.Status == "online" && n.XrayState == "running" && n.ConfigDirty != nil && !*n.ConfigDirty && n.LastHeartbeat > after && n.LastHeartbeat <= time.Now().Unix()
}

type assignment struct {
	NodeID    int64
	GUID      string
	Protocol  string
	Heartbeat int64
}
type snapshot struct {
	ClientID    int64
	CreatedAt   int64
	Captured    int64
	Inputs      map[int64]assignment
	Credentials map[string][32]byte
}

func (c *Client) snapshot(ctx context.Context, expected model.Client) (snapshot, map[int64]node, int64, error) {
	var p snapshot
	actual, details, err := c.read(ctx, expected.Email)
	if err != nil {
		return p, nil, 0, err
	}
	if !sameSettings(actual, expected) || actual.SubID == "" || actual.UUID == "" || len(details.InboundIDs) == 0 {
		return p, nil, 0, ErrConflict
	}
	body, err := updateBody(details)
	if err != nil {
		return p, nil, 0, err
	}
	p.ClientID, p.CreatedAt = actual.ID, actual.CreatedAt
	p.Credentials = make(map[string][32]byte)
	for _, key := range []string{"password", "auth", "secret"} {
		var v string
		if raw, ok := body[key]; ok && json.Unmarshal(raw, &v) != nil {
			return p, nil, 0, ErrUnavailable
		}
		if v != "" {
			p.Credentials[key] = sha256.Sum256([]byte(v))
		}
	}
	var updated int64
	if raw, ok := body["updatedAt"]; ok && json.Unmarshal(raw, &updated) != nil {
		return p, nil, 0, ErrUnavailable
	}
	if updated > 1e12 {
		updated /= 1000
	}
	var list []struct {
		ID, NodeID int64
		Protocol   string
	}
	if err = c.master(ctx, http.MethodGet, "inbounds/list", nil, &list); err != nil {
		return p, nil, 0, err
	}
	var status []node
	if err = c.master(ctx, http.MethodGet, "nodes/list", nil, &status); err != nil {
		return p, nil, 0, err
	}
	nodes := make(map[int64]node)
	for _, n := range status {
		if n.ID <= 0 || nodes[n.ID].ID != 0 {
			return p, nil, 0, ErrConflict
		}
		nodes[n.ID] = n
	}
	p.Inputs = make(map[int64]assignment)
	for _, id := range details.InboundIDs {
		if _, dup := p.Inputs[id]; dup || id <= 0 {
			return p, nil, 0, ErrConflict
		}
		p.Inputs[id] = assignment{}
	}
	for _, i := range list {
		old, needed := p.Inputs[i.ID]
		if !needed {
			continue
		}
		// A local or ambiguous listener has no observable remote heartbeat.
		if old.NodeID != 0 || i.NodeID <= 0 || i.Protocol == "" {
			return p, nil, 0, ErrConflict
		}
		n := nodes[i.NodeID]
		p.Inputs[i.ID] = assignment{i.NodeID, n.GUID, i.Protocol, n.LastHeartbeat}
	}
	p.Captured = time.Now().Unix()
	return p, nodes, updated, nil
}

func (c *Client) Preflight(ctx context.Context, cl model.Client) ([]byte, error) {
	return c.preflight(ctx, cl, false)
}

// EmergencyPreflight allows known offline nodes but does not guess membership.
func (c *Client) EmergencyPreflight(ctx context.Context, cl model.Client) ([]byte, error) {
	return c.preflight(ctx, cl, true)
}

func (c *Client) preflight(ctx context.Context, cl model.Client, emergency bool) ([]byte, error) {
	p, nodes, _, err := c.snapshot(ctx, cl)
	if err != nil {
		return nil, err
	}
	for _, a := range p.Inputs {
		if a.NodeID <= 0 || a.GUID == "" {
			return nil, ErrConflict
		}
		if !emergency && !nodes[a.NodeID].ready(0) {
			return nil, ErrUnavailable
		}
	}
	return json.Marshal(p)
}

// Grant exclusions only for a strict subset of the original master nodes.
// Numeric IDs are stable for the operation and must be canonical decimals.
func (p snapshot) exclusions(ids []string) (map[int64]bool, error) {
	known := make(map[int64]bool)
	for _, a := range p.Inputs {
		if a.NodeID <= 0 || a.GUID == "" {
			return nil, ErrInvalid
		}
		known[a.NodeID] = true
	}
	if len(ids) >= len(known) {
		return nil, ErrInvalid
	}
	skips := make(map[int64]bool)
	for _, id := range ids {
		n, err := strconv.ParseInt(id, 10, 64)
		if err != nil || strconv.FormatInt(n, 10) != id || !known[n] || skips[n] {
			return nil, ErrInvalid
		}
		skips[n] = true
	}
	return skips, nil
}

// CanExcludeSet prevents an administrator from persisting an unrecoverable
// operation with no remaining nodes to verify.
func (c *Client) CanExcludeSet(proof []byte, ids []string) bool {
	var p snapshot
	if len(ids) == 0 || json.Unmarshal(proof, &p) != nil {
		return false
	}
	_, err := p.exclusions(ids)
	return err == nil
}

func (c *Client) Verify(ctx context.Context, before, current model.Client, proof []byte) error {
	return c.VerifySince(ctx, before, current, proof, time.Time{}, nil)
}

// VerifySince re-reads both mapping and status. Exclusions are only for
// explicitly decommissioned nodes in the original encrypted snapshot.
func (c *Client) VerifySince(ctx context.Context, before, current model.Client, proof []byte, cutoff time.Time, excluded []string) error {
	var old snapshot
	if json.Unmarshal(proof, &old) != nil || old.ClientID != before.ID || old.CreatedAt != before.CreatedAt || old.Captured <= 0 || len(old.Inputs) == 0 || old.Credentials == nil || before.ID != current.ID || before.CreatedAt != current.CreatedAt || before.Email != current.Email {
		return ErrConflict
	}
	skips, err := old.exclusions(excluded)
	if err != nil {
		return err
	}
	now, nodes, updated, err := c.snapshot(ctx, current)
	if err != nil {
		return err
	}
	if cutoff.IsZero() && (updated <= 0 || before.UUID == current.UUID || before.SubID == current.SubID) {
		return ErrConflict
	}
	// Only a previously disabled account can restore unchanged credentials.
	// An enabled account always requires the complete link + key replacement.
	restoring := before.UUID == current.UUID
	if (restoring && before.Enabled) || restoring != (before.SubID == current.SubID) {
		return ErrConflict
	}
	for k, hash := range old.Credentials {
		got, ok := now.Credentials[k]
		if !ok || (got == hash) != restoring {
			return ErrConflict
		}
	}
	for id, after := range now.Inputs {
		if a, ok := old.Inputs[id]; !ok || a.NodeID != after.NodeID || a.Protocol != after.Protocol || (after.GUID != "" && after.GUID != a.GUID) {
			return ErrConflict
		}
	}
	verified := 0
	for id, a := range old.Inputs {
		if skips[a.NodeID] {
			continue
		}
		after, ok := now.Inputs[id]
		if !ok || a.GUID == "" || a.GUID != after.GUID {
			return ErrConflict
		}
		if !nodes[a.NodeID].ready(max(old.Captured, a.Heartbeat, updated, cutoff.Unix())) {
			return ErrUnavailable
		}
		verified++
	}
	if verified == 0 {
		return ErrConflict
	}
	return nil
}
