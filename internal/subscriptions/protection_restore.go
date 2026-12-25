package subscriptions

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"strings"
	"time"

	"github.com/ekho/3x-ui-client-service/internal/model"
)

type restoreEvidence struct {
	Proof  []byte
	Enable bool
}

// Positive expiry is milliseconds since epoch. A negative value represents
// duration from first use. Subtraction avoids overflow on large counters.
func entitled(c model.Client, now time.Time) bool {
	return (c.Expiry <= 0 || c.Expiry > now.UnixMilli()) && c.Upload >= 0 && c.Download >= 0 && (c.Total == 0 || (c.Upload < c.Total && c.Download < c.Total-c.Upload))
}

// Restore requires an operator decision. A renewal alone can never enter this
// transition. The short-lived encrypted proof is bound to this particular hold.
func (s *Service) Restore(ctx context.Context, id string) error {
	if _, ok := s.Panel.(switcher); !ok || !s.available() {
		return errUnavailable
	}
	defer Lock(id)()
	h, err := s.hold(ctx, id)
	if err != nil || h.rotated == 0 {
		return errUnavailable
	}
	if h.status == "restoring" {
		return nil
	}
	if h.status != "blocked" {
		return errUnavailable
	}
	c, err := s.Panel.Get(ctx, h.email)
	if err != nil {
		return errUnavailable
	}
	if !h.matches(c) {
		_ = s.conflict(ctx, h, c)
		return errUnavailable
	}
	if c.Enabled {
		_ = s.reinstate(ctx, h, c)
		return errUnavailable
	}
	proof, err := s.Verifier.Preflight(ctx, c)
	if err != nil || len(proof) == 0 {
		return errUnavailable
	}
	body, err := json.Marshal(restoreEvidence{proof, entitled(c, time.Now())})
	if err != nil {
		return err
	}
	enc := s.keys[s.Version].Seal(nil, nil, body, []byte(h.key))
	encoded := base64.RawStdEncoding.EncodeToString([]byte(s.Version)) + "." + base64.RawStdEncoding.EncodeToString(enc)
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	err = requireChange(tx.ExecContext(ctx, `UPDATE protection_history SET protection_status='restoring',restore_proof=$1,restore_since=0
 WHERE id=$2 AND protection_status='blocked' AND restored_at=0 AND
 EXISTS(SELECT 1 FROM accounts WHERE id=$3 AND state IN ('active','pending') AND hold_reason IN ('','commercial'))
 AND NOT EXISTS(SELECT 1 FROM subscription_operations WHERE account_id=$3 AND status='pending')`, encoded, h.key, id))
	if err != nil {
		return err
	}
	if err = auditCommit(ctx, tx, "protection_restore_requested"); err != nil {
		return err
	}
	s.notify()
	return nil
}

func (s *Service) evidence(h hold) (restoreEvidence, error) {
	var data restoreEvidence
	ver, payload, ok := strings.Cut(h.proof, ".")
	v, err := base64.RawStdEncoding.DecodeString(ver)
	if err != nil || !ok || s.keys[string(v)] == nil {
		return data, errPending
	}
	enc, err := base64.RawStdEncoding.DecodeString(payload)
	if err != nil {
		return data, errPending
	}
	plain, err := s.keys[string(v)].Open(nil, nil, enc, []byte(h.key))
	if err != nil || json.Unmarshal(plain, &data) != nil || len(data.Proof) == 0 {
		return data, errPending
	}
	return data, nil
}

func (s *Service) restoreLocked(ctx context.Context, h hold) error {
	data, err := s.evidence(h)
	if err != nil {
		return err
	}
	c, err := s.Panel.Get(ctx, h.email)
	if err != nil {
		return errPending
	}
	if !h.matches(c) {
		return s.conflict(ctx, h, c)
	}
	before := c
	before.Enabled = false
	if data.Enable != entitled(c, time.Now()) || (h.since != 0 && data.Enable != c.Enabled) || (c.Enabled && !data.Enable) {
		return s.conflict(ctx, h, c)
	}
	if h.since == 0 {
		if data.Enable && !c.Enabled {
			// A retry after an interrupted request must still preflight the nodes.
			if _, e := s.Verifier.Preflight(ctx, c); e != nil {
				return errPending
			}
			// A reconciliation may have suspended or quarantined the account
			// while the master's node list was being fetched.
			fresh, e := s.hold(ctx, h.account)
			if e != nil || fresh.key != h.key || fresh.status != "restoring" {
				return errPending
			}
			panel, ok := s.Panel.(switcher)
			if !ok {
				return errUnavailable
			}
			_ = panel.SetEnabled(ctx, c, true)
			if s.Invalidate != nil {
				s.Invalidate(digest(c.SubID))
			}
			c, err = s.Panel.Get(ctx, h.email)
			if err != nil {
				return errPending
			}
			if !h.matches(c) {
				return s.conflict(ctx, h, c)
			}
			if !c.Enabled {
				return errPending
			}
			if !entitled(c, time.Now()) {
				return s.conflict(ctx, h, c)
			}
		}
		// Persist after read-back. If the process crashes before this write the
		// retry conservatively requires another fresh heartbeat.
		h.since = time.Now().Unix()
		err = requireChange(s.DB.ExecContext(ctx, "UPDATE protection_history SET restore_since=$1 WHERE id=$2 AND protection_status='restoring' AND restore_since=0", h.since, h.key))
		if err != nil {
			return err
		}
	}
	if err = s.Verifier.VerifySince(ctx, before, c, data.Proof, time.Unix(h.since, 0), nil); err != nil {
		return errPending
	}
	c, err = s.Panel.Get(ctx, h.email)
	if err != nil {
		return errPending
	}
	if !h.matches(c) || c.Enabled != data.Enable || data.Enable != entitled(c, time.Now()) {
		return s.conflict(ctx, h, c)
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	reason := ""
	if !data.Enable {
		reason = "commercial"
	}
	err = requireChange(tx.ExecContext(ctx, `UPDATE accounts SET hold_reason=$1 WHERE id=$2 AND state IN ('active','pending') AND hold_reason IN ('','commercial')
 AND EXISTS(SELECT 1 FROM subscriptions WHERE account_id=$2 AND client_id=$3 AND email=$4 AND sub_id_hash=$5 AND uuid_hash=$6)`, reason, h.account, h.client, h.email, h.link, h.uuid))
	if err != nil {
		return err
	}
	err = requireChange(tx.ExecContext(ctx, `UPDATE protection_history SET protection_status='restored',restore_proof='',restore_since=0,sub_id_hash='',uuid_hash='',last_verified_at=$1,restored_at=$1
 WHERE id=$2 AND protection_status='restoring' AND restored_at=0 AND rotation_completed_at>0`, time.Now().Unix(), h.key))
	if err != nil {
		return err
	}
	if s.Invalidate != nil {
		defer s.Invalidate(h.link)
	}
	return auditCommit(ctx, tx, "protection_restored")
}
