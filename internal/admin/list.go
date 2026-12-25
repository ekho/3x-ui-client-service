package admin

import (
	"context"
	"strconv"
	"strings"
	"time"
)

func instant(ms int64) string { return time.UnixMilli(ms).UTC().Format(time.RFC3339Nano) }

// Paging by (timestamp, ID) keeps the boundary stable when the next
// events/list call itself generates a new audit entry.
func (s Store) List(ctx context.Context, q Request) Result {
	single := q.Route == "operations/get"
	var before int64
	var tie string
	if q.Cursor != "" {
		ms, id, ok := strings.Cut(q.Cursor, ":")
		n, err := strconv.ParseInt(ms, 10, 64)
		if err != nil || n <= 0 || !ok || !actor.MatchString(id) {
			return Error(422, "INVALID_PARAMETERS")
		}
		before, tie = n, id
	}
	if single {
		q.Limit = 1
	}
	var query string
	if q.Route == "events/list" {
		query = `SELECT request_id,operation_id,occurred_at,action,account,initiator,outcome FROM admin_events
 WHERE ($1='' OR account=$1) AND (CAST($2 AS BIGINT)=0 OR (occurred_at,request_id)<($2,$3))
 ORDER BY occurred_at DESC,request_id DESC LIMIT $4`
	} else {
		if s.Refresh(ctx, q.Account) != nil {
			return Unavailable()
		}
		query = `SELECT operation_id,account,action,status,started_at,updated_at FROM admin_operations
 WHERE ($1='' OR account=$1) AND (($5='' AND status NOT IN ('completed','failed')) OR operation_id=$5)
 AND (CAST($2 AS BIGINT)=0 OR (started_at,operation_id)<($2,$3))
 ORDER BY started_at DESC,operation_id DESC LIMIT $4`
	}
	args := []any{q.Account, before, tie, q.Limit + 1}
	if q.Route != "events/list" {
		args = append(args, q.OperationID)
	}
	rows, err := s.DB.QueryContext(ctx, query, args...)
	if err != nil {
		return Unavailable()
	}
	defer rows.Close()
	items := []map[string]any{}
	var cursor any
	for rows.Next() {
		if len(items) == q.Limit {
			cursor = strconv.FormatInt(before, 10) + ":" + tie
			break
		}
		var op, account, action string
		if q.Route == "events/list" {
			var actor string
			var outcome int
			if rows.Scan(&tie, &op, &before, &action, &account, &actor, &outcome) != nil {
				return Unavailable()
			}
			items = append(items, map[string]any{"requestId": tie, "operationId": op, "occurredAt": instant(before), "action": action, "account": account, "initiator": actor, "outcome": outcome})
		} else {
			var updated int64
			var status string
			if rows.Scan(&tie, &account, &action, &status, &before, &updated) != nil {
				return Unavailable()
			}
			items = append(items, map[string]any{"operationId": tie, "account": account, "type": action, "status": status, "startedAt": instant(before), "updatedAt": instant(updated)})
		}
	}
	if rows.Err() != nil {
		return Unavailable()
	}
	if single {
		if len(items) == 0 {
			return Error(404, "OPERATION_NOT_FOUND")
		}
		return Result{Data: items[0]}
	}
	return Result{Data: map[string]any{"items": items, "nextCursor": cursor}}
}
