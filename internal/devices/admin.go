package devices

import (
	"context"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/ekho/3x-ui-client-service/internal/model"
)

type AdminBlocking interface {
	SetDeviceBlocked(context.Context, model.Client, model.Device, bool) error
}

// Admin runs only with a fresh, verified account under its rotation lock.
// User handlers never receive administrative block capabilities.
func Admin(ctx context.Context, handler http.Handler, c model.Client, id, action, ref, name, cursor string, limit int) (any, int) {
	s, ok := handler.(*service)
	if !ok {
		return nil, 501
	}
	devices, err := s.registrations(ctx, id, c, true)
	if err != nil {
		return nil, 502
	}
	blocker, canBlock := s.panel.(AdminBlocking)
	if action == "list" {
		if limit == 0 {
			limit = 50
		}
		start := 0
		if cursor != "" {
			start, err = strconv.Atoi(cursor)
			if err != nil || start < 0 || start > len(devices.Devices) {
				return nil, 422
			}
		}
		if limit < 1 || limit > 200 {
			return nil, 422
		}
		end := min(len(devices.Devices), start+limit)
		var next any
		if end < len(devices.Devices) {
			next = strconv.Itoa(end)
		}
		items := make([]map[string]any, 0, end-start)
		for _, row := range devices.Devices[start:end] {
			items = append(items, map[string]any{"ref": row.Ref, "name": row.Name, "app": row.App, "os": row.OS, "model": row.Model, "lastSeen": time.Unix(row.LastSeen, 0).UTC(), "blocked": row.Blocked})
		}
		return map[string]any{"items": items, "nextCursor": next, "limit": devices.Limit, "canBlock": canBlock}, 200
	}
	if len(ref) != 64 {
		return nil, 422
	}
	for _, row := range devices.Devices {
		if row.Ref != ref {
			continue
		}
		switch action {
		case "block", "unblock":
			if !canBlock {
				return nil, 501
			}
			if row.Blocked != (action == "unblock") {
				return nil, 409
			}
			if blocker.SetDeviceBlocked(ctx, c, row.device, action == "block") != nil {
				return nil, 502
			}
		case "rename", "unlink":
			name = strings.TrimSpace(name)
			if !validName(name) {
				return nil, 422
			}
			if code := s.apply(ctx, id, c, action, command{Ref: ref, Name: &name}, devices); code != 0 {
				return nil, code
			}
		default:
			return nil, 404
		}
		return map[string]any{"status": "completed"}, 200
	}
	return nil, 404
}
