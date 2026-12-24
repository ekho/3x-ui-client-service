// Package model defines shared data contracts. Never log client data.
package model

import (
	"context"
	"time"
)

type Client struct {
	ID                                                  int64
	Email, SubID, UUID, Group                           string
	CreatedAt                                           int64
	Enabled                                             bool
	Expiry, Upload, Download, Total, LimitHWID, LimitIP int64
}
type Device struct {
	ID, FirstSeen, LastSeen     int64
	Fingerprint, App, OS, Model string
	Blocked                     bool
}
type Panel interface {
	List(context.Context) ([]Client, error)
	Get(context.Context, string) (Client, error) // by email
	Devices(context.Context, string) ([]Device, error)
	Unlink(context.Context, string, int64) error
}
type Account struct {
	ID, State, Email, SubIDHash string
	ClientID                    int64
	CreatedAt                   time.Time
}
type Lookup interface {
	ByID(context.Context, string) (Account, error)
	ByClient(context.Context, int64) (Account, error)
}
type Identity struct {
	AccountID, SessionID string
	ConfirmedAt          time.Time
}
type Sessions interface {
	Verify(context.Context, string) (Identity, error) // raw session cookie
	RevokeAll(context.Context, string, string) error  // account, except session ID or empty
}
