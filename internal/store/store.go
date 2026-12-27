// Package store persists sessions, resumable streams, tool pins, encrypted
// credentials and the audit log.
package store

import (
	"context"
	"encoding/json"
	"errors"
	"time"
)

// ErrNotFound means the requested row does not exist.
var ErrNotFound = errors.New("not found")

// Session is one MCP session of a legacy client.
type Session struct {
	ID      string // SHA-256 of the ID the client holds
	Subject string
	Version string
}

// Event is one server-sent event of a resumable stream.
type Event struct {
	Seq   int64
	Data  json.RawMessage
	Final bool // the last event of its stream
}

// PinStatus is the review state of a tool definition.
type PinStatus string

// Pin states.
const (
	PinApproved    PinStatus = "approved"
	PinPending     PinStatus = "pending"     // never approved
	PinQuarantined PinStatus = "quarantined" // changed after approval
)

// Pin records the approved definition of a tool, and the last different one.
type Pin struct {
	Server             string          `json:"server"`
	Tool               string          `json:"tool"`
	Status             PinStatus       `json:"status"`
	Reason             string          `json:"reason,omitempty"`
	Digest             string          `json:"digest"`
	Definition         json.RawMessage `json:"definition"`
	ObservedDigest     string          `json:"observedDigest,omitempty"`
	ObservedDefinition json.RawMessage `json:"observedDefinition,omitempty"`
	UpdatedBy          string          `json:"updatedBy"`
	UpdatedAt          time.Time       `json:"updatedAt"`
}

// Credential is an envelope-encrypted upstream credential.
type Credential struct {
	Server     string
	Header     string
	WrappedKey []byte // data key, encrypted by the key service
	Ciphertext []byte // nonce, then AES-GCM output
}

// Audit is one audit record.
type Audit struct {
	ID         int64          `json:"id"`
	At         time.Time      `json:"at"`
	Subject    string         `json:"subject"`
	ClientID   string         `json:"clientId"`
	Action     string         `json:"action"`
	Server     string         `json:"server"`
	Tool       string         `json:"tool"`
	Decision   string         `json:"decision"`
	Reason     string         `json:"reason"`
	ArgsSHA256 string         `json:"argsSha256,omitempty"`
	Outcome    string         `json:"outcome,omitempty"`
	Redactions map[string]int `json:"redactions,omitempty"`
	DurationMS int64          `json:"durationMs,omitempty"`
}

// Store is implemented by Memory and Postgres.
type Store interface {
	CreateSession(ctx context.Context, s Session) error
	// Session returns a session and marks it as used.
	Session(ctx context.Context, id string) (Session, error)
	DeleteSession(ctx context.Context, id string) error

	AppendEvent(ctx context.Context, session, stream string, e Event) error
	// EventsAfter returns the events of a stream after seq. It returns
	// ErrNotFound if that session has no such stream.
	EventsAfter(ctx context.Context, session, stream string, seq int64) ([]Event, error)
	// Expire deletes sessions unused since the first time, and events created
	// before the second.
	Expire(ctx context.Context, sessionsBefore, eventsBefore time.Time) error

	Pins(ctx context.Context, server string) ([]Pin, error) // all servers if empty
	// CreatePin stores p unless the tool already has a pin.
	CreatePin(ctx context.Context, p Pin) error
	// QuarantinePin records a definition that differs from the pinned one.
	QuarantinePin(ctx context.Context, server, tool, digest string, definition json.RawMessage) error
	// ApprovePin pins digest. It returns ErrNotFound unless digest is the pinned
	// or the last observed one, so nobody approves a definition they have not seen.
	ApprovePin(ctx context.Context, server, tool, digest, by string) error

	PutCredential(ctx context.Context, c Credential) error
	Credential(ctx context.Context, server string) (Credential, error)
	DeleteCredential(ctx context.Context, server string) error

	// AppendAudit stores a and returns its ID.
	AppendAudit(ctx context.Context, a Audit) (int64, error)
	// FinishAudit adds the outcome of an allowed call.
	FinishAudit(ctx context.Context, id int64, outcome string, redactions map[string]int, d time.Duration) error
	Audits(ctx context.Context, limit int) ([]Audit, error) // newest first

	Ping(ctx context.Context) error
	Close()
}
