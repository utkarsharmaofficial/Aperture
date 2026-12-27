package store

import (
	"cmp"
	"context"
	"encoding/json"
	"maps"
	"slices"
	"sync"
	"time"
)

// Memory is a Store for tests and single-process development. Everything is lost
// when the process exits.
type Memory struct {
	mu       sync.Mutex
	sessions map[string]*memSession
	pins     map[[2]string]Pin
	creds    map[string]Credential
	audits   []Audit
}

type memSession struct {
	Session
	used    time.Time
	streams map[string][]memEvent
}

type memEvent struct {
	Event
	at time.Time
}

// NewMemory returns an empty Memory store.
func NewMemory() *Memory {
	return &Memory{sessions: map[string]*memSession{}, pins: map[[2]string]Pin{}, creds: map[string]Credential{}}
}

// CreateSession implements Store.
func (m *Memory) CreateSession(_ context.Context, s Session) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sessions[s.ID] = &memSession{Session: s, used: time.Now(), streams: map[string][]memEvent{}}
	return nil
}

// Session implements Store.
func (m *Memory) Session(_ context.Context, id string) (Session, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.sessions[id]
	if !ok {
		return Session{}, ErrNotFound
	}
	s.used = time.Now()
	return s.Session, nil
}

// DeleteSession implements Store.
func (m *Memory) DeleteSession(_ context.Context, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.sessions, id)
	return nil
}

// AppendEvent implements Store.
func (m *Memory) AppendEvent(_ context.Context, session, stream string, e Event) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.sessions[session]
	if !ok {
		return ErrNotFound
	}
	s.streams[stream] = append(s.streams[stream], memEvent{e, time.Now()})
	return nil
}

// EventsAfter implements Store.
func (m *Memory) EventsAfter(_ context.Context, session, stream string, seq int64) ([]Event, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.sessions[session]
	if !ok || len(s.streams[stream]) == 0 {
		return nil, ErrNotFound
	}
	var out []Event
	for _, e := range s.streams[stream] {
		if e.Seq > seq {
			out = append(out, e.Event)
		}
	}
	return out, nil
}

// Expire implements Store.
func (m *Memory) Expire(_ context.Context, sessionsBefore, eventsBefore time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	maps.DeleteFunc(m.sessions, func(_ string, s *memSession) bool { return s.used.Before(sessionsBefore) })
	for _, s := range m.sessions {
		for id, events := range s.streams {
			events = slices.DeleteFunc(events, func(e memEvent) bool { return e.at.Before(eventsBefore) })
			if s.streams[id] = events; len(events) == 0 {
				delete(s.streams, id)
			}
		}
	}
	return nil
}

// Pins implements Store.
func (m *Memory) Pins(_ context.Context, server string) ([]Pin, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := []Pin{}
	for _, p := range m.pins {
		if server == "" || p.Server == server {
			out = append(out, p)
		}
	}
	slices.SortFunc(out, func(a, b Pin) int { return cmp.Or(cmp.Compare(a.Server, b.Server), cmp.Compare(a.Tool, b.Tool)) })
	return out, nil
}

// CreatePin implements Store.
func (m *Memory) CreatePin(_ context.Context, p Pin) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	key := [2]string{p.Server, p.Tool}
	if _, exists := m.pins[key]; !exists {
		p.UpdatedAt = time.Now()
		m.pins[key] = p
	}
	return nil
}

// QuarantinePin implements Store.
func (m *Memory) QuarantinePin(_ context.Context, server, tool, digest string, definition json.RawMessage) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	key := [2]string{server, tool}
	p, ok := m.pins[key]
	if !ok {
		return ErrNotFound
	}
	if p.Status == PinApproved {
		p.Status = PinQuarantined
	}
	p.Reason, p.ObservedDigest, p.ObservedDefinition = "definition changed", digest, definition
	p.UpdatedBy, p.UpdatedAt = "gateway", time.Now()
	m.pins[key] = p
	return nil
}

// ApprovePin implements Store.
func (m *Memory) ApprovePin(_ context.Context, server, tool, digest, by string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	key := [2]string{server, tool}
	p, ok := m.pins[key]
	switch {
	case ok && digest == p.ObservedDigest && digest != "":
		p.Digest, p.Definition = p.ObservedDigest, p.ObservedDefinition
	case ok && digest == p.Digest:
	default:
		return ErrNotFound
	}
	p.Status, p.Reason, p.ObservedDigest, p.ObservedDefinition = PinApproved, "", "", nil
	p.UpdatedBy, p.UpdatedAt = by, time.Now()
	m.pins[key] = p
	return nil
}

// PutCredential implements Store.
func (m *Memory) PutCredential(_ context.Context, c Credential) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.creds[c.Server] = c
	return nil
}

// Credential implements Store.
func (m *Memory) Credential(_ context.Context, server string) (Credential, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, ok := m.creds[server]
	if !ok {
		return Credential{}, ErrNotFound
	}
	return c, nil
}

// DeleteCredential implements Store.
func (m *Memory) DeleteCredential(_ context.Context, server string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.creds, server)
	return nil
}

// AppendAudit implements Store.
func (m *Memory) AppendAudit(_ context.Context, a Audit) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	a.ID, a.At = int64(len(m.audits)+1), time.Now()
	m.audits = append(m.audits, a)
	return a.ID, nil
}

// FinishAudit implements Store.
func (m *Memory) FinishAudit(_ context.Context, id int64, outcome string, redactions map[string]int, d time.Duration) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if id < 1 || id > int64(len(m.audits)) {
		return ErrNotFound
	}
	a := &m.audits[id-1]
	a.Outcome, a.Redactions, a.DurationMS = outcome, redactions, d.Milliseconds()
	return nil
}

// Audits implements Store.
func (m *Memory) Audits(_ context.Context, limit int) ([]Audit, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := slices.Clone(m.audits)
	slices.Reverse(out)
	return out[:min(limit, len(out))], nil
}

// Ping implements Store.
func (m *Memory) Ping(context.Context) error { return nil }

// Close implements Store.
func (m *Memory) Close() {}
