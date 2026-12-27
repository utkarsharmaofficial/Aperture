package store

import (
	"encoding/json"
	"errors"
	"testing"
	"time"
)

func TestMemory(t *testing.T) { contract(t, NewMemory()) }

// contract is the behavior both implementations must share.
func contract(t *testing.T, s Store) {
	ctx := t.Context()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	missing := func(what string, err error) {
		t.Helper()
		if !errors.Is(err, ErrNotFound) {
			t.Errorf("%s: got %v, want ErrNotFound", what, err)
		}
	}
	must(s.Ping(ctx))

	t.Run("sessions and streams", func(t *testing.T) {
		must(s.CreateSession(ctx, Session{"s1", "alice", "v1"}))
		must(s.CreateSession(ctx, Session{"s2", "bob", "v1"}))
		if got, err := s.Session(ctx, "s1"); err != nil || got != (Session{"s1", "alice", "v1"}) {
			t.Errorf("got %+v, %v", got, err)
		}
		_, err := s.Session(ctx, "nope")
		missing("session", err)
		missing("event without session", s.AppendEvent(ctx, "nope", "a", Event{}))
		must(s.AppendEvent(ctx, "s1", "a", Event{}))
		must(s.AppendEvent(ctx, "s1", "a", Event{Seq: 1, Data: json.RawMessage(`{"b":1,"a":2}`)}))
		must(s.AppendEvent(ctx, "s1", "a", Event{Seq: 2, Data: json.RawMessage(`{}`), Final: true}))
		events, err := s.EventsAfter(ctx, "s1", "a", 0)
		if err != nil || len(events) != 2 || string(events[0].Data) != `{"b":1,"a":2}` || !events[1].Final {
			t.Errorf("events %+v, %v", events, err)
		}
		if events, err := s.EventsAfter(ctx, "s1", "a", 2); err != nil || len(events) != 0 {
			t.Errorf("at the end: %+v, %v", events, err)
		}
		_, err = s.EventsAfter(ctx, "s2", "a", 0)
		missing("stream of another session", err)
		must(s.Expire(ctx, time.Now().Add(-time.Hour), time.Now().Add(time.Hour)))
		_, err = s.EventsAfter(ctx, "s1", "a", 0)
		missing("expired stream", err)
		must(s.DeleteSession(ctx, "s1"))
		_, err = s.Session(ctx, "s1")
		missing("deleted session", err)
		must(s.Expire(ctx, time.Now().Add(time.Hour), time.Now()))
		_, err = s.Session(ctx, "s2")
		missing("expired session", err)
	})

	t.Run("pins", func(t *testing.T) {
		pin := Pin{Server: "crm", Tool: "a", Status: PinApproved, Digest: "d1", Definition: json.RawMessage(`{"v":1}`), UpdatedBy: "x"}
		must(s.CreatePin(ctx, pin))
		later := pin
		later.Digest = "d9"
		must(s.CreatePin(ctx, later)) // the first one wins
		must(s.CreatePin(ctx, Pin{Server: "docs", Tool: "b", Status: PinPending, Digest: "p", Definition: json.RawMessage(`{}`), UpdatedBy: "x"}))
		get := func() Pin {
			t.Helper()
			pins, err := s.Pins(ctx, "crm")
			if err != nil || len(pins) != 1 {
				t.Fatalf("pins %+v, %v", pins, err)
			}
			return pins[0]
		}
		if p := get(); p.Digest != "d1" || p.Status != PinApproved {
			t.Errorf("got %+v", p)
		}
		missing("unknown pin", s.QuarantinePin(ctx, "crm", "zzz", "d", json.RawMessage(`{}`)))
		must(s.QuarantinePin(ctx, "crm", "a", "d2", json.RawMessage(`{"v":2}`)))
		if p := get(); p.Status != PinQuarantined || p.Digest != "d1" || p.ObservedDigest != "d2" {
			t.Errorf("got %+v", p)
		}
		missing("unseen digest", s.ApprovePin(ctx, "crm", "a", "d3", "root"))
		missing("empty digest", s.ApprovePin(ctx, "crm", "a", "", "root"))
		must(s.ApprovePin(ctx, "crm", "a", "d2", "root"))
		if p := get(); p.Status != PinApproved || p.Digest != "d2" || string(p.Definition) != `{"v":2}` || p.ObservedDigest != "" || p.UpdatedBy != "root" {
			t.Errorf("got %+v", p)
		}
		must(s.QuarantinePin(ctx, "docs", "b", "q", json.RawMessage(`{}`)))
		all, err := s.Pins(ctx, "")
		if err != nil || len(all) != 2 || all[1].Status != PinPending {
			t.Errorf("a pending pin must stay pending: %+v, %v", all, err)
		}
	})

	t.Run("credentials", func(t *testing.T) {
		_, err := s.Credential(ctx, "crm")
		missing("credential", err)
		must(s.PutCredential(ctx, Credential{"crm", "A", []byte{1}, []byte{2}}))
		must(s.PutCredential(ctx, Credential{"crm", "B", []byte{3}, []byte{4}}))
		if c, err := s.Credential(ctx, "crm"); err != nil || c.Header != "B" || c.WrappedKey[0] != 3 || c.Ciphertext[0] != 4 {
			t.Errorf("got %+v, %v", c, err)
		}
		must(s.DeleteCredential(ctx, "crm"))
		_, err = s.Credential(ctx, "crm")
		missing("deleted credential", err)
	})

	t.Run("audit", func(t *testing.T) {
		first, err := s.AppendAudit(ctx, Audit{Subject: "a", Decision: "allow"})
		must(err)
		_, err = s.AppendAudit(ctx, Audit{Subject: "b", Decision: "deny"})
		must(err)
		must(s.FinishAudit(ctx, first, "ok", map[string]int{"email": 2}, 1500*time.Millisecond))
		missing("unknown record", s.FinishAudit(ctx, 9999, "ok", nil, 0))
		log, err := s.Audits(ctx, 10)
		if err != nil || len(log) != 2 || log[0].Subject != "b" || log[1].Redactions["email"] != 2 || log[1].DurationMS != 1500 {
			t.Errorf("got %+v, %v", log, err)
		}
		if log, _ := s.Audits(ctx, 1); len(log) != 1 {
			t.Errorf("limit ignored: %+v", log)
		}
	})
}
