package store

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

//go:embed schema.sql
var schema string

// Postgres is the Store used in production. Replicas share it, which is what
// lets a client resume a stream on a different replica.
type Postgres struct{ pool *pgxpool.Pool }

// NewPostgres connects and creates missing tables. password, if not nil, is
// called for each new connection; IAM authentication needs that because its
// tokens are short-lived.
func NewPostgres(ctx context.Context, url string, password func(context.Context, *pgx.ConnConfig) (string, error)) (*Postgres, error) {
	cfg, err := pgxpool.ParseConfig(url)
	if err != nil {
		return nil, fmt.Errorf("database url: %w", err)
	}
	if password != nil {
		cfg.BeforeConnect = func(ctx context.Context, c *pgx.ConnConfig) (err error) {
			c.Password, err = password(ctx, c)
			return err
		}
	}
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, err
	}
	// The lock stops replicas that start together from racing on CREATE TABLE.
	err = pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(7261001)`); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, schema)
		return err
	})
	if err != nil {
		pool.Close()
		return nil, fmt.Errorf("create schema: %w", err)
	}
	return &Postgres{pool: pool}, nil
}

func notFound(err error) error {
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	return err
}

// mustAffect turns an update that matched nothing into ErrNotFound.
func (p *Postgres) mustAffect(ctx context.Context, sql string, args ...any) error {
	tag, err := p.pool.Exec(ctx, sql, args...)
	if err == nil && tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return err
}

// CreateSession implements Store.
func (p *Postgres) CreateSession(ctx context.Context, s Session) error {
	_, err := p.pool.Exec(ctx, `INSERT INTO sessions (id, subject, version) VALUES ($1, $2, $3)`, s.ID, s.Subject, s.Version)
	return err
}

// Session implements Store.
func (p *Postgres) Session(ctx context.Context, id string) (Session, error) {
	s := Session{ID: id}
	err := p.pool.QueryRow(ctx, `UPDATE sessions SET used_at = now() WHERE id = $1 RETURNING subject, version`, id).Scan(&s.Subject, &s.Version)
	return s, notFound(err)
}

// DeleteSession implements Store.
func (p *Postgres) DeleteSession(ctx context.Context, id string) error {
	_, err := p.pool.Exec(ctx, `DELETE FROM sessions WHERE id = $1`, id)
	return err
}

// AppendEvent implements Store.
func (p *Postgres) AppendEvent(ctx context.Context, session, stream string, e Event) error {
	return p.mustAffect(ctx, `INSERT INTO stream_events (session_id, stream_id, seq, data, final)
		SELECT id, $2, $3, $4, $5 FROM sessions WHERE id = $1`, session, stream, e.Seq, string(e.Data), e.Final)
}

// EventsAfter implements Store.
func (p *Postgres) EventsAfter(ctx context.Context, session, stream string, seq int64) ([]Event, error) {
	rows, err := p.pool.Query(ctx, `SELECT seq, data, final FROM stream_events
		WHERE session_id = $1 AND stream_id = $2 AND seq > $3 ORDER BY seq`, session, stream, seq)
	if err != nil {
		return nil, err
	}
	events, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (e Event, err error) {
		var data string
		err = row.Scan(&e.Seq, &data, &e.Final)
		e.Data = json.RawMessage(data)
		return e, err
	})
	if err != nil || len(events) > 0 {
		return events, err
	}
	var exists bool
	err = p.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM stream_events WHERE session_id = $1 AND stream_id = $2)`, session, stream).Scan(&exists)
	if err == nil && !exists {
		err = ErrNotFound
	}
	return nil, err
}

// Expire implements Store.
func (p *Postgres) Expire(ctx context.Context, sessionsBefore, eventsBefore time.Time) error {
	if _, err := p.pool.Exec(ctx, `DELETE FROM sessions WHERE used_at < $1`, sessionsBefore); err != nil {
		return err
	}
	_, err := p.pool.Exec(ctx, `DELETE FROM stream_events WHERE created_at < $1`, eventsBefore)
	return err
}

// Pins implements Store.
func (p *Postgres) Pins(ctx context.Context, server string) ([]Pin, error) {
	rows, err := p.pool.Query(ctx, `SELECT server, tool, status, reason, digest, definition, observed_digest, observed_definition, updated_by, updated_at
		FROM tool_pins WHERE $1 = '' OR server = $1 ORDER BY server COLLATE "C", tool COLLATE "C"`, server)
	if err != nil {
		return nil, err
	}
	pins, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (p Pin, err error) {
		var def, observed string
		err = row.Scan(&p.Server, &p.Tool, &p.Status, &p.Reason, &p.Digest, &def, &p.ObservedDigest, &observed, &p.UpdatedBy, &p.UpdatedAt)
		p.Definition = json.RawMessage(def)
		if observed != "" {
			p.ObservedDefinition = json.RawMessage(observed)
		}
		return p, err
	})
	return pins, err
}

// CreatePin implements Store.
func (p *Postgres) CreatePin(ctx context.Context, pin Pin) error {
	_, err := p.pool.Exec(ctx, `INSERT INTO tool_pins (server, tool, status, reason, digest, definition, updated_by)
		VALUES ($1, $2, $3, $4, $5, $6, $7) ON CONFLICT DO NOTHING`,
		pin.Server, pin.Tool, pin.Status, pin.Reason, pin.Digest, string(pin.Definition), pin.UpdatedBy)
	return err
}

// QuarantinePin implements Store.
func (p *Postgres) QuarantinePin(ctx context.Context, server, tool, digest string, definition json.RawMessage) error {
	return p.mustAffect(ctx, `UPDATE tool_pins SET
			status = CASE WHEN status = 'approved' THEN 'quarantined' ELSE status END,
			reason = 'definition changed', observed_digest = $3, observed_definition = $4, updated_by = 'gateway', updated_at = now()
		WHERE server = $1 AND tool = $2`, server, tool, digest, string(definition))
}

// ApprovePin implements Store.
func (p *Postgres) ApprovePin(ctx context.Context, server, tool, digest, by string) error {
	return p.mustAffect(ctx, `UPDATE tool_pins SET
			definition = CASE WHEN observed_digest = $3 THEN observed_definition ELSE definition END,
			digest = $3, status = 'approved', reason = '', observed_digest = '', observed_definition = '', updated_by = $4, updated_at = now()
		WHERE server = $1 AND tool = $2 AND $3 <> '' AND $3 IN (digest, observed_digest)`, server, tool, digest, by)
}

// PutCredential implements Store.
func (p *Postgres) PutCredential(ctx context.Context, c Credential) error {
	_, err := p.pool.Exec(ctx, `INSERT INTO credentials (server, header, wrapped_key, ciphertext) VALUES ($1, $2, $3, $4)
		ON CONFLICT (server) DO UPDATE SET header = $2, wrapped_key = $3, ciphertext = $4, updated_at = now()`,
		c.Server, c.Header, c.WrappedKey, c.Ciphertext)
	return err
}

// Credential implements Store.
func (p *Postgres) Credential(ctx context.Context, server string) (Credential, error) {
	c := Credential{Server: server}
	err := p.pool.QueryRow(ctx, `SELECT header, wrapped_key, ciphertext FROM credentials WHERE server = $1`, server).
		Scan(&c.Header, &c.WrappedKey, &c.Ciphertext)
	return c, notFound(err)
}

// DeleteCredential implements Store.
func (p *Postgres) DeleteCredential(ctx context.Context, server string) error {
	_, err := p.pool.Exec(ctx, `DELETE FROM credentials WHERE server = $1`, server)
	return err
}

// AppendAudit implements Store.
func (p *Postgres) AppendAudit(ctx context.Context, a Audit) (id int64, err error) {
	err = p.pool.QueryRow(ctx, `INSERT INTO audit_log (subject, client_id, action, server, tool, decision, reason, args_sha256)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8) RETURNING id`,
		a.Subject, a.ClientID, a.Action, a.Server, a.Tool, a.Decision, a.Reason, a.ArgsSHA256).Scan(&id)
	return id, err
}

// FinishAudit implements Store.
func (p *Postgres) FinishAudit(ctx context.Context, id int64, outcome string, redactions map[string]int, d time.Duration) error {
	if redactions == nil {
		redactions = map[string]int{}
	}
	return p.mustAffect(ctx, `UPDATE audit_log SET outcome = $2, redactions = $3, duration_ms = $4 WHERE id = $1`,
		id, outcome, redactions, d.Milliseconds())
}

// Audits implements Store.
func (p *Postgres) Audits(ctx context.Context, limit int) ([]Audit, error) {
	rows, err := p.pool.Query(ctx, `SELECT id, at, subject, client_id, action, server, tool, decision, reason, args_sha256, outcome, redactions, duration_ms
		FROM audit_log ORDER BY id DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (a Audit, err error) {
		err = row.Scan(&a.ID, &a.At, &a.Subject, &a.ClientID, &a.Action, &a.Server, &a.Tool, &a.Decision, &a.Reason, &a.ArgsSHA256, &a.Outcome, &a.Redactions, &a.DurationMS)
		return a, err
	})
}

// Ping implements Store.
func (p *Postgres) Ping(ctx context.Context) error { return p.pool.Ping(ctx) }

// Close implements Store.
func (p *Postgres) Close() { p.pool.Close() }
