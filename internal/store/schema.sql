CREATE TABLE IF NOT EXISTS sessions (
    id         text PRIMARY KEY,
    subject    text NOT NULL,
    version    text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    used_at    timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS sessions_used_at ON sessions (used_at);

CREATE TABLE IF NOT EXISTS stream_events (
    session_id text NOT NULL REFERENCES sessions (id) ON DELETE CASCADE,
    stream_id  text NOT NULL,
    seq        bigint NOT NULL,
    data       text NOT NULL,
    final      boolean NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (session_id, stream_id, seq)
);
CREATE INDEX IF NOT EXISTS stream_events_created_at ON stream_events (created_at);

CREATE TABLE IF NOT EXISTS tool_pins (
    server              text NOT NULL,
    tool                text NOT NULL,
    status              text NOT NULL CHECK (status IN ('approved', 'pending', 'quarantined')),
    reason              text NOT NULL DEFAULT '',
    digest              text NOT NULL,
    definition          text NOT NULL,
    observed_digest     text NOT NULL DEFAULT '',
    observed_definition text NOT NULL DEFAULT '',
    updated_by          text NOT NULL,
    updated_at          timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (server, tool)
);

CREATE TABLE IF NOT EXISTS credentials (
    server      text PRIMARY KEY,
    header      text NOT NULL,
    wrapped_key bytea NOT NULL,
    ciphertext  bytea NOT NULL,
    updated_at  timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS audit_log (
    id          bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    at          timestamptz NOT NULL DEFAULT now(),
    subject     text NOT NULL,
    client_id   text NOT NULL,
    action      text NOT NULL,
    server      text NOT NULL,
    tool        text NOT NULL,
    decision    text NOT NULL,
    reason      text NOT NULL,
    args_sha256 text NOT NULL,
    outcome     text NOT NULL DEFAULT '',
    redactions  jsonb NOT NULL DEFAULT '{}',
    duration_ms bigint NOT NULL DEFAULT 0
);
