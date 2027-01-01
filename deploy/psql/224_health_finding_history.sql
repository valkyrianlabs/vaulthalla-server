-- What became of health findings over time, and when the server started (design/health/findings.md §2b, §2c; health::history).
--
-- A finding is still computed and never stored. This holds only what changed: opened, severity_changed, cleared, each with its
-- evidence at that moment. The last row of a class and subject says whether it is open; opened_at is that of its occurrence.
-- health::history keeps 90 days, and less of a finding that comes and goes all the time (db::query::health::FindingEvent).
--
-- system.health.unhealthy is gone: each check of the system is a finding of its own now (system.health.<check>). Its marks go
-- with it, as in 223: `vh health unsilence` refuses a class the server doesn't know, so a silence without an end would stay for
-- good. They are not carried over: it stood for some fourteen checks, and nobody said which of them they meant.
--
-- Additive but for that one DELETE. Safe to run again.
CREATE TABLE IF NOT EXISTS health_finding_event (
    id                BIGSERIAL   PRIMARY KEY,
    class             TEXT        NOT NULL,
    subject           TEXT        NOT NULL DEFAULT '',
    kind              TEXT        NOT NULL,
    severity          TEXT        NOT NULL,
    previous_severity TEXT,
    message           TEXT        NOT NULL DEFAULT '',
    at                TIMESTAMPTZ NOT NULL,
    opened_at         TIMESTAMPTZ NOT NULL,
    evidence          JSONB       NOT NULL DEFAULT '[]',
    subjects          JSONB       NOT NULL DEFAULT '[]',
    CONSTRAINT health_finding_event_kind CHECK (kind IN ('opened', 'severity_changed', 'cleared')),
    CONSTRAINT health_finding_event_severity CHECK (severity IN ('warning', 'error')),
    CONSTRAINT health_finding_event_previous CHECK ((previous_severity IS NOT NULL) = (kind = 'severity_changed'))
);

CREATE INDEX IF NOT EXISTS health_finding_event_last_idx ON health_finding_event (class, subject, id DESC);
CREATE INDEX IF NOT EXISTS health_finding_event_at_idx ON health_finding_event (at);

CREATE TABLE IF NOT EXISTS server_start (
    id      BIGSERIAL   PRIMARY KEY,
    at      TIMESTAMPTZ NOT NULL,
    version TEXT        NOT NULL
);

CREATE INDEX IF NOT EXISTS server_start_at_idx ON server_start (at);

DELETE FROM health_finding_state WHERE class = 'system.health.unhealthy';
