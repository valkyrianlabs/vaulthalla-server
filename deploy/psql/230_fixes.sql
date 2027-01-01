-- What the server, or a person, did about a cause it knows (core/include/diag/rules/Rule.hpp), one row each time. A rule is tried by
-- itself once per incident: until the bucket had a sync that succeeded since (db::query::fixes::Fix::claim). remote_id 0: a vault
-- without a bucket. run_id is the sync it was done about and settled_run the one that showed whether it helped; neither is a
-- reference, as the runs go earlier. No file's name is in here. Safe to run again.
CREATE TABLE IF NOT EXISTS diag_fix (
    id          BIGSERIAL   PRIMARY KEY,
    rule        TEXT        NOT NULL,
    finding     TEXT        NOT NULL,                    -- the class of health finding its trouble is told under
    vault_id    INTEGER     NOT NULL REFERENCES vault (id) ON DELETE CASCADE,
    remote_id   INTEGER     NOT NULL DEFAULT 0,
    run_id      BIGINT      NOT NULL,
    code        TEXT        NOT NULL DEFAULT '',         -- what that one failed of (diag/Catalog.cpp); '' when it stood still
    value       TEXT        NOT NULL DEFAULT '',         -- what the rule names: a region
    automatic   BOOLEAN     NOT NULL,
    applied_by  TEXT        NOT NULL DEFAULT '',         -- the account's name; '' when automatic
    applied_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    state       TEXT        NOT NULL DEFAULT 'trying',
    settled_at  TIMESTAMPTZ,
    settled_run BIGINT,
    note        TEXT        NOT NULL DEFAULT '',         -- why it could not be done
    after       JSONB,                                   -- what the next sync failed of, as sync_event.failure
    CONSTRAINT diag_fix_state CHECK (state IN ('trying', 'fixed', 'not_helped'))
);

CREATE INDEX IF NOT EXISTS diag_fix_bucket_idx ON diag_fix (vault_id, remote_id, rule, id DESC);
CREATE INDEX IF NOT EXISTS diag_fix_at_idx ON diag_fix (applied_at);
CREATE INDEX IF NOT EXISTS diag_fix_trying_idx ON diag_fix (id) WHERE state = 'trying';
