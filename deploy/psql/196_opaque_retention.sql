-- How long a copy whose link has ended is kept (#554, part of #552; mirror/opaque/Retention.hpp,
-- .claude/context/opaque-mirror.md "How long a copy is kept"). Product owner's decisions of 2026-12-09: the key owner
-- may ask the server that holds a copy to keep it for N days after its link closes (default off), per linked server and
-- per copy; the holding server has its own policy, per linked server and per copy: whether it keeps a copy the owner
-- asks it to remove, its own retention in days (default none: it defers to the owner's ask) and what happens when the
-- period runs out (discard it, or hold it with no deadline, waiting for a claim). The longer period applies; the clock
-- starts when the copy closes (opaque_vault.closed_at). With every setting at its default nothing changes: a copy the
-- owner asks to remove is removed, a kept copy stays until someone removes it.
--
--   opaque_peer_retention     one row per linked server, only once a super admin here set something for it:
--     ask_days                as key owner: the days this server asks that server to keep its copies once their link
--                             ends (NULL: off); a copy's own ask overrides it (opaque_link.retain_days)
--     keep_removed            as holder: keep a copy of that server's when it asks for its removal (closed, with the
--                             retention clock) instead of removing it
--     own_days                as holder: this server's own retention in days for that server's copies (NULL: none,
--                             the owner's ask decides; 0: a zero-length period)
--     at_end                  as holder: discard | hold, what happens when a copy's retention ends (hold: it stays,
--                             with no deadline, until a claim or an operator removes it)
--   opaque_link (core)        retain_days with retain_days_override: this copy's own ask (NULL with the override: off;
--                             no override: the linked server's ask_days); retain_days_told: the ask the holder was
--                             last told (0: off; NULL: never told, or a holder without the feature); holder_*: what the
--                             holder last reported it will do (keep_removed, the days it will apply, at_end) and when;
--                             copy_discard_at: when the holder said it discards a copy it kept at the end of its link
--   opaque_link (host)        retain_days: the owner's ask as the offer carried it (NULL: off)
--   opaque_vault (the copy)   owner_retain_days: the key owner's ask as last received (NULL: off); keep_removed,
--                             own_days with own_days_override, at_end: this server's per-copy overrides (NULL / no
--                             override: the linked server's setting)
--
-- Idempotent and safe on upgraded installs: one new table, nullable columns (and two booleans with defaults) added;
-- nothing existing changes. Nothing here is a name, a path or key material.

CREATE TABLE IF NOT EXISTS opaque_peer_retention
(
    peer_id      INTEGER     PRIMARY KEY REFERENCES peer (id) ON DELETE CASCADE,
    ask_days     INTEGER     CHECK (ask_days IS NULL OR ask_days BETWEEN 1 AND 36500),
    keep_removed BOOLEAN     NOT NULL DEFAULT FALSE,
    own_days     INTEGER     CHECK (own_days IS NULL OR own_days BETWEEN 0 AND 36500),
    at_end       TEXT        NOT NULL DEFAULT 'hold' CHECK (at_end IN ('discard', 'hold')),
    set_by       INTEGER     REFERENCES users (id) ON DELETE SET NULL,
    set_at       TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);

ALTER TABLE opaque_link
    ADD COLUMN IF NOT EXISTS retain_days          INTEGER,
    ADD COLUMN IF NOT EXISTS retain_days_override BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN IF NOT EXISTS retain_days_told     INTEGER,
    ADD COLUMN IF NOT EXISTS holder_keep_removed  BOOLEAN,
    ADD COLUMN IF NOT EXISTS holder_days          INTEGER,
    ADD COLUMN IF NOT EXISTS holder_at_end        TEXT,
    ADD COLUMN IF NOT EXISTS holder_reported_at   TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS copy_discard_at      TIMESTAMPTZ;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'opaque_link'::regclass
                   AND conname = 'opaque_link_retain_days_range') THEN
        ALTER TABLE opaque_link
            ADD CONSTRAINT opaque_link_retain_days_range
                CHECK (retain_days IS NULL OR retain_days BETWEEN 1 AND 36500),
            ADD CONSTRAINT opaque_link_retain_days_told_range
                CHECK (retain_days_told IS NULL OR retain_days_told BETWEEN 0 AND 36500),
            ADD CONSTRAINT opaque_link_holder_days_range
                CHECK (holder_days IS NULL OR holder_days BETWEEN 0 AND 36500),
            ADD CONSTRAINT opaque_link_holder_at_end_values
                CHECK (holder_at_end IS NULL OR holder_at_end IN ('discard', 'hold'));
    END IF;
END $$;

ALTER TABLE opaque_vault
    ADD COLUMN IF NOT EXISTS owner_retain_days INTEGER,
    ADD COLUMN IF NOT EXISTS keep_removed      BOOLEAN,
    ADD COLUMN IF NOT EXISTS own_days          INTEGER,
    ADD COLUMN IF NOT EXISTS own_days_override BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN IF NOT EXISTS at_end            TEXT;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'opaque_vault'::regclass
                   AND conname = 'opaque_vault_retention_values') THEN
        ALTER TABLE opaque_vault
            ADD CONSTRAINT opaque_vault_retention_values
                CHECK ((owner_retain_days IS NULL OR owner_retain_days BETWEEN 1 AND 36500)
                   AND (own_days IS NULL OR own_days BETWEEN 0 AND 36500)
                   AND (at_end IS NULL OR at_end IN ('discard', 'hold')));
    END IF;
END $$;
