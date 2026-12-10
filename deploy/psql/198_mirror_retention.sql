-- How long an orphaned keyed mirror is kept (#554, the keyed half of the retention brief; mirror/retention/Retention.hpp,
-- .claude/context/architecture.md "Keyed mirror retention"). Product owner's decisions of 2026-12-09: the core may ask
-- the server that holds a vault's mirror to keep it N days once the mirror is orphaned (default off), per linked server
-- and per mirror; the mirror node has its own policy, per linked server and per mirror: whether it keeps a mirror its
-- core asks to remove (peer.keep_vaults, migration 163, stays that switch), its own retention in days (default none: the
-- core's ask decides) and what happens when the period ends (discard it, or hold it orphaned with no deadline, as
-- today). The longer period applies; the clock starts when the copy is orphaned (mirror_vault.orphaned_at). With every
-- setting at its default nothing changes: a mirror the core asks to remove is removed unless keep_vaults is on, and an
-- orphaned copy stays until someone detaches, relinks or removes it.
--
--   mirror_peer_retention     one row per linked server, only once a super admin here set something for it:
--     ask_days                as core: the days this server asks that server to keep its mirrors once orphaned (NULL:
--                             off); a mirror's own ask overrides it (mirror_vault.ask_days on the core row)
--     own_days                as mirror node: this server's own retention in days for that server's orphaned copies
--                             (NULL: none, the core's ask decides; 0: a zero-length period)
--     at_end                  as mirror node: discard | hold, what happens when an orphaned copy's retention ends
--   mirror_vault (core row)   ask_days with ask_override: this mirror's own ask (NULL with the override: off; no
--                             override: the linked server's); ask_told: the ask the mirror node last acknowledged (0:
--                             off; NULL: never told, or a node without the feature); holder_*: what the mirror node
--                             last reported it will do (keep_removed, the days it applies, at_end) and when
--   mirror_vault (mirror or orphaned row)
--                             core_ask_days: the core's ask as last received (NULL: off); keep_removed, own_days with
--                             own_days_override, at_end: this server's overrides for this mirror (NULL / no override:
--                             the linked server's setting); orphaned_at: when the row became orphaned (the retention
--                             clock; rows orphaned before this migration count from the upgrade)
--   mirror_offer              retain_days: core, the ask the offer carried (and, once cancelled, the ask at the end);
--                             mirror, the ask the offer arrived with. Core only: holder_*: what the mirror node
--                             reported in its answer to the offer or the cancel; copy_discard_at: the date the mirror
--                             node gave at the cancel for a copy it kept
--
-- Idempotent and safe on upgraded installs: one new table, nullable columns (and two booleans with defaults) added;
-- nothing existing changes except orphaned_at being set on the rows already orphaned. Nothing here is a name, a path or
-- key material.

CREATE TABLE IF NOT EXISTS mirror_peer_retention
(
    peer_id  INTEGER     PRIMARY KEY REFERENCES peer (id) ON DELETE CASCADE,
    ask_days INTEGER     CHECK (ask_days IS NULL OR ask_days BETWEEN 1 AND 36500),
    own_days INTEGER     CHECK (own_days IS NULL OR own_days BETWEEN 0 AND 36500),
    at_end   TEXT        NOT NULL DEFAULT 'hold' CHECK (at_end IN ('discard', 'hold')),
    set_by   INTEGER     REFERENCES users (id) ON DELETE SET NULL,
    set_at   TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);

ALTER TABLE mirror_vault
    ADD COLUMN IF NOT EXISTS ask_days            INTEGER,
    ADD COLUMN IF NOT EXISTS ask_override        BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN IF NOT EXISTS ask_told            INTEGER,
    ADD COLUMN IF NOT EXISTS holder_keep_removed BOOLEAN,
    ADD COLUMN IF NOT EXISTS holder_days         INTEGER,
    ADD COLUMN IF NOT EXISTS holder_at_end       TEXT,
    ADD COLUMN IF NOT EXISTS holder_reported_at  TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS core_ask_days       INTEGER,
    ADD COLUMN IF NOT EXISTS keep_removed        BOOLEAN,
    ADD COLUMN IF NOT EXISTS own_days            INTEGER,
    ADD COLUMN IF NOT EXISTS own_days_override   BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN IF NOT EXISTS at_end              TEXT,
    ADD COLUMN IF NOT EXISTS orphaned_at         TIMESTAMPTZ;

ALTER TABLE mirror_offer
    ADD COLUMN IF NOT EXISTS retain_days         INTEGER,
    ADD COLUMN IF NOT EXISTS holder_keep_removed BOOLEAN,
    ADD COLUMN IF NOT EXISTS holder_days         INTEGER,
    ADD COLUMN IF NOT EXISTS holder_at_end       TEXT,
    ADD COLUMN IF NOT EXISTS holder_reported_at  TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS copy_discard_at     TIMESTAMPTZ;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'mirror_vault'::regclass
                   AND conname = 'mirror_vault_retention_values') THEN
        ALTER TABLE mirror_vault
            ADD CONSTRAINT mirror_vault_retention_values
                CHECK ((ask_days IS NULL OR ask_days BETWEEN 1 AND 36500)
                   AND (ask_told IS NULL OR ask_told BETWEEN 0 AND 36500)
                   AND (holder_days IS NULL OR holder_days BETWEEN 0 AND 36500)
                   AND (holder_at_end IS NULL OR holder_at_end IN ('discard', 'hold'))
                   AND (core_ask_days IS NULL OR core_ask_days BETWEEN 1 AND 36500)
                   AND (own_days IS NULL OR own_days BETWEEN 0 AND 36500)
                   AND (at_end IS NULL OR at_end IN ('discard', 'hold')));
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'mirror_offer'::regclass
                   AND conname = 'mirror_offer_retention_values') THEN
        ALTER TABLE mirror_offer
            ADD CONSTRAINT mirror_offer_retention_values
                CHECK ((retain_days IS NULL OR retain_days BETWEEN 0 AND 36500)
                   AND (holder_days IS NULL OR holder_days BETWEEN 0 AND 36500)
                   AND (holder_at_end IS NULL OR holder_at_end IN ('discard', 'hold')));
    END IF;
END $$;

-- The copies orphaned before this version: their clock starts now (no earlier date can be known; a later one never
-- discards sooner than an operator could expect).
UPDATE mirror_vault SET orphaned_at = CURRENT_TIMESTAMP WHERE role = 'orphaned' AND orphaned_at IS NULL;
