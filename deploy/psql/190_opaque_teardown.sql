-- Ending and removing an opaque copy (#554 slice G1, part of #552). An opaque copy (migration 186) could be offered,
-- accepted and published to, but never ended. Now:
--
--   - the vault's key owner (the core) ends a copy with an explicit choice for the ciphertext the hosting server holds:
--     remove it there or keep it there. Until the host has been told, the core's row is `ending` (open: the offer
--     service keeps telling it); then `ended`.
--   - the host's operator removes a copy it holds whatever its state; the host's row is `removed`. A copy whose link
--     ended while the host kept the ciphertext (the owner chose to keep it, or the servers were unlinked) is `ended` on
--     the host until its operator removes it.
--   - a vault being deleted on the core records, per copy, what its purge does to it (remove or keep), and a restore
--     clears it.
--
--   opaque_link.remove_copy    the owner's choice when the copy was ended (core: as asked; host: as received);
--                              NULL until then
--   opaque_link.copy_outcome   what became of the host's ciphertext: removed | kept | missing (the host held no such
--                              copy). Core: as the host answered; host: what it did
--   opaque_link.purge_copy     core: what the vault's purge does to this copy (remove | keep), recorded when the
--                              vault's deletion is scheduled, cleared when it is restored, acted on at the purge
--   opaque_link states         core: offered | linked | ending | ended | declined | cancelled | expired | failed;
--                              host: pending | linked | ended | removed | declined | cancelled | expired | failed.
--                              `ending` is open (finished_at NULL); `ended` and `removed` are finished.
--   opaque_vault.closed_at     the hosted opaque vault takes no more instructions from anyone and serves nothing over
--                              the object lane: its link ended (the ciphertext kept for the operator to dump or
--                              remove). NULL while its key owner's instructions are taken.
--
-- Idempotent and safe on upgraded installs: nullable columns added; 186's checks on opaque_link's states (unnamed
-- there, so found by what they check) are replaced by named ones that admit the new states. Every row allowed before is
-- allowed after. Nothing is a name, a path or key material.

ALTER TABLE opaque_link
    ADD COLUMN IF NOT EXISTS remove_copy  BOOLEAN,
    ADD COLUMN IF NOT EXISTS copy_outcome TEXT,
    ADD COLUMN IF NOT EXISTS purge_copy   TEXT;

DO $$
DECLARE
    c record;
BEGIN
    -- Every CHECK on opaque_link that names its state (186's column check and its three table checks, or this file's
    -- own from an earlier run) goes; the named ones below replace them.
    FOR c IN SELECT conname FROM pg_constraint
             WHERE conrelid = 'opaque_link'::regclass AND contype = 'c'
               AND (pg_get_constraintdef(oid) LIKE '%state%' OR conname IN ('opaque_link_copy_outcome_values',
                                                                           'opaque_link_purge_copy_values'))
    LOOP
        EXECUTE format('ALTER TABLE opaque_link DROP CONSTRAINT %I', c.conname);
    END LOOP;
END $$;

ALTER TABLE opaque_link
    ADD CONSTRAINT opaque_link_state_values
        CHECK (state IN ('offered', 'pending', 'linked', 'ending', 'ended', 'removed', 'declined', 'cancelled',
                         'expired', 'failed')),
    ADD CONSTRAINT opaque_link_side_states
        CHECK ((side = 'core' AND state IN ('offered', 'linked', 'ending', 'ended', 'declined', 'cancelled', 'expired',
                                            'failed'))
            OR (side = 'host' AND state IN ('pending', 'linked', 'ended', 'removed', 'declined', 'cancelled', 'expired',
                                            'failed'))),
    ADD CONSTRAINT opaque_link_finished_states
        CHECK ((finished_at IS NULL) = (state IN ('offered', 'pending', 'linked', 'ending'))),
    ADD CONSTRAINT opaque_link_linked_at CHECK ((linked_at IS NOT NULL) OR state <> 'linked'),
    ADD CONSTRAINT opaque_link_copy_outcome_values
        CHECK (copy_outcome IS NULL OR copy_outcome IN ('removed', 'kept', 'missing')),
    ADD CONSTRAINT opaque_link_purge_copy_values CHECK (purge_copy IS NULL OR purge_copy IN ('remove', 'keep'));

ALTER TABLE opaque_vault
    ADD COLUMN IF NOT EXISTS closed_at TIMESTAMPTZ;
