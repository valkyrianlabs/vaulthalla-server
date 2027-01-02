-- Why a sync run, one of its operations, a move or copy or an upload through a share link failed, as data: the step, a code from the
-- catalog (core/src/diag/Catalog.cpp), its cause, whether a retry can help and the provider's answer. Never a file's name: the text and
-- the path stay in the columns beside it. NULL: it didn't fail, or an older server recorded it. Safe to run again.
ALTER TABLE sync_event
    ADD COLUMN IF NOT EXISTS failure JSONB,
    ADD COLUMN IF NOT EXISTS failed_operations JSONB;   -- each kind once, with its count

ALTER TABLE operations
    ADD COLUMN IF NOT EXISTS failure JSONB;

ALTER TABLE share_upload
    ADD COLUMN IF NOT EXISTS failure JSONB;
