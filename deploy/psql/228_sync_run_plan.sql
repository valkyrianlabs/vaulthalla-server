-- What a sync run set out to move (files and bytes, up and down), stored with its heartbeat beside what it did so far: a run that is
-- stopped can say how far it got (db::query::sync::Event::cutShort). Runs from before have 0, which says nothing. Safe to run again.
ALTER TABLE sync_event
    ADD COLUMN IF NOT EXISTS files_planned BIGINT NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS bytes_planned BIGINT NOT NULL DEFAULT 0;
