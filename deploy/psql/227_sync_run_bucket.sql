-- The bucket a sync run ran against, as it was named then: a remote can be given another bucket later, or removed. Runs from
-- before have none until then (db::query::sync::Event::runs). Safe to run again.
ALTER TABLE sync_event ADD COLUMN IF NOT EXISTS bucket TEXT DEFAULT NULL;
