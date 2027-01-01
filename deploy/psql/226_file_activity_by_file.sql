-- A save through the mount goes on with the file's last activity instead of adding one for each of its steps
-- (db::query::fs::File::updateFile), so that one is looked up with every upload. Safe to run again.
CREATE INDEX IF NOT EXISTS idx_file_activity_file ON file_activity (file_id, id DESC);
