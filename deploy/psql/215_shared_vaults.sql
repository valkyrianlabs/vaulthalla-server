-- Vaults that several servers write to (vh vault join, design/cloud/mirrors.md): in every one of them this server now takes the
-- other's changes, also where the strategy is mirror. That makes the strategy sync a second name for it (at the end).
--
-- remote_manifest_state.joined_at   when another server was last found to have joined: said once, for a week
-- files_trashed.elsewhere           another server that writes to the same bucket deleted it. It waits as long as what sync took
--                                   away, and the limits on the trash don't count it meanwhile. Its cause can't be 'sync': the
--                                   manifest leaves those rows out, and the other server would read that as an emptied trash. What it
--                                   has in the bucket only could then no longer be restored.
ALTER TABLE remote_manifest_state ADD COLUMN joined_at TIMESTAMPTZ DEFAULT NULL;
ALTER TABLE files_trashed ADD COLUMN elsewhere BOOLEAN NOT NULL DEFAULT FALSE;

-- With that, `sync` and `mirror` do the same in every vault: `mirror` is the name, and `sync` stays accepted where somebody
-- chooses a strategy (sync::model::strategyFromString). Nothing about these vaults changes.
UPDATE rsync SET strategy = 'mirror' WHERE strategy = 'sync';
ALTER TABLE rsync DROP CONSTRAINT IF EXISTS rsync_strategy_check;
ALTER TABLE rsync ADD CONSTRAINT rsync_strategy_check CHECK (strategy IN ('cache', 'mirror', 'hybrid'));

UPDATE s3_gateway_upstream_profile SET sync_strategy = 'mirror' WHERE sync_strategy = 'sync';
ALTER TABLE s3_gateway_upstream_profile DROP CONSTRAINT IF EXISTS s3_gateway_upstream_profile_sync_strategy_check;
ALTER TABLE s3_gateway_upstream_profile ADD CONSTRAINT s3_gateway_upstream_profile_sync_strategy_check
    CHECK (sync_strategy IN ('cache', 'mirror', 'hybrid'));
