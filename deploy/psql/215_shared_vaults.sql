-- Vaults that several servers write to (vh vault join, design/cloud/mirrors.md): in every one of them this server now takes the
-- other's changes, also where the strategy is mirror.
--
-- remote_manifest_state.joined_at   when another server was last found to have joined: said once, for a week
-- files_trashed.elsewhere           another server that writes to the same bucket deleted it. Both servers' manifests describe
--                                   it, so its cause stays 'deleted', but nobody here was asked: it waits as long as what sync
--                                   took away, and the limits on the trash don't count it meanwhile.
ALTER TABLE remote_manifest_state ADD COLUMN joined_at TIMESTAMPTZ DEFAULT NULL;
ALTER TABLE files_trashed ADD COLUMN elsewhere BOOLEAN NOT NULL DEFAULT FALSE;
