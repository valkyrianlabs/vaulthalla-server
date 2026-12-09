-- Recovering a vault from its opaque copy, and telling a copy that replays an old generation (#554 slice F, part of
-- #552): the key-owning core's side. The core already records, per link, the generation the hosting server holds as
-- its head (opaque_link_publish.head_generation, migration 187). It now records that generation's hash too: the
-- BLAKE2b-256 of the encrypted manifest generation (lower-case hex, the hash the host's own records and the object
-- lane's ETag name). Before every publish, on link-up and before a recovery over the link, the core compares the host's
-- head and retained chain with it: a head behind the recorded one is a rollback, another hash at the recorded generation
-- or a broken parent chain a divergence, and publishing to that copy stops. The row outlives the vault (its link row
-- keeps the vault uid when the vault is deleted), so a recovery after losing the vault, but not this server, can still
-- tell. Nothing here is a name, a path or key material.
--
-- Idempotent and safe on upgraded installs: one nullable column; nothing existing changes. Rows from before it have no
-- hash until their next publish records one.

ALTER TABLE opaque_link_publish
    ADD COLUMN IF NOT EXISTS head_hash TEXT CHECK (head_hash IS NULL OR head_hash ~ '^[0-9a-f]{64}$');
