-- Opaque vaults, the hosting node's store (#554, part of #552; migration 184 made the kind).
--
-- Three changes, decided by Cooper on 2026-12-08 (#553):
--
--   1. Any first generation. A hosting node accepts whatever manifest generation number it is first handed, so the key
--      owner keeps one numbering for every node downstream of it; that first one may state a parent hash, recorded
--      unverified. Afterwards only head + 1 naming the head's hash (vault/opaque/Store.hpp). Generation 1 still never
--      has a parent: CHECK (generation > 1 OR parent_hash IS NULL) replaces (generation = 1) = (parent_hash IS NULL).
--   2. Retention. The key owner states how many manifest generations to keep (retention_owner); this node keeps the
--      smaller of that and its own ceiling (config.yaml vaults.opaque.max_retained_generations) and records the result
--      (retention_effective). Older generations are pruned, rows and files, when a generation is committed.
--   3. Pruning never touches an object: opaque_object.generation (the generation that introduced it) is plain data now,
--      so the foreign key to opaque_manifest_generation goes. Objects still go only on the owner's deletion
--      instruction (or with the vault as a whole).
--
-- Idempotent and safe on upgraded installs: constraints are found by what they say (their generated names are not
-- relied on) and replaced once; the new columns are added once. Nothing creates an opaque vault in production yet, so
-- existing rows exist only on development databases: they take the owner-side default retention, 5.

DO $$
DECLARE
    c RECORD;
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint
                   WHERE conrelid = 'opaque_manifest_generation'::regclass AND contype = 'c'
                     AND conname = 'opaque_manifest_generation_first_parent') THEN
        FOR c IN SELECT conname FROM pg_constraint
                 WHERE conrelid = 'opaque_manifest_generation'::regclass AND contype = 'c'
                   AND pg_get_constraintdef(oid) LIKE '%generation = 1%'
                   AND pg_get_constraintdef(oid) LIKE '%parent_hash IS NULL%'
        LOOP
            EXECUTE format('ALTER TABLE opaque_manifest_generation DROP CONSTRAINT %I', c.conname);
        END LOOP;
        ALTER TABLE opaque_manifest_generation
            ADD CONSTRAINT opaque_manifest_generation_first_parent CHECK (generation > 1 OR parent_hash IS NULL);
    END IF;
END $$;

DO $$
DECLARE
    c RECORD;
BEGIN
    FOR c IN SELECT conname FROM pg_constraint
             WHERE conrelid = 'opaque_object'::regclass AND contype = 'f'
               AND confrelid = 'opaque_manifest_generation'::regclass
    LOOP
        EXECUTE format('ALTER TABLE opaque_object DROP CONSTRAINT %I', c.conname);
    END LOOP;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint
                   WHERE conrelid = 'opaque_object'::regclass AND contype = 'c'
                     AND conname = 'opaque_object_generation_positive') THEN
        ALTER TABLE opaque_object ADD CONSTRAINT opaque_object_generation_positive CHECK (generation >= 1);
    END IF;
END $$;

ALTER TABLE opaque_vault
    ADD COLUMN IF NOT EXISTS retention_owner INTEGER NOT NULL DEFAULT 5
        CHECK (retention_owner BETWEEN 1 AND 1000),
    ADD COLUMN IF NOT EXISTS retention_effective INTEGER NOT NULL DEFAULT 5
        CHECK (retention_effective BETWEEN 1 AND 1000);
-- Every later row states both (vault/opaque/Store.cpp create).
ALTER TABLE opaque_vault ALTER COLUMN retention_owner DROP DEFAULT;
ALTER TABLE opaque_vault ALTER COLUMN retention_effective DROP DEFAULT;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint
                   WHERE conrelid = 'opaque_vault'::regclass AND contype = 'c'
                     AND conname = 'opaque_vault_retention_within_owner') THEN
        ALTER TABLE opaque_vault
            ADD CONSTRAINT opaque_vault_retention_within_owner CHECK (retention_effective <= retention_owner);
    END IF;
END $$;
