-- Opaque vaults (#553, part of #552): a vault this node hosts as ciphertext only, for a key owner elsewhere.
--
-- One node owns a vault's keys; a node downstream of it may hold the same vault as an opaque vault: no keys, no names,
-- no paths, almost no function. The vault keeps its row in `vault` (its id, uid, display name and backing alias) with
-- type 'opaque', the kind a vault is created with and keeps for life, and a subtype row in opaque_vault, as an S3 vault
-- has its row in s3:
--
--   opaque_vault                the key owner's identity (its node id and its key's fingerprint, both stated by the
--                               owner) and the head: the last manifest generation accepted. vault.name is the public
--                               display name, vault.uid the owner's vault uid, vault.owner_id NULL (no local owner).
--   opaque_manifest_generation  the encrypted manifest generations, numbered by the key owner from 1: each states the
--                               hash of the generation it follows (NULL for the first), its own ciphertext hash and
--                               size, and when it arrived. A generation is accepted only if it follows the head
--                               (vault/opaque/Store.hpp); the bytes are a file in the vault's backing directory.
--   opaque_object               a flat store of opaque objects: the owner's 16-byte object id, the sequence number the
--                               owner gave it, size, ciphertext hash, and the manifest generation that introduced it
--                               (NULL while staged, before a generation names it). No names, paths or parent links:
--                               the tree exists only inside the encrypted manifest, which this node cannot read. The
--                               bytes are a file in the vault's backing directory, named by the object id.
--
-- Hashes are BLAKE2b-256 of the ciphertext, lower-case hex: the content hash the opaque layout already records for
-- sealed bytes (design/encryption/02-authenticated-file-format.md §3.8). Objects and generations are deleted only on
-- the key owner's instruction (or with the vault as a whole).
--
-- There is no vault_keys row for an opaque vault, nor any key material. The backstop below refuses what would give one
-- a key, a file tree, a sync task, an upstream, an S3 gateway bucket or a share, whatever path tried (psql by hand
-- included): the daemon refuses first, with one typed refusal (vault/opaque/Gate.hpp, code `opaque_vault`); this only
-- catches what a surface missed. The kind can't change in either direction.
--
-- Idempotent and safe on upgraded installs: the type CHECK is widened once (whatever it was named), the tables, index,
-- functions and triggers are new. No existing row changes. Cost on a node without opaque vaults: one read of the empty
-- opaque_vault table per row inserted into the guarded tables.

DO $$
DECLARE
    c RECORD;
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint
                   WHERE conrelid = 'vault'::regclass AND contype = 'c' AND conname = 'vault_type_check'
                     AND pg_get_constraintdef(oid) LIKE '%''opaque''%') THEN
        FOR c IN SELECT conname FROM pg_constraint
                 WHERE conrelid = 'vault'::regclass AND contype = 'c'
                   AND pg_get_constraintdef(oid) LIKE '%''local''%'
                   AND pg_get_constraintdef(oid) LIKE '%''s3''%'
        LOOP
            EXECUTE format('ALTER TABLE vault DROP CONSTRAINT %I', c.conname);
        END LOOP;
        ALTER TABLE vault ADD CONSTRAINT vault_type_check CHECK (type IN ('local', 's3', 'opaque'));
    END IF;
END $$;

CREATE TABLE IF NOT EXISTS opaque_vault
(
    vault_id              INTEGER PRIMARY KEY REFERENCES vault (id) ON DELETE CASCADE,
    owner_node_id         TEXT        NOT NULL CHECK (char_length(owner_node_id) BETWEEN 1 AND 64),
    owner_key_fingerprint TEXT        NOT NULL CHECK (char_length(owner_key_fingerprint) BETWEEN 1 AND 128),
    head_generation       BIGINT      DEFAULT NULL CHECK (head_generation >= 1),
    created_at            TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS opaque_manifest_generation
(
    vault_id        INTEGER     NOT NULL REFERENCES opaque_vault (vault_id) ON DELETE CASCADE,
    generation      BIGINT      NOT NULL CHECK (generation >= 1),
    parent_hash     TEXT        DEFAULT NULL CHECK (parent_hash ~ '^[0-9a-f]{64}$'),
    ciphertext_hash TEXT        NOT NULL CHECK (ciphertext_hash ~ '^[0-9a-f]{64}$'),
    size_bytes      BIGINT      NOT NULL CHECK (size_bytes >= 0),
    received_at     TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (vault_id, generation),
    CHECK ((generation = 1) = (parent_hash IS NULL))
);

CREATE TABLE IF NOT EXISTS opaque_object
(
    vault_id        INTEGER     NOT NULL REFERENCES opaque_vault (vault_id) ON DELETE CASCADE,
    object_id       UUID        NOT NULL,
    seq             BIGINT      NOT NULL CHECK (seq >= 1),
    size_bytes      BIGINT      NOT NULL CHECK (size_bytes >= 0),
    ciphertext_hash TEXT        NOT NULL CHECK (ciphertext_hash ~ '^[0-9a-f]{64}$'),
    generation      BIGINT      DEFAULT NULL,
    stored_at       TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (vault_id, object_id),
    FOREIGN KEY (vault_id, generation) REFERENCES opaque_manifest_generation (vault_id, generation)
);

CREATE INDEX IF NOT EXISTS opaque_object_seq_idx ON opaque_object (vault_id, seq);

-- ---------------------------------------------------------------------------------------------- the backstop

-- An opaque vault never gets a row in the guarded tables. TG_ARGV[0] names the table's vault column.
CREATE OR REPLACE FUNCTION vh_opaque_vault_backstop() RETURNS TRIGGER AS $$
DECLARE
    vault INTEGER;
BEGIN
    -- The common path: no opaque vault is hosted here.
    IF NOT EXISTS (SELECT 1 FROM opaque_vault) THEN
        RETURN NEW;
    END IF;
    vault := (to_jsonb(NEW) ->> TG_ARGV[0])::INTEGER;
    IF vault IS NOT NULL AND EXISTS (SELECT 1 FROM vault v WHERE v.id = vault AND v.type = 'opaque') THEN
        RAISE EXCEPTION 'opaque_vault: vault % is an opaque vault: this node holds its ciphertext only and gives it no %',
            vault, TG_TABLE_NAME
            USING ERRCODE = 'P0001', HINT = 'vault/opaque/Gate.hpp: the gate missed this path';
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DO $$
DECLARE
    t TEXT;
BEGIN
    FOREACH t IN ARRAY ARRAY['fs_entry', 'files_trashed', 'vault_keys', 'vault_keys_trashed', 'sync', 's3',
                             's3_gateway_bucket', 'share_link']
    LOOP
        EXECUTE format('DROP TRIGGER IF EXISTS vh_opaque_vault_backstop ON %I', t);
        EXECUTE format('CREATE TRIGGER vh_opaque_vault_backstop BEFORE INSERT OR UPDATE OF vault_id ON %I '
                       'FOR EACH ROW EXECUTE FUNCTION vh_opaque_vault_backstop(''vault_id'')', t);
    END LOOP;
END $$;

-- A vault is opaque from its creation to its removal: the kind never changes, in either direction.
CREATE OR REPLACE FUNCTION vh_opaque_vault_kind_fixed() RETURNS TRIGGER AS $$
BEGIN
    IF (OLD.type = 'opaque') IS DISTINCT FROM (NEW.type = 'opaque') THEN
        RAISE EXCEPTION 'opaque_vault: vault % can''t change kind between opaque and %', NEW.id,
            CASE WHEN OLD.type = 'opaque' THEN NEW.type ELSE OLD.type END
            USING ERRCODE = 'P0001';
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS vh_opaque_vault_kind_fixed ON vault;
CREATE TRIGGER vh_opaque_vault_kind_fixed BEFORE UPDATE OF type ON vault FOR EACH ROW
    EXECUTE FUNCTION vh_opaque_vault_kind_fixed();

-- The subtype row belongs to an opaque vault only.
CREATE OR REPLACE FUNCTION vh_opaque_vault_subtype() RETURNS TRIGGER AS $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM vault v WHERE v.id = NEW.vault_id AND v.type = 'opaque') THEN
        RAISE EXCEPTION 'opaque_vault: vault % is not an opaque vault', NEW.vault_id USING ERRCODE = 'P0001';
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS vh_opaque_vault_subtype ON opaque_vault;
CREATE TRIGGER vh_opaque_vault_subtype BEFORE INSERT OR UPDATE OF vault_id ON opaque_vault FOR EACH ROW
    EXECUTE FUNCTION vh_opaque_vault_subtype();
