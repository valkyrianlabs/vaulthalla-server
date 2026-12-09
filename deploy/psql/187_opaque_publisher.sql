-- Publishing a vault to its opaque copies (#554 slice E, part of #552): the key-owning core's side. The core keeps one
-- opaque manifest chain per vault, shared by all of the vault's opaque links and separate from any bucket chain
-- (remote_manifest_state): it numbers the generations and remembers them back to the slowest link, and it records,
-- per link, what the hosting server holds and where its head is. Nothing here is a name, a path or key material: the
-- chain's roots and segments are the encrypted manifest's own VHF1 objects (kind 3 and kind 2), object ids are opaque
-- 16-byte ids, hashes are BLAKE2b-256 of ciphertext (lower-case hex).
--
--   opaque_chain             one row per vault that has published a chain generation: its head
--   opaque_chain_generation  the chain's roots (the sealed manifest root of each generation), kept from the oldest
--                            generation a link still needs (to catch up, or because the host still retains it) to the
--                            head. root_sha256 is the manifest's own chain hash (a root's `prev`); hash is the BLAKE2b
--                            of its bytes, which the host's parent_hash names.
--   opaque_chain_object      every object a kept generation names: content (a sealed generation of a file, id = the
--                            first 16 bytes of its VHF1 salt; generation = the salt, hex, to check the file before it is
--                            sent; file_uid = the file it was the current generation of: this server's own catalog key,
--                            never sent), segment (id = its sid; bytes kept here) and envelope (a KEV1 recovery envelope, id =
--                            its kid; bytes kept here once read). first_generation .. last_generation (NULL: the head
--                            names it) is the range of generations that name it; a segment written for a root that was
--                            never committed has first_generation NULL until the next commit drops it.
--   opaque_link_publish      per core link: the publish state the status shows (never | publishing | current | behind |
--                            failed, with a typed reason), the head the host holds, the retention it was last told,
--                            totals sent and when, not_before (a busy host's Retry-After), and incomplete_through:
--                            the newest generation the host holds that names objects it was not sent (content this
--                            server no longer had, or that changed while it was read); NULL when every generation it
--                            holds was sent whole. Generations after it are restorable in full from the host.
--   opaque_link_object       per core link: each object the host holds or is being sent (held false until the host
--                            answered), the sequence number it was sent with (resent with the same one), and whether a
--                            committed generation introduced it.
--
-- Idempotent and safe on upgraded installs: new tables and indexes only; nothing existing changes.

CREATE TABLE IF NOT EXISTS opaque_chain
(
    vault_id        INTEGER     PRIMARY KEY REFERENCES vault (id) ON DELETE CASCADE,
    head_generation BIGINT      CHECK (head_generation IS NULL OR head_generation >= 1),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS opaque_chain_generation
(
    vault_id     INTEGER     NOT NULL REFERENCES vault (id) ON DELETE CASCADE,
    generation   BIGINT      NOT NULL CHECK (generation >= 1),
    root_sha256  TEXT        NOT NULL CHECK (root_sha256 ~ '^[0-9a-f]{64}$'),
    hash         TEXT        NOT NULL CHECK (hash ~ '^[0-9a-f]{64}$'),
    parent_hash  TEXT        CHECK (parent_hash IS NULL OR parent_hash ~ '^[0-9a-f]{64}$'),
    size_bytes   BIGINT      NOT NULL CHECK (size_bytes > 0),
    bytes        BYTEA       NOT NULL,
    published_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (vault_id, generation)
);

CREATE TABLE IF NOT EXISTS opaque_chain_object
(
    vault_id         INTEGER NOT NULL REFERENCES vault (id) ON DELETE CASCADE,
    object_id        UUID    NOT NULL,
    kind             TEXT    NOT NULL CHECK (kind IN ('content', 'segment', 'envelope')),
    size_bytes       BIGINT  NOT NULL CHECK (size_bytes >= 0),
    hash             TEXT    CHECK (hash IS NULL OR hash ~ '^[0-9a-f]{64}$'),
    generation       TEXT    CHECK (generation IS NULL OR generation ~ '^[0-9a-f]{64}$'),
    file_uid         UUID,
    first_generation BIGINT  CHECK (first_generation IS NULL OR first_generation >= 1),
    last_generation  BIGINT  CHECK (last_generation IS NULL OR last_generation >= 0),
    bytes            BYTEA,
    PRIMARY KEY (vault_id, object_id),
    CONSTRAINT opaque_chain_object_content CHECK ((kind = 'content') = (generation IS NOT NULL AND file_uid IS NOT NULL))
);
CREATE INDEX IF NOT EXISTS idx_opaque_chain_object_named ON opaque_chain_object (vault_id, last_generation);

CREATE TABLE IF NOT EXISTS opaque_link_publish
(
    link_id           INTEGER     PRIMARY KEY REFERENCES opaque_link (id) ON DELETE CASCADE,
    state             TEXT        NOT NULL DEFAULT 'never'
                                  CHECK (state IN ('never', 'publishing', 'current', 'behind', 'failed')),
    reason            TEXT        CHECK (reason IS NULL OR reason ~ '^[a-z0-9_.]{1,48}$'),
    detail            TEXT        CHECK (detail IS NULL OR char_length(detail) <= 2000),
    head_generation   BIGINT      CHECK (head_generation IS NULL OR head_generation >= 1),
    incomplete_through BIGINT     CHECK (incomplete_through IS NULL OR incomplete_through >= 1),
    retention_sent    INTEGER     CHECK (retention_sent IS NULL OR retention_sent BETWEEN 1 AND 1000),
    reconciled        BOOLEAN     NOT NULL DEFAULT FALSE,
    objects_sent      BIGINT      NOT NULL DEFAULT 0 CHECK (objects_sent >= 0),
    bytes_sent        BIGINT      NOT NULL DEFAULT 0 CHECK (bytes_sent >= 0),
    published_at      TIMESTAMPTZ,
    not_before        TIMESTAMPTZ,
    updated_at        TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS opaque_link_object
(
    link_id    INTEGER NOT NULL REFERENCES opaque_link (id) ON DELETE CASCADE,
    object_id  UUID    NOT NULL,
    seq        BIGINT  NOT NULL CHECK (seq >= 1),
    size_bytes BIGINT  NOT NULL CHECK (size_bytes >= 0),
    hash       TEXT    NOT NULL CHECK (hash ~ '^[0-9a-f]{64}$'),
    held       BOOLEAN NOT NULL DEFAULT FALSE,
    introduced BOOLEAN NOT NULL DEFAULT FALSE,
    PRIMARY KEY (link_id, object_id)
);
CREATE INDEX IF NOT EXISTS idx_opaque_link_object_pending ON opaque_link_object (link_id) WHERE held AND NOT introduced;
