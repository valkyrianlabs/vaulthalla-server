-- Keeping an orphaned opaque copy as the claimant's own copy (#554, part of #552; `vh vault recover --from-orphan ...
-- --keep-copy`, mirror/opaque/Rebind.hpp). After a claim over the link restored a vault onto the claimant, the claimant
-- asks the holding server to re-bind the orphan to it: the holder pins the claimant as the copy's key owner, opens the
-- copy and links it, in one transaction; the claimant then links it on its side, its opaque chain seeded with the head
-- generation it authenticated during the recovery, so the next delivery sends only what changed.
--
--   opaque_rebind        on the claimant: a re-bind asked for and not yet settled. Written in the transaction that
--                        commits the restored vault (with the chain seeded from the copy's head), before the holder is
--                        asked; removed when the holder's answer is known: in the transaction that links the copy here
--                        (opaque_link, side core, `linked`, and its publish record starting from the head it verified),
--                        or with the seeded chain when the holder did not take it. A row left by a crash or a lost
--                        answer is settled by asking the holder (peer.opaque.rebind.state) once the link is up; the
--                        holder answers definitively and never takes a re-bind it answered `unknown` for.
--                        vault_id is set NULL with the vault (the answer still settles it, as a link without a vault).
--
-- On the holding server a re-bind needs no new column: the opaque vault's owner and closed_at change, the old link's
-- `ended` host row is settled `removed` (reason `rebound`, copy kept) and a new host row is `linked`.
--
-- Idempotent and safe on upgraded installs: a new table; nothing existing changes.

CREATE TABLE IF NOT EXISTS opaque_rebind
(
    id                 SERIAL      PRIMARY KEY,
    link_uid           UUID        NOT NULL UNIQUE,
    peer_id            INTEGER     NOT NULL REFERENCES peer (id) ON DELETE CASCADE,
    vault_id           INTEGER     REFERENCES vault (id) ON DELETE SET NULL,
    vault_uid          UUID        NOT NULL,
    copy               INTEGER     NOT NULL CHECK (copy >= 1),
    display_name       TEXT        NOT NULL CHECK (char_length(display_name) BETWEEN 1 AND 100),
    size_bytes         BIGINT      NOT NULL CHECK (size_bytes >= 0),
    retention          INTEGER     NOT NULL CHECK (retention BETWEEN 1 AND 1000),
    head_generation    BIGINT      NOT NULL CHECK (head_generation >= 1),
    head_hash          TEXT        NOT NULL CHECK (head_hash ~ '^[0-9a-f]{64}$'),
    incomplete_through BIGINT      CHECK (incomplete_through IS NULL OR incomplete_through >= 1),
    started_by         INTEGER     REFERENCES users (id) ON DELETE SET NULL,
    attempts           INTEGER     NOT NULL DEFAULT 0,
    last_error         TEXT        CHECK (last_error IS NULL OR char_length(last_error) <= 2000),
    created_at         TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE (vault_uid, peer_id)
);
