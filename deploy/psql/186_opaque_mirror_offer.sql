-- Offering a vault as an opaque copy (#554 slice B+C, part of #552): the permission and the offer handshake between a
-- server that owns a vault's keys (the core) and a linked server that will hold the vault as ciphertext only (the
-- host; an opaque vault there, migration 184). No bytes flow yet: after this, an accepted offer leaves an empty opaque
-- vault on the host and a link recorded on both servers.
--
--   opaque_link        one row per offer on each server that takes part: side 'core' on the server that owns the
--                      vault's keys, side 'host' on the linked server it is offered to, sharing link_uid (the
--                      mirror_offer pattern, migration 163). What crosses the link is only ids, numbers, the display
--                      name and the core's key fingerprint (mirror/opaque/Wire.hpp): no file or folder names, paths,
--                      keys, user names or the vault's description. Columns:
--                        vault_uid             the vault's uid, the same on both servers
--                        vault_id              core: the vault offered; host: the opaque vault created on accept
--                        display_name          the vault's public name, as the core gives it (1..100)
--                        size_bytes            core: what the vault holds now (the host's space check)
--                        retention             the manifest generations the core asks the host to keep: the per-link
--                                              override when one was given, else the core's vaults.opaque
--                                              .retained_generations at the offer (1..1000)
--                        retention_override    core: whether `retention` was given for this link
--                        owner_node_id         host: the core's node id, from the authenticated peer row of the link
--                                              the offer arrived on, never from the payload; core: this node's
--                        owner_key_fingerprint SHA-256 (lower-case hex) of the core's attestation public key. Host:
--                                              as the offer states it; an offer whose fingerprint is not of a key
--                                              pinned for that peer is declined, so a linked row's is always one
--                        state                 core: offered | linked | declined | cancelled | expired | failed;
--                                              host: pending | linked | declined | cancelled | expired | failed
--                        notify                the other server has not been told this state yet
--                      An offer a person has not answered expires (expires_at, 7 days); a finished row (declined,
--                      cancelled, expired, failed) is swept 30 days after it ended. A linked row stays.
--   admin.mirror.offer_opaque   bit 2 of admin_role.mirror_permissions (167's column): "Offer vaults as opaque
--                      copies", held by super_admin alone among the built-in roles.
--
-- Idempotent and safe on upgraded installs: one new table and its indexes, one permission row, one bit set on
-- super_admin when it is not set yet; nothing existing changes.

CREATE TABLE IF NOT EXISTS opaque_link
(
    id                    SERIAL PRIMARY KEY,
    link_uid              UUID        NOT NULL,
    side                  TEXT        NOT NULL CHECK (side IN ('core', 'host')),
    peer_id               INTEGER     NOT NULL REFERENCES peer (id),
    vault_uid             UUID        NOT NULL,
    vault_id              INTEGER     REFERENCES vault (id) ON DELETE SET NULL,
    display_name          TEXT        NOT NULL CHECK (char_length(display_name) BETWEEN 1 AND 100),
    size_bytes            BIGINT      NOT NULL DEFAULT 0 CHECK (size_bytes >= 0),
    retention             INTEGER     NOT NULL CHECK (retention BETWEEN 1 AND 1000),
    retention_override    BOOLEAN     NOT NULL DEFAULT FALSE,
    owner_node_id         TEXT        NOT NULL CHECK (char_length(owner_node_id) BETWEEN 1 AND 64),
    owner_key_fingerprint TEXT        NOT NULL CHECK (owner_key_fingerprint ~ '^[0-9a-f]{64}$'),
    state                 TEXT        NOT NULL CHECK (state IN ('offered', 'pending', 'linked', 'declined', 'cancelled',
                                                                'expired', 'failed')),
    notify                BOOLEAN     NOT NULL DEFAULT FALSE,
    reason                TEXT        CHECK (reason IS NULL OR char_length(reason) <= 64),
    detail                TEXT        CHECK (detail IS NULL OR char_length(detail) <= 2000),
    started_by            INTEGER     REFERENCES users (id) ON DELETE SET NULL,
    decided_by            INTEGER     REFERENCES users (id) ON DELETE SET NULL,
    attempts              INTEGER     NOT NULL DEFAULT 0,
    last_error            TEXT        CHECK (last_error IS NULL OR char_length(last_error) <= 2000),
    created_at            TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at            TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    expires_at            TIMESTAMPTZ NOT NULL,
    linked_at             TIMESTAMPTZ,
    finished_at           TIMESTAMPTZ,
    CHECK ((side = 'core' AND state IN ('offered', 'linked', 'declined', 'cancelled', 'expired', 'failed'))
        OR (side = 'host' AND state IN ('pending', 'linked', 'declined', 'cancelled', 'expired', 'failed'))),
    CHECK ((finished_at IS NULL) = (state IN ('offered', 'pending', 'linked'))),
    CHECK ((linked_at IS NOT NULL) OR state <> 'linked')
);

CREATE UNIQUE INDEX IF NOT EXISTS opaque_link_uid_key ON opaque_link (link_uid, side);
-- One open offer or link of a vault per linked server on each side (finished rows stay for the record).
CREATE UNIQUE INDEX IF NOT EXISTS opaque_link_active_key ON opaque_link (vault_uid, peer_id, side)
    WHERE finished_at IS NULL;
-- What the offer service looks at on every pass: the rows that still have something to do or to tell.
CREATE INDEX IF NOT EXISTS opaque_link_open_idx ON opaque_link (peer_id) WHERE finished_at IS NULL OR notify;
CREATE INDEX IF NOT EXISTS opaque_link_vault_idx ON opaque_link (vault_id) WHERE vault_id IS NOT NULL;

-- ---------------------------------------------------------------------------------------------------- the permission
-- "Offer vaults as opaque copies" (admin::MirrorPermissions bit 2, beside 167's admin.mirror.detach at bit 0 and 168's
-- admin.mirror.takeover at bit 1). super_admin holds every mirror bit; setting the bit again is a no-op.
INSERT INTO permission (name, description, category, bit_position)
VALUES ('admin.mirror.offer_opaque', 'Allows offering vaults this server owns the keys of to a linked server as opaque '
                                     'copies, held there as ciphertext only, together with the right to manage the '
                                     'vault and assign its vault roles.', 'admin', 2)
ON CONFLICT DO NOTHING;

UPDATE admin_role SET mirror_permissions = mirror_permissions | B'00000100'
WHERE name = 'super_admin' AND (mirror_permissions & B'00000100') = B'00000000';
