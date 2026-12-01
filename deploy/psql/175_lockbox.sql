-- Lockbox: one-time sealed credential requests (design/core/lockbox.md).
--
--   lockbox                one row per request: its owner, the template exactly as authored (and its SHA-256, which
--                          the sealed envelope's header carries), the public token's lookup id and peppered hash
--                          (share::Token, domain vh/lockbox-token/v1), the opener (`device`: the paired device's row id;
--                          `console`: the passphrase- or passkey-wrapped private key, opaque here), the SHA-256 of the
--                          recipient public key, the state and its times, and the submitter's address and user agent at
--                          seal time. The sealed envelope itself is never stored: it lives in the daemon's memory only
--                          (lockbox::SealedStore), so a restart turns every `sealed` row into `lost`.
--   admin_role.lockbox_permissions
--                          the admin module `lockbox` (bit 0 use: create and manage your own; bit 1 manage_all: list,
--                          revoke and delete anyone's, never collect). Super admins hold both; no other built-in role
--                          holds either.
--
-- Additive and idempotent: one new table, one new column with a default, two permission rows. No existing row changes
-- meaning.

-- ---------------------------------------------------------------------------------------------------- the permission

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM information_schema.columns
        WHERE table_schema = current_schema()
          AND table_name = 'admin_role'
          AND column_name = 'lockbox_permissions'
    ) THEN
        ALTER TABLE admin_role
            ADD COLUMN lockbox_permissions BIT(8) NOT NULL DEFAULT B'00000000';

        UPDATE admin_role SET lockbox_permissions = B'00000011' WHERE name = 'super_admin';
    END IF;
END $$;

INSERT INTO permission (name, description, category, bit_position)
VALUES ('admin.lockbox.use', 'Allows using Lockbox: sending one-time sealed credential requests and managing your own.',
        'admin', 0),
       ('admin.lockbox.manage_all', 'Allows listing, revoking and deleting anyone''s lockboxes (never collecting them).',
        'admin', 1)
ON CONFLICT DO NOTHING;

-- ---------------------------------------------------------------------------------------------------- lockbox

CREATE TABLE IF NOT EXISTS lockbox
(
    id                   UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    owner_id             INTEGER     NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    title                TEXT        NOT NULL CHECK (char_length(title) BETWEEN 1 AND 120),
    template             TEXT        NOT NULL CHECK (octet_length(template) BETWEEN 1 AND 16384),
    template_sha256      BYTEA       NOT NULL CHECK (octet_length(template_sha256) = 32),
    token_lookup_id      UUID        NOT NULL UNIQUE,
    token_hash           BYTEA       NOT NULL,
    opener_kind          TEXT        NOT NULL CHECK (opener_kind IN ('device', 'console')),
    opener_device_id     INTEGER,
    opener_wrap          TEXT        CHECK (opener_wrap IS NULL OR octet_length(opener_wrap) BETWEEN 1 AND 4096),
    opener_key_sha256    BYTEA       NOT NULL CHECK (octet_length(opener_key_sha256) = 32),
    state                TEXT        NOT NULL DEFAULT 'open'
        CHECK (state IN ('open', 'sealed', 'collected', 'revoked', 'expired', 'lost')),
    created_at           TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    expires_at           TIMESTAMPTZ NOT NULL,
    sealed_at            TIMESTAMPTZ,
    sealed_until         TIMESTAMPTZ,
    closed_at            TIMESTAMPTZ,
    submitter_address    TEXT        CHECK (submitter_address IS NULL OR char_length(submitter_address) <= 64),
    submitter_user_agent TEXT        CHECK (submitter_user_agent IS NULL OR char_length(submitter_user_agent) <= 512),

    CHECK ((opener_kind = 'device') = (opener_device_id IS NOT NULL)),
    CHECK ((opener_kind = 'console') = (opener_wrap IS NOT NULL)),
    CHECK ((sealed_at IS NULL) = (sealed_until IS NULL)),
    CHECK (state <> 'sealed' OR sealed_at IS NOT NULL),
    CHECK ((state IN ('open', 'sealed')) = (closed_at IS NULL))
);

CREATE INDEX IF NOT EXISTS lockbox_owner_idx ON lockbox (owner_id, created_at DESC);
CREATE INDEX IF NOT EXISTS lockbox_live_idx ON lockbox (state) WHERE state IN ('open', 'sealed');
