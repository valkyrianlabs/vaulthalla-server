-- Identity checks on vaults (design/core/identity-gates.md; Cooper, 2026-12-02): an optional gate that asks a person to
-- prove again who they are before a protected vault's contents open, and keeps agents out of it.
--
--   require_identity_check   the vault's contents open only to a session that passed an identity check on this node
--                            within auth.identity_check.idle_seconds (auth/identity/Gate.hpp); agents never
--   identity_allow_s3        the S3 gateway may still reach a protected vault (it can't ask a person)
--   identity_allow_shares    share links may still be made for and used on a protected vault
--
-- All three default to false: no existing vault changes. The mirror carries them in the vault document
-- (vh_mirror_vault_state, the vault trigger's column list), so a mirrored copy enforces what its core does.
--
-- Additive and idempotent: ADD COLUMN IF NOT EXISTS, CREATE OR REPLACE, and the trigger dropped and created by name.

ALTER TABLE vault ADD COLUMN IF NOT EXISTS require_identity_check BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE vault ADD COLUMN IF NOT EXISTS identity_allow_s3 BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE vault ADD COLUMN IF NOT EXISTS identity_allow_shares BOOLEAN NOT NULL DEFAULT FALSE;

CREATE OR REPLACE FUNCTION vh_mirror_vault_state(vault INTEGER) RETURNS JSONB AS $$
#variable_conflict use_column
BEGIN
    RETURN (
        SELECT jsonb_strip_nulls(jsonb_build_object(
                   'v', 1, 'uid', v.uid, 'name', v.name, 'description', v.description, 'quota', v.quota,
                   'owner', vh_mirror_account(v.owner_id), 'deleted', v.deleted_at IS NOT NULL,
                   'identity', jsonb_build_object('required', v.require_identity_check,
                                                  'allow_s3', v.identity_allow_s3,
                                                  'allow_shares', v.identity_allow_shares),
                   'sync', (SELECT jsonb_build_object('interval', s.interval, 'enabled', s.enabled)
                                   || COALESCE((SELECT to_jsonb(r) - 'sync_id' FROM rsync r WHERE r.sync_id = s.id), '{}')
                                   || COALESCE((SELECT to_jsonb(f) - 'sync_id' FROM fsync f WHERE f.sync_id = s.id), '{}')
                            FROM sync s WHERE s.vault_id = v.id ORDER BY s.id LIMIT 1),
                   'recovery', (SELECT to_jsonb(p) - ARRAY['vault_id', 'updated_at', 'updated_by']
                                FROM vault_recovery_policy p WHERE p.vault_id = v.id)))
        FROM vault v
        WHERE v.id = vault
    );
END;
$$ LANGUAGE plpgsql STABLE;

DROP TRIGGER IF EXISTS vh_mirror_track ON vault;
CREATE TRIGGER vh_mirror_track AFTER UPDATE ON vault FOR EACH ROW
    WHEN ((OLD.name, OLD.description, OLD.quota, OLD.owner_id, OLD.deleted_at, OLD.require_identity_check,
           OLD.identity_allow_s3, OLD.identity_allow_shares) IS DISTINCT FROM
          (NEW.name, NEW.description, NEW.quota, NEW.owner_id, NEW.deleted_at, NEW.require_identity_check,
           NEW.identity_allow_s3, NEW.identity_allow_shares))
    EXECUTE FUNCTION vh_mirror_track_vault();
