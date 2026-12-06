-- The core retains an approved account reference and a role ID. The role definition remains in vault_role.
CREATE TABLE IF NOT EXISTS peer_vault_account_grant
(
    peer_id         INTEGER NOT NULL REFERENCES peer(id) ON DELETE CASCADE,
    vault_id        INTEGER NOT NULL REFERENCES vault(id) ON DELETE CASCADE,
    account_id      INTEGER NOT NULL CHECK (account_id > 0),
    account_created BIGINT NOT NULL CHECK (account_created > 0),
    role_id         INTEGER REFERENCES vault_role(id) ON DELETE SET NULL,
    approved_by     INTEGER REFERENCES users(id) ON DELETE SET NULL,
    approved_at     TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (peer_id, vault_id, account_id)
);

-- Use the ordinary role catalog for permissions. Only this association owns a borrowed definition.
CREATE TABLE IF NOT EXISTS borrowed_vault_role
(
    peer_id         INTEGER NOT NULL REFERENCES peer(id) ON DELETE RESTRICT,
    remote_role_id  INTEGER NOT NULL CHECK (remote_role_id > 0),
    role_id         INTEGER NOT NULL UNIQUE REFERENCES vault_role(id) ON DELETE RESTRICT,
    remote_name     VARCHAR(50) NOT NULL,
    revision        BIGINT NOT NULL,
    PRIMARY KEY (peer_id, remote_role_id)
);

CREATE TABLE IF NOT EXISTS mirror_vault_account_revision
(
    vault_id INTEGER NOT NULL REFERENCES vault(id) ON DELETE CASCADE,
    peer_id  INTEGER NOT NULL REFERENCES peer(id) ON DELETE CASCADE,
    revision BIGINT NOT NULL,
    PRIMARY KEY (vault_id, peer_id)
);

CREATE TABLE IF NOT EXISTS mirror_vault_account_grant
(
    vault_id        INTEGER NOT NULL,
    peer_id         INTEGER NOT NULL,
    account_id      INTEGER NOT NULL CHECK (account_id > 0),
    account_created BIGINT NOT NULL CHECK (account_created > 0),
    remote_role_id  INTEGER,
    PRIMARY KEY (vault_id, peer_id, account_id),
    FOREIGN KEY (vault_id, peer_id) REFERENCES mirror_vault_account_revision ON DELETE CASCADE,
    FOREIGN KEY (peer_id, remote_role_id) REFERENCES borrowed_vault_role
);

-- Grants and role definitions share the existing commit-ordered identity revision.
CREATE OR REPLACE FUNCTION vh_mirror_account_grant_changed() RETURNS TRIGGER AS $$
BEGIN
    PERFORM vh_identity_bump();
    RETURN NULL;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS vh_mirror_account_grant_changed ON peer_vault_account_grant;
CREATE TRIGGER vh_mirror_account_grant_changed AFTER INSERT OR UPDATE OR DELETE ON peer_vault_account_grant
    FOR EACH ROW EXECUTE FUNCTION vh_mirror_account_grant_changed();

-- Ending a mirror relationship invalidates its assignments even if the same vault is paired again later.
CREATE OR REPLACE FUNCTION vh_clear_mirror_account_roles() RETURNS TRIGGER AS $$
BEGIN
    IF TG_OP = 'UPDATE' AND (OLD.role, OLD.peer_id) IS NOT DISTINCT FROM (NEW.role, NEW.peer_id) THEN
        RETURN NULL;
    END IF;
    IF OLD.role = 'core' THEN
        UPDATE peer_vault_account_grant SET role_id = NULL
        WHERE vault_id = OLD.vault_id AND peer_id = OLD.peer_id AND role_id IS NOT NULL;
    ELSE
        DELETE FROM mirror_vault_account_revision WHERE vault_id = OLD.vault_id AND peer_id = OLD.peer_id;
    END IF;
    RETURN NULL;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS vh_clear_mirror_account_roles ON mirror_vault;
CREATE TRIGGER vh_clear_mirror_account_roles AFTER UPDATE OF peer_id, role OR DELETE ON mirror_vault
    FOR EACH ROW EXECUTE FUNCTION vh_clear_mirror_account_roles();

-- Consumers of borrowed roles receive the same targeted change-feed reset as ordinary role holders.
CREATE OR REPLACE FUNCTION vh_mirror_account_reset() RETURNS TRIGGER AS $$
DECLARE
    grant_row RECORD;
BEGIN
    IF TG_TABLE_NAME = 'vault_role' THEN
        FOR grant_row IN
            SELECT g.vault_id, g.account_id FROM mirror_vault_account_grant g
            JOIN borrowed_vault_role b USING (peer_id, remote_role_id)
            JOIN users u ON u.id = g.account_id AND NOT u.remote
            JOIN mirror_vault m ON m.vault_id = g.vault_id AND m.peer_id = g.peer_id AND m.role = 'mirror'
            WHERE b.role_id = NEW.id
        LOOP
            PERFORM vh_fs_change_reset(grant_row.vault_id, grant_row.account_id);
        END LOOP;
    ELSIF TG_OP = 'DELETE' THEN
        IF EXISTS (SELECT 1 FROM users WHERE id = OLD.account_id AND NOT remote)
           AND EXISTS (SELECT 1 FROM vault WHERE id = OLD.vault_id) THEN
            PERFORM vh_fs_change_reset(OLD.vault_id, OLD.account_id);
        END IF;
    ELSIF EXISTS (SELECT 1 FROM users WHERE id = NEW.account_id AND NOT remote) THEN
        PERFORM vh_fs_change_reset(NEW.vault_id, NEW.account_id);
    END IF;
    RETURN NULL;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS vh_mirror_account_reset ON mirror_vault_account_grant;
CREATE TRIGGER vh_mirror_account_reset AFTER INSERT OR UPDATE OR DELETE ON mirror_vault_account_grant
    FOR EACH ROW EXECUTE FUNCTION vh_mirror_account_reset();
DROP TRIGGER IF EXISTS vh_borrowed_vault_role_reset ON vault_role;
CREATE TRIGGER vh_borrowed_vault_role_reset AFTER UPDATE ON vault_role FOR EACH ROW
    WHEN ((OLD.files_permissions, OLD.directories_permissions, OLD.sync_permissions, OLD.roles_permissions)
          IS DISTINCT FROM
          (NEW.files_permissions, NEW.directories_permissions, NEW.sync_permissions, NEW.roles_permissions))
    EXECUTE FUNCTION vh_mirror_account_reset();

-- Administrative role consumers may only reference locally managed roles.
CREATE OR REPLACE FUNCTION vh_local_vault_role_check() RETURNS TRIGGER AS $$
BEGIN
    IF EXISTS (SELECT 1 FROM borrowed_vault_role WHERE role_id = (to_jsonb(NEW)->>TG_ARGV[0])::integer) THEN
        RAISE EXCEPTION 'borrowed vault roles may only be used in an authorized linked account'
            USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DO $$
DECLARE
    t RECORD;
BEGIN
    FOR t IN SELECT * FROM (VALUES
        ('vault_role_assignments', 'role_id'),
        ('peer_vault_policy', 'role_id'),
        ('peer_vault_account_grant', 'role_id'),
        ('user_global_vault_policy', 'template_role_id'),
        ('link_share_vault_role', 'vault_role_id'),
        ('share_vault_role_assignment', 'vault_role_id'),
        ('s3_gateway_credential_default_vault_role', 'vault_role_id'),
        ('s3_gateway_credential_vault_role_assignment', 'vault_role_id')
    ) AS role_refs(table_name, column_name)
    LOOP
        EXECUTE format('DROP TRIGGER IF EXISTS vh_local_vault_role_check ON %I', t.table_name);
        EXECUTE format('CREATE TRIGGER vh_local_vault_role_check BEFORE INSERT OR UPDATE OF %I ON %I '
                       'FOR EACH ROW EXECUTE FUNCTION vh_local_vault_role_check(%L)',
                       t.column_name, t.table_name, t.column_name);
    END LOOP;
END $$;
