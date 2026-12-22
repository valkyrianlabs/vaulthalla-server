-- AWS IAM Roles Anywhere: a certificate traded for temporary credentials instead of a long-lived IAM user access key
-- (.claude/context/aws-roles-anywhere.md).
--
--   api_keys.auth           'access_key' (every existing key) or 'roles_anywhere' (AWS only). A roles_anywhere key
--                           stores no secret: its access_key is empty and its secret columns are NULL.
--   api_keys.roles_anywhere the trust anchor, profile and role ARNs, the session duration, where the certificate comes
--                           from and the common name this node's certificates carry (aws::RolesAnywhere as JSON).
--   aws_authorities         this node's certificate authority for AWS, the trust anchor AWS holds: one 'active' row and,
--                           during a rotation, one 'next' row. The private key is wrapped under ak_master like an API
--                           key's secret, with the same staged and retained wraps and the same guard (migration 124).

ALTER TABLE api_keys ADD COLUMN IF NOT EXISTS auth TEXT NOT NULL DEFAULT 'access_key'
    CHECK (auth IN ('access_key', 'roles_anywhere'));
ALTER TABLE api_keys ADD COLUMN IF NOT EXISTS roles_anywhere JSONB DEFAULT NULL;
ALTER TABLE api_keys ALTER COLUMN encrypted_secret_access_key DROP NOT NULL;
ALTER TABLE api_keys ALTER COLUMN iv DROP NOT NULL;

DO
$$
    BEGIN
        IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'api_keys_auth_material_check') THEN
            ALTER TABLE api_keys ADD CONSTRAINT api_keys_auth_material_check CHECK (
                CASE auth
                    WHEN 'roles_anywhere' THEN roles_anywhere IS NOT NULL AND provider = 'AWS' AND origin = 'customer'
                        AND access_key = '' AND encrypted_secret_access_key IS NULL AND iv IS NULL
                    ELSE roles_anywhere IS NULL AND encrypted_secret_access_key IS NOT NULL AND iv IS NOT NULL
                END);
        END IF;
    END
$$;

CREATE TABLE IF NOT EXISTS aws_authorities
(
    id                         SERIAL PRIMARY KEY,
    state                      TEXT        NOT NULL UNIQUE CHECK (state IN ('active', 'next')),
    common_name                TEXT        NOT NULL,
    certificate_pem            TEXT        NOT NULL,
    fingerprint                TEXT        NOT NULL,
    not_before                 TIMESTAMPTZ NOT NULL,
    not_after                  TIMESTAMPTZ NOT NULL,
    encrypted_private_key      BYTEA       NOT NULL,
    private_key_iv             BYTEA       NOT NULL,
    master_version             INTEGER     NOT NULL DEFAULT vh_master_version('ak_master'),
    encrypted_private_key_next BYTEA                DEFAULT NULL,
    private_key_iv_next        BYTEA                DEFAULT NULL,
    master_version_next        INTEGER              DEFAULT NULL,
    encrypted_private_key_prev BYTEA                DEFAULT NULL,
    private_key_iv_prev        BYTEA                DEFAULT NULL,
    master_version_prev        INTEGER              DEFAULT NULL,
    created_at                 TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE OR REPLACE FUNCTION vh_aws_authorities_master_guard() RETURNS trigger
    LANGUAGE plpgsql AS
$$
DECLARE
    current_version INTEGER;
BEGIN
    IF current_setting('vh.master_rewrap', true) = 'ak_master' THEN
        RETURN NEW;
    END IF;
    IF TG_OP = 'UPDATE'
        AND NEW.encrypted_private_key IS NOT DISTINCT FROM OLD.encrypted_private_key
        AND NEW.private_key_iv IS NOT DISTINCT FROM OLD.private_key_iv
        AND NEW.master_version IS NOT DISTINCT FROM OLD.master_version THEN
        RETURN NEW;
    END IF;
    current_version := vh_master_version('ak_master');
    IF NEW.master_version IS DISTINCT FROM current_version THEN
        RAISE EXCEPTION 'AWS authority % is wrapped under API key master version %, but the current version is %',
            NEW.id, NEW.master_version, current_version
            USING ERRCODE = 'check_violation';
    END IF;
    NEW.encrypted_private_key_next := NULL;
    NEW.private_key_iv_next := NULL;
    NEW.master_version_next := NULL;
    NEW.encrypted_private_key_prev := NULL;
    NEW.private_key_iv_prev := NULL;
    NEW.master_version_prev := NULL;
    RETURN NEW;
END
$$;

DROP TRIGGER IF EXISTS aws_authorities_master_guard ON aws_authorities;
CREATE TRIGGER aws_authorities_master_guard
    BEFORE INSERT OR UPDATE ON aws_authorities
    FOR EACH ROW EXECUTE FUNCTION vh_aws_authorities_master_guard();
