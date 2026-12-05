-- Managed storage enrollment is authorized by a native authority (design/cloud/managed-remotes.md, "Who turns it on"):
-- the web console asks, and `vh` (the host's CLI) or a paired device with a keys step-up authorizes. The standing
-- policy that enrolls new vaults (`new_vaults`) is off for new configurations and carries the consent that turned it on.
--
--   cloud_storage_request   one row per enrollment request made in the web console: a vault's switch (`vault`) or the
--                           standing policy (`new_vaults`), who asked and when, when it expires, and the account
--                           recovery key (generation and fingerprint) pinned when it was asked. It is authorized only
--                           while that key is still the pinned one; otherwise it is void. At most one pending request
--                           per vault and one for the standing policy.
--   cloud_storage_account.new_vaults
--                           its default becomes FALSE: a server linked from now on starts with the standing policy off.
--   cloud_storage_account.new_vaults_by, _at, _channel, _generation, _fingerprint
--                           the consent that turned the standing policy on: who, when, through which authority (cli,
--                           device, or a console request authorized by one of them) and against which pinned account
--                           key. A different pinned key suspends the policy until someone authorizes it again.
--
-- Existing rows are left exactly as they are: no vault's switch or state changes, `new_vaults` keeps its value on a
-- server that has a row, and the consent columns start NULL (the daemon records the pinned key it finds for a policy
-- carried over from an earlier release; it enrolls nothing doing so). Additive and idempotent.

ALTER TABLE cloud_storage_account ALTER COLUMN new_vaults SET DEFAULT FALSE;
ALTER TABLE cloud_storage_account ADD COLUMN IF NOT EXISTS new_vaults_by TEXT DEFAULT NULL
    CHECK (new_vaults_by IS NULL OR new_vaults_by <> '');
ALTER TABLE cloud_storage_account ADD COLUMN IF NOT EXISTS new_vaults_at TIMESTAMPTZ DEFAULT NULL;
ALTER TABLE cloud_storage_account ADD COLUMN IF NOT EXISTS new_vaults_channel TEXT DEFAULT NULL
    CHECK (new_vaults_channel IS NULL OR new_vaults_channel IN ('cli', 'device', 'upgrade'));
ALTER TABLE cloud_storage_account ADD COLUMN IF NOT EXISTS new_vaults_generation INTEGER DEFAULT NULL
    CHECK (new_vaults_generation IS NULL OR new_vaults_generation > 0);
ALTER TABLE cloud_storage_account ADD COLUMN IF NOT EXISTS new_vaults_fingerprint TEXT DEFAULT NULL
    CHECK (new_vaults_fingerprint IS NULL OR new_vaults_fingerprint <> '');

CREATE TABLE IF NOT EXISTS cloud_storage_request
(
    id                      BIGSERIAL   PRIMARY KEY,
    kind                    TEXT        NOT NULL CHECK (kind IN ('vault', 'new_vaults')),
    vault_id                INTEGER     REFERENCES vault (id) ON DELETE CASCADE,
    vault_uid               TEXT        CHECK (vault_uid IS NULL OR vault_uid ~ '^[0-9a-hjkmnp-tv-z]{26}$'),
    requested_by_id         INTEGER     DEFAULT NULL,
    requested_by            TEXT        NOT NULL CHECK (requested_by <> ''),
    requested_at            TIMESTAMPTZ NOT NULL,
    expires_at              TIMESTAMPTZ NOT NULL,
    account_key_generation  INTEGER     NOT NULL CHECK (account_key_generation > 0),
    account_key_fingerprint TEXT        NOT NULL CHECK (account_key_fingerprint <> ''),
    state                   TEXT        NOT NULL DEFAULT 'pending'
        CHECK (state IN ('pending', 'approved', 'cancelled', 'expired', 'void')),
    resolved_by             TEXT        DEFAULT NULL,
    resolved_at             TIMESTAMPTZ DEFAULT NULL,
    reason                  TEXT        DEFAULT NULL CHECK (reason IS NULL OR length(reason) <= 200),
    CHECK ((kind = 'vault') = (vault_id IS NOT NULL AND vault_uid IS NOT NULL)),
    CHECK (expires_at > requested_at),
    CHECK ((state = 'pending') = (resolved_at IS NULL))
);

CREATE UNIQUE INDEX IF NOT EXISTS cloud_storage_request_pending_vault
    ON cloud_storage_request (vault_id) WHERE state = 'pending' AND kind = 'vault';
CREATE UNIQUE INDEX IF NOT EXISTS cloud_storage_request_pending_new_vaults
    ON cloud_storage_request (kind) WHERE state = 'pending' AND kind = 'new_vaults';
CREATE INDEX IF NOT EXISTS cloud_storage_request_resolved_at
    ON cloud_storage_request (resolved_at) WHERE resolved_at IS NOT NULL;
