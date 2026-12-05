-- A recovery policy waiting for a person (design/cloud/key-manager.md, "The account's recovery policy"): a newer
-- signed recovery policy of the linked account that names recipients the accepted policy (the floor on the pinned
-- cloud_account_key row, migration 141) doesn't. Like a newer key generation, it waits for a super admin to confirm it
-- (`vh cloud key confirm-policy <sha256> <deployment-id>`, or a paired device's signed approval) before vault keys are
-- wrapped to those recipients. Recipients it drops are revoked at once; the floor moves to it only on confirmation.
--
--   cloud_account_policy_waiting
--                         at most one row per account: the policy's bytes and signature as served, its SHA-256, the
--                         sequence it carries, the pinned generation it was verified against and where it came from
--                         (Vaulthalla Cloud, or a restored manifest root). Nothing here is trusted: the signature is
--                         verified again against the MAC-checked pin every time the row is read, and a row that no
--                         longer verifies (another pinned generation, a sequence at or below the floor) is ignored and
--                         dropped by the next check. Nothing is ever wrapped to a recipient only this row names.
--
-- Additive and idempotent: one new table, safe on upgraded installs. No existing row changes; a policy accepted before
-- this migration stays accepted.

CREATE TABLE IF NOT EXISTS cloud_account_policy_waiting
(
    account_public_id TEXT        PRIMARY KEY
        CHECK (account_public_id ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'),
    generation        INTEGER     NOT NULL CHECK (generation >= 1),
    sequence          INTEGER     NOT NULL CHECK (sequence >= 1),
    policy_sha256     BYTEA       NOT NULL CHECK (octet_length(policy_sha256) = 32),
    policy            TEXT        NOT NULL,
    policy_signature  BYTEA       NOT NULL CHECK (octet_length(policy_signature) = 64),
    source            TEXT        NOT NULL,
    stored_at         TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- A withdrawal remains in force across pending offers and key generations until a policy authorizes the recipient.
-- Empty keeps the bytes authenticated by the original pin MAC unchanged for existing rows.
ALTER TABLE cloud_account_key ADD COLUMN IF NOT EXISTS policy_withdrawals TEXT NOT NULL DEFAULT '';
