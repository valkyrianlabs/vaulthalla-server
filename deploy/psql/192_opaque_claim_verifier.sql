-- The claim verifier of an opaque copy (#554, part of #552; design/encryption/03-metadata-recovery.md §5.9). The key
-- owner (the core) derives a claim token from the vault's current key version and sends the hosting server only its
-- hash; whoever later presents a token with that hash has proven the vault's key, and may be served the copy to restore
-- it once its link has ended (the hosting server never learns anything about the key).
--
--   opaque_vault.claim_verifier          on the hosting server: SHA-256 of the claim token, lower-case hex, as the key
--                                        owner last sent it; NULL for a copy published before this (it can be claimed
--                                        in place or restored from a dump, never over the link). Never shown, logged
--                                        or audited.
--   opaque_vault.claim_verifier_at       when it was last recorded.
--   opaque_link_publish.claim_key_version_sent
--                                        on the core: the key version the verifier it last sent to the copy was
--                                        derived from (a rotation makes a new one, sent at the next delivery). The
--                                        verifier itself is not stored here: it is derived again from the key.
--
-- Idempotent and safe on upgraded installs: three nullable columns; nothing existing changes.

ALTER TABLE opaque_vault
    ADD COLUMN IF NOT EXISTS claim_verifier TEXT
        CONSTRAINT opaque_vault_claim_verifier_hex CHECK (claim_verifier IS NULL OR claim_verifier ~ '^[0-9a-f]{64}$'),
    ADD COLUMN IF NOT EXISTS claim_verifier_at TIMESTAMPTZ;

ALTER TABLE opaque_link_publish
    ADD COLUMN IF NOT EXISTS claim_key_version_sent INTEGER
        CONSTRAINT opaque_link_publish_claim_key_version CHECK (claim_key_version_sent IS NULL OR claim_key_version_sent >= 1);
