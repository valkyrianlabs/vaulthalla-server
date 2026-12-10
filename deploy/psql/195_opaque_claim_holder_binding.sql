-- The claim verifier of an opaque copy, bound to the server that holds it (#554, part of #552;
-- design/encryption/03-metadata-recovery.md §5.9, §5.10). The claim token is now derived with the holding server's
-- attestation key fingerprint in its HKDF info (and the claim envelopes authenticate the same fingerprint), so each
-- server holding a copy of a vault gets its own token and verifier: a token or envelope one holder was given proves
-- nothing at another.
--
--   opaque_vault.claim_holder_fingerprint
--                                on the holding server: the attestation key fingerprint (SHA-256 of its Ed25519
--                                public key, lower-case hex) the recorded verifier and envelopes are bound to; this
--                                server's own current key when the verifier was recorded. Set and cleared with the
--                                verifier (both or neither). Stated to a linked server allowed to see the orphan (the
--                                orphan listing), which uses it only when it has pinned that key for this server.
--   opaque_link_publish.claim_holder_fingerprint_sent
--                                on the core: the fingerprint of the host's pinned attestation key the last verifier
--                                sent was bound to; a different pinned key sends the verifier and envelopes again.
--
-- A verifier recorded before this (unbound, the same at every holder) is dropped with its envelopes: the copy is
-- unclaimable over the link until its key owner sends a bound one at its next delivery (a closed copy keeps none; the
-- claim in place and the dump still work). Idempotent and safe on upgraded installs.

ALTER TABLE opaque_vault
    ADD COLUMN IF NOT EXISTS claim_holder_fingerprint TEXT
        CONSTRAINT opaque_vault_claim_holder_fingerprint_hex
            CHECK (claim_holder_fingerprint IS NULL OR claim_holder_fingerprint ~ '^[0-9a-f]{64}$');

DELETE FROM opaque_claim_envelope e
    USING opaque_vault v
    WHERE e.vault_id = v.vault_id AND v.claim_holder_fingerprint IS NULL;

UPDATE opaque_vault
    SET claim_verifier = NULL, claim_verifier_at = NULL
    WHERE claim_verifier IS NOT NULL AND claim_holder_fingerprint IS NULL;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'opaque_vault_claim_verifier_bound') THEN
        ALTER TABLE opaque_vault
            ADD CONSTRAINT opaque_vault_claim_verifier_bound
                CHECK ((claim_verifier IS NULL) = (claim_holder_fingerprint IS NULL));
    END IF;
END
$$;

ALTER TABLE opaque_link_publish
    ADD COLUMN IF NOT EXISTS claim_holder_fingerprint_sent TEXT
        CONSTRAINT opaque_link_publish_claim_holder_fingerprint_hex
            CHECK (claim_holder_fingerprint_sent IS NULL OR claim_holder_fingerprint_sent ~ '^[0-9a-f]{64}$');
