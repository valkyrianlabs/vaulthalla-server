-- The claim envelopes of an opaque copy (#554, part of #552; design/encryption/03-metadata-recovery.md §5.10). With
-- the claim verifier (migration 192) the key owner now also leaves the claim token wrapped to each of the vault's
-- recovery recipients, as a KEV1 envelope of its own purpose (3, "opaque claim token", label vh.kev1.claim): someone
-- holding only a recovery kit asks the holding server for them, opens the one addressed to its seed and presents the
-- token. The holding server can't open them; they are the one thing it hands a linked server before a proof.
--
--   opaque_claim_envelope        on the holding server: the envelopes the key owner last sent with the verifier,
--                                replaced as a whole with each new one (a key rotation, a changed recipient), at
--                                most 16 per copy (one per recovery recipient), each exactly 150 bytes. None for a
--                                copy published before this or by a key owner without it (a recovery kit alone can't
--                                claim it; a key export still can). Never logged, audited or shown; handed only to a
--                                linked server allowed to see the orphan, and audited with ids and a count.
--   opaque_link_publish.claim_recipients_sent
--                                on the core: SHA-256 (hex) over the sorted recipient ids the envelopes last sent to
--                                the copy were wrapped to; a different set (a recipient added or revoked) sends the
--                                verifier and its envelopes again. The envelopes themselves are not kept here.
--
-- Idempotent and safe on upgraded installs: a new table and a nullable column; nothing existing changes.

CREATE TABLE IF NOT EXISTS opaque_claim_envelope
(
    vault_id INTEGER  NOT NULL REFERENCES opaque_vault (vault_id) ON DELETE CASCADE,
    position SMALLINT NOT NULL CHECK (position BETWEEN 0 AND 15),
    envelope BYTEA    NOT NULL CHECK (octet_length(envelope) = 150),
    PRIMARY KEY (vault_id, position)
);

ALTER TABLE opaque_link_publish
    ADD COLUMN IF NOT EXISTS claim_recipients_sent TEXT
        CONSTRAINT opaque_link_publish_claim_recipients_hex
            CHECK (claim_recipients_sent IS NULL OR claim_recipients_sent ~ '^[0-9a-f]{64}$');
