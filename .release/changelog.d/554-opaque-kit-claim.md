- Add opaque copy claim envelopes (#554, design/encryption/03-metadata-recovery.md §5.10): the claim token wrapped to
  each usable recovery recipient as a KEV1 envelope of purpose 3 (suite 1, label vh.kev1.claim, 150 bytes; no new
  algorithm or library), sent with peer.opaque.verifier (optional envelopes, at most 16) to hosts whose hello names the
  new opaque_claim_kit feature, again on a key version change and on a change of recipients; stored by the holding
  server, replaced as a whole (migration 193: opaque_claim_envelope; opaque_link_publish.claim_recipients_sent).
- Add peer.opaque.claim.envelopes (claimant -> holder: a copy's claim envelopes before any proof, to a linked server
  with accept_vaults, for an orphan only; audited opaque.claim.envelopes with ids and a count) and the orphan list's
  kit_claimable (sent only to servers naming opaque_claim_kit).
- vh vault recover --from-orphan and ws vault.recover opaque_orphan take a recovery kit alone: the envelope addressed to
  the kit's seed yields the claim token; new refusal opaque_claim_kit_mismatch.
