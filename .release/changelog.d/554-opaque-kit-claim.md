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
- Add vh vault recover --from-orphan ... --keep-copy and ws vault.recover opaque_keep_copy (#554,
  mirror/opaque/Rebind.hpp): after the restore commits, peer.opaque.rebind (the claim's tokens presented again, a new
  link uid, the claimant's key fingerprint and retention) has the holder pin the claimant as the copy's owner, open it,
  settle the old host row removed (reason rebound) and link a new one in one transaction; the claimant's restore
  transaction seeds its opaque chain with the copy's head and records the intent (migration 194: opaque_rebind), and the
  answer links it (core row linked, publish record from the verified head). peer.opaque.rebind.state settles a lost
  answer (unknown is final on the holder); the offer service settles what is left once the link is up. New hello
  feature opaque_keep_copy; refusals opaque_keep_copy_salvage, opaque_keep_copy_not_head, opaque_rebind_abandoned;
  report opaque.kept; audits opaque.claim.rebound and opaque.mirror.rebound.
- Bind the opaque claim token to the holding server (#554, design/encryption/03-metadata-recovery.md §5.9-§5.10): the
  HKDF info ends with the SHA-256 fingerprint of the holder's attestation public key and the claim envelope's wrap info
  authenticates it after vh.kev1.claim (KEV1 layout unchanged). The owner binds to the newest key it pinned for the host
  and sends peer.opaque.verifier again when that changes (new member holder_key_fingerprint;
  opaque_link_publish.claim_holder_fingerprint_sent); the holder takes it only for its current key (new refusal
  opaque_claim_key_stale, which drops what it held) and states it in the orphan list (holder_key_fingerprint); the
  claimant derives and unwraps only with a fingerprint it pinned for that holder (new refusal opaque_claim_key_unpinned,
  before anything is presented). Migration 195: opaque_vault.claim_holder_fingerprint (with the verifier, both or
  neither; unbound verifiers and their envelopes dropped).
- Extend the opaque drill: D keeps B's orphan with --keep-copy, a change on D reaches B as only the changed objects,
  and B's row is linked to D.
