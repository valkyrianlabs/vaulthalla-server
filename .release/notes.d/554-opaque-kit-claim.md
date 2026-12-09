## Vaults

- **A recovery kit alone can claim an orphaned opaque copy over the link.** Until now `vh vault recover --from-orphan`
  needed a key export of the vault. The server that owns a vault's keys now leaves **claim envelopes** with each of its
  opaque copies, beside the claim verifier: the vault's claim token wrapped to each of its recovery recipients, so only
  a recipient's recovery kit can open one, and what it holds is the token, never a key. They are sent again after a key
  rotation and whenever a recovery recipient is added or revoked (a revoked recipient's envelope is not kept). The
  server that holds an orphan hands its claim envelopes, and nothing else, to a linked server allowed to see the orphan
  before any proof, and records that it did with numbers only. `vh vault recover --from-orphan <server>:<copy> --kit
  <kit>` now opens the envelope addressed to the kit and presents the token; `--export` still works the same way.
  `vh mirror opaque orphans <server>` says whether a kit alone can claim each copy. A copy without claim envelopes
  (published by a release without them, or while the vault had no recovery recipient) still needs a key export
  (`opaque_claim_key_missing`, which now says so), and a kit none of the envelopes is addressed to is refused before
  anything is presented (`opaque_claim_kit_mismatch`). Both servers must run this release for a kit alone to claim.
- **A claimed orphan can stay as your opaque copy.** `vh vault recover --from-orphan <server>:<copy> --kit <kit>
  --keep-copy` restores the vault and then keeps the server that held the orphan as the vault's opaque copy, without
  uploading it again: your server presents the claim token a second time, the other server records your server as the
  copy's key owner and links it, and your server publishes to it from the generation it restored and checked, so the
  next change sends only what changed (`vh mirror opaque list` shows it on both servers; the old row there reads as
  re-bound). A failure at any point leaves either the orphan as it was or a copy linked on both servers; an answer that
  went missing is settled as soon as the two servers' link is up (the report says pending until then). Refused before
  anything is written for a restore that needs `--salvage` (it re-encrypts the vault under a new key the copy is not
  under: offer the vault afresh instead, `opaque_keep_copy_salvage`), for `--generation` other than the newest
  (`opaque_keep_copy_not_head`) and when your server already has an opaque copy of the vault with that server
  (`opaque_already_held`). The generations the copy kept from before are recorded as not restorable in full, and their
  content your vault no longer names is deleted there at the first delivery. Both servers must run this release.
