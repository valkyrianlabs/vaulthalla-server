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
- **A claim over the link works only at the server that holds the copy.** The claim token, its verifier and the claim
  envelopes are bound to the identity key of the server holding the copy, as the servers pinned it when they linked:
  a server you claim a copy from can't use what you presented at another server holding a copy of the same vault, and
  envelopes one server copied from another don't open (`opaque_claim_kit_mismatch`). `vh vault recover --from-orphan`
  uses only a key your server pinned for the holding server and otherwise refuses before presenting anything
  (`opaque_claim_key_unpinned`; the claim in place there still works). A holding server takes a verifier only for its
  own current identity key (`opaque_claim_key_stale` otherwise, and the verifier it held is dropped; publishing goes
  on, but that copy can't be claimed over the link until its key owner pins the server's current key). Verifiers
  recorded by earlier builds of this release are dropped on upgrade and sent again, bound, at the next delivery; a
  copy whose link already ended keeps none and is claimed in place or from a dump.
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
