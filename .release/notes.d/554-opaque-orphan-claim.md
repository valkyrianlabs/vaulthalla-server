## Vaults

- **An orphaned opaque copy can be claimed over the link.** A copy whose link has ended (its owner ended it keeping the
  copy, or the two servers were unlinked) is an orphan on the server that holds it. Another linked server that the
  holding server lets share vaults with it (`vh mirror accept-all <server> on`, set on the holding server; no new
  permission) can now list its orphans with `vh mirror opaque orphans <server>` (display name, sizes, counts, the
  former key owner's node id, and whether it can be claimed; nothing else) and restore one as its own vault with
  `vh vault recover --from-orphan <server>:<copy> --kit <kit> --export <export>`. Nothing of a copy's ciphertext leaves
  the holding server until the claimant has proven the vault's key: the key owner now leaves a **claim verifier** with
  every copy (a hash of a token derived from the vault's current key, re-sent after a key rotation), the claimant
  derives the token from its key export and presents it, and the holding server compares the hashes and learns nothing
  about the key. Wrong attempts are limited (5 at a copy or 10 by a server within an hour, then 15 minutes) and audited
  with numbers only. The restore is the same recovery as `--from-copy` (every file checked before anything is written,
  freshness unverified as for a dump), and the copy stays where it was. A recovery kit alone can't prove the key over
  the link (`opaque_claim_key_missing`): its seed opens the copy's recovery envelopes, which are served only after the
  proof; keep a key export of the vault, or ask the holding server's operator for a claim in place or a dump. Copies
  published before this release hold no verifier and are refused over the link (`opaque_claim_unverifiable`). Both
  servers must run this release. The console's `vault.recover` command takes the copy too (`opaque_orphan`).
