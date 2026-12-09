- Add the opaque copy claim verifier (#554, design/encryption/03-metadata-recovery.md §5.9): SHA-256 of a token
  derived with HKDF-SHA-256 (label vh.opaque.claim.v1) from the vault's current key version, sent by the publisher
  (peer.opaque.verifier) before a copy's first generation and after every key version change, stored by the holding
  server (migration 192: opaque_vault.claim_verifier, claim_verifier_at; opaque_link_publish.claim_key_version_sent);
  only to servers whose hello names the new opaque_claim feature.
- Add orphaned copies and claiming them over the link: peer.opaque.orphans (facts only, to a linked server with
  accept_vaults), peer.opaque.claim (1 to 16 tokens compared in constant time, a per-copy and per-server budget with a
  cool-down, audited opaque.claim.refused/granted/ended with ids only) and peer.opaque.claim.end; a granted claim reads
  that copy only, read-only, through the existing peer.opaque.objects/generations and the object lane's GET/HEAD.
- Add vh mirror opaque orphans <server>, ws mirror.opaque.orphans, vh vault recover --from-orphan <server>:<copy> and
  ws vault.recover opaque_orphan (super admins, a person; tokens from the key export; slice F's recovery unchanged).
- Refuse a claim in place (--from-held) while a claim over the link holds the copy (opaque_vault_busy).
- Extend the opaque drill: a fourth server sees the orphan only once allowed, a wrong key releases nothing, a kit alone
  is refused, the claim over the link restores A's tree byte for byte and leaves the copy as it was.
