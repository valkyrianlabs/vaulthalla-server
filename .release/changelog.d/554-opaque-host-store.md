- Opaque vault store (migration 185): accept any number as the first manifest generation a node holds (its stated
  parent recorded unverified), then only head + 1 naming the head's hash; refuse an older generation no longer held
  with reason stale (#554).
- Keep the smaller of the key owner's retention and vaults.opaque.max_retained_generations (default 5) and prune older
  manifest generations, rows and files, on commit and when the owner changes its number; objects keep their
  introducing generation as plain data and are never pruned (#554).
- Add the key owner's reads of an opaque vault: whole or ranged objects and manifest generations, a paged object
  listing and the retained generations (#554).
- Receive and verify an opaque object's or generation's bytes without holding the vault; refuse an owner write with
  code opaque_vault_busy while a dump runs instead of waiting (#554).
- Show the owner's and the effective retention in `vh vault opaque info`, ws OpaqueVaultReadout (model
  OpaqueVaultRetention) and the console (#554).
