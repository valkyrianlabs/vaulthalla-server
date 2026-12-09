- Add claiming a kept opaque copy in place (#554): vh vault recover --from-held <copy> and ws vault.recover
  opaque_vault restore a closed copy held here as a local vault, through a third CopyStore source that reads the
  local store (hard links into staging, size and BLAKE2b checked) and slice F's recovery unchanged.
- Remove the copy's rows and settle its ended host rows (removed, reason claimed) in the restored vault's own
  transaction (RecoverInput in_transaction/before_commit hooks); remove its backing directory only after the commit.
- Leave a claim marker (.opaque-claim-*) before the tree is placed and settle it from the database at start-up and
  before every recovery's staging, so a crash anywhere leaves either the untouched copy or the complete vault.
- Refuse dumps, removal and owner writes of a copy while it is being claimed (opaque_vault_busy), and a claim while it
  is dumped; refuse a copy still linked or pending (opaque_copy_in_use).
- Extend the opaque drill with a final step: the host claims its kept copy with the kit, byte for byte.
