- Add recovery from an opaque copy (#554): vh vault recover --from-copy <link> | --from-dump <archive>
  [--generation N], and ws vault.recover opaque_link/generation, rebuild the vault as a local vault (Recover::apply
  local target) through vault::recover::plan over a CopyStore, with every content object authenticated (BLAKE2b and
  VHF1) in staging before the tree is renamed into place and the rows are written.
- Stream vh vault opaque dump archives into staging as a CLI put transfer (never whole in memory) and check every
  member against the archive's index.
- Refuse a generation whose content the copy lacks (opaque_generation_incomplete, opaque_object_damaged) with the
  count and the first 20 paths, and generations recorded as sent incomplete.
- Add replay detection: opaque_link_publish.head_hash (migration 189); the host's chain is checked by the publisher
  service when a link comes up (through its link-up observer, before any delivery), before every publish and before a
  recovery over the link. host_chain_rolled_back and host_chain_diverged fail the copy (needs a person, not retried).
- Add model VaultRecoverOpaque and the opaque fields of VaultRecoverResult.
- vault::recover::plan: a failed read of the manifest root while choosing among candidate keys for its version (a
  transport or HTTP error; only a missing object is "missing") now refuses the restore instead of going on with a
  guessed key that could fail the root and fall to a blind rebuild.
