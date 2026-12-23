## Recovery kits and several buckets

A recovery kit now remembers, for each bucket of a vault, which state that bucket had reached. `vh vault recover` compares the
bucket it reads from with that bucket's own entry, so it notices when any of them was put back to an older state.

- **What to do:** pin your vaults in the kit again (`vh vault keys status <vault> --json > status.json`, then
  `vh-recovery kit add-vault kit.json --status status.json`), with the new `vh-recovery`, and after every bucket you add. An
  older `vh-recovery` still reads the kit, but drops the new entries from it when it adds a vault.
- The kit now also names the buckets and their providers' hosts. It has always held the recovery seed: keep it as before.
- `vh vault keys status` shows the position of every bucket.
- A bucket the kit doesn't know is recovered, and the report says "freshness unverified".
- **Kits you already have keep working.** Their position doesn't say which bucket it is of, so a recovery says "freshness
  verified" only when the bucket's history leads back to it. A bucket without object versioning that has moved on since the kit
  was made is now reported as "unverified", where it said "verified" before. If the position contradicts the bucket (`fork`),
  `--accept-rollback` now recovers it, for such kits only.
