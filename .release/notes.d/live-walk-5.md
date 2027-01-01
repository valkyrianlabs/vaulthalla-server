## Sync

- **After a crash, what was already uploaded is not uploaded again.** When the server was killed or lost power in the middle of a sync,
  the next one sent every file of that run again and said that somebody had changed the bucket directly. It now asks the bucket for
  those files first.
- **The bucket's own index catches up after a pause and a restart.** It could lack files that were in the bucket until something
  else changed.
- **"Sync now" on a vault whose sync is off says so** and how to turn it on. It said that no sync task was loaded.

## Web console

- **Whoever has only a role on a vault is told when its syncs don't work.** Files shows "Sync failing" or "Sync stops early" beside the
  vault's name and in the list of vaults to switch to, with since when.
- **The Vaults page lists the vaults a role gives you,** each with its sync state and a button that opens it in Files. It said "No vaults
  yet" to an account that may not view vaults as an administrator.
- **A chart of nothing but zeros counts "0 B, 1 B, 2 B".** It said "1 B" twice.
