## Backup and recovery

### An encrypted vault goes on after a restore

- **A server restored from an older backup can take in what its buckets gained since.** Encrypted S3 and R2 vaults used to stop
  syncing for good in that case: the bucket held a newer state under the server's own name, which looks like a second server
  with a copy of its database. Such a vault now says in plain words what it found, keeps its files open and writes nothing to
  the bucket until you decide. `vh vault remote catch-up <vault>` shows what would come in, change or go to the trash, and
  with `--confirm <vault name>` takes it in.
- **Changes made on both sides wait for you.** A file edited on the restored server and in the bucket becomes a conflict,
  whatever the vault's conflict policy says.
- **A real second server is still stopped.** If the bucket keeps changing while the server only watches, it says that another
  server is writing, and refuses until you confirm that the other one is off (`--other-server-off`).
- **The trash waits too.** A restored server used to empty its trash before it looked at the bucket, which could delete a file
  that had been taken out of the trash after the backup was made.

**Restoring a server with clear (unencrypted) vaults still needs care**: its first sync can delete or overwrite files in the
bucket that are newer than the backup. The backup guide now describes how to pause the buckets first.
