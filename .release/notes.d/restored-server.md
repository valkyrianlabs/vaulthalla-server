## Backup and recovery

### An encrypted vault goes on after a restore

- **A server restored from an older backup takes in what its buckets gained since.** Encrypted S3 and R2 vaults used to stop
  syncing for good in that case: the bucket held a newer state under the server's own name, which looks like a second server
  with a copy of its database. The server now keeps a small list of what it published, beside its logs and outside the backup.
  With it, it recognises the newer state as its own and takes it in without asking: new and changed files come in, and files
  deleted since go to the trash.
- **One question at most, for the whole server.** On new hardware there is no such list, so a second server can't be ruled
  out. The server then keeps files open, writes nothing to those buckets and asks once for all vaults, under Health > Storage
  in the console or with `vh vault remote catch-up all`.
- **Changes made on both sides wait for you.** A file edited on the restored server and in the bucket becomes a conflict,
  whatever the vault's conflict policy says.
- **A real second server is still stopped.** If a bucket keeps changing while the server only watches, it says that another
  server is writing, and refuses until you confirm that the other one is off.
- **The trash waits too.** A restored server used to empty its trash before it looked at the bucket, which could delete a file
  that had been taken out of the trash after the backup was made.

Vaults whose files have readable names in the bucket need no question: the server takes in what it had sent there itself.

**Going back to release 1.43 or older with a backup needs care**: its first sync can delete or overwrite files in such a bucket
that are newer than the backup. Set the buckets to read-only before you start the server, as the backup guide describes.
