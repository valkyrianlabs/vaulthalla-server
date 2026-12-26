## Trash

### Deleted files stay in the trash, and can be restored

A deleted file now stays in its vault's trash for 24 hours, on the server and in every bucket, and you can bring it back
until then. Before, the trash was emptied with every sync, often within minutes, and nothing could restore from it,
although the documentation and the apps said so.

- **Restore** in Files > Trash in the web console, or with `vh trash list <vault>` and `vh trash restore <vault> <id>`. You
  see how long each file has left, and what a restore takes when the content is only in a bucket or archived there.
- **Choose the time** for all vaults with `vh trash server --keep 2h`, in Settings > Trash or with `trash.keep` in
  `config.yaml`. It counts without a restart, for every vault without a time of its own and for files that are in the trash
  already. One vault can have its own time (`vh trash keep <vault> 7d`), or no trash (`off`). S3 vaults with the strategy
  `cache` or `sync` keep files for at least an hour, because sync can replace files there.
- **It can't fill the disk.** The trash of all vaults takes at most 5 % of the disk (`trash.max_size`), and while less than
  10 % of the disk is free (`trash.low_space`) it is emptied early. The oldest files go first.
- **You are told before**, when a file is too large for the trash and deleting it can't be undone, and when a low disk may
  end its time early.
- **You see what it takes**: Health > Storage, each vault's page and `vh trash server` show the trash as a figure of its own,
  on the server and in the buckets, with a button to empty it.
- **Delete for good** sooner with `vh trash empty`, or in the console.
- **Files that sync removes** here, because they are gone from the bucket, go into the trash too, and so do files that
  another one replaces when it is renamed over them. In `cache` and `sync` vaults what sync took away always stays for an
  hour. If there is no room for it, sync waits and says why.

After the upgrade:

- Files of S3 vaults that are still waiting get the full time from the moment of the upgrade, if a bucket has them.
- Vaults without a bucket kept only the records of deleted files, and counted them as trash forever. Those are closed.
- Deleted files use space for the time they wait: on the server, where they count toward the vault's quota, and in the
  bucket, which bills them. Delete them for good if you need the space at once.
- Scripts that expect an object to be gone from the bucket right after a delete have to wait for the trash, or empty it.
- `auditing.files_trashed.retention_days` stays and only says how long the records of files are kept that have left the
  trash. The Settings page called it the time files stay in the trash, which it never was.

The trash is not a backup. See [The Trash](https://vaulthalla.io/docs/vaults/trash).
