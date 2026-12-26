## Trash

### Deleted files stay in the trash, and can be restored

A deleted file now stays in its vault's trash for 24 hours, on the server and in every bucket, and you can bring it back
until then. Before, the trash was emptied with every sync, often within minutes, and nothing could restore from it,
although the documentation and the apps said so.

- **Restore** in Files > Trash in the web console, or with `vh trash list <vault>` and `vh trash restore <vault> <id>`. You
  see how long each file has left, and what a restore takes when the content is only in a bucket or archived there.
- **Choose the time** for all vaults with `trash.keep_hours` in `config.yaml` or Settings > Trash, or for one vault with
  `vh trash keep <vault> 7d` or its settings page. S3 vaults with the strategy `cache` or `sync` keep files for at least an
  hour, because sync can replace files there. Other vaults can turn the trash off.
- **Delete for good** sooner with `vh trash empty`, or in the console.
- **Files that sync removes** here, because they are gone from the bucket, go into the trash too, and so do files that
  another one replaces when it is renamed over them.
- **When the disk is nearly full**, the oldest files leave the trash early, but none within its first hour. If that isn't
  enough, nothing is deleted: uploads are refused, and sync waits.

After the upgrade:

- Files that are still waiting get the full time from the moment of the upgrade.
- Deleted files use space for the time they wait: on the server, where they count toward the vault's quota, and in the
  bucket, which bills them. Delete them for good if you need the space at once.
- Scripts that expect an object to be gone from the bucket right after a delete have to wait for the trash, or empty it.

The trash is not a backup. See [The Trash](https://vaulthalla.io/docs/vaults/trash).
