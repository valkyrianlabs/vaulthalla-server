- Trash: deleted and replaced files wait 24 hours (`trash.keep`, per vault `vh trash keep`) on the server and in every bucket
  before they are purged; before, every sync pass purged all of them. Migration 209 gives files of S3 vaults that are waiting
  already the full time from the upgrade.
- The trash takes at most 5 % of the disk (`trash.max_size`), and is emptied early while less than 10 % of it is free
  (`trash.low_space`), oldest first. What sync replaced or removed within the hour stays, and sync waits instead.
- `vh trash list|restore|empty|keep|server`, ws `trash.*`, and in the web console a Trash window, settings, and the trash's size
  in Health > Storage.
- `trash.*` in `config.yaml` counts without a restart.
- Local vaults: the records of purged files are closed (they used to count as trash forever).
