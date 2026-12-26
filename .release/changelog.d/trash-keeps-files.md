- Trash: deleted and replaced files wait 24 hours (`trash.keep_hours`, per vault `vh trash keep`) on the server and in every
  bucket before they are purged; before, every sync pass purged all of them. Migration 209 gives files that are waiting
  already the full time from the upgrade.
- `vh trash list|restore|empty|keep`, ws `trash.*`, and a Trash window and settings in the web console.
- A nearly full disk empties the trash early, oldest first, never within a file's first hour.
- Local vaults: the records of purged files are closed (they used to count as trash forever).
