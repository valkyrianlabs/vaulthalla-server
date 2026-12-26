### Mirrors go one way

An S3 vault with the sync strategy `mirror` now always goes one way, from the server to the bucket. Every file is uploaded, and
nothing on the server is ever replaced or removed because of what is in the bucket. A mirror therefore has no conflict policy any
more, and never records a conflict.

Before, the conflict policy also decided the direction of a mirror, and only `keep_local` made the bucket a complete copy.

**What happens to existing mirrors:**

- `keep_local`: nothing changes.
- `ask` and `keep_newest`: missing files are uploaded with the next sync. This can cause upload traffic and storage costs.
  Nothing else in the bucket is replaced or deleted until you confirm it.
- `keep_remote`: nothing is uploaded, replaced or deleted on either side until you confirm the direction, or choose the strategy
  `sync` or `cache` to keep taking changes from the bucket.

Health and `vh status` name the vaults that wait for you. `vh vault sync mirror <vault>` lists what would be deleted or replaced,
and confirms exactly that list. The Sync page counts what other tools changed in a mirror's bucket and what became of it.

Scripts that create a mirror with `--on-sync-conflict keep_remote`, or that set another policy than `keep_local` on one, are
refused now.
