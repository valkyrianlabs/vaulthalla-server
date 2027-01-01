## Health

- **A vault whose syncs keep stopping early is a finding.** When the last three syncs of a bucket all stopped before the end, such as at
  the vault's request limit, `system.storage.sync_stalling` warns and names the vault and the reason. Files that wait for your decision,
  price budgets and read-only buckets keep their own findings and aren't told twice.
- **Findings name the vault and count right.** "A vault keeps failing to sync" says which vault by its name and how often it failed since
  its last success, not always 3.
- **Ordinary answers no longer count as filesystem errors:** removing a folder that isn't empty, creating one that exists, or moving a
  file between two vaults. A script doing that could raise "Filesystem errors are high".
- **Failed and stalled operations say why and which.** The reason is told in words that name no file, such as "the target exists
  already", and each stalled upload is listed with its vault, how far it came and since when.
- **A sync run says what started it.** "Sync now" and `vh vault sync` are recorded as `manual`, and `webhook` is left to the bucket's own
  notifications. Runs that follow files written here are `schedule`. Runs recorded before keep what they say.
- **A run that stalled or failed shows what it did:** its operations and bytes, which were 0 until now. What its limit put off isn't
  counted as failed. A vault whose later sync succeeded is at most a warning because of earlier failed operations, not an error.
- **Errors of a sync are readable:** what failed, the HTTP status, and the provider's code and message. The raw answer is in the log.
- **A trend's last point is never dated in the future,** and an upload through the mounted drive counts as one activity instead of up
  to three.
