- S3 sync: live progress of the running pass (totals, speed, each file with its own progress inside multipart uploads,
  retries, failures as they happen, the next pass, a time-left range), in the console and by push:
  `sync.progress.get|subscribe|unsubscribe`, event `sync.progress.changed`, capability `sync.progress`.
- S3 sync: how complete each bucket's copy is, what confirms it and which files are missing and why:
  `sync.parity.get`, `sync.parity.missing`.
- Web console: a Sync page over all vaults, and a sign on its sidebar entry while a sync runs or needs a look.
