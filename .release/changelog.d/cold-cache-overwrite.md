- Fix overwrites of files the filesystem cache had not loaded since the start: the content went to a new backing file
  while the row kept the old one, leaving the file unreadable (generation_mismatch).
- Refuse, in the database, to record another backing file's content in an existing file row.
- Add the health finding system.storage.sync_failing for vaults whose last three finished syncs failed.
