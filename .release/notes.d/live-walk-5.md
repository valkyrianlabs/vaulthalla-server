## Sync

- **After a crash, what was already uploaded is not uploaded again.** When the server was killed or lost power in the middle of a sync,
  the next one sent every file of that run again and said that somebody had changed the bucket directly. It now asks the bucket for
  those files first.
- **The bucket's own index catches up after a pause and a restart.** It could lack files that were in the bucket until something
  else changed.
- **"Sync now" on a vault whose sync is off says so** and how to turn it on. It said that no sync task was loaded.
