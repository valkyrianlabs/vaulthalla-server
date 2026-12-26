- Sync: an encrypted vault whose bucket is newer than the database (a restored backup) takes the bucket's state in when the
  server can prove that it published it (`published-roots/` in the log directory), instead of stopping for good. Otherwise it
  writes nothing there and asks once for the whole server: `vh vault remote catch-up all` (ws `vault.remote.catch_up_all`), or
  Health > Storage in the console. New health finding `system.storage.bucket_ahead`; migration 212 adds the table `remote_ahead`.
- Docs: restoring a server whose buckets have moved on, and how to pause them before the first start.
