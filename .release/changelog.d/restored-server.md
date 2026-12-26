- Sync: an encrypted vault whose bucket is newer than the database (a restored backup) pauses before its first write and can
  take the bucket's state in with `vh vault remote catch-up` (ws `vault.remote.catch_up`), instead of stopping for good.
  New health finding `system.storage.bucket_ahead`; migration 212 adds the table `remote_ahead`.
- Docs: restoring a server whose buckets have moved on, and how to pause them before the first start.
