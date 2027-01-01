## Sync

- **A server that was killed while it uploaded no longer leaves unfinished uploads in your bucket.** A large file goes up in parts, and a
  provider bills the parts of an upload nobody finishes until somebody removes it. Vaulthalla now records each such upload when it starts,
  and the bucket's next sync run removes exactly those that were cut off before it does anything else. It never looks for others: what
  another program is uploading to the same bucket isn't touched. Uploads that an earlier version left behind aren't on record, so a
  provider's rule that removes incomplete uploads after some days is still worth having for those.
- **Pausing a bucket, turning sync off or stopping the server is no longer logged as errors.** The uploads that were cut off are one line
  with the reason, and don't count or show as failed. A file that failed of something else during the same run still does.
