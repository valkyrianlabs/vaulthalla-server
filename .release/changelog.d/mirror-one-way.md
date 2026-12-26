- Mirror vaults go one way, from the server to the bucket, and have no conflict policy. Mirrors that weren't keep_local wait for a
  confirmation before anything unknown in their bucket is replaced or deleted (migration 210, `vh vault sync mirror`).
