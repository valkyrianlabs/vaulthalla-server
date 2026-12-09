## Recovery

- **A bucket restore no longer falls back to a blind rebuild because one request failed.** When a bucket's current
  manifest root is missing or damaged, a restore reads the newest authentic root the provider still keeps as an older
  version. If the request that lists those versions failed at that moment (a dropped connection, a 503), the restore
  used to conclude that no root was kept and rebuilt the vault blind: file contents came back under `/Recovered`, but
  names, the folder tree, empty files, folders and symlinks were lost. It now refuses with "the bucket can't be read
  for a restore", writes nothing, and the same restore succeeds when run again. The same holds when the read of a
  damaged manifest segment falls back to its older versions. A provider that keeps no versions at all, such as
  Cloudflare R2, is unchanged: it has nothing retained to read.
