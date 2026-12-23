- Add `vh fs keep set|clear|show`, `vh fs free` and `vh vault update --local-limit <size>|off`, and ws `fs.keep.set|clear|show`,
  `fs.free` and `local_limit_bytes` in `storage.vault.update`: free the server's disk of files that are proven to be in every
  bucket of a `cache` vault. Off by default.
- Add migration 205: `local_pin`, `file_local_use`, and the limit and its last measurement on `s3`. It changes no file.
- Add `on_disk` and `kept` to files in `fs.dir.list`, those and `remotes` to `fs.metadata`, `local_limit_bytes` and
  `local_bytes` to vaults, and an ON DISK column to `vh fs ls` for S3 vaults.
- Add the health finding `system.storage.local_limit_unmet` (warning, doesn't notify).
- Video posters, media probes and photo details are no longer made from a file whose content isn't on the server's disk: it
  is not downloaded for them. Converting a video or a model for viewing still downloads it, as opening it does.
- A download that doesn't fit on the disk fails with `fetch_no_space` before it starts.
- Fix: renaming or moving a file whose content is only in the bucket, or a folder with one, failed with "no such file" in
  vaults with opaque object names.
- Fix: a file that was renamed while its content was being downloaded kept that download at its old place, where it wasn't
  found again.
