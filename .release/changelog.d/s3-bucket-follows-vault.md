- S3 gateway: a bucket's objects are read from the vault at request time (files, directory markers and, where upstream
  keys are paths, provider-only objects) instead of from rows that each listing filled in and never corrected. Files
  changed on other surfaces list with their current size, name and a new ETag; LIST, HEAD and GET agree.
- S3 gateway: a bucket on a vault with opaque upstream object names lists the vault's files by path, uploaded or not,
  and never an object name (`o/...`), which is not a key any more.
- S3 gateway: a PUT's ETag, content type, storage class and user metadata are bound to the file generation the PUT
  wrote (migration 206, `s3_gateway_object.file_generation`) and are dropped when the file is replaced elsewhere; key
  rotation and format conversion carry them along. The migration deletes the rows that listings derived.
- S3 gateway: an HTTP upload's staging file is not listed; `vh s3-gateway bucket backfill` without `--calculate-etags`
  changes nothing.
- S3 gateway: a LIST page reads its own rows from the path index and stops (the prefix is tested with `starts_with`),
  instead of filling in and then scanning every row of the vault.
