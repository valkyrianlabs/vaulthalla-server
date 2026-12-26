- S3 vaults: "Only in the bucket" for a file or folder, under any sync strategy (`mirror` with `keep_local`): its files leave the
  server's disk by themselves once every bucket is proven to have them. `vh fs bucket-only [--archived-ok]`,
  `fs.bucket_only.set`, `local_setting` and `leaving` in listings; migration 210.
- S3 sync: finished uploads are recorded, and named in the bucket's manifest, while a pass still sends others.
- S3 sync: a full listing no longer forgets which generation of a file an unchanged object holds.
- Health: `system.storage.files_lost` (a file neither on the server nor in a bucket) and `system.storage.bucket_only_stays`.
