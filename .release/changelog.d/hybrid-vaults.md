- S3 vaults: sync strategy `hybrid`. Each top-level entry is stored on disk and in the bucket, or in the cloud only; its files then
  leave the server's disk by themselves once every bucket is proven to have them. `vh fs store`, `vh vault sync hybrid`,
  `fs.store.set`, `sync.hybrid.review`, `sync.hybrid.convert`, `store` and `leaving` in listings; migration 211.
- New S3 vaults with upstream encryption are `hybrid` instead of `cache` (`vaults.s3.default_remote_sync_strategy`); existing vaults
  and configured values stay.
- S3 sync: finished uploads are recorded, and named in the bucket's manifest, while a pass still sends others.
- Health: `system.storage.files_lost` (a file neither on the server nor in a bucket) and a finding for files that can't leave the
  disk until somebody does something.
