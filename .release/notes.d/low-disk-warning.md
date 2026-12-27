## Storage

### A server that runs low on disk space says so, and keeps room for itself

- **A warning** when less than 10 % of the disk is free (`trash.low_space`), or when files left the trash early because of it.
  It says how much is free and how much went, in the console, in Vaulthalla Desktop's notifications, in `vh status` and
  `vh trash server`, and goes by itself.
- **More of the disk stays free.** The server used to write until 10 MB were left, which could stop the database on the same
  disk. Now 5 GB stay free, or 5 % of a disk smaller than 100 GB (`disk.keep_free` in `config.yaml`). Below that, uploads and
  other new files are refused with the reason, and downloads from buckets and copies of linked servers' vaults wait. A save on
  the mounted drive is refused before it touches the file, which stays as it was. Reading, deleting, emptying the trash and
  signing in go on.

A server that has less free than that when it is upgraded starts as always, warns, and takes no new files until there is more
room. Set `disk.keep_free` lower if you need to. A vault's quota loses nothing to it. The S3 gateway answers such an upload
with 507 `InsufficientStorage`.
