## S3 and R2 sync

- **Files that arrive through the bucket are no longer empty in vaults with the `cache` strategy.** When a file was added to
  the bucket by something other than Vaulthalla, the vault took it in, but the mount, the S3 gateway and the console showed it
  with 0 bytes until the server was restarted. A file changed in the bucket kept its old size in the same way. Nothing was lost
  in the bucket, and both now show correctly right after the sync.
