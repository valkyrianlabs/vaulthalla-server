## S3 and R2 vaults

### Only in the bucket

A file or folder of an S3 or R2 vault can now be set to **Only in the bucket**, beside **Keep on server**. Its files are
uploaded as usual, and once every bucket of the vault is proven to have a file, its copy leaves this server's disk by itself.
The rest of the vault stays as it is, whatever its sync strategy: one `mirror` vault can keep two folders here and have two
more only in the bucket.

- **For what is there and what is added later.** The setting stays with the folder when that is renamed or moved, and the
  nearest one counts. Files go while later ones are still being uploaded.
- **Archives need your agreement, once.** Where the only copies will be archived ones, the wait and the cost of a restore are
  shown, and you confirm with the vault's name. Who agreed is kept with the setting. A folder that gets an archive tier later
  keeps its files here until somebody agrees.
- **What you open stays a while:** a day, or a week when it had to be restored from an archive.
- **A file that is gone from the bucket is reported.** If neither this server nor a bucket has a file any more, health shows an
  error, and the vault's settings name the file.

The item's menu in the web console and in Vaulthalla Desktop has the three settings as one choice. A cloud marks what is only in
the bucket, a cloud with an arrow what is set to go and still here. On the command line it is
`vh fs bucket-only <vault> <path>`. In a `mirror` vault the conflict policy has to be `keep_local`.

### Fixes

- After a full reconciliation, files of a vault with a limit for this server's disk could no longer be freed until they were
  uploaded again: the listing made the server forget which version of a file an object holds. It keeps that now.
