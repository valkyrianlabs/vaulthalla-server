## S3 and R2 vaults

### Hybrid vaults: on this server's disk, or in the cloud only

A new kind of S3 or R2 vault. For each file and folder at the top of the vault you choose **Store on disk** or **Store in
cloud**, and everything inside is stored the same way:

- **On disk**: on this server and in the bucket, like every file before. Everything starts like this.
- **In the cloud**: in the bucket only. A file leaves this server's disk by itself, once every bucket of the vault is proven to
  have it. Opening it downloads it again, and it then stays for a day.

The menu of a file or folder in the web console and in Vaulthalla Desktop has the two choices, and a cloud marks what is stored
there. Before anything leaves, you see what it costs to download it again. If the bucket archives the files, you also see how long
a restore takes. On the command line it is `vh fs store <vault> <path> disk|cloud`.

A hybrid vault is always encrypted, so nobody changes its bucket by hand, and there are no sync conflicts and no conflict policy. If the only copy
of a file is gone from the bucket, the file stays listed, and health and the vault's settings name it.

### New vaults are hybrid

An S3 or R2 vault that is created without a sync strategy is now hybrid instead of `cache`: its files are stored on this server's
disk **and** in the bucket until you choose otherwise. A vault without upstream encryption still gets `cache`.

- Existing vaults don't change, and neither does a value that your `config.yaml` sets.
- To keep the old default, set `vaults.s3.default_remote_sync_strategy: cache` in `/etc/vaulthalla/config.yaml`, or create the
  vault with `--sync-strategy cache`.

### Changing an existing vault to hybrid

`vh vault sync hybrid <vault>`, or **Change to hybrid** on the vault's **Sync & cost** tab. The change moves no file in either
direction. A mirror stays wholly on disk. For a cache vault you see for each file and folder at the top how much of it is here,
and choose. It ends the vault's limit for this server's disk, "Keep on server" settings below the top level and the conflict
policy, and shows them first. Going back to `mirror` or `sync` needs all files on this server's disk.
