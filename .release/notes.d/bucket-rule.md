### A vault and its bucket follow each other

S3 and R2 vaults without upstream encryption now have one rule, whatever their sync strategy: what changed on one side since the
last sync, the other side does too. A file added, changed or deleted in the bucket is added, changed or moved to the trash here.
The server lists the bucket regularly to notice it, every hour up to 100,000 files and every day above that. While event-driven
sync works, it doesn't need to.

- **If a file changed on both sides**, the vault's conflict setting decides. New vaults get `auto`, where the newer one wins. It is
  the new name of `keep_newest`, which is still accepted. Existing vaults keep their setting.
- **`keep_local` is for vaults whose bucket only Vaulthalla should write to.** What somebody changes or deletes there is put back.
- **What a bucket replaces or removes here stays in the trash for at least 24 hours**, whatever the trash's time is, and doesn't
  count towards its size.
- **A bucket that was emptied or replaced takes nothing away.** If files are gone and Vaulthalla's own index too, syncing stops,
  health reports an error, and you choose: upload everything again, or disconnect the bucket. Files that only the bucket had are
  named as lost first. This goes for encrypted buckets, too: until now they were taken for complete although they were empty.
- **Nothing in the bucket is deleted because the vault doesn't know it.** What can't be taken over is listed with the reason:
  archived, no space, over the budget, or a name that no file can have.
- `vh vault sync bucket <vault>` and the vault's **Sync & cost** tab show all of this.

In encrypted buckets nobody can change a file by hand, so the server decides: it puts back what is missing or damaged.

**After the upgrade**

- **Files that were never sent are uploaded.** Vaults with the strategy `mirror` and another conflict policy than `keep_local` left
  files unsent without saying so. The vault, health and `vh status` say how many and how large they are. This can cause traffic
  and storage costs.
- **Mirrors with `keep_local` no longer delete unknown objects** in a bucket with readable names. They take them over.
- **Vaults take over deletions made in the bucket.** If you clean up a bucket by hand and want to keep the files here, disconnect it
  first (`vh vault remote detach`).
