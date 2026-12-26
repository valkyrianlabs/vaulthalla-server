## S3 and R2 sync

### Watch a sync while it runs

A vault's **Sync & cost** tab shows the running sync live, and Vaulthalla Desktop gets a Sync page for each server:

- **How far it is**: files and bytes done of the total, the current speed, and every file on its way with its own
  progress. A 40 GB file no longer counts as nothing until its last byte is up.
- **What goes wrong, when it goes wrong**: a failed file appears at once with its reason, and a part that is being sent
  again says why and when. The next round's time is there too.
- **An honest time left**: a range, made from how fast files go at each number of files at once. The last large file of a
  sync goes alone and is slower, so the estimate counts that in and says so.

### How complete each copy is

For each bucket of a vault: how many files and bytes it holds in their current version, which files it lacks and why, and
the last full sync. The view keeps apart what the provider confirms (its own list, or the checksum it returned for the
upload) and what only this server's records say.

Looking costs no request to the provider. People see file names only for what their vault role lets them see, and totals
for the same files unless they may see the vault's statistics.
