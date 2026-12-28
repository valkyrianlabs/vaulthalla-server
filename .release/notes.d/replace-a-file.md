## Trash

### Upload over a file that is already there

Uploading a file whose name is taken in the web console now asks once, for all files: replace, keep both, or cancel. Before,
it was refused. The question also says when your file has the same content as the one here, when it is an earlier version, and
when it is older than what it would replace.

- **You aren't asked** in vaults that keep versions, nor after "Replace and don't ask me again", which you can undo in your
  account's settings. Where the trash can't keep the old content, the window comes once more, with "Replace and don't ask me again
  in this vault"; your account lists these vaults and can ask again in each. The window can also switch versions on for the vault.
- **The replaced content goes into the trash** for the vault's time, whoever replaced it: an upload, the mounted drive, the S3
  gateway, `vh fs put --overwrite`, or sync. In vaults with local versioning it becomes an earlier version, as before.
- **Put it back** in Files > Trash, or with `vh trash restore <vault> <id> --in-place`; or restore it beside the file.
- **A program that saves a file every few seconds** doesn't fill the trash: of what programs replace at one path, one an hour
  and the newest stay. What a person confirms is always kept.

After the upgrade, replaced content uses space for the time it waits, on the server and toward the vault's quota.
