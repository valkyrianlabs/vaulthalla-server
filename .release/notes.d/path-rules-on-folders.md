## Security

Path overrides now hold for everything inside a folder. Before, deleting a folder checked the folder alone and then
deleted everything in it, including files a deny override protected and files the user could not even see. Moving or
renaming a folder checked only the folder too. Because overrides follow paths, renaming `/box` to `/box2` moved
`/box/secret` out from under a rule that hid it or blocked its download, and the user could then read it. This
reached the web console, `vh fs rm --recursive`, `vh fs mv`, the mount, and AI agents using `vh_run`.

- Deleting a folder needs Delete on everything in it. Moving or renaming one needs Move or Rename on everything in
  it. Each entry must also be visible to the user. Otherwise nothing changes. The refusal says the folder holds
  something the account may not delete or move, without naming it.
- A move or rename is refused if it would let the user list, preview or download something at its new path that
  they may not where it is now. This covers single files too.
- A file or folder the user can't see is now answered exactly like one that doesn't exist, everywhere: the web
  console, `vh fs`, downloads and previews by path or by id, and agents. Before, a hidden name got "permission
  denied" where a missing one beside it got "not found", so hidden names could be probed. A hidden name is still
  taken, so creating something there fails. Folder downloads (zip) now leave out what the user can't see instead of
  refusing the whole download.
- A linked server's submitted change is checked against its role for every entry a folder holds, not just the
  folder.

Most vaults without path overrides behave as before. The exception is a custom role that allows an action on folders but
not on files, or the other way round: deleting, moving or renaming a folder now needs the permission for both when the
folder holds both.
