## Opaque copies

- **End or remove a copy.** On the server that owns the keys, `vh mirror opaque end <link> --remove-copy` has the holder
  delete the copy and `--keep-copy` leaves it there, closed; the console's **End copy** asks the same, with no answer
  chosen for you. The holder's operator can remove a copy at any time with `vh mirror opaque remove <link>`
  (**Remove copy** in the console). Unlinking two servers ends their copies, and the holder keeps each one, closed. Deleting a
  vault with copies needs `vh vault delete <vault> --remove-copies` or `--keep-copies`.
- **How long a kept copy stays.** Each server sets its own part, per linked server and per copy
  (`vh mirror opaque retain-default <server>`, `vh mirror opaque retain <link>`). The key owner can ask for a number of
  days (`--ask <days>`, off by default). The holder decides whether it keeps copies it is asked to remove
  (`--keep-removed on`), its own days (`--days`; the longer of the two applies) and what happens at the end
  (`--at-end discard`, or `hold`, the default: kept with no deadline, waiting for a claim). Each side sees the other's
  choice and the discard date, or that the copy is held. With the defaults nothing is discarded; a copy is discarded
  only as an orphan past its date, never while linked, claimed or dumped, and each discard is audited
  (`opaque.copy.discard`).
- **New admin permission: Dump opaque vaults** (`admin.mirror.dump_opaque`): lets an admin who is not a super admin
  list and dump the opaque vaults a server holds (`vh vault opaque list`, `info`, `dump`), orphans included, from `vh`
  on that server only, never over a link and never by an agent. Only super admins hold it by default.
