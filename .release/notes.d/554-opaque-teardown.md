## Vaults

- **An opaque copy can now be ended, and removed by the server that holds it.** On the vault's key owner,
  `vh mirror opaque end <link> --remove-copy` ends a copy and has the other server delete it, and `--keep-copy` ends it
  while the other server keeps the ciphertext, closed, so that nothing reads or writes it any more. One of the two is
  required. Publishing to the copy stops at once; the other server is told when it is reachable. This works whatever
  state the copy is in, so a copy that rolled back, diverged or went missing is now resolved by ending it with
  `--remove-copy` and offering the vault again. On the server that holds a copy, `vh mirror opaque remove <link>` (super
  admins) deletes it whatever its state, including a copy kept after its link ended or left behind when the servers
  were unlinked; the key owner is told and its health check reports the removed copy until the vault is offered there
  again. The console lists kept copies and has a Remove action for them. `vh vault delete` refuses an opaque copy held
  for another server and names `vh mirror opaque remove`.
- **Deleting a vault that has opaque copies asks what happens to them.** `vh vault delete` needs `--remove-copies` or
  `--keep-copies` for such a vault, and the console's delete dialog asks the same question. Nothing happens to the copies
  until the vault is purged, and restoring it leaves them as they were. With `--keep-copies` the vault can still be
  recovered from a copy after the purge (`vh vault recover --from-copy`).
- **Unlinking two servers ends their opaque copies cleanly.** The key owner stops publishing to them; the server that
  held them keeps each copy, closed, until its operator removes it. Nothing is deleted on its own.
- A cancel that crossed an acceptance (the key owner withdrew an offer while the other server accepted it) no longer
  leaves an empty copy behind on the other server: it is removed there.
