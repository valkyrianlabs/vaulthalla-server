## Mirrored vaults

- **How long an orphaned mirror is kept.** When a mirror ends and its copy is kept on the other server (the core ended
  it without removal, the servers were unlinked, or the vault was deleted with `--mirror-copy leave`), each server now
  says, for its own part, per linked server and per mirror, how long that orphaned copy stays. The core can ask the
  mirror to keep it a number of days (`vh mirror retain <vault> --ask <days>`, or for every mirror on that server
  `vh mirror retain-default <server> --ask <days>`; off by default). The mirror decides what it does: whether it keeps a
  mirror its core asks to remove (`--keep-removed on`, the same setting as `vh mirror keep-removed`, now also per
  mirror), its own number of days (`--days`; the longer of its own and the core's ask applies) and what happens when
  they run out (`--at-end discard`, which removes the orphaned copy with its keys, or `hold`, the default: it stays with
  no deadline). The days count from when the copy was orphaned. Taking an orphaned copy over stays `vh mirror detach`.
- **Each side sees the other's decision.** The core's ask goes with the offer, again whenever it changes, and with the
  cancel; the mirror reports back what it will do, and when a mirror ends with its copy kept, the date it will remove
  it, or that it holds it. `vh mirror info` and `vh mirror retain` show it on both servers.
- **Removal is never implicit.** With every setting at its default nothing changes: a removal follows `keep-removed`
  as before, and an orphaned copy stays until someone detaches, relinks or removes it. An orphaned copy is removed only
  once its days have run out and the mirror said discard, never a live mirror, and never while it is being relinked,
  detached, copied or offered. Each removal is in the audit trail (`mirror.copy.discard`). In the web console's API,
  turning mirrors to discard asks you to confirm it's you.
- Both servers must run this release for the ask and the report; with an older one on the other end, nothing is asked
  or reported, and the mirror's own settings still apply.
