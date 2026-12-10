## Vaults

- **How long an opaque copy is kept once its link ends.** Each of the two servers now says, for its own part, per
  linked server and per copy. The server that owns the vault's keys can ask the server that holds a copy to keep it a
  number of days after its link ends (`vh mirror opaque retain <link> --ask <days>`, or for every copy on that server
  `vh mirror opaque retain-default <server> --ask <days>`; off by default). The server that holds copies decides what it
  does: whether it keeps a copy its owner asks to remove (`--keep-removed on`), its own number of days (`--days`; the
  longer of its own and the owner's ask applies) and what happens when they run out (`--at-end discard`, or `hold`, the
  default: the copy stays, with no deadline, waiting for a claim). The days count from when the copy closes.
- **Each side sees the other's decision.** The owner's ask goes with the offer, again whenever it changes, and with the
  end; the server that holds the copy reports back what it will do, and when a copy ends and is kept, the date it will
  discard it, or that it holds it. `vh mirror opaque list`, `info` and `retain` show it on both servers,
  `vh vault opaque info` shows a closed copy's discard date, and `vh mirror opaque orphans` shows it to a server allowed
  to see the orphans.
- **Discarding is never implicit.** With every setting at its default nothing changes: a removal removes, and a kept copy
  stays until its operator removes it. A copy is discarded only once its days have run out and the server that holds it
  said discard, and only while it is an orphan: never a linked copy, one being claimed or dumped. Each discard is in the
  audit trail (`opaque.copy.discard`). In the web console's API, turning copies to discard asks you to confirm it's you.
- Both servers must run this release; with an older one on the other end, nothing is asked or reported.
