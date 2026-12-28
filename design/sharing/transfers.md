# Whether it arrived

Somebody who sends 300 GB wants to know whether they got there. A link's download count can't say: it goes up when a download
begins, and somebody who fetched the first megabyte counts like somebody who has it all. This page is about the record that can.

Shipped with 1.44 (capability `share.transfers`, migration 219). Code: `share/Transfers.{hpp,cpp}` (`Tracker`),
`db/query/share/Transfer.cpp`, `notifications/ShareDownloads.cpp`, `protocols/ws/handler/share/Transfers.cpp`,
`web/src/features/transfers`. Proof: `ShareTransferDbTest`, `ByteRanges`, `ShareLinkDeliveryTest`, `transfers.spec.ts`.

## One download, one record

A row of `share_transfer` is one person getting one thing through one link, however many connections, visits and restarts that takes.
It holds which bytes went out as ranges (`0-100,200-300`), so that a part sent twice counts once, and a download over eight
connections at a time is one download.

| State | |
| --- | --- |
| `running` | A connection takes bytes, or one ended less than 30 seconds ago. Programs that fetch in pieces close one and open the next. |
| `interrupted` | Nobody took anything for that long. `reason` says why, as far as this server can tell: `left`, `stalled`, `link_closed`, `server_stopped`, `unreadable`. It can still go on. |
| `complete` | Every byte was sent. |

**Complete is a promise,** so everything doubtful counts against it:

- The last connection has to have been taken to its end. If all bytes went out and the connection broke before the other side took the
  last of them, the last byte is struck off again.
- Whoever asks for bytes from some point on says that they don't have them. While nothing else runs, what was noted as sent from there
  on is struck off, and counted again as it goes out. That corrects what was still on its way when a connection broke.
- What a proxy in front has taken and the visitor hasn't, this server can't see. The packaged proxies don't buffer downloads.

Whether the file is also good on their disk is theirs to check. Their page says how, with the exact size and `unzip -tq`.

**Whose record a request belongs to.** The same visitor's (their session, or on a link for anybody the link, address and browser) for
the same version of the same thing (its `ETag`). Somebody who goes on in the middle from somewhere else, such as another network or a
new visit, is matched by the address they confirmed, or by the same browser, if their part begins about where a record stopped
(`stoppedAbout`): no further back than what can have been on its way, and never further than what they say they have. So nobody takes
over a download from its first bytes. Whoever changes the network within the first few MB starts over. Two people behind one router
with the same browser who download the same public link at the same time are seen as one. Naming people tells them apart.

A complete download that is asked for again from the start within half an hour is the same one, as `recordShareAccess` counts it. Later
it is a new one.

**Going on has limits,** or a range that leaves out the first byte would be a way around `max_downloads`:

- What goes out twice is counted (`served`, against `sent`). A record takes as much again as the download is, or ten times that up to
  256 MB (`Tracker::freeAgain`). A broken connection costs what was on its way: 1 to 10 MB in tests, more on a fast line. What would go
  beyond the limit is another download, whoever asks.
- The end of a complete one can be asked for again for a day (`kLateEnd`), within the same limit.
- `recordShareAccess` keeps a decision for half an hour from when it was made. Using it doesn't extend it.

## Restarts

What runs is counted in memory and written down every 6 seconds. A server that is stopped writes it down as it stops. One that ends
without a word leaves rows that say `running`; the next start makes them `interrupted` (`server_stopped`). If the client then goes on
a little further than what was written down, it has the part in between: that much could have been sent in the meantime
(`lostAtMost`).

The record is also what makes going on after a restart not another download: `max_downloads` isn't charged for a request that goes on
with a download on record (`Tracker::goesOn`).

## Through a linked server

The server that has the vault keeps the record. It sends the bytes, over the lane of [`linked-delivery.md`](linked-delivery.md), and
hears from the other one whether the visitor took all of them. The one in between keeps nothing.

## Telling its sender

Whoever made a link is told when a download is complete, and when one has been interrupted for half an hour: that is long enough not to
report every closed laptop, and short enough to help while it matters. Not told: an attempt of a few seconds, a link they ended
themselves, a download that the same person started over since. Never more than 20 times a day for one link.

- `share.transfer.noticed` goes to every console and app they are signed in to. Who may not see names of a protected vault at that
  moment isn't sent any.
- `share.transfer.notices` has what they missed: a Mac that slept asks with the time of its last answer.
- An email goes to their account's address where operator emails are on.

The switch is on the link (`notify`), next to the rest of what the link does. It is on unless somebody turns it off.

## In the trail

`share.transfer.started`, `.resumed`, `.interrupted` (with the reason) and `.complete`, each with the bytes sent, go to the
server's audit trail. The link's own events (`share_access_event`) have the same under the name its start always had
(`share.download.http`, `package.download`). Neither says which files a link holds beyond their ids.

## Not covered

Uploads through a link, files viewed or played in the browser, and the old chunked download over the socket (`share.download.*`, which
no client of ours uses) leave no such record.
