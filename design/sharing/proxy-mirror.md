# Proxy Mirror

How a package ([`packages.md`](packages.md)) or a share link ([`links.md`](links.md)) of a server that accepts no connection from the
internet (**home**) opens at the address of a linked one that does (**front**), and what each of them may see and do. The link between
them is [`../peers/link.md`](../peers/link.md).

People see one name for it, **Proxy Mirror**. It is neither a mirrored vault ([`../peers/mirror.md`](../peers/mirror.md)) nor the `mirror`
sync strategy: front holds no file, and no vault of home's appears there.

Code: `peer/ProxyLane` (what they say to each other), `share/Through` (where a link can open), `peer/ProxyLinks`, `ops/ProxyMirror` and
`share/Traffic` (what front sees of it and can end),
`protocols/proxy/Front` and `protocols/proxy/Home` (the two ends), `protocols/ws/handler/PeerProxy.cpp`,
`http::handler::throughPage`, `http::Session::handle_peer_proxy` and `handle_resumable_part`, migrations 208, 218, 220 and 221. Proof: `ProxyMirrorTest`, `ProxyMirrorLinksTest`, `ProxyMirrorControlTest`, `ProxyLane`, and
`vhh drill packages` with two real daemons behind the packaged nginx site.

## Given

- Packages and every kind of share link: just the download, browsing, uploading. No console, no sign-in, no API passes.
- Nothing of the content on front's disk, in its logs or caches. Bounded memory for each download; the slowest end sets the
  pace.
- Off by default. Both servers have to agree, and it applies only to the links whose maker chose it.
- Home makes every decision, and is the only one that dials.
- Any two linked servers, either way round and both ways at once, Linux or macOS.

## What front can see

It ends the visitor's TLS. The decrypted bytes, the link's token, and the address and code a recipient types in pass through
its memory. Whoever controls front can copy what passes, and can open a link it hands out for as long as it works, with or without a
confirmed address: look through its folder, or put files into it where it is one for uploads. They can't reach a link that wasn't given
to front, nor anything else of home.

So front is trusted for transport. Email confirmation protects against a link that was passed on. It doesn't protect against
front. A package that front must not be able to read doesn't belong on it.

A front that can't read what passes would have to forward the visitor's TLS unopened, by server name. That needs a certificate
for a public name on home and a router in front of front's web server. It isn't built; nothing here stands in its way.

## The switch

One setting for the pair, seen from both ends. Each server keeps two answers of its own on its `peer` row, and what the other end last
said about its two:

| Column | Meaning | Its risk |
| --- | --- | --- |
| `proxy_serve` | This server hands out that one's links | This one's traffic and its good name |
| `proxy_allow` | That server may hand out this one's links | Whoever runs that server can read what passes |
| `proxy_peer_serves`, `proxy_peer_allows` | What the other end answered | |
| `proxy_addresses` | The other end's public addresses, in its order | |

A direction is on when home allows it and front serves. Neither end can answer for the other, because each answer takes a risk of its
own. So there are three states, not two: yes, no, and nobody has answered (NULL). Yes at one end and NULL at the other is a **request**: the
other end's super admins see a card on **Linked servers** and a notice wherever they are in the console (`peer.proxy.asked`), and answer with
a click and a step-up. "Not now" is stored as a no. When the end that asks withdraws and asks anew, that no is taken back to NULL, so that
the question can be put again.

`peer.proxy.set {peer, serve?, allow?}` (`vh peer proxy-mirror`, **Linked servers**) sets the two own answers: super admin, step-up for a yes,
audited, never on an API-only link. `peer.proxy.offer {serves, allows, addresses, stopped}` tells the other end: on every new link, after every
change of the switches or of what is stopped, and when `sharing.public_urls` changes. Switching off and unlinking end the downloads that are running, on both sides.
Two servers that are being linked can agree on it in the same step (`proxy` in `peer.pairing.approve` and `peer.link.start`).

## Where a link opens

A server has a list of public addresses (`sharing.public_urls`, the first is the default). **Share through** is one menu of all addresses a
link can have, grouped by server: this one's own, then each linked server's that hands out this one's links. `share.through.options` gives it,
with a reason for every one that can't be used (`share/Through.hpp` has the list). The console, Desktop and `vh share servers` show the same.

A link remembers the server by its node id (`share_link.via_node_id`, `share_package.front_node_id`; it survives linking the same server
again) and the address (`address`). So the order or the length of a list can change without changing what was sent. When an address was taken
off the list, its links are marked (`address_gone`), and go on opening for as long as the address leads there.

**Moving a link makes a new one.** Its token changes, so the one that is out stops working everywhere. Leaving the old token alive would mean
that a server a link was taken away from could still open it at home's own address.

While front doesn't hand out home's links, home gives out no address for one (`proxy_unavailable`) and the console says why.
Home's own address keeps working for those who can reach it.

## Who may share this way

Sharing by link hands files to a recipient. This also passes them, decrypted, through another machine's memory, so it takes a
permission of its own on top: `vault.fs.files.share.through_server` and `vault.fs.directories.share.through_server`
(vl-rbac, `SharePermissions::ThroughServer`). Both are needed, for the vault as a whole; a rule for a path can't set them.

- **Who has it:** super admins, `admin` accounts made since it exists, and whoever has a vault role that includes it. It is in no
  built-in vault role, and migration 208 gives it to nobody. Only the shapes with every right over a vault have it
  (`role::vault::Base::Full`, `VaultGlobals::Full`).
- **Home asks for it** when a link or a package is given to front, or its files, its recipients or its time are changed there
  (`proxy_denied`), and again on every question and download that comes from front, of the package's sender. A download
  that is running ends too, within seconds (`share::packages::frontGuard`).
- **Losing it** stops the sender's links at front at once. Home's own address keeps working, and the sender may move the link
  there, which takes nothing but the ordinary right. The console says so (problem `denied`), and gives out no address that
  leads nowhere. With the right back, the old link works again.
- The menu says so before anybody tries: `share.through.options` with the vault.

## The address

`https://<front>/gift#<token>.<home's node id>`. The page is front's own. Everything behind `#` stays in the browser, which sends
the two parts over `/ws/share` as `token` and `via`. The download is `/download/package?via=<node id>&t=<token>`: a path the
packaged nginx site already streams without buffering or logging its query.

## Share links

A share link is given to front like a package (`through` in `share.link.create` and `.update`), under every rule on this page: the
switch, the permission, `frontGuard`. One that is just a download, for anyone, opens at
`https://<front>/download/link?t=<token>&via=<node id>`. Every other opens at `/share#<token>.<node id>`, front's own share page.

A share link's key opens no package and the other way round. A server says that it knows all of this in `peer.hello` (feature
`proxy_mirror`); one that is connected and doesn't is listed with the reason `update`.

**The bare address.** `peer.proxy.fetch` carries `kind: "share_link"`, and home answers with `http::handler::directLink` instead of
`package`. A public link that was changed to ask for an address answers `303`, and front sends the visitor to its own
`/share#<token>.<node id>`; home can't name another place.

**The page** is the same as for front's own links, and doesn't know which of its requests are answered elsewhere:

1. `share.session.open` and the two of `share.email.challenge` carry `via`. Front passes them on (`peer.proxy.visit`, `kind: "page"`), and home
   answers with the code that answers its own visitors (`Sessions`). What comes back is checked member by member. The visitor's share session is
   home's; front keeps its token and home's node id with the visitor's websocket (`ws::Session::through`), and nowhere else.
2. From then on `fs.list` and `fs.metadata` on that websocket, and every `?share=1` request with its cookie, go to home (`peer.proxy.fetch`,
   `kind: "page"`) with that session's token. `proxy_lane::askOf` has the whole list of what there is: `/download`, `/download/content`, `/preview`,
   `/preview/batch`, `/preview/derived`, `/upload/sessions…`, a folder's list, an entry's details. Both ends hold to it, and to the names of the
   parameters. A vault, a user or another link can't be named: the session says which link it is.
3. Home finds the session's link, checks that it was given to this front, and runs the request through its own router as that visitor
   (`access::ShareVisitorScope`). Paths, rights, limits and records are those of a visitor of its own.
4. Answers of a few lines come back in the frame. Anything longer comes like a download, as below, also a folder's list. Nothing of it is ever a
   page of front's: types a browser would run are not passed on, and every answer has `nosniff` and a sandboxing CSP.

The older `share.*` commands of the websocket (`share.fs.*`, `share.download.*`, `share.upload.*`, `share.preview.get`) aren't passed on. The page
doesn't use them, and for a visitor of home's they answer that there is no such session.

**An upload** goes the other way round, and home still dials. Front asks with the part's length and digest. Home first applies its rules for
uploads, so what it refuses is refused before a byte of it was read. Then it fetches the part (`GET /peer/proxy/<request>` on front's
listener), which front reads from the visitor's connection as home takes it, seals it as always, and answers. Front keeps none of it. A part that
broke off is sent again; the parts that arrived stay, also over a restart of home.

**A visitor whose session is over**, because the link ended or was taken back from this front, is told `401`. The page opens the link again then, and
shows what it hears.

`share.address.check` goes the same way: home makes up a number, asks front's address for `/download/link?t=<number>&via=<itself>`,
and gets back the answer only it knows (`share/Address.hpp`).

## A visitor's questions

```
page ── package.public.open {token, via} ──▶ front ── peer.proxy.visit {step, token, visitor} ──▶ home
```

Front passes on the three steps of the page (`open`, `code`, `confirm`) and nothing else. Home answers them with the code that
answers its own visitors (`PackageVisitor::answer`), and requires that the package was given to this server. It makes the code,
sends it with its own operator email, and checks it. The mail holds no link and goes nowhere near front.

Front reads the answer member by member and builds the visitor's from what it knows. Where the download is comes from front.

## A download

```
visitor ──HTTPS──▶ front ── peer.proxy.fetch {request, token, range…, visitor} ──▶ home: decides, opens the files
   ▲                 │ ◀───────────────── {head} ─────────────────────────────────── │
   └── front's header,└──◀── PUT /peer/proxy/<request>, the body and nothing else ──┘ a new connection, dialled by home
       the bytes
```

1. Front checks its switch and its limits, makes a random 128-bit request number, and starts to wait for it. It sends home the
   number, GET or HEAD, the token, the range and validators, and the visitor's address and browser. No path, no other header, no
   cookie.
2. Home checks its switch, then runs `http::handler::package`, as for a visitor of its own: expiry, limits, the rights of who
   packed it, accounting, `ETag`, ranges. It answers with a head: a status from a fixed list, name, type, `ETag`, range, length.
3. If bytes belong to it, home dials front's device listener, both keys pinned as for the link itself, and sends exactly those as
   the body of one `PUT`. Front takes a request number once, only from the server it gave it to, only while the visitor waits,
   and only with the length that the head announced.
4. Front writes the response header itself and passes the bytes on through one buffer of 256 KiB. It reads the next only when the
   visitor took the last, so TCP slows home to the visitor's pace.

Why home dials: it accepts no connections, and hundreds of gigabytes on the link's websocket would hold up its pings and commands.
A connection that carried a body to its end is kept for the next, at most 8 for each server and for under a minute: a page of
thumbnails would otherwise spend its time on handshakes. One that front closed meanwhile is noticed before anything was sent on it.

**Front builds the header.** Each field of the head is checked for its form. A download is always an attachment, with
`nosniff`, a sandboxing CSP and `no-store`; what the share page shows (a picture, a video, a PDF) is kept by the browser and asked about again. Home can't set a cookie or another header, nor show a page under front's name, where
front's console lives.

**Broken means broken.** The length is announced first. If home's connection ends early, front closes the visitor's (nginx resets
an HTTP/2 stream), and the browser reports a failed download. It can go on with it: ranges and validators pass through. A home
that vanished without closing anything is noticed by the link: silence for a minute with the link down ends the download too.

**Home away.** No link, or no connection within 60 seconds of home's answer: the page says that the files can't be reached at the
moment and that the link still works; the download answers 503 with `Retry-After`. While the link is up, home may take up to ten
minutes for its answer: a file that is only in a bucket is fetched whole first. Everything else that doesn't open gets the one answer
for it, `package_unavailable` or 404.

## What front knows, and ending it there

Front hands out links it can't see into, and its owner still has to be able to look and to say no. So every answer of home's to a visit and to
a download says which link it is about: `link {id, kind, address, expires_at}`, home's id. Front has no other way to know, and gives nothing out
without it. Four things rest on it:

- **The list** (`peer.proxy.list`, super admins: "Shared through this server" on Shares, Gifts and Linked servers). Front keeps a row for each link
  that came by (`proxy_link`): home's node id, the link's id, kind, address, end date, last use. No token, no name, no path. While somebody
  looks, front asks each home that is connected for the links it has given out, with their names (`peer.proxy.links`), shows those and stores no
  name. Nothing of it is in front's vaults, pickers, counts or `vh vault`.
- **A stop** (`peer.proxy.stop`, audited `proxy.link.stop`) is front's alone. It is looked at again on every answer and every request of a page, so a
  home that doesn't know about it, or doesn't care, changes nothing. It is a row by node id, not by `peer` row: it holds over a restart, and
  over unlinking and linking again. What is running of that link ends (`front::cancelLink`), and a visitor is told `package_unavailable`, as for a
  link that never was. Home hears of it in the next `peer.proxy.offer`, refuses that link itself from then on, writes it into its own audit trail, and
  marks the link (`stopped`). Its owner can move it to another server; this front it can't be given to again while it is stopped there.
- **Counting** (`share::traffic::Meter`, table `share_traffic`): bytes to and from visitors, by the hour, for each link of a linked server and in
  one sum for this server's own links. In memory first and written every 10 seconds, so a crash loses that much. Kept for 40 days.
- What a home says about its links is taken as it is: one that gives a stopped link another id gets it out again. Against a home like that there is
  the switch, which ends everything of it.

**The speed limit** is home's (`peer.proxy_speed`): what it sends through one front, for all downloads together. One `Pace` for each front hands out
turns by the bytes taken, so two downloads share it evenly, and a change counts from the next piece on. Lists and previews don't wait.

## The quota

`sharing.enable_max_share_bandwidth` (off by default) with `max_share_bandwidth_volume` in `max_share_bandwidth_period`, at front. It bounds what
front does for others, because its provider bounds or bills front's traffic. Everything a visitor gets or sends counts, front's own links too: the
allowance is one. Only what is handed out for linked servers is refused. A volume of 0 is no setting; the switch is the one way to have no
limit. Switched off, there is no check, no promise, no warning and no notice, but the counting goes on, so that it knows where it stands when
it is switched on.

**The window** (`share::quota::standing`) is made of the hours of `share_traffic`, and an hour counts until its last minute is out of the window. So a
day is 24 to 25 hours, never less, and the time that front names for "there should be room" is when an hour falls out that frees enough.

**Refused before it starts, and what starts also ends.** Front has to know the length before it commits to anything, and before home counts a
download. So while the quota is on it asks home `HEAD` first (`peer.proxy.fetch`), puts the length aside (`quota::take`) and only then asks `GET`. An
upload says its size when it begins (`POST /upload/sessions`): all its files are put aside together, and its parts use that up. What has
been put aside is not free for anybody else, so two that fit only one by one can't both start. The rest of the rules:

- A download that broke off keeps its bytes for 30 minutes, the time after which a sender hears that it was interrupted. Whoever asks for the same
  thing of the same link goes on with it: from the same address, or in the middle of the file from another one, when the connection before
  it has moved nothing for 10 seconds (a laptop that changed networks).
- What was on its way when it broke is sent again. So a resume may take 32 MiB more than was put aside, 256 MiB for one download in all.
- One that nobody took a byte of keeps nothing.
- Lists, thumbnails and previews are counted and never refused: a page that shows half a folder helps nobody.
- Lowering the quota ends nothing that runs. A stop does.
- The promises are in memory. A restart of front forgets them, not the traffic; the resumes after it are asked like anybody new.

**Said in the visitor's face.** `503`, with everything in one header, so that a `HEAD` says it too: `X-Vaulthalla-Quota: needs=…; left=…; volume=…;
period=1d; reference=XXXX-XXXX[; upload=1][; room=<unix time>]`, and `Retry-After` when there will be room. The page shows it in full, with a text to
copy for front's administrator. A program gets the same as text. A browser at a bare `/download/link` is sent to the link's page, which
asks again and says it. Only who the link opens for hears any number: home has answered the `HEAD` before front looks at the quota.

**Who else hears of it.** Front: `proxy.quota.refused` in the audit trail and a line in the log, with the reference; its super admins and
operator emails at 80 %, at 100 % and for refusals, each link once an hour (`notifications/ShareQuota`). Home: `peer.proxy.refused`; the
link's maker is told once an hour at most (`share.download.refused`, and an email), and the link shows it until something begins again
(`transfers.refused`, table `share_refusal`). Before that, whoever picks front under **Share through** is warned when the thing is bigger than
what is left (`share.through.room`, which asks front with `peer.proxy.room`).

## Limits

| | |
| --- | --- |
| Front, for each linked server | 16 downloads (or parts of uploads), 32 lists and previews, and 32 questions at once |
| Front, for each visitor's address (an IPv6 one counts by its /64 network) | 6 downloads, 8 lists and previews, and 4 questions at once; 120 downloads and questions, and 3000 requests of a share page, a minute |
| Home | 16 downloads and 48 lists and previews at once in all. Tries at a page or a code: for each link, and for each address front names |

A browser asks for a page of thumbnails at once, and for four parts of an upload. What is over the limit there waits its turn for up to 20
seconds instead of being refused, and a film that somebody saves doesn't hold up the lists.

Home's limits hold whatever front says about its visitors, and only links that exist are counted, so made-up ones push nothing
out. Front sends home the fields a page's question has and nothing else a visitor put into it: the frame shares the link with
everything else the two servers do, and one that is too big would end it.

## Logs

Neither side logs a token or a file name. nginx quotes request lines in its error log when a connection breaks, as it does for
every download link. The visitor's address goes to home, whose audit trail records it as for a visitor of its own.

## Invariants

1. With either switch off, or for a package that wasn't given to that server, front serves nothing and home sends nothing.
2. A linked server can ask for a package's page and download, and for what a share link's own page could ask for with its visitor's
   session. It can't name a vault, a user or a path outside the link.
3. A request number is good once, for the server it was given to, while its visitor waits.
4. No header or text of home's reaches the visitor except the fields that are checked.
5. An answer that ends early never looks complete, over HTTP/1.1 and HTTP/2.
6. Front writes nothing of the content to its disk, and its memory doesn't grow with a download or with a slow visitor.
7. A link that an admin of front has stopped gives nothing out there until an admin of front allows it, whatever home says.
8. No name, token or path of home's is in front's database.
9. With the quota on, front hands out no download or upload for a linked server that it hasn't put the bytes aside for first, and one that has
   started is never ended by the quota.

## Measured

`vhh drill packages --size-mib 8192` on 2026-12-24, a release build, both servers and nginx on one 18-core machine (so this is
what the software allows, not what a line gives):

| | |
| --- | --- |
| Straight from home, 8.6 GB | 814 MiB/s |
| Through front and its nginx, HTTP/1.1 and HTTP/2 | 350 and 345 MiB/s, the same bytes |
| Memory front gained during a download, with six at once | 1.3 MiB, 4.7 MiB |
| Memory nginx gained | 3.5 MiB at most |
| What front's process wrote to storage; growth of its files and of nginx's temporary ones | 0; 0 |
| Home killed after 2.9 GB, then started again | curl reports a failed download, goes on where it stopped, and the checksum is right |
