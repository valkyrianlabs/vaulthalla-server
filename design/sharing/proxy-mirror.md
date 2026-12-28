# Proxy Mirror

How a package ([`packages.md`](packages.md)) or a share link ([`links.md`](links.md)) of a server that accepts no connection from the
internet (**home**) opens at the address of a linked one that does (**front**), and what each of them may see and do. The link between
them is [`../peers/link.md`](../peers/link.md).

People see one name for it, **Proxy Mirror**. It is neither a mirrored vault ([`../peers/mirror.md`](../peers/mirror.md)) nor the `mirror`
sync strategy: front holds no file, and no vault of home's appears there.

Code: `peer/ProxyLane` (what they say to each other), `share/Through` (where a link can open),
`protocols/proxy/Front` and `protocols/proxy/Home` (the two ends), `protocols/ws/handler/PeerProxy.cpp`,
`http::Session::handle_peer_proxy`, migrations 208, 218 and 220. Proof: `ProxyMirrorTest`, `ProxyMirrorLinksTest`, `ProxyLane`, and
`vhh drill packages` with two real daemons behind the packaged nginx site.

## Given

- Packages, and share links that are just a download. No console, no sign-in, no API passes. (Links to browse and to upload follow.)
- Nothing of the content on front's disk, in its logs or caches. Bounded memory for each download; the slowest end sets the
  pace.
- Off by default. Both servers have to agree, and it applies only to the links whose maker chose it.
- Home makes every decision, and is the only one that dials.
- Any two linked servers, either way round and both ways at once, Linux or macOS.

## What front can see

It ends the visitor's TLS. The decrypted bytes, the link's token, and the address and code a recipient types in pass through
its memory. Whoever controls front can copy what passes, and can open a package it hands out for as long as its link works,
with or without a confirmed address. They can't reach a package that wasn't given to front, nor anything else of home.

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
audited, never on an API-only link. `peer.proxy.offer {serves, allows, addresses}` tells the other end: on every new link, after every change
of the switches, and when `sharing.public_urls` changes. Switching off and unlinking end the downloads that are running, on both sides.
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

A share link of the type `download` can be given to front as well (`through` in `share.link.create` and `.update`), under every
rule on this page: the switch, the permission, `frontGuard`. It opens at `https://<front>/download/link?t=<token>&via=<node id>`, or, for people its sender names, at `/share#<token>.<node id>`,
where the page asks for their address with the same three questions.

Both messages carry `kind: "share_link"` then, and home answers with `http::handler::directLink` instead of `package`. A share link's
key opens no package and the other way round. A server says that it knows all of this in `peer.hello` (feature `proxy_mirror`); one
that is connected and doesn't is listed with the reason `update`. A public link that was changed to ask for an address answers `303`, and front
sends the visitor to its own `/share#<token>.<node id>`; home can't name another place.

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

**Front builds the header.** Each field of the head is checked for its form. The response is always an attachment, with
`nosniff`, a sandboxing CSP and `no-store`. Home can't set a cookie or another header, nor show a page under front's name, where
front's console lives.

**Broken means broken.** The length is announced first. If home's connection ends early, front closes the visitor's (nginx resets
an HTTP/2 stream), and the browser reports a failed download. It can go on with it: ranges and validators pass through. A home
that vanished without closing anything is noticed by the link: silence for a minute with the link down ends the download too.

**Home away.** No link, or no connection within 60 seconds of home's answer: the page says that the files can't be reached at the
moment and that the link still works; the download answers 503 with `Retry-After`. While the link is up, home may take up to ten
minutes for its answer: a file that is only in a bucket is fetched whole first. Everything else that doesn't open gets the one answer
for it, `package_unavailable` or 404.

## Limits

| | |
| --- | --- |
| Front, for each linked server | 16 downloads and 32 questions at once |
| Front, for each visitor's address (an IPv6 one counts by its /64 network) | 6 downloads and 4 questions at once, 120 requests a minute |
| Home | 16 downloads at once in all. Tries at a page or a code: for each package, and for each address front names |

Home's limits hold whatever front says about its visitors, and only links that exist are counted, so made-up ones push nothing
out. Front sends home the fields a page's question has and nothing else a visitor put into it: the frame shares the link with
everything else the two servers do, and one that is too big would end it.

## Logs

Neither side logs a token or a file name. nginx quotes request lines in its error log when a connection breaks, as it does for
every download link. The visitor's address goes to home, whose audit trail records it as for a visitor of its own.

## Invariants

1. With either switch off, or for a package that wasn't given to that server, front serves nothing and home sends nothing.
2. A linked server can ask for a package's page and download, and for nothing else: it can't name a path, a vault or a user.
3. A request number is good once, for the server it was given to, while its visitor waits.
4. No header or text of home's reaches the visitor except the fields that are checked.
5. An answer that ends early never looks complete, over HTTP/1.1 and HTTP/2.
6. Front writes nothing of the content to its disk, and its memory doesn't grow with a download or with a slow visitor.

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
