# Packages handed out by a linked server

How a package ([`packages.md`](packages.md)), or a share link that is just a download ([`links.md`](links.md)), of a server that
accepts no connection from the internet (**home**) opens at the address of a linked one that does (**front**), and what each of them may see and do. The link between them is
[`../peers/link.md`](../peers/link.md).

Code: `peer/PackageLane` (what they say to each other), `protocols/packages/Front` and `protocols/packages/Home` (the two ends),
`protocols/ws/handler/PeerPackages.cpp`, `http::Session::handle_peer_package`, migrations 208 and 218. Proof: `PackageDeliveryTest`,
`ShareLinkDeliveryTest`, `PackageLane`, and `vhh drill packages` with two real daemons behind the packaged nginx site.

## Given

- Only packages, and share links that are just a download. No console, no sign-in, no API passes, and no link to browse or upload.
- Nothing of the content on front's disk, in its logs or caches. Bounded memory for each download; the slowest end sets the
  pace.
- Off by default. A super admin switches it on on both servers, and it applies only to the packages whose sender chose it.
- Home makes every decision, and is the only one that dials.

## What front can see

It ends the visitor's TLS. The decrypted bytes, the link's token, and the address and code a recipient types in pass through
its memory. Whoever controls front can copy what passes, and can open a package it hands out for as long as its link works,
with or without a confirmed address. They can't reach a package that wasn't given to front, nor anything else of home.

So front is trusted for transport. Email confirmation protects against a link that was passed on. It doesn't protect against
front. A package that front must not be able to read doesn't belong on it.

A front that can't read what passes would have to forward the visitor's TLS unopened, by server name. That needs a certificate
for a public name on home and a router in front of front's web server. It isn't built; nothing here stands in its way.

## The switches

Three columns of the `peer` row:

| | Where | Meaning |
| --- | --- | --- |
| `packages_serve_url` | front | It hands out this linked server's packages, at this address. |
| `packages_send` | home | This linked server may hand out home's packages. |
| `packages_offer_url` | home | What front said about the first (`peer.package.offer`: on every new link, and when it changes). |

`peer.packages.set` (`vh peer packages`, **Linked servers**) sets the first two: super admin, step-up to open something,
audited, never on an API-only link. Switching off and unlinking end the downloads that are running, on both sides. A new link
starts with both off.

Once both are on, a package's sender may choose where its link opens, if they have the right to. The choice is stored with the
package as front's node id (`share_package.front_node_id`), so it survives linking the same server again. While front doesn't offer to hand out
packages, home gives out no link for it (`package_server_unavailable`) and the console says why. Home's own address keeps
working for those who can reach it.

## Who may send this way

Sharing by link hands files to a recipient. This also passes them, decrypted, through another machine's memory, so it takes a
permission of its own on top: `vault.fs.files.share.through_server` and `vault.fs.directories.share.through_server`
(vl-rbac, `SharePermissions::ThroughServer`). Both are needed, for the vault as a whole; a rule for a path can't set them.

- **Who has it:** super admins, `admin` accounts made since it exists, and whoever has a vault role that includes it. It is in no
  built-in vault role, and migration 208 gives it to nobody. Only the shapes with every right over a vault have it
  (`role::vault::Base::Full`, `VaultGlobals::Full`).
- **Home asks for it** when a package is given to front or its files, its recipients or its time are changed there
  (`package_server_denied`), and again on every question and download that comes from front, of the package's sender. A download
  that is running ends too, within seconds (`share::packages::frontGuard`).
- **Losing it** stops the sender's links at front at once. Home's own address keeps working, and the sender may move the package
  there (`via: null`), which takes nothing but the ordinary right. The console says so (`via_denied`), and gives out no link that
  leads nowhere. With the right back, the old link works again.
- The console offers front only for the vaults in `package.options`' `server_vaults`.

## The link

`https://<front>/gift#<token>.<home's node id>`. The page is front's own. Everything behind `#` stays in the browser, which sends
the two parts over `/ws/share` as `token` and `via`. The download is `/download/package?via=<node id>&t=<token>`: a path the
packaged nginx site already streams without buffering or logging its query.

## Share links

A share link of the type `download` can be given to front as well (`share_link.via_node_id`, migration 218; `via` in
`share.link.create` and `.update`), under every rule on this page: the switches, the permission, `via_denied`, `frontGuard`. It
opens at `https://<front>/download/link?t=<token>&via=<node id>`, or, for people its sender names, at `/share#<token>.<node id>`,
where the page asks for their address with the same three questions.

Both messages carry `kind: "share_link"` then, and home answers with `http::handler::directLink` instead of `package`. A share link's
key opens no package and the other way round. A front says that it knows them in `peer.hello` (feature `share_links`); one that is
connected and doesn't is offered for packages only. A public link that was changed to ask for an address answers `303`, and front
sends the visitor to its own `/share#<token>.<node id>`; home can't name another place.

Links to browse and to upload stay with home. They need far more of it than one file's bytes (listings, previews, uploads with
their own state), and each of those would be another thing that front can ask for.

`share.address.check` goes the same way: home makes up a number, asks front's address for `/download/link?t=<number>&via=<itself>`,
and gets back the answer only it knows (`share/Address.hpp`).

## A visitor's questions

```
page ── package.public.open {token, via} ──▶ front ── peer.package.visit {step, token, visitor} ──▶ home
```

Front passes on the three steps of the page (`open`, `code`, `confirm`) and nothing else. Home answers them with the code that
answers its own visitors (`PackageVisitor::answer`), and requires that the package was given to this server. It makes the code,
sends it with its own operator email, and checks it. The mail holds no link and goes nowhere near front.

Front reads the answer member by member and builds the visitor's from what it knows. Where the download is comes from front.

## A download

```
visitor ──HTTPS──▶ front ── peer.package.fetch {request, token, range…, visitor} ──▶ home: decides, opens the files
   ▲                 │ ◀───────────────── {head} ─────────────────────────────────── │
   └── front's header,└──◀── PUT /peer/package/<request>, the body and nothing else ──┘ a new connection, dialled by home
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
