# Packages

Files and folders of one vault, put together for one person, who gets them as one finished download. The console calls them
gifts (`web/src/features/packages/name.ts`); the code, the wire and the database say package.

It is a feature of its own, not a kind of share link ([links.md](links.md) says when to use which). A share link gives somebody a part of a vault to look around in. A
package is like a present: its sender decided what is in it, and the person who gets it opens it. They see its name, whom it
is from, a message, what is at the top of it and how big it is, and one download. No folder opens, no file is offered on its
own, and nothing says what else the vault holds.

Code: `share/Package.{hpp,cpp}` (packing, names, states), `share/Packages.{hpp,cpp}` (what senders do, what a visitor gets),
`protocols/ws/handler/share/Packages.cpp`, `GET /download/package` in `protocols/http/handler/Content.cpp`, migration 207,
`web/src/features/packages/`.

## The key

Underneath lies one `share_link` row, and it is only the key: token, expiry, pause, end, sessions, email codes, counts. Its
`target_type` is `package`, and its `allowed_ops` is 0, held there by `share_link_package_check`. So nothing that serves
share links serves a package: the share page, the direct link, previews and the file lanes all ask for an operation, and there
is none. `share.link.*` neither lists nor touches it. In the other direction, `share::LinkKind` keeps share links out of
`package.public.*` and `/download/package`.

The token is derived, not random: its secret is a BLAKE2b MAC of the link's lookup id under the sealed share-token pepper, in
its own domain (`Token::forPackage`). The database holds only the hash, as for every token, yet the sender can copy the link
again whenever they like. "Replace link" gives it a new lookup id, which makes a new token.

A package can also be handed out by a linked server that has a public address. Its link then has that server's address and this
server's node id: [`linked-delivery.md`](linked-delivery.md).

## Packing

What goes in is decided once, when the package is packed. The picks are rules: an entry is in when the nearest rule on its
path says so, its own or that of the closest folder above it. A picked folder brings everything in it, minus what was taken
out, plus what was picked again inside that. The rules are walked, and every file and folder they come to is written down
(`share_package_member`) with its path in the download.

**It stays what it was.** What is put into a picked folder later isn't in the package. The sender knows what they sent, and a
download that takes days can go on where it broke off, which it couldn't if the archive changed under it. Saving with other
picks, or "Pack it again", writes the contents down anew under the same link. A draft is packed again each time it is saved.

**What was left out stays out.** A pick is an entry and the place it had. Many programs save a file by writing a new one in its
place, so a rule whose entry is gone goes on for whatever has that name in that folder now. A rule that leaves something out
holds for both, the entry wherever it went and what took its place: when in doubt, less is sent.

| What happens to a packed file | What the recipient gets |
| --- | --- |
| Renamed or moved inside the vault | The same file, under the name it was packed with. |
| Overwritten in place | The new content. |
| Replaced by renaming a new file over it (how many programs save) | The new content. The entry passes to the file that took the place, in the rename's transaction. |
| Deleted or moved to the trash | Nothing. The package is incomplete, and its sender is told. |
| Something new appears at the old path | Nothing. Nobody picked that. |
| Nothing is left | The link says it isn't available. Never an empty ZIP that looks like a download that worked. |

**Its sender is told what became of it.** The list says for every package that isn't over how many of its files are missing,
changed and moved, and calls one with missing files incomplete; its details name them, with the files that lie in the picks now
and aren't in it.

- *Missing* is what can't be sent: deleted, or no longer readable by whoever packed it. It is the same answer the download gives
  (`contentsOf`), so the list can't call a package whole that goes out with less.
- *Changed* is new content, noted by a trigger on `files` that no way of writing gets around (`rewritten_at`). Sealing the same
  content again isn't new content: a key rotation changes the key version, a format conversion keeps the hash.
- *Moved* is a file that isn't where it was packed (`source`). Moved back, it hasn't moved.
- Whoever manages sharing sees how many are missing, and nothing else about the files.

Going through every file for a list that is asked for again and again would be wasteful, so its answer is kept while neither the
entries nor anybody's rights changed, five minutes at most. 5,000 files take about 70 ms the first time and 8 ms after that
(debug build).

**To pack, a person needs** the right to read each file, to list each folder, and to share it (`share_public`, or
`share_public_validated` when addresses are confirmed). One thing they may not send refuses the whole package and names it, so
nothing goes missing in silence. The same rights are asked for again whenever somebody new gets to the files, or gets to them for
longer: sending a draft, resuming, a later end, another address, a new link. Hidden entries are not mentioned, as everywhere else. Symlinks and uploads in progress are
left out.

**It is sent by the rights of who packed it.** On every request that person must still be able to see and read each file. If
they lose a right or are deactivated, those files drop out at once, for every package they packed.

**Names.** Things from different folders meet at the top of one download. The first keeps its name; a later one that would be
the same file on a disk that ignores case gets a number: `film.mkv`, `film (2).mkv`. Every character a file name can hold
arrives as it is, except the ones no ZIP may carry (`\` and control characters, which the ZIP writer replaces).

**One vault per package.** The link, its audit trail, the identity gate and the policy epoch all belong to one vault.

**Limits.** 2,000 picks, 50,000 files and folders (what one ZIP takes), 50 addresses.

A package of exactly one file is sent as that file, not as a ZIP around it. Everything else is one ZIP, assembled while it is
sent. Nothing is copied and nothing is written to disk.

## States

| State | Meaning |
| --- | --- |
| draft | Kept to work on. Its link doesn't work. Stored as a link that is switched off, so nothing that checks a link has to know about drafts. |
| active | The link works. |
| paused | Switched off, by the sender or by whoever manages sharing, until its sender resumes it. Running downloads stop. |
| expired | Its time is up. The sender can give it a new end. |
| ended | For good. It stays in the list until it is deleted. |

Its sender does everything. Whoever manages sharing in the vault (`share_public` or `share_public_validated` on its root) sees
that it exists, whose it is and how it is used, and can move its end, pause, end or delete it. They can't resume it, and get
neither the link nor the contents: the link would hand them files they may not be allowed to read.

**A vault that needs an identity check** is only packed from if it allows sharing. The list shows its packages without asking for
the check and without keeping the vault open; opening one asks its sender, so that locked picks are never taken for missing.

## The recipient

`/gift#<token>`. The token is in the fragment, so no access log has it. The page asks over `/ws/share`:

- `package.public.open {token, session_token?}` answers `ready` with the package, or `email_required` with nothing else.
- `package.public.code {token, email}` sends a code. The answer is the same for an address the package isn't for.
- `package.public.confirm {token, session_token, challenge_id, code}` answers `ready`.

Every request carries what it needs, and none changes the socket's session. So the same three commands can be asked by a linked
server on behalf of a visitor who came to it.

Unknown, paused, expired, ended, replaced and empty are one answer: `package_unavailable`. The commands are rate limited per
client address and token.

The code is made, sent and checked by this server with its own operator email, exactly as for share links (`share/CodeDelivery.hpp`).
The email names no file, link or sender. A server without email can still make packages; the console says why the option is
missing.

`GET /download/package?t=<token>` takes the package's token, or, for one that needs a confirmed address, the session token that
address confirmed. The query is never logged. Downloads continue where they broke off, count once however often they do, and end
when the package is paused, ended or replaced, or when an address is taken off its list. A visitor's session lasts seven days
after the last sign of them, and never longer than the package.
