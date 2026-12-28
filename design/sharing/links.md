# Share links and gifts

A share link gives somebody one file or folder as it lies in the vault. A [gift](packages.md) gives them a set of files that was
put together for them. This page says how the two relate, and what a share link's dialog promises.

## Two features, one difference

| | Share link | Gift |
| --- | --- | --- |
| Holds | One file or folder, as it is at the moment they open it | Files and folders from anywhere in a vault, fixed when it was wrapped |
| They can | Download it, look around in it, or upload into it | Download it as one file |
| Comes with | Nothing | A title, a message, who it is from and for |
| Address | Shown once, when it is made or replaced | Can be copied again |

So a share link is the way to give somebody something, and a gift is for several things or a message. The dialog of a link says so
and opens the gift's editor with what was picked. Everything they have in common looks and works the same:

- **Who can open it?** is one component (`web/src/features/shares/WhoCanOpen.tsx`): anyone with the link, or the people it lists.
- Whoever is listed confirms their address with a code, once per tab. What they came for then starts, or opens, by itself.
- A download goes on where it stopped, without a cookie and without the page it was started from.

## One dialog, one address

`LinkForm.tsx` is the form for a new link and for changing one. It asks what they get, who can open it, until when, and how many
downloads. "Just the download" is one of the three answers to the first question, not a feature of its own.

The server says which address to send (`url_path`, `share::Link::path`):

| What they get | Anyone with the link | People it lists |
| --- | --- | --- |
| Just the download | `/download/link?t=<token>`, it starts at once | `/share#<token>`, it starts when they have confirmed their address |
| Browse and download, or upload | `/share#<token>` | `/share#<token>` |

`public_url_path` (the page) and `direct_url_path` (the download, where there can be one) stay in the answer for other clients.

**Links that were sent keep working.** Every link still opens under both forms. When a public download is changed so that it asks
for an address, `/download/link` with its token answers `303` to its page: whoever has the address in an old message comes out where
they can confirm theirs. Unknown, expired, revoked and refused stay one answer, 404, so the redirect says nothing about links that
don't open.

## Where it opens

An address has two parts: `origin` and `url_path`. The server says both. `origin` is, in this order (`share/Address.hpp`,
`share::packages::address`):

1. The address of the linked server that the link was given to ([`proxy-mirror.md`](proxy-mirror.md)). Only for "Just the download".
2. The address its maker chose from `sharing.public_urls`, else the first of them: where other people reach this server. One list for every
   link and gift, whoever makes it and from where. A link remembers its address (`address`, migration 220), so the list can change.
3. Nothing. The client then uses the address it talks to the server at, and says that the link reaches no further.

**Share through** is the menu of all of them, for links and gifts alike. A new link starts at the first that people can reach: this server's
own first public address, else a linked server's, else here. What somebody chose last wins over both.

**The check.** A setting can be wrong, a router or a certificate can stand in the way, and nobody notices until the person who got the
link complains. So `share.address.check` asks the address, over the internet and as a stranger would: `HEAD /download/link?t=<a random
number>`, good for one answer within half a minute. The right server answers with an `ETag` only it can know; a router's login page
can't. No redirect is followed, the certificate has to be good, and only the configured address, or a linked server's, is ever asked,
so the command can't be used to reach anything else.

It is honest about what it can't see. A server in a home network often can't reach its own public address (the router doesn't turn the
connection around), or reaches it at a private one. Both are said as such (`no_answer`, `opens_inside`) and not as a failure.

## Whether it arrived

Every download through a link or a gift is on record, with how much of it was sent: [`transfers.md`](transfers.md).

## The people it lists

`share_validated_recipient.email` holds the address (migration 217), so that a link's sender can see and change its list. Gifts have
always kept theirs. Links from before that have only a hash of each address. The dialog says how many of those there are. They stay on the
list until it is changed, and a listed person's address is filled in when they ask for their code.

Taking somebody off the list, or asking for addresses where none were asked for, ends every visit to the link (`locksOut` in
`share/Manager.cpp`), running downloads included. Whoever is still listed confirms their address again.

Once confirmed, a visit is known by its session token. The page keeps it in `sessionStorage`: `share.session.open {session_token}` goes
on with it after a reload, and `/download/link?t=<session token>` downloads with it. Such a visit lasts a day after the last byte.
