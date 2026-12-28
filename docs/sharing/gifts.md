---
title: Gifts
description: Pick files and folders from a vault, wrap them up, and send one person or several a link with a single download.
order: 410
status: published
tags:
  - sharing
  - web
  - download
---

# Gifts

A gift is a set of files and folders you put together for one person or several. They get a link to a page with its title, your message, what is inside, and one download. They can't browse your vault, pick single files or see anything outside the gift. For a single file or folder without a message, a [share link](/sharing) is quicker.

Nothing is copied: the download is put together from your vault while it is sent. That makes gifts a good way to send a lot, such as a few hundred gigabytes of home videos.

## Quick answer: send somebody a few folders

:::steps

### Pick files

Open **Gifts › New gift** and tick files and folders anywhere in the vault. A folder brings everything in it; open it to leave things out. Press `/` to search the whole vault by name. You can also start in **Files**: select what you want and choose **New gift…**.

### Wrap it up

Say who can open it: anyone with the link, or only the people whose email addresses you list. Give it a title, and if you like a name on it, whom it is from and a message. Choose how long it stays active.

### Send the link

Choose **Create link** and copy it. You can copy it again from **Gifts** at any time.

:::

:::toc[On this page]{depth="3" theme="compact"}
:::

## What the recipient gets

One ZIP file with everything in it, under the folders and names you picked. If the gift is a single file, they get that file itself.

A download that breaks off goes on where it stopped, in the browser's downloads. That works for a week after the last time they were there, and as long as the gift is active.

Their page says what to do when a download stops, and how to check that all of it arrived. You see how far they are under **Downloads** in the list, and you're told when it's complete: see [See Whether It Arrived](/sharing#see-whether-it-arrived).

## What is in it stays the same

The contents are written down when you create the gift.

::docs-table[What happens to a packed file]{kind="generic"}
| You | They get |
| --- | --- |
| Put a new file into a folder you picked | Nothing new. Choose **Pack it again…** to take in what the folders hold now. The link stays the same. |
| Rename or move a file inside the vault | The file, under the name it was packed with. |
| Change a file's content | The new content. |
| Delete a file | The rest, without it. **Gifts** marks the gift **Incomplete**. |

**Gifts** tells you what happened since you wrapped a gift:

- **Incomplete** means that files in it can't be sent any more, because they were deleted or you may no longer read them. The download goes out without them.
- Below the state you see how many files are missing, how many have new content and how many were moved.

Open the gift to see which files they are, and which new ones lie in the folders you picked. **Pack it again** takes in what is there now and leaves out what is gone. A file that you restore after deleting it comes back into the gift when you pack it again, if it lies in a folder you picked.

What you left out stays left out when you pack again, also when a program saved a new version of the file in its place.

If somebody is in the middle of a download when a file changes, their browser starts over with the new version. It never mixes two. `curl -C -` doesn't check: see [Interrupted downloads](/sharing#interrupted-downloads).

A gift holds files of one vault, up to 50,000 files and folders. To pack something you need permission to read it and to share it. If you lose the permission to read a file later, it drops out of the gifts you made. If you lose the permission to share it, you can't send the gift to more people, extend it, resume it or replace its link.

## Who can open it

**Anyone with the link**, or **Only people I name**. If you name people, only the addresses you list can open it: a visitor enters their address and gets a 6-digit code. Until they enter it, the page says nothing about the gift. An address that isn't on the list gets the same reply and no email.

List as many people as you like, one by one or pasted all at once. They all get the same link, and each confirms their own address. **Name on the gift** is only printed on it, as in “For Alex”, and changes nothing about who can open it.

Naming people needs [operator email](/admin/operator-emails). Without it you can still send gifts, and the option says why it's unavailable.

:::callout[A link is a key]{variant="warning"}
If you don't name people, everyone the link is passed on to can download the files until the gift ends.
:::

## If nobody can reach your server

A gift's link normally has your server's own [public address](/sharing#where-links-open), so whoever gets it has to be able to reach your server. If yours is at home behind a router, a [linked server with a public address](/mirroring/gifts-through-a-server) can hand out your gifts. It is already chosen under **Link opens at** when your server has no public address. Next to the link, the server says whether it opens there. The files stay on your server and are sent while they are downloaded. You need a [permission of its own](/mirroring/gifts-through-a-server#who-may-send-through-it) for this, because whoever runs the other server could read what passes through it.

## Pause, extend, end

::docs-table[States of a gift]{kind="terms"}
| State | Meaning |
| --- | --- |
| Draft | You're still working on it. The link doesn't work yet. |
| Active | The link works. |
| Paused | The link doesn't work until you resume it. Downloads that are running stop. |
| Expired | Its time is up. Give it a new date to open it again. |
| Ended | The link never works again. The gift stays in the list until you delete it. |

**Replace link…** gives a gift a new link. The one you sent stops working at once, and so do downloads that were started with it.

A link that's paused, expired, ended, replaced or mistyped always gives the same answer.

People who manage sharing in a vault see every gift made from it: whose it is, how long it's active and how often it was downloaded. They can change its end, pause, end or delete it. Only the person who sent it can resume it. They don't get the link or see the contents, only whether it's incomplete.

The switches under **Settings › Sharing** apply to gifts too. See [Turning Sharing Off](/sharing#turning-sharing-off).
