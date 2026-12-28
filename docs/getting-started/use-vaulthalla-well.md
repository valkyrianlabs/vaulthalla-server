---
title: How To Use Vaulthalla Well
description: Eight things Vaulthalla assumes about how you use it, with one example each. Knowing them spares you most surprises.
order: 25
status: published
tags:
  - overview
  - operator
---

# How To Use Vaulthalla Well

Vaulthalla assumes a few things about how you work with it. They are easy to live with once you know them, and most surprises come from not knowing them. Reading this takes about five minutes.

:::toc[On this page]{depth="2" theme="compact"}
:::

## Work Through Vaulthalla, Not Around It

Add, change and delete files with the web console, Vaulthalla Desktop, `vh`, the mounted folder or the S3 gateway. Then Vaulthalla knows who did it, checks whether they may, and puts what was deleted in the trash.

If a vault's bucket holds readable files, people and programs can also change them there, with the provider's own tools. Vaulthalla accepts such a change and makes it here too, unless you [set it otherwise](#the-latest-change-wins). It works, but it's a bit of a tightrope: the history can't say who it was, and what someone deletes there can't be brought back if it was only in the bucket.

What was on your server before stays in the trash for at least a day. If the vault keeps no earlier versions and the latest change wins in it, your version is kept until you decide: the **Sync** page lists it under **Changed outside Vaulthalla**. That goes for up to 25 GB in all vaults together; a larger change is kept for a day. When the disk needs the room, these versions go sooner.

In an encrypted bucket nobody can edit a file by hand. If an object goes missing or gets damaged there, the server puts its own copy back, if it has one. The exception is [encrypted vaults from before release 1.22](/vaults/encryption#vaults-from-before-opaque-storage): their file names are readable in the bucket, so a file someone deletes there is deleted here too, unless the vault is set to **Keep local**.

:::callout[Example]{variant="info"}
Someone tidies up in the provider's web page and deletes an old folder in the bucket. When Vaulthalla next looks at the bucket, usually within the hour, the folder is gone from the vault too, for everybody who used it. If its files were on your server as well, **Bring mine back** on the Sync page returns them. Nobody can look up who did it.
:::

More: [S3 And R2 Vaults](/vaults/s3-r2-vaults), [Sync](/vaults/sync), [Smart Versioning](/vaults/sync#smart-versioning).

## The Latest Change Wins

In a vault whose bucket holds readable files, a file can change on the server and in the bucket before the two have synced. Then the later change wins. Vaulthalla goes by the time alone: it can't know which version you meant.

That is how new vaults work (**Automatic**, `auto`); the ones you already have keep their setting. If you know which side is right, say so on the vault's **Sync & cost** tab, under **Further settings > On conflict**:

- Only Vaulthalla should write: choose **Keep local** (`keep_local`). What someone changes or deletes in the bucket is put back.
- Another program fills the bucket: choose **Keep remote** (`keep_remote`).
- You want to look each time: choose **Ask** (`ask`).

:::callout[Example]{variant="info"}
A camera uploads its pictures straight to the bucket. You edit one of them in the vault, and a minute later the camera sends it again. The camera was later, so its picture replaces yours, and yours waits on the Sync page. If you want the camera to win every time, set the vault to **Keep remote**, and it's no longer a question of minutes.
:::

## A Permission Is Meant

Whoever has a permission was meant to have it. Vaulthalla doesn't ask a second person, and it doesn't wonder whether you really wanted that. A role counts for the whole vault, unless you make an exception for a folder.

Links work the same way. Whoever has a link that is open to anyone can use it, and can pass it on. The share dialog suggests an end after 30 days. Without one, a link works until you take it back.

:::callout[Example]{variant="info"}
A colleague should clear out one old folder, so you give them the role `manager`. Now they can delete everything in the vault, and give others access to it. Give them `editor` instead, which can't delete, and allow deleting inside that one folder.
:::

More: [Vault roles and exceptions for a folder](/admin/users-groups-roles#path-overrides), [Sharing](/sharing).

## A Link Needs An Address People Can Reach

A link to a file or a gift starts with your server's address. In the web console, that is the address you have open when you make the link. Whoever gets it has to be able to open that address from where they are. If your server can only be reached at home, so can its links.

There are two ways out. Give your server an address that works from outside, with [HTTPS](/https). Or let a [linked server with a public address](/mirroring/gifts-through-a-server) hand out your gifts, while the files stay on yours. Whoever runs that server could read what passes through it. That second way is for gifts, not for ordinary share links.

:::callout[Example]{variant="info"}
You open the console at `https://192.168.1.20` and send a friend a link to the holiday pictures. It starts with that number, which means nothing outside your home, so your friend's browser finds no server. Open the link on your phone with Wi-Fi off before you send one for the first time.
:::

More: [Sharing](/sharing), [Gifts](/sharing/gifts).

## A Vault Is Not A Backup

A deleted file stays only as long as the trash keeps it: a day, unless you change that, and less if the trash is full or the disk runs low. Snapshots and earlier versions are on the same disk as the files. A bucket is a second copy, but it follows along when you delete something. And what you store in the cloud only is in the bucket and nowhere else.

A file you replace goes to the trash, too, or stays as an earlier version if the vault keeps those. If it's too large for the trash, it's gone for good. The console and Vaulthalla Desktop ask before that, unless you once chose **Replace and don't ask me again in this vault**. **Your account > Uploads** lists those vaults.

A backup is a copy somewhere else that doesn't follow along: of the database, the server's folder and the keys.

:::callout[Example]{variant="info"}
You delete the wrong folder on Friday evening and miss it on Monday. With the trash set to a day, it's gone. If nobody looks at the weekend, let the trash keep files for a week, and have a backup of what you can't lose.
:::

More: [Backup And Recovery](/vaults/backup-and-recovery), [File Recovery](/vaults/recovery), [The Trash](/vaults/trash).

## Without Your Keys, Nobody Can Open Your Files

Encrypted files are only as safe as their keys, and the keys are on your server, not with us. We have no copy, and there is no back door. If you lose them, nobody can open the files again, and that includes the people who make Vaulthalla.

So back up the keys when you create your first vault, and again whenever a key changes. Vaulthalla shows you when a backup is missing.

:::callout[Example]{variant="info"}
The server's mainboard dies. The disk is fine, and so is the bucket. With your key backup you set up a new server and restore. Without it, you have a disk full of files that stay closed for good.
:::

More: [Secrets And Key Export](/vaults/secrets-and-key-export).

## The Bucket Is Yours, And So Is Its Bill

Your provider charges you for space, for requests and for downloads. Vaulthalla never sees the invoice. It limits the number of requests from the start, but estimates and warnings in money only work once you choose where prices come from and set a limit.

:::callout[Example]{variant="info"}
A film of 40 GB is only in the bucket. Whoever opens it downloads all of it. At 9 cents a GB, that's 3.60 dollars for one evening.
:::

More: [Cost Control](/cost-control).

## Let Warnings Reach You

Some things can't wait. When the disk runs low, for example, the server empties the trash earlier than you set, and in the end it takes no new files. You see warnings in the console and in Vaulthalla Desktop. By email they only come once you have set it up.

:::callout[Example]{variant="info"}
On Saturday a faulty script fills the disk. With email set up, you know the same day and stop it. Without it, you find out on Monday, when nobody can upload anything and the trash has been emptied to make room.
:::

More: [Operator Emails](/admin/operator-emails), [Server Health](/admin/health).

## Where To Go From Here

The [setup guide](/getting-started/web-console#setup-guide) goes through the settings behind all this, one question at a time, in the web console and in Vaulthalla Desktop. To change just one of them later, choose [Change something step by step](/getting-started/web-console#change-something-step-by-step) on the console's Settings page. The whole guide is there too.
