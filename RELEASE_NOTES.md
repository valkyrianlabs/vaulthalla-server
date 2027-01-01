# Vaulthalla release notes

<!-- vl-release:entry version=1.45.0 -->
## 1.45.0 — Settings in groups, health warnings that mean something, and Vaulthalla's own icons

_Released 2027-01-01_

The web console's Settings page is no longer one long list: it has six groups, a search over every setting, and a review of
your changes before they are saved. Health stops warning about how it measured and warns about what is wrong. And the
console now draws its own icons.

### Health

- **Health warnings mean something now.** Several of them came from how the server measured, not from a problem:
  - A vault whose syncs all succeed is healthy. Every successful sync used to count as an error (#698). Runs already stored
    are counted right, too; charts keep the wrong numbers they recorded before the upgrade.
  - The database's cache hit ratio covers the last hour and never raises a warning. It says so while there are too few reads.
  - Database deadlocks warn for 24 hours, not forever, and temporary files show what was written in the last 24 hours, not since
    PostgreSQL's statistics began.
  - The filesystem's error rate covers the last hour, from 100 operations on. An old burst of errors no longer keeps the
    warning, and a long quiet history no longer hides a new one.
  - A cancelled operation is not a problem any more, and a stalled one no longer hides others that failed.
- **A card that isn't healthy says why.** A check that can't run is a finding of its own, such as "Storage could not be
  checked". These findings notify nobody. Budget problems are told once, on the card they belong to.
- The database findings name what is wrong: connections in use, a transaction left open, deadlocks.
- **Queued or running work is normal.** It no longer turns the Operations card yellow or raises a finding. If you silenced that
  finding (`system.operations.active_work`), the upgrade removes the silence.

### Web console

The console now uses Vaulthalla's own icon set, drawn as one family of line icons. The icons are part of the
repository, so anyone can build the web console from source without a private asset store.

- **Settings are in six groups now.** Network, Security and sharing, Storage, Connections, Monitoring and Advanced each have
  a page of their own instead of one long list. Links to the old page still lead to the right place.
- **A search over every setting.** Type a word on the Settings page and go straight to the field, which is marked for you.
- **Rarely changed settings are behind "Advanced"** in each section. It opens by itself when something in it is changed or
  was searched for.
- **Review before saving.** You can change settings in several groups and save them together. "Review changes" lists each
  one with its old and new value, says which need a restart, and has the command to copy.
- **Unsaved changes wait for you.** Go to another page and come back: they are still there, and the Settings entry in the
  sidebar shows how many.

### Previews

Fixed: a converted preview (a 3D model, a video poster or playback copy, a camera RAW photo) could occasionally lose the
last part of its data on a busy server and still be stored as finished. Vaulthalla now reads a converter's output to the
end before it keeps the result. A preview that was stored incomplete before this update is made again when its file
changes, or once it has gone unused long enough to leave the preview cache (`caching.thumbnails.expiry_days`, 30 days by
default).

<!-- vl-release:entry version=1.44.3 -->
## 1.44.3 — A malformed PDF can't stop the server

_Released 2026-12-31_

Showing the preview of one malformed PDF could stop the whole server. This release fixes that. On a Mac installed with
Homebrew, it also needs one step from you before the next upgrade: the casks moved to another tap.

### Previews

- **One malformed PDF can no longer stop the server.** Showing the preview of a PDF with a certain kind of invalid image ended
  the whole server process, not just that preview. Vaulthalla now requires a newer PDFium, which leaves such an image out. On
  Linux the upgrade brings the new `libpdfium8059` along, and the macOS package includes it.

### macOS

- **The Homebrew casks moved to `vaulthalla/tap`.** Install with `brew install --cask vaulthalla/tap/vaulthalla-server`, or
  `vaulthalla/tap/vaulthalla` for the server and Vaulthalla Desktop. If you installed them from `valkyrianlabs/tap`, run
  `brew tap vaulthalla/tap`, `brew trust vaulthalla/tap` and `brew update` once. Until you do, Homebrew offers no more
  upgrades. Nothing is reinstalled, and your data and settings stay as they are.

<!-- vl-release:entry version=1.44.2 -->
## 1.44.2 — Uploads into encrypted cloud vaults

_Released 2026-12-29_

A file uploaded through the browser, Desktop or an upload link into a vault with [opaque
storage](/vaults/s3-r2-vaults#upstream-encryption) was stored, but could neither be opened nor sent to the bucket. Sync said
"object_mismatch" for it. That affected every encrypted S3/R2 vault created since 1.22, because they use opaque storage by default.
Files written through the mounted folder, the command line, the S3 gateway or sync were not affected.

- **New uploads** are stored correctly and go to the bucket.
- **Files stored this way before** repair themselves: the next sync encrypts each once more on the server and then sends it. Nothing has to
  be uploaded again. A file of 100 GB needs that much free space for a moment.
- **Adding a first bucket to a local vault** no longer stops at a file that was uploaded through the browser.
- **An older version restored as a new file** can be opened and sent too.

<!-- vl-release:entry version=1.44.1 -->
## 1.44.1 — Large files through upload links

_Released 2026-12-29_

Somebody with an upload link can now send you files of any size, however long that takes.

- **No hidden limit.** A link without a limit of its own refused every file over 64 MiB, and the page said "You don't have permission to
  upload here." Now it takes what the server and the vault have room for. If you did set a limit, the page says what it is.
- **Uploads that take hours.** Until now an upload through a link ended after an hour, or after six at the latest. It now goes on for as
  long as something arrives.
- **Broken connections.** When the visitor's laptop sleeps or a server restarts, the page opens the link again by itself and goes on
  where it was. Before, it deleted what had been sent.
- **Files of up to 5 TB**, in every kind of upload. The limit was 68.7 GB.

Links you have already sent work as they are. If a link leads through another server (Proxy Mirror), update both.

<!-- vl-release:entry version=1.44.0 -->
## 1.44.0 — Files on disk or in the cloud, a trash that keeps them, and share links through another server

_Released 2026-12-28_

S3 and R2 vaults have a new kind, hybrid: you choose for each folder whether it is stored on this server's disk too, or only in the
bucket. Deleted and replaced files stay in the trash for a day and can be restored. And a server that nobody can reach from outside
can now hand out its links and gifts through one that can be reached.

#### Before you upgrade

- **Make a backup first**, as before every upgrade: `apt` changes the database, and going back to 1.43 means restoring that backup.
- **Do you clean up buckets by hand?** Vaults without upstream encryption now follow what is deleted there. The files go to the trash
  here. [A vault and its bucket follow each other](/vaults/sync) says how to keep them instead.
- **Some vaults upload files they never sent before.** The vault, health and `vh status` say how many and how large they are.
- **Deleted files use space for a day**, on the server and in the bucket. You can choose a shorter time.
- **Update Vaulthalla Desktop** to 0.17.0 for the matching pages. Older versions go on working.

#### A vault and its bucket follow each other

S3 and R2 vaults without upstream encryption now have one rule, whatever their sync strategy: what changed on one side since the
last sync, the other side does too. A file added, changed or deleted in the bucket is added, changed or moved to the trash here.
The server lists the bucket regularly to notice it, every hour up to 100,000 files and every day above that. While event-driven
sync works, it doesn't need to.

- **If a file changed on both sides**, the vault's conflict setting decides. New vaults get `auto`, where the newer one wins. It is
  the new name of `keep_newest`, which is still accepted. Existing vaults keep their setting.
- **`keep_local` is for vaults whose bucket only Vaulthalla should write to.** What somebody changes or deletes there is put back.
- **What a bucket replaces or removes here stays in the trash for at least 24 hours**, whatever the trash's time is, and doesn't
  count towards its size.
- **A bucket that was emptied or replaced takes nothing away.** If files are gone and Vaulthalla's own index too, syncing stops,
  health reports an error, and you choose: upload everything again, or disconnect the bucket. Files that only the bucket had are
  named as lost first. This goes for encrypted buckets, too: until now they were taken for complete although they were empty.
- **Nothing in the bucket is deleted because the vault doesn't know it.** What can't be taken over is listed with the reason:
  archived, no space, over the budget, or a name that no file can have.
- `vh vault sync bucket <vault>` and the vault's **Sync & cost** tab show all of this.

In encrypted buckets nobody can change a file by hand, so the server decides: it puts back what is missing or damaged.

**After the upgrade**

- **Files that were never sent are uploaded.** Vaults with the strategy `mirror` and another conflict policy than `keep_local` left
  files unsent without saying so. The vault, health and `vh status` say how many and how large they are. This can cause traffic
  and storage costs.
- **Mirrors with `keep_local` no longer delete unknown objects** in a bucket with readable names. They take them over.
- **Vaults take over deletions made in the bucket.** If you clean up a bucket by hand and want to keep the files here, disconnect it
  first (`vh vault remote detach`).

#### An encrypted vault opens from its bucket after a full listing

After `vh vault sync reconcile`, the encrypted manifest in the bucket no longer said which content each object holds. The server
itself wasn't affected, but a vault recovered from such a bucket showed all of its files and could open none of them.

- A full listing or an imported inventory now keeps what the server knew.
- A manifest that has already lost it is completed by the next sync, without a download, for every file whose object is proven
  unchanged.
- `vh vault recover` opens such a vault too: it reads the missing information from the start of each object. An archived file
  opens once the provider has restored it. Only a bucket that has lost its manifest altogether needs its archived objects
  restored before the recovery.

If you have ever run a reconcile on an encrypted vault, let it sync once after the update.

#### One sync strategy less: `sync` is now called `mirror`

S3 and R2 vaults have three sync strategies: `hybrid`, `cache` and `mirror`. `sync` and `mirror` had come to do the same, so only
one name is left. The console, Desktop, `vh` and its completion offer these three.

- **Existing vaults keep working as they did.** A `sync` vault is shown as `mirror`.
- **`sync` is still accepted** in scripts, over the API and in `config.yaml`, and means `mirror`.
- **Experimental: vaults shared by several servers** (`vh vault join`). A `mirror` vault now takes the other server's changes,
  deletions included, as `sync` did. What the other server deletes waits in this server's trash for at least 24 hours. When a server
  joins, health, `vh status` and the vault's **Sync & cost** tab say so for a week. Each server now keeps its own strategy: until now
  the joining server's replaced the first one's. A server that never joined, or one that runs with a copy of this server's
  database, still stops the sync. Upgrade all servers of such a vault together: while one is older, each writes the manifest again
  in every sync.
- **Vaulthalla Desktop 0.16 and older** ask for the conflict setting **Keep local** before they add a second bucket to such a vault
  or save its sync settings while it has several. In an encrypted vault, the only kind that can have several, the setting has no effect.

### Sharing

- A "Download only" link now opens a page with one Download button. It no longer shows the file browser. (#669)
- A download from such a public link goes on where it stopped after the server restarted or the visitor's connection was
  lost, also with the page closed. Before, the browser had to start over. (#669)
- Downloading from any share link works again after the visitor's connection was lost, for example while their computer
  slept. The page used to answer "Your session has ended. Sign in again to download". An email-checked link asks for a
  new code then. (#669)

- There is one dialog for every share link. It asks what people get (just the download, browse and download, or let people
  upload), who can open it, until when, and how many downloads it allows. It gives you one address, the right one for what you
  chose, and says what happens when somebody opens it. "Download link..." is gone from the file menu: choose "Just the download"
  instead, which is already set for a file. (#669)
- A link for named people can be a plain download too: they confirm their address, and the download starts. It can be resumed
  after the page was closed or the server restarted, and a reload doesn't ask for a new code. (#669)
- Share links can be changed: choose "Change..." on a link to change what people get, who can open it, its end or its number of
  downloads. The address stays the same. Taking somebody off the list ends their access at once, running downloads included. (#669)
- The Shares page shows who can open each link and how many of its downloads are used. Vaulthalla now keeps the addresses you list,
  as it does for gifts. Links from before keep working; their addresses fill in as people use them. (#669)
- Wrapping up a gift starts with "Who can open it?": anyone with the link, or the people you name. Addresses are entries you can
  remove, and you can paste several at once. "For" is now "Name on the gift", which is only printed on it. (#672)
- The page that asks for an email address no longer says that a gift is for one person alone. (#672)

- Links and gifts can have your server's public address wherever you make them. Set it under Settings, Sharing, "Public addresses"
  (`sharing.public_urls`). There can be several, and you choose one for each link. Without one, links have the address you are
  using, and the dialog now says that they may only work in your network. (#670)
- Before you copy a link, the server checks that it opens at its address, and says what is wrong if it doesn't: an unknown name, a
  certificate that isn't valid, something else that answers there, or a linked server that isn't connected. Where it can't tell, as
  behind many home routers, it says that too. (#670)
- New in the documentation: how to let only links through your own reverse proxy, and nothing of the console. (#670)

- See whether what you gave really arrived. Shares and Gifts show how far each download is and how fast, where it stopped, or that it
  is complete, with the address of whoever confirmed one. "Complete" means that every byte was sent, also over several connections and
  after interruptions. Until now, a download counted as soon as it began. (#673)
- You are told when a download is complete, and when one has been interrupted for half an hour: in the web console, and by email if
  operator emails are on. Clear "Tell me when it was downloaded" on a link or gift to switch it off. (#673)
- The page of a gift or a download link tells the recipient what to do when the download stops, and how to check that a large ZIP
  arrived in one piece. (#673)
- A download that goes on after the server was restarted no longer uses up another of the downloads a link allows. (#673)

- **Proxy Mirror: links and gifts of a server that nobody can reach from outside.** Any linked server with a public address can hand out
  the links and gifts of another one: downloads, folders to browse, and folders to upload into. Nothing is stored there, no vault appears
  there, and the server with the files opens no port: it makes every connection. While that one is off, the page says that it can't be reached
  right now and that the link still works. Switch it on under **Linked servers › Proxy Mirror** on either server, and the other one
  asks its admins to allow it; or use `vh peer proxy-mirror`. The files pass through the public server's memory decrypted, so use one
  you control.
- **Share through** is one menu for links and gifts: every public address of this server and of each linked one, by server. An address that
  can't be used right now says why. You can move a link or gift to another address later; it gets a new link then.
- **Sharing through a linked server takes a permission of its own**, "Share through a linked server"
  (`share.through_server`, for files and folders). The upgrade gives it to nobody. Super admins may do it anyway; others,
  including existing `admin` accounts, need a vault role that includes it. Ordinary gifts and links don't need it: whoever can
  share today still can.
- **The public server stays in charge of what it hands out.** Its admins see every link and gift of a linked server that opens there, with how
  much went through, on **Shares**, **Gifts** and **Linked servers**, and can stop one or all of them. A stop lasts until they allow it
  again. The server with the files can limit how fast it sends through the public one.
- **A quota for what a server hands out for others**, for one with a traffic allowance: under **Settings › Sharing**, or
  `sharing.enable_max_share_bandwidth` in `config.yaml`. Off by default. A download that doesn't fit is refused before it starts, with a page that
  says what it needs, what is left, when there is room again and what to tell the administrator. What has started always ends, and the
  server's own links are never refused.
- **`vh share`** makes, lists, moves and ends links at the command line: `vh share create photos /trip.zip --through files.example.com`.

### Storage

#### Sizes mean the same everywhere

The web console, `vh` and Vaulthalla Desktop now count sizes in 1000 and write them as kB, MB, GB and TB, the way disks are sold and
macOS counts. The same file no longer has one size in the browser and another in Desktop. Nothing about your files changed: the
console shows larger numbers than before (677 GB instead of 630 GB) for the same bytes. (#674)

- **Your limits keep their size, to the byte.** A quota, a limit for a vault's disk space, a download cap or a value in `config.yaml`
  that was 25 GiB still is, and is now shown as 26.8 GB. Where you edit it, the unit GiB stays selected until you choose another.
  No file is rewritten.
- **New names in `config.yaml` take a size with its unit:** `caching.max_size: 10GB`. The old names, such as `caching.max_size_mb`,
  stay valid and keep counting in 1024. When you change such a value in the console, its line gets the new name. The list is under
  Sizes in the configuration reference.
- **`vh` takes `10GB` and counts it in 1000.** `10G` means the same now; it used to be 10 GiB. For a script that needs the old number
  of bytes, write `10GiB`. A size `vh` can't read is refused. `--quota 10GB` was taken for 10 bytes.
- **The request budget presets** cap a sync's downloads at 1, 10 and 100 GB. A vault that has the earlier 1, 10 or 100 GiB keeps it.
- **Cost estimates fit the providers' own units.** Amazon S3 and Wasabi bill a GB of 1,073,741,824 bytes. Estimates for them were 7 % too
  high, for Wasabi up to 10 %.
- **Without a value of your own,** the preview cache now ends at 10 GB (it was 10.7 GB), and the server's log at 1 GB (it was 1.07 GB).

#### A server that runs low on disk space says so, and keeps room for itself

- **A warning** when less than 10 % of the disk is free (`trash.low_space`), or when files left the trash early because of it.
  It says how much is free and how much went, in the console, in Vaulthalla Desktop's notifications, in `vh status` and
  `vh trash server`, and goes by itself.
- **More of the disk stays free.** The server used to write until 10 MB were left, which could stop the database on the same
  disk. Now 5 GB stay free, or 5 % of a disk smaller than 100 GB (`disk.keep_free` in `config.yaml`). Below that, uploads and
  other new files are refused with the reason, and downloads from buckets and copies of linked servers' vaults wait. A save on
  the mounted drive that doesn't fit is refused, and the file stays as it was. Reading, deleting, emptying the trash and
  signing in go on.

A server that has less free than that when it is upgraded starts as always, warns, and takes no new files until there is more
room. Set `disk.keep_free` lower if you need to. A vault's quota loses nothing to it. The S3 gateway answers such an upload
with 507 `InsufficientStorage`.

### S3 and R2 sync

- **Files that arrive through the bucket are no longer empty in vaults with the `cache` strategy.** When a file was added to
  the bucket by something other than Vaulthalla, the vault took it in, but the mount, the S3 gateway and the console showed it
  with 0 bytes until the server was restarted. A file changed in the bucket kept its old size in the same way. Nothing was lost
  in the bucket, and both now show correctly right after the sync.

#### A dropped connection no longer ends a large upload

Large files go up in parts, thousands of them for a file of tens of gigabytes. One TLS handshake cut off along the way
(`CURL=35`) ended the whole upload, and the next sync round started the file again from its first byte.

- **Such a part is sent again**, as are parts that fail because a name could not be looked up, an HTTP/2 stream was
  closed, or S3 gave up on a quiet connection (`RequestTimeout`). A refused request or an untrusted certificate still
  ends the upload at once.
- **Each part has its own retries**: six, with growing pauses that add up to 45 to 90 seconds, so a short network outage
  is waited out. Before, one upload had three retries for all its parts, sent without a pause.
- **A connection that goes silent** fails its part after 60 seconds, and the part is sent again. Before, it could hold the
  upload for good.
- **Parts share one connection** instead of opening one each. A single upload in 5 MiB parts was 2 to 3 times as fast in
  tests with a provider 25 to 80 ms away; with 64 MiB parts it gained about a fifth.

An upload's request limit and the conservative cost estimate now allow six retries and one more for every 100 parts,
instead of three. Every retry is counted as a request.

#### Watch a sync while it runs

A new **Sync** page in the web console shows the running syncs of all your vaults live, and each vault's **Sync & cost**
tab shows its own. Vaulthalla Desktop gets the same page for each server:

- **How far it is**: files and bytes done of the total, the current speed, and every file on its way with its own
  progress. A 40 GB file no longer counts as nothing until its last byte is up.
- **What goes wrong, when it goes wrong**: a failed file appears at once with its reason, and a part that is being sent
  again says why and when. The next round's time is there too.
- **An honest time left**: a range, made from how fast files go at each number of files at once. The last large file of a
  sync goes alone and is slower, so the estimate counts that in and says so.
- **A sign while files are on their way**: a dot with the percentage on the sidebar's Sync entry, or an exclamation mark
  when a file failed or nothing has arrived for half a minute.

#### How complete each copy is

For each bucket of a vault: how many files and bytes it holds in their current version, which files it lacks and why, and
the last full sync. The view keeps apart what the provider confirms (its own list, or the checksum it returned for the
upload) and what only this server's records say.

Looking costs no request to the provider. People see file names only for what their vault role lets them see, and totals
for the same files unless they may see the vault's statistics.

### Paired devices

#### A paired Mac can change the server's email settings

A super admin's Mac, paired with full access and connected directly, can now set up and change the server's email: the
provider, the sender, who gets alerts, the weekly recap and security notices, and whether each is sent. The Mac's pairing
and the account's rights decide, as they already do for the provider's key. Before, every change needed an approval that no
page of the web console offered. Vaulthalla Desktop needs a version with an **Email** page.

- **What stays closed:** every other setting, and the address Resend is reached at, because the stored API key is sent
  there. AI agents, devices with limited access and devices connected through the relay can't change email settings
  at all.
- **It leaves a trace.** Every change to the email settings, from a Mac, the web console or `vh`, is now in the audit trail
  as `email.settings.change`, with the device it came from and the settings it changed. A removed
  security recipient, or security notices that reach nobody any more, are logged as a warning. Addresses and keys are never
  in it.

### Performance

- **Taking in files no longer gets slower the more files a server holds.** Every new, changed or first-read file made the
  server walk through all the files it knew. With 40,000 files that added up to more than a minute of pure searching for one
  large copy or a first sync; it is now a fraction of a second. Nothing about how files are stored or shown changed.

### S3 and R2 vaults

#### Hybrid vaults: on this server's disk, or in the cloud only

A new kind of S3 or R2 vault. For each file and folder at the top of the vault you choose **Store on disk** or **Store in
cloud**, and everything inside is stored the same way:

- **On disk**: on this server and in the bucket, like every file before. Everything starts like this.
- **In the cloud**: in the bucket only. A file leaves this server's disk by itself, once every bucket of the vault is proven to
  have it. Opening it downloads it again, and it then stays for a day.

The menu of a file or folder in the web console and in Vaulthalla Desktop has the two choices, and a cloud marks what is stored
there. Before anything leaves, you see what it costs to download it again. If the bucket archives the files, you also see how long
a restore takes. On the command line it is `vh fs store <vault> <path> disk|cloud`.

A hybrid vault is always encrypted, so nobody changes its bucket by hand, and there are no sync conflicts and no conflict policy. If the only copy
of a file is gone from the bucket, the file stays listed, and health and the vault's settings name it.

#### New vaults are hybrid

An S3 or R2 vault that is created without a sync strategy is now hybrid instead of `cache`: its files are stored on this server's
disk **and** in the bucket until you choose otherwise. A vault without upstream encryption still gets `cache`.

- Existing vaults don't change, and neither does a value that your `config.yaml` sets.
- To keep the old default, set `vaults.s3.default_remote_sync_strategy: cache` in `/etc/vaulthalla/config.yaml`, or create the
  vault with `--sync-strategy cache`.

#### Changing an existing vault to hybrid

`vh vault sync hybrid <vault>`, or **Change to hybrid** on the vault's **Sync & cost** tab. The change moves no file in either
direction. A mirror stays wholly on disk. For a cache vault you see for each file and folder at the top how much of it is here,
and choose. It ends the vault's limit for this server's disk, "Keep on server" settings below the top level and the conflict
policy, and shows them first. Going back to `mirror` needs all files on this server's disk.

### Web console

#### The menu opens on the first tap

On a phone, the first tap on the web console's menu button did nothing and only the second opened the menu. One tap is
enough now.

#### Signing out ends every tab

Signing out of the web console now signs out every open tab of that browser, and the tabs show the sign-in page. The
account's other browsers and paired devices stay signed in; end those under **Account › Security**.

### Sync

#### Encrypted vaults keep syncing after a quiet day

- **An encrypted S3 or R2 vault no longer stops after a day without uploads.** If nothing was uploaded for more than 24 hours
  (`max_remote_index_age`), because nobody added anything or the server was off, its next sync stopped with "remote index is
  stale". From then on nothing written there reached the bucket until someone ran `vh vault sync reconcile`. The files stayed on
  the server the whole time; only their copy in the bucket was missing. Releases up to 1.43 are affected.
- **Vaults that stopped this way go on by themselves after the upgrade** and upload what is missing. Nothing needs to be done.

Vaults with event-driven sync and vaults whose files have readable names in the bucket were not affected.

#### Files changed in the bucket, not through Vaulthalla

When somebody changes or deletes files directly in a vault's bucket, the vault follows, and now keeps the versions you had until you
decide. The Sync page of the web console and Desktop lists them as "Changed outside Vaulthalla", with **Keep the change** and
**Bring mine back**. `vh vault sync outside` does the same.

- This applies to vaults with the conflict setting `auto` that keep no versions of their own.
- All vaults together use up to 25 GB for it (`vaults.smart_versioning.limit_gb`), and never reserve it: the versions go as soon as
  the room is needed. A larger change stays for 24 hours, and the server warns you at once, at half time and an hour before.
- When a file changed on both sides and yours was the later one, the bucket's version is fetched before it is replaced. That can
  cause a small download.

### Trash

#### Upload over a file that is already there

Uploading a file whose name is taken in the web console now asks once, for all files: replace, keep both, or cancel. Before,
it was refused. The question also says when your file has the same content as the one here, when it is an earlier version, and
when it is older than what it would replace.

- **You aren't asked** in vaults that keep versions, nor after "Replace and don't ask me again", which you can undo in your
  account's settings. Where the trash can't keep the old content, the window comes once more, with "Replace and don't ask me again
  in this vault"; your account lists these vaults and can ask again in each. The window can also switch versions on for the vault.
- **The replaced content goes into the trash** for the vault's time, whoever replaced it: an upload, the mounted drive, the S3
  gateway, `vh fs put --overwrite`, or sync. In vaults with local versioning it becomes an earlier version, as before.
- **Put it back** in Files > Trash, or with `vh trash restore <vault> <id> --in-place`; or restore it beside the file.
- **A program that saves a file every few seconds** doesn't fill the trash: of what programs replace at one path, one an hour
  and the newest stay. What a person confirms is always kept.

After the upgrade, replaced content uses space for the time it waits, on the server and toward the vault's quota.

#### Deleted files stay in the trash, and can be restored

A deleted file now stays in its vault's trash for 24 hours, on the server and in every bucket, and you can bring it back
until then. Before, the trash was emptied with every sync, often within minutes, and nothing could restore from it,
although the documentation and the apps said so.

- **Restore** in Files > Trash in the web console, or with `vh trash list <vault>` and `vh trash restore <vault> <id>`. You
  see how long each file has left, and what a restore takes when the content is only in a bucket or archived there.
- **Choose the time** for all vaults with `vh trash server --keep 2h`, in Settings > Trash or with `trash.keep` in
  `config.yaml`. It counts without a restart, for every vault without a time of its own and for files that are in the trash
  already. One vault can have its own time (`vh trash keep <vault> 7d`), or no trash (`off`).
- **It can't fill the disk.** The trash of all vaults takes at most 5 % of the disk (`trash.max_size`), and while less than
  10 % of the disk is free (`trash.low_space`) it is emptied early. The oldest files go first.
- **You are told before**, when a file is too large for the trash and deleting it can't be undone, and when a low disk may
  end its time early.
- **You see what it takes**: Health > Storage, each vault's page and `vh trash server` show the trash as a figure of its own,
  on the server and in the buckets, with a button to empty it.
- **Delete for good** sooner with `vh trash empty`, or in the console.
- **Files that sync removes** here, because they are gone from the bucket, go into the trash too, and so do files that
  another one replaces when it is renamed over them. It always stays for at least 24 hours,
  whatever time you choose, and doesn't count towards the limit. Only a full disk ends that early.

After the upgrade:

- Files of S3 vaults that are still waiting get the full time from the moment of the upgrade, if a bucket has them.
- Vaults without a bucket kept only the records of deleted files, and counted them as trash forever. Those are closed.
- Deleted files use space for the time they wait: on the server, where they count toward the vault's quota, and in the
  bucket, which bills them. Delete them for good if you need the space at once.
- Scripts that expect an object to be gone from the bucket right after a delete have to wait for the trash, or empty it.
- `auditing.files_trashed.retention_days` stays and only says how long the records of files are kept that have left the
  trash. The Settings page called it the time files stay in the trash, which it never was.

The trash is not a backup. See [The Trash](https://vaulthalla.io/docs/vaults/trash).

### Backup and recovery

#### An encrypted vault goes on after a restore

- **A server restored from an older backup takes in what its buckets gained since.** Encrypted S3 and R2 vaults used to stop
  syncing for good in that case: the bucket held a newer state under the server's own name, which looks like a second server
  with a copy of its database. The server now keeps a small list of what it published, beside its logs and outside the backup.
  With it, it recognises the newer state as its own and takes it in without asking: new and changed files come in, and files
  deleted since go to the trash.
- **One question at most, for the whole server.** On new hardware there is no such list, so a second server can't be ruled
  out. The server then keeps files open, writes nothing to those buckets and asks once for all vaults, under Health > Storage
  in the console or with `vh vault remote catch-up all`.
- **Changes made on both sides wait for you.** A file edited on the restored server and in the bucket becomes a conflict,
  whatever the vault's conflict policy says.
- **A real second server is still stopped.** If a bucket keeps changing while the server only watches, it says that another
  server is writing, and refuses until you confirm that the other one is off.
- **The trash waits too.** A restored server used to empty its trash before it looked at the bucket, which could delete a file
  that had been taken out of the trash after the backup was made.

Vaults whose files have readable names in the bucket need no question: the server takes in what it had sent there itself.

**Going back to release 1.43 or older with a backup needs care**: its first sync can delete or overwrite files in such a bucket
that are newer than the backup. Set the buckets to read-only before you start the server, as the backup guide describes.

### S3 gateway

#### A bucket lists only what the key may see

**Security fix.** ListObjects, ListObjectsV2 and ListMultipartUploads now leave out every file and folder that a path
override hides from the key's account or from the key itself, by the same rule as the mounted vault. Before, a key that
could list a bucket at all was answered with every key of the vault: the names, sizes and modification times of files it
could not read. Reading them was always refused, and still is.

It affected accounts and gateway keys with path overrides that hide something: a deny override on a folder, or a vault
role that allows nothing with an allow override for one folder. Accounts and keys without path overrides list what they
listed before, at the same speed.

- What is hidden is not there: it is not counted, makes no common prefix, never shortens a page, and is never named by a
  marker or a continuation token.
- For `vault-allowlist` and `global` keys, the key's own role and overrides hide as well as its account's.
- A client that relied on seeing such names sees fewer of them after the upgrade. `rclone sync` and similar tools compare
  what they can list: check with `--dry-run` before you sync *from* a bucket whose key has path overrides.
- If a key's names must not have been readable, treat the names it could list before this release as known to its holder.

#### Keys for accounts that reach a vault through an override

`vh s3-gateway creds create --scope vault-allowlist` refused a vault ("the principal cannot access vault") when the
account's only access to it was an allow override. Such a key can now be made; the account's own rights stay its ceiling.

### Safer defaults

- **A deleted vault can be restored for a day.** New installs keep a deleted vault for 1 day instead of 5 minutes before
  its data is removed. **Delete now** still removes it at once. A server that has `vaults.retention_window` in its
  `config.yaml` keeps its value; to change it, open **Settings** in the web console.
- **New share links end after 30 days.** The share dialog in the web console starts with an end date 30 days from now.
  Move it, or clear it for a link that works until you revoke it. Existing links don't change, and neither do links made
  through the API without a date.
- **A line missing from `config.yaml` now means the value the shipped file has.** For a few settings the server used
  another value. This matters only if your file lacks one of these lines: `websocket_server.port` (now 36969) and
  `http_preview_server.port` (now 36970), `http_preview_server.max_preview_size_mb` (now 512),
  `sync.event_audit_max_entries` (now 5000), `vaults.retention_window` (now 1 day),
  `services.connection_lifecycle_manager.unauthenticated_timeout_seconds` (now 60), or a level under
  `logging.log_levels` (now the quieter one a server without that section has). To keep the old value, add the line.
- **The server starts without the groups** `services.db_sweeper`, `services.connection_lifecycle_manager`,
  `caching.thumbnails`, `auditing.audit_log`, `auditing.encryption_waivers` and `auditing.files_trashed`. Leaving one out
  used to stop it.

### Settings

#### Saving a setting leaves the rest of `config.yaml` alone

Saving one setting used to rewrite the whole file: your comments were gone, and settings the console doesn't show went
back to their defaults. Now only the value you change is written.

- **Settings that were lost:** any save in the console switched Lockbox back on if you had turned it off, and reset `vaults.read_grants`,
  `vaults.opaque`, `vaults.format_conversion`, `vaults.layout_migration` and `vaults.remote_attach`. Until the next
  restart it also turned `secrets.require_hardware` off. If you had changed one of these and saved something in the
  console since, check it in `config.yaml`.
- **Your own edits:** if you changed the file by hand and haven't restarted yet, your edits stay. Only a change to that
  same setting is refused, with a message that says so.
- **Crashes and full disks:** a save that fails or is cut off leaves the old file in place.
- **Restart notes:** Settings no longer asks for a restart after changing idle sign-out or the largest file to preview.
  Both apply right away.

#### Change a setting step by step

The Settings page has a second way in for people who'd rather be asked than search: **Change something step by step**. It asks
what you'd like to change, for which vaults, and shows the choices with what is set now and what is recommended. Typing a
word such as `trash`, `logout` or `price` leads straight to the setting.

- **Before anything is saved** you see the old value, the new one, and what happens because of it, such as how many files in
  the trash would go sooner.
- **Undo** sets it back, unless files go for good because of the change.
- **One vault or all of them:** how long deleted files are kept can be set for the whole server or for a single vault.

The Settings page itself stays as it is. **In a terminal,** `vh setup change` asks the same questions, and `vh setup change
trash` starts with that one.

### Setup guide

#### A new server asks what it should know

The first super admin who signs in to a new server is led through a short guide: 14 questions about deleted files and vaults, who can
get in, cost and disk space, the first vault, and what happens if the server breaks. Each one says what the setting does,
what is set now, what is recommended, and what people often don't expect.

- **Every answer is saved at once** and changes only the setting it is about. Stop at any point: the place is kept, for every
  super admin.
- **Use recommended settings** answers the rest. It never lowers a protection that is on.
- **What is still open** is listed at the end: a backup of the keys, a copy of the server elsewhere, email.

**On a server you already use,** nothing changes. The console offers the guide in one line, which you can send away. It opens
with your own settings chosen. Later you find it under **Settings → Change something step by step**, as the last choice.

**In a terminal,** `vh setup guide` asks the same questions and goes on at the same place.

#### A paired Mac can save the guide's answers

A super admin's Mac, paired with full access and connected directly, can answer the guide without an approval in the web
console. This covers the guide's settings and nothing else. Keeping deleted vaults or the history for less time, asking
fewer people for a second step at sign-in, changing anything about passkeys or how long the trash keeps files, and letting
Vaulthalla Desktop connect from other computers still need one. Each change is in the audit trail as `setup.guide.change`, with the device it came from.

<!-- vl-release:entry version=1.43.0 -->
## 1.43.0 — Gifts, and first-class Jellyfin streaming from encrypted vaults

_Released 2026-12-24_

It's Christmas Eve, so this release opens with Gifts. It also makes an encrypted vault a proper home for a Jellyfin library.

### Gifts

- **Gifts: send somebody a selection of files and folders as one download.** Pick them anywhere in a vault, add a message, and
  send one link. The person who gets it sees a page with its name, what is inside and a single download, and nothing else of
  your vault. The **Gifts** page shows every gift from draft to end: how long it is active, how often it was downloaded, with
  pause, extend, end, and copying or replacing the link. Confirming the recipient's email address with a one-time code is
  optional and uses your operator email.
- **Gifts tells you when a gift is no longer what you wrapped.** One with files that were deleted, or that you may no longer read,
  is marked **Incomplete**, and you see which files have new content, were moved, or are new in the folders you picked.
- Nothing is copied or stored for a gift: the ZIP is put together while it is sent, and a download that breaks off can be
  continued.

### Jellyfin from an encrypted vault

- **Jellyfin can run on another machine and stream straight from a vault.** The films stay encrypted on the Vaulthalla
  server. The media server mounts the vault read-only through the S3 gateway, with a key that reads only the vaults you
  select, and stores none of it. Plex and other media servers work the same way.
- **Playback and seeking hold up with several viewers.** The server sends a film as it reads it instead of loading it into
  memory: 71 MiB of server memory while reading a 50 GB film, and a jump to another scene in about 30 ms.
- **Your folders and file names appear as they are,** also for vaults whose cloud copies have opaque names, and changes
  show at once.

[Serve A Media Library From A Vault](/vaults/media-library) has the setup, for the same server and for another machine.
The details are under S3 gateway below.

### Vault keys

- `vh vault keys inspect` (`info`, `show`) shows when the key was last exported and which version, or `null`. It showed the
  current time and your own name as if you had just exported it. `exported_by` is gone from its output, because the
  server doesn't record who exported a key there.

### macOS

- Rotated logs are compressed on a Mac. The default, `zstd`, isn't part of macOS, so they stayed uncompressed; without
  it the server uses `gzip` now.
- A stopping server no longer logs `[PeerLinks] Shutdown failed: mutex lock failed`. Its links were already closed.

### Server

- The server limits how deeply the JSON in a message may be nested, to 64 levels. This covers the web console's and Desktop's
  connections, `vh`, the HTTP endpoints, linked servers, and the answers of storage and email providers. A message past the
  limit is answered like any other malformed one. No client comes near it, so there is nothing to change.

### Sharing

- **ZIP downloads can be continued.** A folder download that breaks off goes on where it stopped, however large
  it is, in browsers and with `curl -C -`. If anything in it changed in the meantime, the browser gets the new ZIP from the
  start, never a mix of both. Continuing isn't counted as another download.
- Revoking, disabling or rotating a share link now also stops downloads that are already running. Before, they ran to their
  end.

### S3 gateway

#### A bucket lists its vault's files as they are

A bucket now reads its vault at every request. Before, a listing was served from a copy of the vault's file list that
was filled in the first time each file was seen and never corrected, and for some vaults it was filled from the wrong
source. What that fixes:

- **Vaults whose upstream objects have opaque names are listed by path.** A bucket bound to such a vault listed the
  provider's object names (`o/…`) instead of the files, left out every file that wasn't uploaded yet, and listed
  nothing under a folder. It now lists every file under its path, uploaded or not, on the server's disk or only in the
  upstream bucket. An object name is no key: it is never listed and nothing is read by it.
- **Changes made elsewhere show at once.** A file added, replaced, renamed, moved or deleted through the mount, the web
  console, the CLI or a sync is right in the next LIST, HEAD and GET, in local and remote-backed buckets alike. Before,
  a replaced file kept the size and ETag it was first listed with while GET sent the new content (a film listed
  while it was still being copied in stayed an empty file), and a renamed file stayed listed under its old name as
  well.
- **LIST, HEAD and GET agree** on an object's size, ETag and modification time.
- A web upload in progress is no longer listed as an object (`.upload-http-….part`).

The upgrade removes what earlier listings stored, including the object names listed for opaque vaults; nothing has
to be done, and no bucket has to be bound again.

What changes for S3 clients:

- **ETags of files that were not written through the gateway.** Such a file has an ETag of the form `"vh-meta-…"`,
  which names the file's current content and is not a checksum. It now changes whenever the file is written again, and
  the upgrade gives every such file a new one, once. Clients that cache by ETag fetch those objects again; rclone and the
  AWS tools compare size and modification time for them, as before.
- **What a PUT stated holds for the file that PUT wrote.** The MD5 ETag, `Content-Type`, storage class and `x-amz-meta-*`
  headers of an upload are answered until the file's content is replaced on another surface. From then on the object
  answers as a file that was never uploaded through the gateway, with no `x-amz-meta-*` headers, instead of with the
  replaced file's checksum and metadata, which made clients reject the download as corrupt. A key rotation keeps them.
- **Remote-backed buckets whose upstream keys are paths.** A file that was not uploaded through the gateway answered
  with the provider's ETag there. For a vault that encrypts before upload that is the checksum of the encrypted
  object, not of what a client downloads. Such files now answer with a `vh-meta` ETag, as in a local bucket. Objects
  that only the provider has keep the provider's ETag.
- `vh s3-gateway bucket backfill <bucket>` has nothing left to fill in and says so. With `--calculate-etags` it still
  reads existing local files once and records their plaintext MD5 as their ETag.

[What A Bucket Holds](/s3-gateway/semantics#what-a-bucket-holds) describes the rules.

#### GET sends an object as it is read

A `GetObject` answer is no longer built in memory. The gateway now sends an object as it reads it from the encrypted
file, 256 KiB at a time, whatever the object's size and whatever range was asked for, and stops reading the moment the
client closes the connection. Before, every answer was read into memory in full and then copied once more: a 2 GiB
range cost 4 GiB, and a client that asked for large ranges of a large object could exhaust the server's memory.

Measured with a 50 GB film read through `rclone mount` (rclone 1.60, its default settings) on a server limited to 8 GB:

| | 1.42.0 | This release |
| --- | --- | --- |
| Reading the film from its start | the server was stopped by the memory limit after about 50 seconds | 290 MiB/s |
| Server memory while reading | grew with every request, past 8 GB | 71 MiB |
| A seek (median, slowest of 24) | 0.9 s, 4.8 s | 30 ms, 62 ms |
| Four viewers at 120 Mbit/s who each jump every 5 seconds | each fell behind 4 to 5 seconds in a minute | none fell behind |

That makes a vault usable as the library of a media server on **another machine**: it mounts the vault read-only with
`rclone mount` and a key that can only read the vaults you select, and nothing of the vault is stored there.
[Serve A Media Library From A Vault](/vaults/media-library#a-media-server-on-another-machine) has the key, the rclone
systemd unit, the check that keeps the media server from starting without the mount, and the settings measured.

What else changes for S3 clients:

- **An object damaged on disk.** Each chunk is authenticated before it is sent. Damage found after the answer has begun
  ends the connection short of the announced `Content-Length`, so the client reports a failed download; the server's
  log names the object. Damage in the first 256 KiB is still answered with `500 InternalError`. No unverified byte is
  sent in either case, and a short answer is never passed off as the object.
- **More requests at once.** The gateway serves one connection per worker and had two workers on a server of up to
  five processor cores, nine on one of 18. Two viewers could hold both, and a third request then waited until one of
  them finished: four viewers behind one rclone mount stopped altogether. The gateway now has at least 16 workers.
- **Idle and stalled connections are closed after 60 seconds.** A connection that sends no request, an upload that
  stops, or a client that stops reading its answer for 60 seconds is closed. This was the intent before, but the
  timeout never took effect, and such a connection kept its worker until the client went away. A paused player is
  unaffected: its mount asks again from where it stopped when playback resumes.
- **A key's last use is recorded once a minute**, not on every request: `vh s3-gateway creds list` is accurate to the
  minute. That write was more than half of the database time of a ranged GET.
- **A conditional GET checks both rights first.** A key that may read an object's metadata but not its content gets
  `403 AccessDenied` for a GET with `If-None-Match` or `If-Match`; before it could get `304` or `412`.

Unchanged: status codes, `Content-Range`, ETags, conditional requests, metadata headers, the answers for archived and
unavailable objects, and budgets and usage accounting. A whole object in the format older versions wrote is still
authenticated in full before its first byte is sent. Two reads still build the object in memory: an object that exists
only upstream and has no file in the vault yet, and the source of a `CopyObject`.

### Storage

- A file that is still being copied into a cloud vault through the mount is left to the next sync pass. A pass that
  started meanwhile could send an empty object for it, or log `Key version mismatch` and end as failed.
- A file that changes while a pass works through earlier uploads is sent as it is when its turn comes, instead of
  failing the pass.

<!-- vl-release:entry version=1.42.0 -->
## 1.42.0 — A vault as a media library, and an idle server that stays idle

_Released 2026-12-23_

### The mount streams files that are only read

Opening a file through the Linux mount (`/mnt/vaulthalla`) to **read** it no longer decrypts the whole file first. The
mount reads the encrypted file in place, in 64 KiB chunks, and authenticates each chunk before a byte of it leaves the
server. The first byte of a film of any size comes at once, a seek costs the same as a read, and a reader uses no space
on the server's disk. Before, every open, read-only or not, decrypted the whole file into a working copy as large as the
file.

That makes a vault usable as the library of a media server on the same host. The new page
[Serve A Media Library From A Vault](/vaults/media-library) covers the read-only service account, keeping the library
on the server's disk, and the Jellyfin and Plex settings worth changing.

What changes for programs that use the mount:

- A file that is open only for reading stays readable to its end in the version that was opened, when it is replaced by
  an upload, a restore or a sync meanwhile. Whoever opens it afterwards gets the new version.
- A file that is open only for reading no longer makes an upload with `If-Match` or a restore fail, and no longer holds
  back new content from a sync (a bucket, a linked server) or the re-encryption after a key rotation. A file that is
  open for writing or has unsaved changes still does both.
- A delete that arrives by sync from a bucket or a linked server still waits until nobody on this server has the file
  open, for reading or for writing.
- `vh fs free` and the limit for the server's disk keep a file that is being read, as they keep one that is being
  written.
- A damaged file now opens, and the read that meets the damaged chunk fails with `Input/output error`, as does every
  later read and open of that version; the log records the first failed read of each open file. A file that is cut off
  still fails to open. Before, the open of a damaged file failed after decrypting up to the damage. No unverified byte
  is returned in either case.
- A reader whose file is deleted on this server, or replaced by renaming another file over it through the mount, gets
  an error at its next read, as before.

Unchanged: opening a file for writing still decrypts it into a working copy, and every reader of that version then
reads what the writer sees. A file that is still in the older storage format is read through a working copy until it
has been converted (`vh vault format status all` shows what is left and why). A file that is not on the server's disk is
downloaded whole before it opens, within the vault's limits, and an archived file is refused with `No data available`
and never restored by a read.

### Performance

- An idle server no longer keeps a CPU core busy. Since 1.27.0 the service that starts mirrors looked for work without a
  pause instead of once a second, on every server, with or without linked servers.

### Uploads

- `vh fs put` takes files as large as every other upload does: up to `transfer.max_file_bytes`, by default just under
  64 GiB. It refused files over 2 GiB.
- `websocket_server.max_upload_size_mb` is gone from `config.yaml` and the console's settings. Nothing else followed it,
  and a value saved in the console was lost at the next restart. To limit uploads, set `transfer.max_file_bytes`.
- "Largest file to preview" keeps the value saved in the console: it fell back to 100 MiB at the next restart.

<!-- vl-release:entry version=1.41.1 -->
## 1.41.1 — A vault in several buckets, and control over what stays on disk

_Released 2026-12-23_

### When you upgrade

- **Take a database dump first** if you may need to go back. This release changes how the database records a vault's bucket,
  and installing an older version doesn't undo that. Nothing changes for vaults with one bucket, and the upgrade contacts no
  bucket.
- **Export the keys of rotated S3 vaults again.** See [below](#export-the-keys-of-rotated-s3-vaults-again).
- **Pin your vaults in your recovery kits again**, with the new `vh-recovery`. Kits you already have keep working.
- **Scripts that rotate keys:** `vh vault keys rotate` only reports, until you add `--yes`, for a vault with several buckets or
  archived files. Other vaults start at once, as before.

### A vault in more than one bucket

An encrypted vault that has a bucket can now keep a full copy of its files in further ones, for example Backblaze B2 beside
AWS. The buckets are equal: every file goes to each, and any one alone is enough to recover the vault.

- `vh vault remote add <vault> --api-key <key> --bucket <bucket>` shows what would be sent and what it costs, and changes
  nothing. With `--yes` the vault's sync fills the bucket in the background while the vault stays in use.
- `vh vault remote list <vault>` shows every bucket and what each still lacks.
- `vh vault remote set <vault> <remote>` pauses or resumes a bucket, and sets its storage tier or which is read first.
- `vh vault remote remove <vault> <remote>` shows what taking a bucket away would mean, and with `--confirm <vault>` does it.
  The bucket is left as it is, with everything in it. It is refused while anything has its only copy there;
  `--fetch-first` downloads such files to the server first.
- `vh vault keys rotate <vault>` shows for such a vault what each bucket would be sent and what that costs, and starts with
  `--yes`. Files that aren't on the server are downloaded to its disk one at a time. The old key is kept until no bucket needs
  it any more, also when one is paused.
- A file archived in AWS stays readable from B2, without a restore.
- `vh vault recover` works from any one of the buckets, and says when the state it brings back was published.

**What it costs.** Files on this server's disk are uploaded once more. Files that aren't are first downloaded from the
bucket that has them, which its provider bills as egress, and archived files must be restored before they can be copied.
The second provider bills its own storage every month. Adding the bucket while the files are still on disk is the cheapest.
Backblaze also keeps deleted files, hidden and billed, until a lifecycle rule for the prefix `o/` removes them; the command
says which one to set.

**What such a vault can't do yet:** event-driven sync, replicas, read grants, provider versioning, managed storage and key
salvage don't work with several buckets. Detaching a vault, or deleting it together with its bucket,
needs all but one bucket to be taken away first. A bucket that already holds the vault can't be connected to it again.

### A vault's buckets in the web console

**Vault › Settings** now shows every bucket of a vault: its state, what it still lacks, storage tier, access, last sync and
what went wrong. With one bucket it reads as before.

- **Add a bucket…** lets you pick a credential and an empty bucket, then shows what would be sent, downloaded and billed.
  Nothing is sent until you confirm.
- **Pause**, **Resume**, **Sync now** and **Settings** (storage tier, which bucket is read first) act on one bucket.
- **Remove…** shows what only that bucket has and what to do about it, and asks for the vault's name.
- The vault list, the vault's header, the overview and **Sync & cost** show all buckets too. A budget check under
  **Cost control** asks which bucket it is for.

A bucket's access, its files' tiers by folder and rotating a vault's key stay on the command line.

### Free this server's disk of files that are safely in the bucket

An encrypted S3 vault with the sync strategy `cache` no longer has to fit on the server's disk. Nothing changes until you use
one of these:

- `vh fs free <vault> <path>` shows what could be freed, what stays and why. `--yes` does it. A freed file stays in the vault
  and is downloaded again when it is opened.
- `vh fs keep set <vault> <path>` keeps a file or folder on the disk, with everything added to it later. `--off` lets a folder
  inside a kept one go.
- `vh vault update <vault> --local-limit 700G` lets the sync free the files used longest ago while the vault takes more than
  that. `off` is the default.
- `vh fs ls` shows for S3 vaults whether each file is on the disk.

**In the web console** the file browser has **Free server space** and **Keep on server** in the menu of each item and for a
selection. Each first shows what would go or what has to be downloaded, at what price and whether it fits. The work then goes
on in the background, with its progress. The list marks files that are in the buckets only and files that are kept, and a
file's details show what each bucket has of it. The vault's settings have a new part, **Space on this server**, with how much
of the vault is there and the limit. Opening a file that isn't on the server says that it is downloaded first, asks before a
large one, and says why when it can't be: no room on the disk, a cost limit, or an archived file.

**When a copy goes.** Only after every bucket of the vault was asked and proven to have the file's current content, and at
least one can give it back at once. If a bucket is paused, filling, out of reach or was changed by another program, the file
stays. Files whose only other copies are archived stay too, unless you name them with `--archived-ok --confirm <vault>`.

**What opening a freed file means.** The whole file is downloaded before the first byte, and the provider bills it. New Nginx
sites wait up to an hour for that on `/download`. An existing site gives up after a minute, which breaks off share links and
zipped folders with large freed files: add `proxy_read_timeout 3600s;` to its `location /download` block. A backup
program or virus scanner that reads the whole mount downloads everything again.

Vaults with local versioning, vaults that another server mirrors, and vaults whose bucket has the files under their own names
keep everything on the disk.

### Recovery kits and several buckets

A recovery kit now remembers, for each bucket of a vault, which state that bucket had reached. `vh vault recover` compares the
bucket it reads from with that bucket's own entry, so it notices when any of them was put back to an older state.

- **What to do:** pin your vaults in the kit again (`vh vault keys status <vault> --json > status.json`, then
  `vh-recovery kit add-vault kit.json --status status.json`), with the new `vh-recovery`, and after every bucket you add. An
  older `vh-recovery` still reads the kit, but drops the new entries from it when it adds a vault.
- The kit now also names the buckets and their providers' hosts. It has always held the recovery seed: keep it as before.
- `vh vault keys status` shows the position of every bucket.
- A bucket the kit doesn't know is recovered, and the report says "freshness unverified".
- **Kits you already have keep working.** Their position doesn't say which bucket it is of, so a recovery says "freshness
  verified" only when the bucket's history leads back to it. A bucket without object versioning that has moved on since the kit
  was made is now reported as "unverified", where it said "verified" before. If the position contradicts the bucket (`fork`),
  `--accept-rollback` now recovers it, for such kits only.

### Export the keys of rotated S3 vaults again

If you have ever rotated the key of a vault with a bucket (S3, R2 or B2), export its keys once more after this upgrade:
`vh vault keys export <vault>`. An export made after a rotation could lack the older key that parts of the bucket's encrypted
index still use. Recovering the vault from its bucket with such an export could then lose the names of some folders and
files. Nothing in your vaults or buckets is damaged, and vaults that were never rotated aren't affected.

### Fixes

- A Cloudflare R2 bucket can be attached to a vault. The check of what a bucket supports failed on R2, so attaching was
  refused, and it left a small test object under `.vaulthalla/probe/` in the bucket, which you can delete.
- A file whose content is only in the bucket, or a folder with such a file, can be renamed and moved in vaults with opaque
  object names.
- A file edited during a key rotation and not yet uploaded was listed in the bucket's index under the wrong key, so a
  recovery from the bucket couldn't open it.
- `vh vault sync`, `vh vault leave` and `vh vault replica remove` accept a vault name with `--owner`, as their help says.
  They only worked with the vault's ID. `vh pricing budget set-vault` and `disable-vault` can name another user's vault the
  same way.

<!-- vl-release:entry version=1.40.0 -->
## 1.40.0 — AWS without access keys, and storage tiers by directory

_Released 2026-12-22_

### AWS without access keys

S3 vaults and SES email can now sign in to AWS with IAM Roles Anywhere. Vaulthalla trades a certificate for temporary
credentials and renews them, so no long-lived access key is created or stored. This is now the recommended way to
connect to AWS.

- **Set up:** in the console, add an AWS credential and choose **Set up in AWS**. The AWS console opens with everything
  filled in: create the stack, paste the code it shows, and Vaulthalla opens a new vault on the bucket. AWS can create the
  bucket too. On the command line, `vh api-key create <name> --provider aws` does the same.
- **Convert:** `vh aws setup <key>` also prepares an existing AWS access key. It converts in place, its vaults stay bound to
  it, and its stored secret is deleted once AWS accepts the certificate.
- **Certificates:** Vaulthalla creates and manages the certificate. If you run your own certificate authority, it can read
  certificate files that your tooling renews.
- **SES email:** the same link under Notifications, or `vh email provider ses set`.

`vh api-key update` now changes a key from the command line. AWS access keys keep working; the health page and `vh api-key
list` point to the conversion. See [AWS With IAM Roles Anywhere](https://vaulthalla.io/docs/server/vaults/aws-roles-anywhere).

### S3 vaults

**Every useful AWS storage class.** A vault on AWS S3 can now store its files as One Zone-IA, Intelligent-Tiering, Glacier
Instant Retrieval, Glacier Flexible Retrieval or Glacier Deep Archive, besides Standard and Standard-IA:

```bash
vh vault create tapes --s3 --api-key aws-main --bucket vh-tapes --storage-tier deep_archive
```

- Choosing a tier (command line and web console) says what it means: how long a restore takes, the minimum billing
  period, and that a change applies to files uploaded from then on.
- Only file contents take the tier. The objects Vaulthalla opens and syncs the vault from always stay readable at once.
- Files in Glacier Flexible Retrieval and Deep Archive can't be read from the bucket until the provider has restored them.
  `vh fs restore <vault> <path>` shows how many files are archived and how long a restore takes, and requests it with
  `--yes`. The provider bills for it; Vaulthalla never requests one by itself.
- Reading an archived file says so everywhere (web console, share and direct links, `vh fs get`, the mount, the S3
  gateway, AI agents) instead of failing without a reason, and sync skips it.
- `vh fs restore` needs `s3:RestoreObject` on the bucket. The setup link grants it; add it to the policy of an older
  access key.
- The price catalog has no prices for the new tiers yet: their cost is reported as unknown. A price budget in `enforce`
  mode refuses work it can't price, so use `report` or `warn` for these vaults.

**Storage tiers by directory.** One vault can now keep part of its files in another storage class than the rest, such as
old tapes in Glacier Deep Archive and everything else in Standard:

```bash
vh fs tier set media /tapes deep_archive
```

- Files added below the directory take its tier, on every way in. The nearest directory with a tier decides, else the
  vault's own. The tier stays with the directory when it is renamed or moved.
- `vh fs tier show` tells which tier a path has, where it is set, and which storage class a file has now.
- Files that are already stored stay as they are. `vh fs tier apply` rewrites them inside the bucket; it first shows how
  many there are and what replacing them early costs, and does it only with `--yes`.
- Changing it needs the same permission as the vault's own tier. It isn't in the web console yet.
- With a directory in a tier the price catalog has no price for, the cost of uploads to that vault is reported as
  unknown, and a price budget in `enforce` mode refuses them.

### Linked servers

Choose **API only – low trust** to exchange signed prices with another server. When two active scrapers
share a neighbor, Linked servers can suggest a direct link. Choose **Introductions** on a neighbor's row
to let it share your device address with its other scrapers. This is off by default.

A super admin can print the local price bot’s public verification key with `vh peer publisher-key`.
Both operators compare a code before linking. To enable vault sharing later, choose **Upgrade** and
compare a fresh code. Existing links keep full trust. Each vault still needs its own grant.

Linked servers can announce where a signed price catalog is available. Settings → Service discovery lets you
limit how far announcements travel and how far away a source may be. Both limits default to three links.
Set the accepted distance to one for direct neighbors only. Set both limits to zero to turn discovery off.

An announcement shares the publisher key ID, distance, hop limit and remaining lifetime. It grants no access.
An announcement alone never changes the prices used for estimates.

A linked server can request a signed price catalog through another server. Each server on the route must
already trust the publisher. Relays verify the signatures and reuse a copy while the prices and route
remain current. The service discovery limits also apply to these transfers.

When a server needs storage prices, it tries trusted catalogs from direct neighbors first, then longer
routes within the discovery limit. If a source fails, the server tries another route before using an
allowed HTTP fallback. Full Sovereignty excludes hosted catalogs on every route.

A server can pause its own price bot while a longer-running neighbor supplies current, independently
verified prices for all its providers. The local bot resumes if the neighbor disappears or its prices
no longer qualify. Check the console or run `vh pricing status` to see when the bot is on standby.

### Price catalog publishers

Linked servers show price publishers and their distance. You can pair directly for prices or enable automatic API-only pairing through selected neighbors. Both ends enforce their own limits, initially three hops. Automatic pairing starts off. It cannot authorize vault access.

Each publisher keeps its own identity and can rotate profile keys without operator action. The optional Cloud public identity ships with the server on Linux and macOS. Full Sovereignty continues to exclude Cloud prices.

### AI agents

AI apps can now work with the files in your vaults. Through `vh mcp` and the remote MCP endpoint for paired Macs,
an agent gets the same file tools Vaulthalla Desktop offers for its own vaults: `fs_list` (with search), `fs_read`,
`fs_write`, `fs_mkdir`, `fs_copy`, `fs_rename` and `fs_delete`. They act as your account, with your permissions.
Files your account can't see stay out of reach and out of sight.

An agent never overwrites a file blindly. To replace one it must pass the version it last read, and if the file
changed since, nothing is written. Deleting needs your OK, like any destructive command. A device with a read scope
gets only `fs_list` and `fs_read`; a write scope adds everything but `fs_delete`.

### Security

Path overrides now hold for everything inside a folder. Before, deleting a folder checked the folder alone and then
deleted everything in it, including files a deny override protected and files the user could not even see. Moving or
renaming a folder checked only the folder too. Because overrides follow paths, renaming `/box` to `/box2` moved
`/box/secret` out from under a rule that hid it or blocked its download, and the user could then read it. This
reached the web console, `vh fs rm --recursive`, `vh fs mv`, the mount, and AI agents using `vh_run`.

- Deleting a folder needs Delete on everything in it. Moving or renaming one needs Move or Rename on everything in
  it. Each entry must also be visible to the user. Otherwise nothing changes. The refusal says the folder holds
  something the account may not delete or move, without naming it.
- A move or rename is refused if it would let the user list, preview or download something at its new path that
  they may not where it is now. This covers single files too.
- A file or folder the user can't see is now answered exactly like one that doesn't exist, everywhere: the web
  console, `vh fs`, downloads and previews by path or by id, and agents. Before, a hidden name got "permission
  denied" where a missing one beside it got "not found", so hidden names could be probed. A hidden name is still
  taken, so creating something there fails. Folder downloads (zip) now leave out what the user can't see instead of
  refusing the whole download.
- A linked server's submitted change is checked against its role for every entry a folder holds, not just the
  folder.

Most vaults without path overrides behave as before. The exception is a custom role that allows an action on folders but
not on files, or the other way round: deleting, moving or renaming a folder now needs the permission for both when the
folder holds both.

Two more checks keep path overrides from being escaped. They hold everywhere: the web console, `vh fs`, the mount,
changes a linked server submits and AI agents.

- Renaming a file or folder within its folder now needs Rename at the new name too, for everything a folder holds.
  Before, a rename could put an entry where an override forbids renaming it, so it could not be renamed back.
- A copy is refused if the user could list, preview or download something at the copy that they may not where it is
  now. Before, a copy checked Copy on each entry and Download on each file, so a file an override keeps from being
  previewed, or a folder one keeps from being listed, could be copied to where it could be.

Accounts without path overrides see no difference.

Path rules now apply to names with accents however the accent is stored. The same name can be stored in two ways that
look identical, and Macs, browsers and other systems don't all use the same one. A deny rule typed one way didn't apply
to a folder stored the other way, so access was allowed. Existing rules need no change. Allow rules also cover both
forms now.

### Fixes

An admin role's group permissions are listed correctly: **Remove Member** showed the value of the delete
permission, and **View Members** was missing from the list.

Changing a user or group that has path rules now works. It failed, and nothing was saved.

Ticked checkboxes look ticked again. They were drawn like empty ones on every page.

<!-- vl-release:entry version=1.39.0 -->
## 1.39.0 — Direct download links: share a file or folder with a link that just downloads it

_Released 2026-12-11_

### Sharing

- **A share link can now just download.** In **Files**, right-click a file or folder and choose **Download link…**, pick
  how long it works (an hour, a day, 7 days, 30 days, or until you revoke it), and the link is copied. Opening it
  downloads the file with no Vaulthalla page and no sign-in; a folder downloads as a ZIP. The share dialog shows the
  direct link for public links that allow downloads, too.
- Anyone who has the link can download until it expires or you revoke it under **Shares**; its token is a 256-bit random
  secret. Email-validated links have no direct link. See [Sharing](https://vaulthalla.io/docs/server/sharing).
- **If your nginx site was generated by an older release, rerun `sudo vh setup nginx` before sending direct links.** A
  direct link's token is in its query string. The current site leaves query strings out of the access log; older ones
  wrote them.
- API: `GET /download/link?t=<token>`; `share.link.create` and `share.link.rotate_token` return `direct_url_path` for
  links that can be one.

<!-- vl-release:entry version=1.38.0 -->
## 1.38.0 — Opaque copies: a second server can hold a vault as ciphertext only

_Released 2026-12-10_

This release adds opaque copies. A linked server can keep one of your vaults as ciphertext only, with no usable keys,
so a server you want to keep your data on but not trust with it can still be where you recover from. Your server
publishes the copy after every change, and you can rebuild the vault from it with your recovery kit, over the link or
from a dump after the original server is gone. The release also adds retention for orphaned keyed mirrors, removes the
price budget option `--no-require-verified-catalog`, and makes bucket restores stop instead of rebuilding blind when a
read fails.

**Use Vaulthalla Desktop 0.13.0 or later with this server.** The released Desktop 0.12.0's Cost screen reads a price
budget field this server no longer sends, so it can't show budget policies (see Storage costs below). Opaque copies,
and the retention ask and report for copies and mirrors, need both linked servers on this release.

### Opaque copies

- **A linked server can now hold one of your vaults as an opaque copy: ciphertext only, with no usable keys.** The
  server that owns the vault's keys publishes its encrypted files and manifest to the other server a few seconds after
  every change. The holding server can store, report on, dump and remove the copy, but can't read file or folder names,
  paths or contents, and no user names cross the link. It sees what an encrypted bucket shows (the display name, sizes,
  object counts, when files change, key rotations, the key owner's node id and key fingerprint) and holds the vault's
  recovery envelopes, which only your recovery kit opens. [Opaque Copies](https://vaulthalla.io/docs/server/mirroring/opaque-copies)
  has the full list and when to choose a copy instead of a mirror.
- On the holding server the copy is an **opaque vault**: every other feature refuses it with the code `opaque_vault`
  (exit code 77 in the CLI, HTTP 403). `vh vault opaque list` and `vh vault opaque info <vault>` show its read-outs, as
  does the **Opaque vaults** section of **Vaults** in the web console.
- **A copy can't be forged or silently rolled back.** Every byte is checked against its size and hash, and the server
  that owns the keys checks the copy's generations whenever the link comes up and before each publish or recovery. A
  copy that serves an older state (`host_chain_rolled_back`) or another chain (`host_chain_diverged`) stops publishing:
  end it with `--remove-copy` and offer the vault again.
- **A copy is not a backup.** It holds the current files and a few manifest generations (`--retention` per offer,
  otherwise `vaults.opaque.retained_generations`, default 5, capped by the holder's
  `vaults.opaque.max_retained_generations`), and no version or snapshot history.

- **Offer, accept, watch.** On the server that owns the keys, run `vh mirror opaque offer <vault> --to <server>`, or use
  **Offer an opaque copy** on **System › Linked servers › Mirrored vaults**, which says which servers can take a copy
  and what they will hold, and asks you to confirm it's you. A super admin of the other server accepts or declines
  (`vh mirror opaque pending`, `vh mirror opaque accept <link>`, or **Opaque copies offered to this server** in the
  console); nothing accepts an offer on its own. Publishing then runs in the background (`OpaqueCopyPublisher`) and
  retries a copy it can't reach. `vh mirror opaque info <vault>` and the console show each copy's state and last error;
  `vh mirror opaque sync <link>` or **Sync now** publishes at once. The health findings
  `system.storage.opaque_copy_behind` and `system.storage.opaque_copy_removed` report copies that need you.
- **Who may offer and end copies:** the vault's owner, a super admin, or an admin whose role holds the new permission
  **Offer vaults as opaque copies** (`admin.mirror.offer_opaque`) and who may edit the vault and assign its vault roles
  to that server; never an AI agent, a scoped device or a relayed device. A paired Vaulthalla Desktop (a full-access
  device connected directly) can offer a vault, end a copy with its removal and remove a copy held on its server
  without a console approval; the permissions still decide, and each use is audited.
- **Limits.** A vault with the `cache` sync strategy is refused (`opaque_bucket_only_files`). A key rotation re-uploads
  every object. While a vault has an open offer or copy, switching its core role with a mirror, or a take over, is
  refused (`opaque_link_exists`).

- **Recover a vault from a copy**, from `vh`, with the vault's recovery kit (or a key export). Every file of the chosen
  generation (`--generation`, the newest by default) is checked before anything is written, an incomplete generation is
  refused with the files it lacks, and `--dry-run` writes nothing. Users, shares and roles are not in a copy.
  - **Over the link**, while your server is still the copy's key owner:
    `vh vault recover --from-copy <link> --kit <kit>` (a salvage, `--salvage`, on the server that published it).
  - **From a dump**, after the original server is gone: the holder's operator runs
    `vh vault opaque dump <vault> ./vault.tar`, and you run `vh vault recover --from-dump ./vault.tar --kit <kit>`.
  - **In place on the holder**, for a copy whose link has ended: a super admin there runs
    `vh vault recover --from-held <vault> --kit <kit>`, and that server then holds the vault's keys.
  - **An orphan, from another linked server** that the holder lets share vaults with it
    (`vh mirror accept-all <server> on`, set on the holder): `vh mirror opaque orphans <server>`, then
    `vh vault recover --from-orphan <server>:<copy> --kit <kit> [--export <export>]`. No ciphertext leaves the holder
    until the claim is proven against the copy's claim verifier, which the holder checks without learning the key. The
    kit alone works for a copy that holds claim envelopes, otherwise a key export is needed
    (`opaque_claim_key_missing`). The proof is bound to the holder's identity key as the two servers pinned it, so it
    can't be used at another server. Wrong attempts are limited and audited with numbers only.
  - **Keep the holder as your copy:** add `--keep-copy` to an orphan claim, and the holder becomes your restored
    vault's opaque copy without a new upload. Refused for a salvage or an older generation; the copy's older
    generations are dropped.
- **Freshness.** Over the link, a rolled-back copy is caught. From a dump, a claim in place or an orphan, the report
  says freshness is unverified.

- **End or remove a copy.** On the server that owns the keys, `vh mirror opaque end <link> --remove-copy` has the holder
  delete the copy and `--keep-copy` leaves it there, closed; the console's **End copy** asks the same, with no answer
  chosen for you. The holder's operator can remove a copy at any time with `vh mirror opaque remove <link>`
  (**Remove copy** in the console). Unlinking two servers ends their copies, and the holder keeps each one, closed. Deleting a
  vault with copies needs `vh vault delete <vault> --remove-copies` or `--keep-copies`.
- **How long a kept copy stays.** Each server sets its own part, per linked server and per copy
  (`vh mirror opaque retain-default <server>`, `vh mirror opaque retain <link>`). The key owner can ask for a number of
  days (`--ask <days>`, off by default). The holder decides whether it keeps copies it is asked to remove
  (`--keep-removed on`), its own days (`--days`; the longer of the two applies) and what happens at the end
  (`--at-end discard`, or `hold`, the default: kept with no deadline, waiting for a claim). Each side sees the other's
  choice and the discard date, or that the copy is held. With the defaults nothing is discarded; a copy is discarded
  only as an orphan past its date, never while linked, claimed or dumped, and each discard is audited
  (`opaque.copy.discard`).
- **New admin permission: Dump opaque vaults** (`admin.mirror.dump_opaque`): lets an admin who is not a super admin
  list and dump the opaque vaults a server holds (`vh vault opaque list`, `info`, `dump`), orphans included, from `vh`
  on that server only, never over a link and never by an agent. Only super admins hold it by default.

- **Not in this release.** The web console has no flow for recovering from a copy, for retention, for orphans or for
  claims: they run from `vh`. A claim in place can't be started from a linked server. A copy can't be kept after a
  salvage or of an older generation: offer the vault afresh once the orphan is removed.

### Mirrored vaults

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

### Recovery

- **A bucket restore no longer guesses past a failed read.** If reading the bucket's manifest root fails while
  `vh vault recover` picks the key that opens it (a network or provider error), the restore now stops with that error so
  you can run it again, instead of going on in a way that could rebuild the vault without its names and folders.

- **A bucket restore no longer falls back to a blind rebuild because one request failed.** When a bucket's current
  manifest root is missing or damaged, a restore reads the newest authentic root the provider still keeps as an older
  version. If the request that lists those versions failed at that moment (a dropped connection, a 503), the restore
  used to conclude that no root was kept and rebuilt the vault blind: file contents came back under `/Recovered`, but
  names, the folder tree, empty files, folders and symlinks were lost. It now refuses with "the bucket can't be read
  for a restore", writes nothing, and the same restore succeeds when run again. The same holds when the read of a
  damaged manifest segment falls back to its older versions. A provider that keeps no versions at all, such as
  Cloudflare R2, is unchanged: it has nothing retained to read.

### Storage costs

- **Breaking: the price budget option `--no-require-verified-catalog` is gone.** Since 1.36.0 every price catalog the
  server uses is strictly verified, so a budget policy that said it did not require a verified catalog changed
  nothing: the server was already strict. The option is now removed everywhere: the flag on `vh pricing budget
  set-global`, `set-provider` and `set-vault` and on `vh s3-gateway budget set-key` and `set-key-vault`, the
  **Require a verified catalog** switch in the web console's budget policy dialog, the **Verified** column of
  `vh pricing budget list`, and the `require_verified_catalog` field of the WebSocket budget commands
  (`pricing.budget.policy.upsert`, `s3.gateway.budget.policy.upsert`) and of every budget policy they return.
  Every policy requires a verified catalog, with no way to turn it off.
  - **Your policies are kept.** On upgrade every budget policy keeps its scope, mode, currency, limits, stale-catalog
    settings and ledger. A policy that had the option turned off is now strict like every other, which is how the
    server already treated it, so no budget decides differently.
  - **What to do:** remove `--no-require-verified-catalog` from any script that sets budgets; `vh` now rejects it as an
    unknown option. A WebSocket client that still sends `require_verified_catalog` has it ignored. A client that reads
    the field from a budget policy no longer finds it: upgrade Vaulthalla Desktop to a release that no longer needs it
    (released together with this server release) before or when you upgrade the server, or its Cost screen can't
    show budget policies.
  - Price estimates still say whether their catalog was verified (`catalog_verified`, the "Catalog verified" line);
    it is always yes.

<!-- vl-release:entry version=1.37.0 -->
## 1.37.0 — An overwrite right after a start no longer leaves a file unreadable, and failing syncs are a health finding

_Released 2026-12-08_

### Files

- **An overwrite shortly after the server starts no longer leaves a file unreadable.** Until a vault's first sync pass
  after a start, a write over an existing file in a folder (S3 gateway, API) could be stored beside the file instead of
  in it. The file then failed with `Content header failed authentication (generation_mismatch)`, and its vault's sync
  failed on it every time. The new content was not lost, and neither was the previous version.
- **If you have such a file,** write it again after upgrading: the new write replaces it and the vault syncs again.
- **Two writers creating the same file at the same moment** no longer mix up their contents: one creates it, the other
  overwrites it or is told it exists.

### Health

- **A vault that keeps failing to sync is now a health finding.** `vh health` and the console report an error naming
  the vaults whose last three finished syncs all failed.

<!-- vl-release:entry version=1.36.0 -->
## 1.36.0 — Storage prices from the server's own price bot, Backblaze B2 pricing, photo details and video posters

_Released 2026-12-08_

### Storage costs

- **Backblaze B2 vaults get price estimates.** Recovery cost reports (`vh recovery costs`), sync dry runs and S3 gateway estimates said "no price profile exists for this provider or storage class" for every B2 vault: the server never mapped B2 to the price catalog. A B2 vault now resolves to the catalog's Backblaze B2 pay-as-you-go profile (`backblaze-b2/global/standard`; B2 prices are the same in every region). B2 Overdrive is a sales contract nothing on the bucket reveals, so it is never assumed. The figures need a price catalog that contains B2's versioning rules, which the price bot publishes from its next refresh. Request price budgets scoped to a provider still treat B2 as unsupported; budgets scoped globally now evaluate B2 requests from a real estimate instead of reporting them as unpriced.
- **Unavailable and stale prices say so.** When no price catalog is available, the reason says why (for example `prices unavailable: a pricing source has not been chosen …`). A recovery cost report without a catalog prints `Price catalog: none` instead of `none; NOT verified; current`. An estimate priced from a stale catalog is marked STALE on its dry-run line and carries "priced from a stale price catalog: …; current provider prices may differ" as its first unknown (also in sync events). Unavailable estimates never carry an amount.

- **You choose where prices come from.** A new setting, `pricing.source_policy`, decides which price sources the server may use: **Full Sovereignty** (`sovereign`: only price sources inside your trusted network, nothing from Vaulthalla Cloud, directly or through another server) or **Sovereignty with Cloud Fallback** (`sovereign_with_cloud_fallback`: Vaulthalla Cloud's signed price catalog is an additional source). Until you choose, the server fetches and uses no prices at all, and estimates say `a pricing source has not been chosen`. Choose with `vh pricing source set sovereign|cloud-fallback`, in the console (**Settings > Price catalog**), in `config.yaml` for unattended installs, or when you create your first S3 vault: `vh vault create` and `vh vault remote attach` ask on a terminal (Full Sovereignty is the default answer; `--pricing-source` answers in advance) and the console's new-vault form asks with Full Sovereignty selected. Scripts and API calls are never blocked; a health finding, **A pricing source has not been chosen**, stays until you choose. Choosing a source turns on no budget and no enforcement.
- **One request, the same for everyone.** Under Cloud Fallback, a server with an S3, R2 or B2 vault and no current prices of its own fetches one signed file once a day, `https://storage-rates-api.vaulthalla.cloud/v1/catalog.bundle.json`. Every server asks for the same file, so the request says nothing about which providers, regions or vaults you use (the source still sees your address). A server with no S3 vault makes no request. Lookups never wait on the network.
- **Full Sovereignty** gets its prices from the server's own price bot (see "The server runs its own price bot") and from any independent publisher you configure with `signature_public_key_path` (and `base_url`). It never contacts a `vaulthalla.cloud` address, and a catalog cached under Cloud Fallback is kept on disk but never used.
- **`vh pricing status`** (ws `pricing.status`) shows the policy, whether pricing is turned off, the active catalog's publisher (its key id) and origin (`hosted` or `independent`), when it was published and expires, each provider's last confirmed prices and whether its last check failed, and whether prices are current, stale or unavailable, and why.
- **Every price is verified, strictly.** Every file in the bundle must carry a valid Ed25519 signature under a public key built into the server (the hosted catalog) or the key at `signature_public_key_path` (your own publisher, then the only key trusted for `base_url`), each profile must match the manifest's hash, and the bundle must hold exactly the profiles the manifest lists. There is no warning-only mode, nothing fetched (the source's own `/v1/public-key` included) can add a key, a catalog older than the one cached from the same publisher is refused, and a failed fetch never replaces or removes the cached catalog.
- **Redirects are not followed.** The price source must serve the bundle at the configured address itself, so a source cannot send the request to a host the policy forbids.
- **Expired prices say so.** A catalog is valid for 72 hours from publication; fetching it again does not extend that. Past its expiry its figures are still shown, marked STALE with the reason, `the price catalog expired at …`, in dry runs, sync events, the API and recovery cost reports. When the publisher could not check a provider's prices, its last confirmed ones are used and the estimate says since when. Estimates are public list prices, not your invoice; an unknown cost is shown as unknown, never as zero.
- **Turning pricing off.** `pricing.enabled: false` is an advanced administrative switch: no requests, no catalog used (cached ones stay on disk), every estimate says pricing is administratively disabled, and price budgets in `enforce` mode still refuse the work they can no longer price. Unrelated storage keeps working.
- **`vh vault sync dry-run --refresh-pricing`** asks for a fetch in the background and prices the dry run from the catalog already cached.

#### Breaking: pricing settings replaced

Why: price acquisition is a trust decision that belongs to the operator (#547). The server used to consume prices only when opted in, verified signatures only when a key was configured, and could send usage to a remote estimator. It now uses one signed catalog, verified against built-in or configured keys, and only from the source the operator chose.

Affected settings in `/etc/vaulthalla/config.yaml`:

- New: `pricing.source_policy` (`sovereign` | `sovereign_with_cloud_fallback`; unset: not chosen, nothing fetched).
- No longer read: `pricing.storage_rates_api.remote_refresh_enabled`, `cache_ttl_seconds`, `refresh_interval_seconds`, `fail_open`, `signature_warning_only`, `prefer_full_catalog`, `use_remote_estimator_for_debug`. There is no unverified mode and no remote estimator.
- Unchanged: `pricing.enabled` (now the administrative switch), `base_url` (the bundle is fetched from `{base_url}/v1/catalog.bundle.json`), `timeout_ms`, `signature_public_key_path`, `fallback_artifact_base_urls` (mirrors serve the same bundle path).

What to do:

- Nothing, to stay offline: an upgraded server has no source chosen and contacts no price source until you choose one.
- To get prices from the server's own price bot and nowhere else: `vh pricing source set sovereign`.
- To also allow Vaulthalla Cloud's catalog as a fallback: `vh pricing source set cloud-fallback`.
- If you run your own price publisher: set `signature_public_key_path` to its public key, point `base_url` at it (it must serve `/v1/catalog.bundle.json`), and choose either policy.
- Delete the old keys whenever convenient; they are ignored. The settings API still reports them, with fixed values, for clients of protocol version 1.

### Storage costs: the server runs its own price bot

- **Every server has its own price source.** Vaulthalla Server now runs `vaulthalla-price-bot` (a new dependency, the `vaulthalla-price-bot` package) as a supervised child of `vaulthalla.service`. It fetches the official pricing of only the providers your S3, R2 and B2 vaults use, once a day, and publishes a signed price catalog the server verifies and uses like any other. It runs only while pricing is enabled, a pricing source is chosen (either one) and the server has an S3 vault the catalog prices; otherwise it is stopped. Installing or upgrading either package starts, enables and restarts nothing, and choosing a source still turns on no budget. Upgrade with `apt upgrade`, `apt full-upgrade` or `apt install vaulthalla`: a plain `apt-get upgrade` never installs a new package, so it holds `vaulthalla` back.
- **Full Sovereignty now has prices out of the box.** Its prices come from the server's own price bot (and any independent publisher you configure), never from Vaulthalla Cloud.
- **Cloud Fallback is a fallback.** Under Sovereignty with Cloud Fallback, Vaulthalla Cloud's catalog is fetched only while the server has no current catalog of its own, or its price bot is not installed, cannot run, is restarting or failed its latest cycle.
- **A key that never leaves the server.** The price bot signs with an Ed25519 key the server generates on first need and seals like its other secrets (TPM2 or swtpm). It reaches the price bot only through an inherited pipe, no command exports it, and only this server trusts it. A sealed key that cannot be read is reported, never replaced.
- **Confined.** The server runs only a price bot that sandboxes its own process (Landlock and seccomp) before it fetches or parses anything. One that cannot, because the host's kernel lacks them, fetches nothing, is not restarted, and is reported as unable to run.
- **Supervised, not trusted blindly.** The executable must be owned by root and writable by no one else, and must speak runtime contract 1, or it is not started. Crashes restart it after a growing delay (5 seconds up to 10 minutes); a configuration error is not retried until something changes; a price bot that stops answering for a day and 3 hours is restarted; on shutdown it is stopped and never outlives the server. An upgrade of the price bot package is picked up without restarting the server, and an upgrade it cannot run keeps the running one and says so.
- **`vh pricing status`** (ws `pricing.status`, additive `managed_bot`) and the console's **Settings > Price catalog** show the price bot's state (not installed, not needed, starting, running, backing off or refused, with the reason), its version and runtime contract, process id, last publish and last exit. New health findings: **This server's own price bot cannot run**, **…keeps crashing** and **…refused its configuration**.
- **Turning pricing off** (`pricing.enabled: false`) also stops the price bot and keeps it stopped across restarts and upgrades.
- **macOS:** the price bot is not packaged for macOS; a macOS server reports it as not installed and raises no finding for it.

### Previews

- **Photos have details.** Photos and camera RAWs now report their size as displayed and, when the file records them, the camera, lens, date and time taken, ISO, exposure time, aperture and focal length, for Vaulthalla Desktop's Files info sidebar. They follow the preview's permission (a preview-only share link sees them too) and never include a location, a serial number or a person's name. The server reads a JPEG's Exif itself, looking only at the file's headers; a RAW's details come from the sandboxed RAW helper in `vaulthalla-preview-media`; PNG, GIF, BMP and PNM files report their size only.

- **Video posters are made when a video is uploaded.** A video's poster thumbnail used to be made only the first time something asked for it, so a freshly uploaded video showed a blank tile until it was viewed. Uploads now queue thumbnails for every file the server can make one for (photos, PDFs, camera RAWs named by extension, videos), on every upload path: the web console, the device lane Vaulthalla Desktop and Finder use, the S3 gateway and the mounted filesystem. Posters need `vaulthalla-preview-media`, as before.

<!-- vl-release:entry version=1.35.0 -->
## 1.35.0 — RAW and video previews, and unfinished upload cleanup for every vault

_Released 2026-12-07_

- A vault’s core can grant an individual mirror account a vault role within the linked server’s existing permissions. Queued edits keep their submitter, and the core checks current permissions before accepting them.

- Existing S3, R2 and Backblaze B2 vault buckets get the seven-day cleanup of unfinished uploads automatically after the upgrade, with no need to save the setting. Within about 15 minutes the server adds the vault's setting to Vaulthalla's own lifecycle rule, once per bucket, and leaves every other rule as it was. A bucket that already cancels unfinished uploads after a number of days you set with `vh upstream lifecycle --abort-multipart-days` keeps that value, and it becomes the vault's setting, unless you had changed the vault's setting from the default. A bucket needs to be managed or adopted by Vaulthalla, not protected, and its API key enabled for provider administration. Vault recovery status now says whether the setting is on the bucket and, if not, why. An upload still running when that many days have passed is cancelled by the provider and starts over on the next sync.

- Vault Recovery settings can cancel unfinished multipart uploads on S3, R2, and Backblaze B2 after a configurable number of days. Vaulthalla's default is seven days.

- Self-hosted macOS CI builds keep the compiler cache inside each job, avoiding large archive transfers.
- Server pull requests that affect native builds require macOS compilation. The macOS test suite and installer rehearsal can run on demand.

### Previews

- **Camera RAW photos have previews and thumbnails.** Panasonic RW2, Canon CR2, CR3 and CRW, Nikon NEF and NRW, Sony ARW, SRF and SR2, DNG, Fujifilm RAF, Olympus ORF, Pentax PEF, Samsung SRW, Leica RWL, Hasselblad 3FR, Phase One IIQ and Minolta MRW show in the web console and Vaulthalla Desktop like any photo, upright in the camera's orientation. The server uses the preview the camera embedded and decodes the RAW (at half resolution) only when that is missing or too small. RAWs already stored get previews without being uploaded again. RAW files are parsed only by a sandboxed helper, never by the server itself.
- **Videos have thumbnails.** Every video's poster frame is its thumbnail in the file list, grid and gallery, in the web console and Desktop. Making a poster reads only the parts of the file it needs, never the whole video, and browsing a folder of cloud-only videos downloads nothing.
- **`vaulthalla` now recommends `vaulthalla-preview-media`**, so a default install gets video posters, camera RAW previews and Convert for playback. The package now carries a second helper, `vaulthalla-preview-raw`, built on LibRaw. Installs made with `--no-install-recommends`, or without the package, report these previews as unavailable instead of leaving thumbnails pending.
- When a browser can play only the sound of a video (HEVC in Chrome or Firefox), the player now says so and offers Convert for playback.

- **Photo previews are upright.** Thumbnails and large previews of JPEG photos now follow the photo's EXIF orientation, so portrait shots from phones and cameras no longer show sideways. Photo thumbnails, like every other cached preview, are rebuilt once after the upgrade, so expect a short burst of preview work as folders are browsed.

<!-- vl-release:entry version=1.34.2 -->
## 1.34.2 — Reliable large-file sync

_Released 2026-12-06_

- Large files on S3-compatible remotes get a request budget based on their size. Sync can retry a part in place if the connection drops.

- Paired Desktop clients can check whether their account can duplicate a file or folder before offering the action.

<!-- vl-release:entry version=1.34.1 -->
## 1.34.1 — Reliable large-file sync

_Released 2026-12-06_

- Large files on S3-compatible remotes get a request budget based on their size. Sync can retry a part in place if the connection drops.

- Paired Desktop clients can check whether their account can duplicate a file or folder before offering the action.

<!-- vl-release:entry version=1.34.0 -->
## 1.34.0 — Reliable bulk uploads and S3 sync

_Released 2026-12-06_

- S3 sync streams large plaintext uploads from authenticated vault files in bounded parts. It can reuse a confirmed
  upload after an interrupted sync pass and keeps temporary HTTP upload files out of the remote sync plan.

### Sync

- Bulk uploads and filesystem changes share a short sync delay per vault. Resumable uploads request sync when the session finishes, with periodic checkpoints during long sessions. A sync already underway can finish before the next pass starts.

<!-- vl-release:entry version=1.33.1 -->
## 1.33.1 — The macOS server package for this release line

_Released 2026-12-05_

### macOS

- The macOS server package is published again: the packaging step that checks the bundled web console for native files of another platform now reads each file's binary header instead of its name, so a JavaScript chunk whose generated name contains `.so.` no longer stops the package. 1.33.0 shipped without a macOS package for that reason.

<!-- vl-release:entry version=1.33.0 -->
## 1.33.0 — Managed storage enrollment approved on the server, confirmed recovery recipients, a console content policy

_Released 2026-12-05_

- Adding a recovery recipient to an account policy waits for a super admin's confirmation on each linked server. The local CLI takes the policy SHA-256 and deployment id shown by `vh cloud key status`. A paired device can submit a signed confirmation for the same policy, with each server checking its paired user's permissions independently. Recipients removed from the policy are withdrawn immediately, and restoring one requires confirmation.

- The device listener, relayed streams and links between servers now offer only the key exchange groups Vaulthalla's own clients use: `X25519MLKEM768` then `X25519` where the server's OpenSSL offers the hybrid group (OpenSSL 3.5 and later), and `X25519` alone on OpenSSL 3.0, set explicitly instead of taking OpenSSL's or `openssl.cnf`'s defaults. Vaulthalla Desktop, the Cloud portal and other Vaulthalla servers all offer `X25519` and connect as before; a client offering only another group (`secp256r1`, `secp384r1`, `secp521r1`, `X448`, `ffdhe2048`, `ffdhe3072`) is now refused. Nothing to do on upgrade.

### Web console

- Every web console page now sends a full `Content-Security-Policy` from the console itself, whatever reverse proxy is in front: scripts run only with a nonce that is new for every response (`script-src 'self' 'nonce-…' 'strict-dynamic' 'wasm-unsafe-eval'`, with no `'unsafe-inline'` or `'unsafe-eval'`), plus `object-src 'none'`, `base-uri 'self'`, `form-action 'self'`, `frame-ancestors 'none'`, and same-origin sources for everything else (the console's own WebSocket included). `'wasm-unsafe-eval'` lets the 3D model viewer compile its bundled Draco and meshopt decoders; it does not allow `eval()`. Pages are now rendered for each request instead of being served prerendered, so each one can carry its nonce. The public Lockbox page keeps its stricter policy. Nothing to do on upgrade. If you run your own reverse proxy and it sets a `Content-Security-Policy` header of its own, a browser enforces both policies, so keep yours to directives such as `frame-ancestors` or drop it.

### Managed storage

- To turn on managed storage in the web console, request it for a vault, an offer of existing vaults or the policy for new vaults. Answer it with `vh cloud storage approve <request>` or `vh cloud storage cancel <request>` on the server. A paired device can also answer with its registered approval key. A request expires after 72 hours and is void if another account recovery key is pinned. `vh cloud storage status` lists pending requests.
- Managed storage for new vaults is now off for a server linked from this release on. Turning it on records who did, when, and against which pinned account recovery key; if another key is pinned later, it is suspended (new vaults are offered instead) until someone turns it on again.
- Upgrading changes no vault: every vault keeps its managed-storage switch and state, and the setting for new vaults keeps its value. Where it was on, it keeps working and is bound to the account recovery key pinned when the server first runs after the upgrade. Nothing to do on upgrade.

<!-- vl-release:entry version=1.32.0 -->
## 1.32.0 — Confirmed key rotations, a software TPM off the network, signed release checksums

_Released 2026-12-03_

#### Account recovery key rotations wait for a confirmation

- A new generation of the linked account's recovery key is no longer pinned automatically when the previous key signed it. Like a replacement, it waits for a super admin to compare its fingerprint and run `vh cloud key confirm <fingerprint>` (or confirm it in Vaulthalla Desktop with the keys step-up). Until then the server keeps wrapping to the pinned key and health reports `cloud_account_key_change_pending`.
- The chain signature is still verified. `vh cloud key status` and the waiting generation's `link` show whether it is a rotation signed by the previous key or a replacement.
- Confirming a rotation does what an automatic rotation did before: every covered vault gets a grant for the new key, every retained key version is wrapped to it, and the old grant is revoked once the new one covers them.
- There is no setting to follow rotations automatically. Nothing changes for keys already pinned.

#### Hybrid TLS key exchange where OpenSSL offers it

- The device listener and links between servers now prefer the hybrid key exchange `X25519MLKEM768` when the server's OpenSSL offers it (OpenSSL 3.5 and later), with the classical groups after it. It is a preference: a Desktop, browser or server that doesn't offer it connects as before, and on OpenSSL 3.0 nothing changes.
- `vh device list --json` (and the websocket `device.list`) shows the key exchange group of each device's latest connection since the daemon started, as `tls_group`; `vh peer list` and `peer.list` show each connected link's.

#### A warning for classical OpenPGP recipients

- `vh vault keys export --recipient`, `vh secret export --recipient` and `vh vault read-grant issue` now warn, in their output and in the log, when the recipient's encryption key uses a classical algorithm (such as `cv25519` or RSA), not a post-quantum one: the export is then protected only by that key's algorithm. Nothing is refused; the export is written as before.

#### A warning for read grants that name a plain-HTTP gateway

- `vh vault read-grant issue` now warns, in its output and in the log, when the S3 gateway endpoint written into the grant is plain `http://` to a host that is not loopback: recipients would reach the gateway without TLS. Set `vaults.read_grants.gateway_endpoint` to an `https://` URL. Nothing is refused.

### Releases

Each release now carries `SHA256SUMS.minisig`, a minisign signature of `SHA256SUMS` made with a dedicated
release-signing key (key id `8AFA8F425EA5D71E`). The key and the two commands that check a download are in the README under
"Verify a release"; the key is also published at <https://keys.valkyrianlabs.com/minisign/8AFA8F425EA5D71E.pub>. A release is not
published unless its signature verifies.

### Security

The managed software TPM (`vaulthalla-swtpm.service`, used on hosts without a hardware TPM) no longer opens network
ports. It serves the daemon on two Unix sockets, `/run/vaulthalla-swtpm/swtpm.sock` and its control channel
`swtpm.sock.ctrl`, both `0600` in a `0700` directory owned by the `vaulthalla` account, and the unit may create Unix
sockets only. Ports 2321 and 2322 are closed after the upgrade.

- **Upgrade:** the package moves `TSS2_TCTI` in `/etc/systemd/system/vaulthalla.service.d/tpm-backend.conf` from
  `swtpm:host=127.0.0.1,port=2321` to `swtpm:path=/run/vaulthalla-swtpm/swtpm.sock`. A `TSS2_TCTI` you set there to
  anything else is left as it is, and a TCTI on port 2321 in another drop-in or in `/etc/vaulthalla/vaulthalla.env` is
  reported, not edited. On Ubuntu the swtpm AppArmor profile's local override gains the socket directory. A running
  `vaulthalla.service` stops while the software TPM restarts on its sockets and starts again afterwards. The software
  TPM's state and the sealed secrets are not touched.
- On the managed software TPM, the daemon turns `TPM2_Clear` off and disables the platform hierarchy until the software
  TPM next restarts; Vaulthalla uses only the owner hierarchy. Hardware TPMs are never changed.
- Sealed secret blobs (`/var/lib/vaulthalla/.sealed_*.blob/`) are written `0600` in `0700` directories, and the daemon
  tightens blobs from earlier releases when it starts, without rewriting them.
- Tools that talked to the managed software TPM on `127.0.0.1:2321` use `swtpm:path=/run/vaulthalla-swtpm/swtpm.sock`
  instead (as root or the `vaulthalla` account).

<!-- vl-release:entry version=1.31.0 -->
## 1.31.0 — Identity checks on vaults, local vault owners, one-prompt key backup

_Released 2026-12-03_

#### Remote accounts in the user list, and vault owners

- The user list (and every user answer over the websocket) now says whether an account is a remote account, another server's person kept for attribution on mirrored vaults, and which linked server it belongs to: `remote`, `home_node`, `home_id` and `home_node_name`. Two `admin` rows on a mirror are no longer indistinguishable.
- A vault created on this server is owned by an account of this server: creating a vault, recovering a bucket into a new vault and transferring a vault refuse a remote account as the owner. Mirrored copies keep their home server's owner as before.

#### A vault this server takes over is owned by an account of this server

- `vh mirror takeover` (and the console's **Take over as core**) now gives the vault an owner on this server in the same step: the account named with the new `--owner`, else its owner if that is an active account here already, else you. Before, the vault kept the old core's person as its owner, an account that can never sign in here, until it was detached.
- If that account already owns a vault of the same name, the take over is refused and nothing changes; name another owner or rename the other vault.
- A planned switch does the same on the server that becomes the core: it keeps the owner if that is an active account there, otherwise its built-in `admin` owns the vault. A name `admin` already holds abandons the switch with the reason `mirror_owner_name_taken`.
- When the old core follows again, it shows the new owner as an account of the new core.
- A relink does the same on the server that becomes the core: an orphaned copy still owned by the other server's person is given to the person relinking (on the other server, the super admin who approved it). If that account already owns a vault of the same name, the relink is refused with `mirror_owner_name_taken` before either server changes anything; rename the other vault and relink again. `vh mirror detach` likewise refuses, changing nothing, when the new owner already owns a vault of the same name: name another owner with `--owner` or rename the other vault.
- The websocket `mirror.takeover` command takes an optional `owner` and answers `owner_id` and `previous_owner`.

### Paired devices

- A paired Mac with full access, connected directly, registers its first approval key itself: no trip to the web
  console. Approving a key backup is then one Touch ID, Apple Watch or Mac password prompt on the Mac, and one approval
  adds every vault it names to the Mac's key-backup grant. A scoped Mac or one connected through Vaulthalla Cloud
  can't register a key, a second key is still a replacement signed by the current one, and registration waits for the
  end of a recovery cooldown. Migration 177 lets the record say the device registered its key (additive).

### Identity checks on vaults

- A vault can ask for an identity check before its files open: a person proves again who they are (a passkey, a
  password with an authenticator code, or Touch ID on a paired Mac), and agents (MCP, scoped devices) can't open it at
  all. Protect one vault in the web console under the vault's **Settings › Identity check** (or
  `vh vault identity set <vault> --required on`), or every vault under **Settings › Security**
  (`auth.identity_check.all_vaults`). Off by default: nothing changes until you turn it on.
- One check opens every protected vault for that sign-in until it goes unused for `auth.identity_check.idle_seconds`
  (10 minutes by default), you choose **Lock now** or the Mac locks. Vault lists and headers show which protected
  vaults are locked. Cancelling the check never signs you out; wrong answers don't either, and five in 15 minutes
  pause checks for 15 minutes.
- The FUSE mount hides protected vaults; the S3 gateway and share links are refused on them unless allowed, with a
  warning wherever they are configured. Turning a check off needs a session that just passed one.

<!-- vl-release:entry version=1.30.0 -->
## 1.30.0 — Lockbox: one-time sealed credential requests

_Released 2026-12-01_

### Lockbox

Lockbox is a way to request credentials from someone outside your server. A lockbox is a
one-time link to a page that asks for the named fields you chose. The person's browser seals what they type to a key
only you hold, the link closes, and the server keeps the sealed answer in memory until you collect it. The server never
sees the values and never writes the sealed answer to disk, so a restart before you collect means sending a new lockbox.

The web console has a **Lockboxes** page (next to Shares) for accounts whose admin role allows it (super admins do):
build the request from presets or your own fields, protect it with your passkey or a passphrase, copy the one-time
link, then open the answer in the browser and delete it from the server. The console makes the key in the browser and
locks it before the server stores it. Creating and opening lockboxes in Vaulthalla Desktop, where the key never leaves
the Mac, comes in a Desktop release. See [Lockbox](/lockbox).

New settings under `lockbox:` in `config.yaml`: `enabled`, `default_expiry_days`, `max_expiry_days`,
`sealed_retention_days` and `max_active_per_user`.

Share sessions and their audit records now carry the visitor's real address behind nginx or Caddy, instead of the
proxy's.

<!-- vl-release:entry version=1.29.1 -->
## 1.29.1 — Documentation publish fix

_Released 2026-11-30_

No change to the server. The 1.29.0 documentation did not publish to vaulthalla.io because one link on the troubleshooting page pointed at a heading the site names differently; this release fixes the link so the reorganised docs and the new mirroring guide go live.

<!-- vl-release:entry version=1.29.0 -->
## 1.29.0 — Replaceable approval keys, pairing for another account and a mirroring guide

_Released 2026-11-30_

#### Help and advice text corrected

- After a take over, `vh mirror info`, the write refusal and the log now point at `vh mirror relink` as the way to bring an old core's changes back together with the new core. They used to promise a merge that does not exist.
- `--json` is described as "Output in JSON format" on every command, not only lists.
- `vh vault role override add|update --pattern` is described as the glob it is (`/reports/**`), not a regex.
- `vh peer policy --help` no longer names an internal design file.

### Paired devices

- A paired Mac can replace its approval key: `device.approval.key.replace` installs a new key when the current one
  signs a payload naming exactly that replacement. The old key is retired for good: it never approves anything again
  and can't be registered again. Vaulthalla Desktop uses it to move a Mac to a key that also allows the Apple Watch.
  Only a full-access device connected directly can do it, never a scoped device or one connected through the relay.
  Migration 174 adds the record of retired keys (additive).

- A super admin can pair a new device into another account, from the web console or from a paired Mac:
  `device.pairing.open` and `device.pairing.approve` take `user_id`. The device belongs to that account and has its
  permissions, never the approver's; the usual `device.trust` approval applies, and the audit names both the super
  admin and the account. No other role may, and never an agent, a scoped device or a relayed one.
  `device.pairing.open` and `.pending` say whether the signed-in account may (`may_pair_for_others`).

### Documentation

- The command reference now has a page per `vh` namespace, with every command, option, type and default, and the
  configuration reference lists each `config.yaml` key with its built-in default. Both are checked against the
  source on every change, which corrected the documented token lifetimes (60 minutes and 7 days) and other defaults.
- `vh help` is more precise: `vh vault list` no longer marks its filters as required, defaults show as defaults, and
  every `vh s3-gateway` command has a description.

- The documentation at vaulthalla.io/docs is reorganised around the task a reader came for: install commands and quick
  answers come first, procedures are numbered steps, and options, roles and permissions, states, paths, exit codes and
  symptom/cause/fix lists are tables. Administration has a landing page, and macOS is described consistently
  (Secure Enclave key sealing, production status).
- **New: Linked Servers And Mirrored Vaults.** From two servers to a mirrored vault: linking, the linked server's vault
  role, offering and accepting a vault, working in the copy, held changes, versions on the mirror, key rotation and
  deleting a mirrored vault, and a page with every mirror state, what it means and the way out (link down, resync,
  switch, take over, the old core returning, detach, relink).
- **New: Server Health.** Every health finding class with its severity and where to look, acknowledging versus
  silencing, and `vh health` exit codes for monitoring.
- Corrected: role and override examples use the real `--allow-<permission>` / `--deny-<permission>` flags, and paired
  devices are described with their scopes.

<!-- vl-release:entry version=1.28.1 -->
## 1.28.1 — vh health: --help and --json

_Released 2026-11-28_

### Server health

- `vh health --help` prints the command's usage, and `vh health --json` is accepted. In 1.28.0 `--help` listed the
  findings and `--json` was refused.

<!-- vl-release:entry version=1.28.0 -->
## 1.28.0 — Reconnect a mirror, and server health findings

_Released 2026-11-28_

### Command line

- **`--help` never runs a command.** `--help` (or `-h`) anywhere on a `vh` command line prints that command's usage
  and does nothing else. Before, `vh peer pair --help` opened a real pairing window and `vh peer link --help`
  complained about its arguments.
- **`vh fs rm`, `vh fs mkdir` and `vh fs mv`.** Delete, create folders and move or rename from the command line, with
  the web console's permissions and audit events. `vh fs rm <vault> <path>` moves a file to the vault's trash; a
  folder that isn't empty needs `--recursive`.
- **Folder times on a mirrored vault.** A server holding a copy of another server's vault now shows the core's
  modification time for its folders (in `vh fs ls` and the console), not the time the copy created them.
- **Clearer refusals for linked servers and mirrors.** `vh peer ...` and `vh mirror ...` refused to someone else now
  say who may run them and who you are signed in as. Run with `sudo`, they explain that root, the host's system
  account, is not a super admin for these commands: run `vh` without `sudo`, as your own account.

### Acknowledge and silence findings in the web console

The Health Overview's "Needs attention" list now shows what has been said about each finding: not acknowledged,
acknowledged by whom and when, or silenced by whom and until when, with the note if one was left. Accounts that may
manage findings (`admin.stats.manage`) get **Acknowledge**, **Silence** (1 hour, 24 hours, 7 days or until turned
back on, with an optional note of up to 500 characters) and a link to the page that helps, next to each finding.
A new **Silenced** list shows every silence, including those whose finding is not active now, with **Turn back on**.

The health dot in the top bar now counts only what nobody has acknowledged or silenced, and says "Nothing new" when
everything has been seen. The Health pages keep the true status and counts: a silenced error is still an error there.

The console now follows health changes by push instead of polling the health status, so the dot and the lists update
within seconds of a change or of another operator acknowledging or silencing a finding.

### Health findings you can acknowledge and silence

A warning or error on the Health pages now leads somewhere. Each finding has a stable class (the code it has always
carried, such as `system.fuse.error_rate_high`), and an operator can say two things about it:

- **Acknowledge** ("I have seen this"): marks the finding that is active now. The mark ends by itself when the
  finding clears or gets worse.
- **Silence** ("stop telling me about this"): silences a class of finding, active or not, for a time or until it is
  turned back on. A silence does not cover the finding getting worse.

The server keeps this state, so every operator, the CLI and every paired Mac see the same thing. Nothing is hidden
or made to look healthy: a silenced error is still an error on the Health pages and in `overall_status`, and it is
listed as silenced with who did it and until when. What changes is the new "unattended" counts
(`unattended_error_count`, `unattended_warning_count`): the findings that still ask for a person.

- `vh health` lists the findings and their state (exit status 0 when nothing is unattended, 1 for a warning, 2 for
  an error). `vh health ack <class>`, `vh health silence <class> [--for 24h]` and `vh health unsilence <class>`
  change it.
- **A new permission, `admin.stats.manage`,** is needed to acknowledge, silence and turn back on. Seeing the
  dashboard (`admin.stats.view`) is not enough. The built-in `super_admin` role has it; add it to any other role
  that should (`--allow-stats-manage`).
- Every change is recorded in the audit trail (`health.finding.acknowledge`, `.silence`, `.unsilence`).
- AI agents can read findings and cannot change their state, on any path.
- Each finding also names what can be done about it: today, the page to open.
- **Paired Macs and other clients hear about changes by push.** A client that subscribes (`health.subscribe`) is told
  within 15 seconds when a finding appears, clears or changes, and at once when someone acknowledges, silences or
  turns one back on. Nothing about the findings is sent to an account that can no longer see them.

### Linked servers and mirrored vaults

- **Reconnecting a vault two servers once mirrored.** When a mirror ended but both servers still hold the vault (one
  detached it, the core ended the mirror or the servers were unlinked and linked again, or an old core stopped after a
  take over), `vh mirror relink <vault> --with <server>` on either server compares the two copies entry by entry: what
  only one holds, and what both hold and changed on this side, the other or both since they last agreed. Then either
  keep one server's files everywhere (`--keep this` or `--keep theirs`, with `--confirm <vault name>`), or go through
  the changes (`--review`, `--choose`, `--apply`): for each entry keep this server's version, the other's, or both
  (the second as a conflict copy beside the first). The server whose files win becomes the vault's core and the other
  its mirror again. Nothing is dropped: whatever the losing side had that differs is kept as a held change with its
  bytes (`vh mirror held`), a conflict copy, or in the core's trash. A plan is refused once either copy changes under
  it (compare again), and while either server has changes waiting, a switch or a start running, or is deleting the
  vault. Super admins only; the console's Reconnect action on a detached, orphaned, rejoining or forked vault does the
  same, after confirming your identity. Both servers must hold the same keys for the vault: a relink moves no keys.
- **Both servers agree to a relink.** A detach, an ended mirror or an unlink ends the trust between two servers about a
  vault, so neither can reconnect it alone. Starting a relink asks the other server: a super admin there sees the
  request in `vh mirror pending` (and under Relink requests in the console), with who asks, which vault, and that
  accepting lets the other server see the vault's file and folder names and structure (never contents). Only after
  they accept is the comparison made. Applying then proposes the outcome (which server becomes the core, and how many
  entries the other server's vault takes, keeps as held changes or gains as conflict copies); nothing changes on either
  server until a super admin there approves it (`vh mirror relink <vault> --approve --confirm <name>`), and the server
  that asked then carries it out on its own. A changed plan or a change to either copy since voids the approval.
  Requests expire after a day; declining or cancelling changes nothing. There is no setting to accept relinks
  automatically.

<!-- vl-release:entry version=1.27.1 -->
## 1.27.1 — Linked servers and mirrored vaults

_Released 2026-11-27_

### Folders and files

- **Permanent ids for every folder and symlink.** Every folder, symlink and snapshot of every vault, local or cloud,
  now has a permanent id from the moment it is created (mirrored vaults name every entry by it). The upgrade gives
  one to every existing folder, symlink and snapshot in the same transaction as the schema change and changes nothing
  else: no account, file or folder is modified, no change-journal entry is written, and every id an encrypted bucket
  vault already published in its manifest stays as it is. There is nothing to do before or after upgrading.
- **`chmod`, `chown` and `touch` through the mount are recorded.** They used to change only the file on disk and were
  lost on the next refresh; they are now stored with the file, a mode change never moves its modification time, and a
  change of owner or group needs a super admin.
- **`vh fs put` no longer reports a file as stored when someone else created it first**; it says the path was created
  meanwhile. A missing file is now reported as missing (`not_found`) to someone who may see the folder it would be in,
  and as a permission refusal to anyone else.

### Linked servers and mirrored vaults

Two Vaulthalla servers can now be linked with each other, and a vault on one of them can be **mirrored** to the
other: one server stays the vault's **core**, the other holds a full, encrypted copy that follows every change, can
be worked in while the link is up, can take over when the core is gone, and can always be walked away with. It is
on with no setting to change, and a server that links nothing does nothing for it: no connection is made, no
background work runs, and the upgrade changes no existing vault, file or account.

**Try it** (as a super admin on both servers):

1. On the server that has the vault (the **core**), let the other server reach its device listener and open a
   10-minute pairing window:

   ```sh
   vh device remote enable
   vh peer pair
   ```

2. On the other server (the **mirror**), dial it. It prints a six-digit code:

   ```sh
   vh device remote enable
   vh peer link core.example.net        # host, or host:port (36972 by default)
   ```

3. Back on the core, `vh peer pair` shows three codes: pick the one the mirror printed (or approve later with
   `vh peer pending` and `vh peer approve <request> --code <code>`). A wrong pick declines the request. Both servers
   now list each other with `vh peer list`.
4. On the core, give the linked server a vault role: what its people may do in the vaults it mirrors from here
   (`reader` to only read, `contributor` to also change files):

   ```sh
   vh peer policy set <server> contributor
   ```

5. On the core, offer a vault (its number from `vh vault list`):

   ```sh
   vh mirror add <vault> --to <server>
   ```

6. On the mirror, accept the offer:

   ```sh
   vh mirror pending
   vh mirror accept <offer>
   ```

7. Watch it on either server: `vh mirror list` shows each mirrored vault, this server's role and its state, and
   `vh mirror info <vault>` shows one in detail, the first copy's progress included. Once the first copy has
   finished, the mirror's super admins work in the vault within the role you gave, and changes made on either server
   reach the other.

`<server>` is a linked server's number from `vh peer list`, its name or its node id. The web console has the same in
System › Linked servers (super admins only), with a Mirrored vaults tab.

- **Linking two servers.** `vh peer pair` on one server opens a 10-minute window (one at a time, shared with device
  pairing); `vh peer link <address>` on the other dials it on its device port (36972 by default; `vh device remote
  enable` opens the listener beyond this host) and shows a six-digit code, which a super admin picks among three on
  the first server. `--fingerprint <key>` on either side refuses any other server key. Each server pins the other's
  key (no certificate authority, no trust store), either side dials, the link comes back by itself after a restart or
  a network loss, and `vh peer list` and `vh peer info <server>` show its health. `vh peer rename` names it.
- **Unlinking.** `vh peer unlink <server>` refuses the other server's key from then on and closes the link; the other
  server is told and unlinks too. Every mirror between them ends, and each server keeps the copies it holds as
  orphaned copies (read-only, see "Leaving a mirror").
- **What a linked server may do with your vaults.** A linked server is never a user: on the core, its access to a
  vault is a vault role, the default for its link (`vh peer policy set <server> <role>`, `vh peer policy show
  <server>`) or one for a single vault (`vh vault role assign <vault> <role> --peer <server>`; `implicit_deny` means
  no access to that vault whatever the default says; `vh vault role remove ... --peer` goes back to the default).
  It is sent to the mirror with the vault and every time it changes, and it is the limit on what the mirror's people
  may change there. Whoever may assign vault roles on a vault may set it (for the link's default, on every vault);
  `vh vault role list` shows a linked server's role by name.
- **Identity rotation keeps links.** `vh secret device-identity rotate` tells connected linked servers of the new key
  first (signed by the old one), and they keep their links; servers that weren't connected are unlinked and must be
  linked again. `--revoke-peers` is the emergency rotation: it tells no one and drops every link.
- **Who may.** Super admins, on the server's `vh`, in the web console (making a link asks you to confirm it's you) or
  from a fully trusted Vaulthalla Desktop connected directly. Agents, devices with limited access and connections
  through Vaulthalla Cloud can't. A linked server's key can never be paired as a device, and a device's key can never
  link. Every change is audited with the linked server named.
- **In the web console**, super admins get System › **Linked servers**: each link's health (connected since when,
  which side dialled, round trip, the other server's version), who compared the code (a person, or Vaulthalla
  Desktop when it brokered the link), rename and unlink; **Accept a link** opens the window, shows this server's key
  and addresses and approves the server whose code you pick; **Link a server** dials another by address and port,
  optionally pinned to its key, and shows the code to pick there.

- **Mirroring a vault.** `vh mirror add <vault> --to <server>` on the core offers it. Before anything is offered the
  vault is checked, and each problem is refused with its own reason and what to do: it is mirrored or being mirrored
  already, replicated through its bucket (`vh vault join`), a remote attach, detach, layout migration, key rotation
  or key salvage is running, it is scheduled for deletion, it still holds files in a legacy format, a key version is
  missing or not attested by this server, a trashed file from before permanent ids is in its trash, or some files are
  only in its bucket (download them first). On the other server the offer waits for a super admin (`vh mirror
  pending`, `vh mirror accept <offer>`, `vh mirror decline <offer>`), or is accepted at once when that link is set to
  accept every vault from the core (`vh mirror accept-all <server> on`; off by default). The mirror refuses a vault
  whose uid or name it already has, or that would not fit on its disk. Unanswered offers expire after 7 days.
- **Mirroring every vault.** `vh mirror mirror-all <server> on` on the core (off by default) offers that server each
  vault not mirrored yet and each new vault as it is created. An offer it declined, or that ended, is not made again
  until the setting is turned off and on again, and a vault whose checks refuse it is tried again later. With the
  other server's `accept-all` on, mirroring needs nobody on either side.
- **Keys go over the link, proven.** Once an offer is accepted, the core sends every key version the vault needs,
  each wrapped to the mirror's own key, with the core's attestation. The mirror checks each one against the
  attestation key it pinned when the servers were linked; if a single version can't be proven, the whole start is
  refused and nothing is written. Proven keys are sealed under the mirror's own vault master, with where they came
  from recorded, and never appear in a log, an audit entry or an error.
- **The first copy, then every change.** The mirror creates the vault with the core's vault id, owned by the core's
  owner (shown as an account of the other server), copies its tree and then follows every change in the order it
  was made, checking after each step that its copy matches the core's exactly; a copy that no longer matches stops,
  with the reason. File contents travel as the encrypted bytes the core stores, never decrypted or re-encrypted on
  the way, and are checked against the size, hash and key the mirror expects before they are put in place. Contents
  that have not arrived yet are fetched in the background; opening such a file waits for it briefly and then says
  why it can't be read (the link is down, it is still on its way, it failed), never showing empty or wrong contents.
- **Who uses the mirror.** Nobody on the mirror can use the vault until the core says what it grants; after that the
  mirror's super admins get exactly that role, and no local role, group, admin role, vault policy or ownership gives
  access to it there. Its access list is shown read-only, marked as the other server's.
- **Working in the mirror.** While the link is up, a person allowed to change the vault can work in it on the mirror
  through the mount, the web console, uploads, `vh fs put`, shares and the S3 gateway: creating folders and files,
  writing, renaming, moving, deleting, and changing a file's mode or time. They see the change at once; the core
  checks it, carries it out as that person and sends it back, and both copies stay identical. When the core refuses
  (the name was taken there meanwhile, the file changed there, or the change is not allowed), nothing is lost: it
  becomes a copy named "name (conflict ...)" or a **held change** with the reason (`vh mirror held`, `vh mirror retry
  <id>`, `vh mirror discard <id>`, `vh mirror save <id> <dest>` to download your version). A file open for writing
  when the link drops is kept and sent when the link returns. A copy made on the mirror appears when the core has
  made it; owners and symlinks are changed on the core only.
- **When a mirror is read-only.** While the link is down, during the first copy, while a copy is stopped, paused or
  switching, and for an orphaned copy, nothing can change the vault on the mirror, by anyone, through any way in: the
  mount answers "Read-only file system", the console and `vh` refuse with `read_only` and the reason, uploads and
  text saves answer 503 with `Retry-After`, `vh fs put` exits with code 69, and share uploads, the S3 gateway (503
  `ServiceUnavailable`), restores, the vault's settings and attaching a remote refuse. Changes from the core keep
  arriving. The vault's settings, keys and remote are always the core's, and changed there. Background work (format
  conversion, local versioning and its retention, key rotation, the trash purge) leaves a mirror's copy alone.
- **Key rotation on a mirrored vault.** `vh vault keys rotate` works on the core while the vault is mirrored: the
  core first sends the new key version to the mirror, proven the same way, and rotates only once the mirror has it;
  if the mirror is not live, its link is down or it refuses the key, nothing is rotated and the refusal says what to
  do. The mirror switches to the new version when the core's changes say so and fetches the re-sealed files like any
  other change; the old version stays on both servers, so files still sealed under it stay readable until their new
  bytes arrive. Rotating on the mirror's side, and key salvage on a mirrored vault, are refused.
- **Status.** `vh mirror list` and `vh mirror info <vault>` (and ws `mirror.list`, `mirror.get`) show each mirrored
  vault, this server's role, the linked server, the grant, the state with its reason, the first copy's progress,
  whether the link is up, the changes not confirmed yet, when the last position was acknowledged, and the settings
  that apply (a mirror's versions, and this server's accept-all, keep-removed and mirror-all for that server).
  Everything is audited (`mirror.offer`, `mirror.accept`, `mirror.keys`, `mirror.start`, `mirror.cancel` and the
  rest), never with key material.

- **Starting a stopped copy over.** A copy that stopped following its core (it no longer matched, fell too far
  behind, or was stopped) is brought back with `vh mirror resync <vault>` on the server that holds it, without making
  it again: files whose bytes it already holds are not downloaded again. Nothing a person wrote there is lost:
  changes that were waiting, its own version of a file the core replaced, and anything the core does not have are
  kept as held changes for a super admin to look at, retry or discard. Both servers also check each mirrored vault
  once a day and stop it, with the reason, if its files no longer match what was recorded.
- **Moving the core by agreement.** `vh mirror switch <vault>`, asked on either server by a super admin there, swaps
  the two servers' roles. For a few moments the vault is read-only on both (writes say why), the copy catches up with
  the last change, and then the other server is the core. If anything gets in the way (changes made on the copy not
  confirmed yet, files whose contents have not arrived, the link dropping, either server stopping) the switch is
  abandoned, nothing changes, and the command says why. The server that hands the role over keeps the vault only
  through the role the new core gives it; with none the switch is refused (so its people would not lose the vault)
  unless you add `--accept-no-access`, and the command says which role it keeps. Vaults with a cloud remote can't be
  switched.
- **Taking over when the core is gone.** If a vault's core stops for good, a super admin on the mirror (or someone
  given the new admin permission "Take over as core", `admin.mirror.takeover`) makes that server the core:
  `vh mirror takeover <vault> --confirm <vault name>`. Changes made on the copy that were still waiting become
  ordinary changes there; changes the old core had refused stay listed as held changes. It warns that the old core
  may hold changes this server never received, and is refused while the old core still answers (use `vh mirror
  switch` then). It is also the way out of a switch whose other server never came back, which `vh mirror info`
  explains, and it works while the old core was deleting the vault (the copy is then kept).
- **The old core comes back.** A server that was taken over stops taking changes to the vault at once. If it made no
  changes since, it becomes the new core's mirror by itself. If it did, it keeps them and stays read-only, and
  `vh mirror info` on both servers says how many changes the new core never received; `vh mirror resync` on the old
  one brings it back, keeping those changes as held changes. If both servers took over while cut off, both stay
  read-only until you pick the one to keep. Detaching either server's copy ends a take over cleanly
  on both.

- **Ending a mirror.** `vh mirror cancel <vault>` ends it from either side at any step of a start; on the core it ends
  at once, and the other server is told (when it is reachable again, if it isn't now). By default the other server
  **keeps its copy** as an orphaned copy (read-only); `--remove-copy` asks it to remove the copy, which it does unless
  its link is set to keep the vaults this server removes (`vh mirror keep-removed <server> on`, off by default). A
  copy that was never completed is removed either way. A super admin removes an orphaned copy with `vh mirror cancel
  <vault>`; a live mirror is left with `vh mirror detach` instead.
- **Leaving a mirror with its files.** The server holding a copy can always walk away with it as an ordinary vault of
  its own: `vh mirror detach <vault> [--owner <user>]`, whatever state the copy is in (live, stopped, out of step,
  behind, or orphaned) and whether the core is reachable or not; nothing is asked of the core, which is told when it
  is next reachable and ends the mirror on its side. `--dry-run` (with `--json` to export) shows first what you would
  get: where the copy left the core's history, whether it was confirmed identical there, the changes made here not
  yet confirmed (they become ordinary changes), and every file whose contents never arrived. Those files stay listed,
  marked missing: opening one says so and never shows empty or wrong contents. Nothing is deleted on either server and
  no bucket is touched. The detached vault keeps the original's id and keys, so the two servers won't mirror it with
  each other again; `vh mirror list` lists it as detached, with a re-key recommended.
- **Detaching a copy instead.** `vh mirror detach <vault> --copy [--name <name>] [--owner <user>]` writes a new,
  separate vault from the copy and leaves the copy as it is (it keeps following its core, or stays read-only). The
  new vault has its own id and its own key, every folder, file and symlink with their modes and modification times,
  and none of the trash, versions, shares or access rules. It runs in the background (`--copy --status` shows how far
  it is, `--copy --cancel` stops it), needs room for a second copy (refused up front otherwise), lists exactly the
  files whose contents never arrived (they are left out), and ends with a complete vault or none.
- **Who may detach:** a super admin, or the new admin permission "Detach mirrored vaults" (`admin.mirror.detach`);
  both detaches are audited.
- **Deleting a mirrored vault.** On the core, `vh vault delete` asks what happens to the linked server's copy
  (`--mirror-copy remove` or `leave`, no default) and deletes the vault as usual. The mirror is kept, read-only, for
  the restore window (it says why and until when); restoring the vault lets it follow again, and only the purge ends
  it with your choice, which you can change until then. The other server still keeps its copy if it keeps the vaults
  this server removes. A copy held for another server is never deleted as a vault: detach it, or remove an orphaned
  one with `vh mirror cancel`.
- **Versions on the mirror, opt-in.** A mirror can keep versions of what its core replaces or deletes (`vh mirror
  versions <vault> on [--keep-last N] [--max-age-days D] [--quota-bytes B]`; off by default; 10 versions per file for
  30 days unless you say otherwise), a safeguard against an unintended deletion over there. They are the mirror's
  own, listed with `vh recovery list`, and restoring one is a change made on the mirror like any other.

- **Mirrored vaults in the web console.** Beside Linked servers, super admins get a **Mirrored vaults** tab with what
  `vh mirror` offers: every vault mirrored with another server, whether this server is its core or holds a copy, the
  state with its reason in plain words (live, first copy with its progress, read-only because the link is down,
  paused, diverged, expired, the core deleting it and when, switching, the old core replaced, both servers having
  taken over) and the changes held here; **Mirror a vault** (it asks you to confirm it's you, since the vault's keys
  go to the other server), the offers other servers make (accept or decline) and each linked server's settings
  (accept every vault it offers, keep the vaults it removes). A vault's page says what to do next, shows the
  server's own advice when it has some, and offers only the actions that fit: switch the core (and what the old core
  keeps), resync, take over as core (with what happens, the warning about changes the old core may hold, the vault's
  name typed and a confirmation that it's you), detach (with what it gives first: the files whose contents never
  arrived, the new owner, the vault's name typed), detach a copy (its progress, cancel and the files left out),
  versions kept on the mirror, ending a mirror or removing an orphaned copy, and the held changes (retry, discard,
  save the person's version).
- **Deleting a mirrored vault in the console** asks what happens to the copy on the other server, and explains that
  a copy held here can't be deleted as a vault.

- **Upgrading.** Migrations 157 and 160 to 170 add the tables, columns and database triggers linked servers and
  mirrored vaults use, and change no existing row: on a server that links nothing they stay empty (158 and 159 give
  every folder and symlink its permanent id, under "Folders and files"). Every change to a mirrored
  vault is recorded, on its core, in the order it was made; on other vaults a file operation costs one extra lookup
  (under 0.1 ms per write on the test machine), and web uploads' temporary staging files (`.upload-http-*.part`) are
  never recorded. A file's key rotation now takes its locks in a fixed order (no behaviour change). There is nothing
  to do before or after upgrading.
- Account names and emails stay unique among the accounts that sign in on this server. The accounts a linked server's
  people appear as (the owner of a vault it mirrors here, the author of a change) may share a name with a local one,
  and can never sign in, hold an admin role or a global vault policy here.

<!-- vl-release:entry version=1.26.2 -->
## 1.26.2 — Faster Vaulthalla upgrades on macOS

_Released 2026-11-24_

### macOS

- Upgrading or uninstalling the `vaulthalla-server` cask no longer spends about 25 seconds removing the previous
  version's files: they are deleted in batches instead of one at a time. The "Waiting for … to stop" message now
  appears only when a service really takes more than a couple of seconds to stop, instead of on almost every run.

<!-- vl-release:entry version=1.26.1 -->
## 1.26.1 — Connection health no longer warns about signed-in device sessions

_Released 2026-11-24_

### Health

- The "Unauthenticated websocket sessions are active" warning is gone. It was raised by the desktop app's own
  signed-in device sessions, which were miscounted as unauthenticated, so a node showed a warning whenever the
  app was looking at it. Device sessions are now counted on their own, and sockets that have not signed in yet
  are only reported when 20 or more of them pile up; the ones that never sign in are still closed after the
  unauthenticated timeout.

<!-- vl-release:entry version=1.26.0 -->
## 1.26.0 — Upstream sync that keeps running, vault read grants, and version retention on Backblaze B2

_Released 2026-11-24_

### Recovery

- **Backblaze B2: versioning off really is off, and provider versioning works.** Every Backblaze B2 bucket keeps
  every version of every file (and of every deleted one) unless a lifecycle rule removes them. Vaulthalla now sets
  that rule from the vault's recovery mode:

  - A bucket Vaulthalla creates on B2 keeps **only the latest version**: old versions are deleted a day after they
    are replaced or deleted.
  - `--mode provider-versioning --retention 30d` keeps them 30 days (any 1 to 36500, or `indefinite`), with the same
    cost disclosure as on AWS. Nothing has to propagate, and there is nothing to suspend on B2.
  - For an encrypted vault the rule covers only its files (`o/`), never `.vaulthalla/`, where its manifest keeps
    older roots as versions. A `--no-encrypt` vault's rule covers the whole bucket.
  - Rules other applications set are kept as they are, and `vh vault recovery status --refresh` shows Vaulthalla's
    rule, the others, and a warning when one of them deletes sooner.

  **Buckets created by 1.25.0 keep every version until you choose.** Run one of these per vault (on the server; the
  web console asks for a step-up, agents can't run them because they delete history):

  ```bash
  vh vault recovery status <vault> --refresh
  vh vault recovery set <vault> --mode off --accept-retention-shortening          # keep only the latest version
  vh vault recovery set <vault> --mode provider-versioning --retention 30d \
      --yes --accept-unpriced --accept-retention-shortening                       # keep 30 days of history
  ```

  The vault's API key must be enabled for provider administration and have Backblaze's `writeBuckets` capability.
  `vh vault recovery suspend` is refused on B2: use `--mode off`.

- **S3 gateway upstream profiles take a versioning default.** `vh s3-gateway upstream create|update <profile>
  --versioning off|<N>d|indefinite --accept-versioning` sets what every bucket created through the profile keeps;
  without it, buckets keep only the latest version. Only Backblaze B2 profiles accept anything but `off`. A change
  applies to buckets created afterwards.

- **Shortening provider retention now asks for a step-up** in the web console (data.destroy), on AWS S3 as on
  Backblaze B2, like `vh upstream lifecycle` already did. The `vh` CLI on the server is unchanged; agents are refused.

### Sync

- **Upstream sync no longer hangs when several vaults are due at once.** In every release up to and including
  1.25.0, a sync pass and the uploads, downloads and deletes it waits for ran on one pool of threads (6 on a 12-core
  host). When about six passes were due together, which happens on every service start with enough S3 vaults, each
  thread held a pass waiting for operations that could never start, and sync stopped for good until a restart (which
  hung again). Stopping the service then logged `Future failed: std::future_error: Broken promise` and
  `N async sync operation(s) failed`. Passes now run on threads of their own (`sync.max_concurrent_passes`, default
  4), and their operations on `sync.worker_threads` threads, one per CPU core by default (12 on a 12-core host).
- **A failed, stalled or interrupted pass no longer stops a vault from syncing.** Only a successful pass used to
  schedule the next one; after an error, a request-budget stall or an exception (some left the vault answering "already
  running" to every trigger), the vault never synced again until a manual sync or a restart. Now a stalled pass runs
  again after the vault's interval, and a failed one after the interval, doubling with each further failure up to an
  hour (or the interval, if longer); a success resets it. A failing step ends the pass instead of running the next
  steps on top of it.
- **One failed upload no longer throws away the others.** The uploads and remote deletes that succeeded are recorded
  even when another operation of the pass failed, so the next pass retries only the failures instead of uploading
  everything again.
- **A vault with more to upload than its request budget allows now catches up.** A pass stopped by its S3 request
  budget (for example 1,000 PUTs with 1,984 files waiting) used to record none of the uploads it had made, so every
  pass started over with the same files, adding a new version of each on a versioned bucket. Each pass now keeps what
  it uploaded and the next one continues with the rest. Operations the budget refused are reported once, as a stall
  with the budget's reason, instead of one error per file.
- **Mirrored vaults stop uploading everything again on every pass.** A vault with strategy `mirror` and conflict
  policy `keep_local` in the transparent or encrypted path layout (such as the buckets the S3 gateway creates
  through an upstream profile with those settings) planned an upload of every file on every pass, even when the bucket already held
  exactly that content: a few GB every interval, and a new version of every object on buckets that keep versions.
  `keep_remote` mirrors downloaded every file the same way. Vaults in the encrypted opaque layout were not affected.
  A file is now transferred only when it is new or its content changed. Nothing to do after upgrading: the first
  pass recognises what the bucket already holds from what the server recorded when it uploaded it, uploads nothing
  that is already there, and no reconciliation or extra requests are needed. On buckets that keep versions, the
  extra versions earlier passes created stay until the bucket's lifecycle rules remove them.
- **Large passes are recorded.** A pass that moved more than 2 GiB failed to save its statistics (`value "…" is out
  of range for type integer`), and its vault then refused every later pass until a restart.
- **`database.pool_size` is used.** It was read and ignored: every install ran with 4 database connections, and
  concurrent sync passes timed out waiting for one (`Timed out after 30000ms waiting for a database connection (all 4
  pool connections in use)`), partly because a directory listing held one connection while it waited for a second.
  Listings use one connection now, the configured size is honoured (kept within 4 to 256, with a warning otherwise),
  and the default for new installs is 24. The server warns at startup when the pool is smaller than
  `sync.worker_threads` + `sync.max_concurrent_passes`.
- **`vh vault sync info` shows the real last sync and last success times** instead of 1970-01-01.

After upgrading: an existing `config.yaml` keeps its `database.pool_size` (10 on most installs). With the new sync
defaults on a 12-core host the server then warns that 10 is below 16; raise it to 24 (PostgreSQL's `max_connections`
permitting) and restart. `sync.worker_threads` and `sync.max_concurrent_passes` are optional and are read at startup.

### Vaults

- **Vault read grants for backup orchestrators.** `vh vault read-grant issue <vault> --recipient <fingerprint>` creates
  a read-only S3 gateway credential for one vault and, for a Backblaze B2 vault whose objects are stored readable, a
  read-only B2 application key restricted to its bucket (`listBuckets`, `listFiles`, `readFiles`). Both come back in
  one document, only as an OpenPGP message encrypted to a public key a super admin pinned by its fingerprint, so a
  recovery tool can read the vault through the gateway, or straight from the bucket if this server is lost, without
  any person, agent or log seeing the secrets:

  ```bash
  vh vault read-grant recipient add --fingerprint A6A1752984DFB0DB38DD235D2096C49D7A8F000A \
    --keyserver https://keys.valkyrianlabs.com --label Sentinel
  vh vault read-grant issue finance --recipient A6A1752984DFB0DB38DD235D2096C49D7A8F000A --json
  vh vault read-grant list --vault finance
  vh vault read-grant revoke <grant>
  ```

  Issuing needs the new vault permission `vault.sync.action.read_grants` (no built-in role has it; add it to a vault
  role) and no step-up. A local vault, or one that encrypts its objects upstream, gets a gateway-only grant with
  `--gateway-only`. At most `vaults.read_grants.max_per_vault` (default 4) grants per vault; `revoke` deletes both
  credentials and retries until the provider has deleted its key. AWS S3 and Cloudflare R2 upstream keys are not
  supported yet. Set `vaults.read_grants.gateway_endpoint` to the gateway's public HTTPS URL. The package now depends
  on `gpg` (macOS: Homebrew `gnupg`). See [Vault Read Grants](/vaults/read-grants).

<!-- vl-release:entry version=1.25.0 -->
## 1.25.0 — Upstream profiles for S3 gateway buckets, Backblaze B2 bucket administration, and gateway listing fixes

_Released 2026-11-24_

### Upstream buckets

- **Backblaze B2 accounts can be administered.** Provider administration, until now for AWS S3 and Cloudflare R2
  credentials, also works for a Backblaze B2 application key whose endpoint is the account's S3 endpoint
  (`https://s3.<region>.backblazeb2.com`). After `vh upstream admin enable <api-key>`, Vaulthalla lists the account's
  buckets (`vh upstream buckets`), inspects them, runs the adoption check, and creates or adopts a bucket together
  with a vault: `vh vault create <name> --s3 --api-key <key> --bucket-mode create|adopt`, or **Create a new bucket**
  in the web console. Detach and cleanup work as on the other providers; cleanup deletes every object version, which
  B2 requires before a bucket can go.
  - New B2 buckets are private and are created in the account's own region (the one in the endpoint); another
    region is refused.
  - B2 bucket names have 6 to 63 characters, can't start with `b2-`, and are shared by every Backblaze account. The
    length and prefix are checked before anything is sent, and a name another account holds is reported as taken
    (on AWS S3 too) instead of pointing at adoption.
  - Backblaze's S3-compatible API has no lifecycle or event-notification calls, and B2 buckets are always versioned.
    `vh upstream admin status <api-key> --probe` lists `lifecycle`, `versioning` and the `events` capabilities as
    missing for a B2 key, `vh upstream lifecycle` and `--abort-multipart-days` are refused with that reason, and
    event-driven sync stays AWS S3 and Cloudflare R2 only. Set B2 lifecycle rules in the Backblaze console.
  - The application key must be a standard key (not the master key) with access to all buckets.
  - A credential for a B2 S3 endpoint must use the `backblaze-b2` provider: saving one under another provider is
    refused, as for AWS and R2 endpoints. Protection locks on B2 buckets follow the endpoint, and the upgrade moves
    existing locks and bucket records to the new identity so that every lock keeps applying.
  - A credential that managed storage issued for a vault can't be turned into an administrative one.

See [Managed Upstream Buckets](/vaults/upstream-buckets#backblaze-b2).

### S3 gateway

- **Bucket configuration calls get real answers, and never create or delete a bucket.** Every bucket request with a
  subresource the gateway did not handle was taken for something else. A GET such as `get_bucket_versioning`,
  `get_bucket_lifecycle_configuration` or `get_bucket_location` was answered with a key listing, which clients read as
  an empty, successful answer, and `list_object_versions` listed no versions for a bucket full of objects. A PUT such as
  `put_bucket_versioning` was CreateBucket: it reported success without changing anything, and created the bucket when
  it did not exist. A DELETE such as `delete_bucket_lifecycle` or `delete_bucket_policy` was DeleteBucket and deleted
  the bucket when it was empty.
- Now a GET answers what S3 answers for a bucket that never had the feature configured: `?location` and `?versioning`
  answer an empty `LocationConstraint` (us-east-1) and `VersioningConfiguration` (never enabled), `?lifecycle`,
  `?policy`, `?cors`, `?tagging`, `?encryption`, `?object-lock`, `?website`, `?replication`, `?publicAccessBlock` and
  `?ownershipControls` answer their S3 "not found" errors, and ListObjectVersions (`?versions`), `?acl`,
  `?policyStatus` and any subresource the gateway does not know answer `NotImplemented`. Every PUT, DELETE or POST
  of a configuration answers `NotImplemented` and changes nothing. These calls are authorized as a listing of the
  bucket is. The full table is in the S3 gateway semantics page.

Nothing to do after upgrading. A tool that relied on `put_bucket_versioning` or a similar call appearing to succeed
now sees `NotImplemented`, which is what the gateway has always done: it never kept bucket configuration.

- **Listings of more than one page work with every S3 client.** The continuation token of ListObjectsV2 was the last
  key, percent-encoded whenever the client asked for `EncodingType=url`, which boto3, the AWS CLI and most SDKs always
  do. Clients send a token back untouched, so the second request listed the first page again: boto3 stopped with
  "The same next token was received twice", and no bucket with more than 1,000 keys (or any listing with a smaller
  page size) could be listed. The token is now opaque and never encoded. A token the gateway did not issue is refused
  with `InvalidArgument`; a listing in flight across the upgrade starts over.
- **Keys are listed in S3's order.** Listings followed the locale of the PostgreSQL cluster (`big.bin` before
  `big-single.bin`, case mixed together). They are now in ascending UTF-8 byte order on every install, and
  `start-after`, `marker` and continuation tokens resume with the same comparison, so paging can't skip or repeat a
  key. Tools that merge or diff listings by comparing keys (sync and backup clients) get what they expect. In-progress
  multipart uploads list in the same order.
- **ListObjects (v1) pages.** A bucket GET without `list-type=2` now answers as ListObjects: it honors `marker` and
  returns `Marker` and `NextMarker`. It used to answer in the ListObjectsV2 shape and ignore `marker`, so a v1 client
  never got past the first page.
- **`start-after` with a delimiter** lists the common prefix that the named key lies in when keys after it remain
  there, as S3 does, and the answer echoes `StartAfter` and `ContinuationToken`.

Nothing to do after upgrading. Clients that paged with `start-after` to work around the token keep working.

- **A bucket an S3 client creates can live in a provider account.** Until now a `CreateBucket` through the gateway
  always made a local vault. An *upstream profile* names a provider credential and the settings of the vault to
  create: upstream encryption on or off, the sync strategy, the conflict policy and an optional prefix for the
  upstream bucket's name. A gateway credential that uses a profile gets, for every bucket it creates, a new bucket
  in that provider account (AWS S3, Cloudflare R2 or Backblaze B2), an S3 vault over it with the profile's settings,
  and the gateway bucket bound to that vault:

  ```bash
  vh s3-gateway upstream create vl-b2 --api-key b2-main --no-encrypt --sync-strategy mirror --on-sync-conflict keep_local
  vh s3-gateway creds scope backup set --upstream vl-b2
  vh s3-gateway creds scope backup show
  ```

  In the web console: the **Upstream** tab of the S3 gateway page, and **New buckets** on a key.
  - A credential with no upstream setting keeps creating local vaults; nothing changes for existing credentials.
  - An existing bucket is never taken over. Your own bucket of that name is used only while it is empty; one that
    holds objects, or a name another account holds, fails the `CreateBucket` with `409 BucketAlreadyExists`. A
    provider failure is `503`. A refused `CreateBucket` never falls back to a local vault.
  - A client can pick a profile per request by sending its name as the region: in
    `CreateBucketConfiguration.LocationConstraint`, or as the region it signs with. `LocationConstraint=local` forces
    a local vault; real regions, which most clients send by default, select nothing. A request can only name the
    credential's own profile or one on its allowlist (`creds scope <credential> set --allow-upstream <profile>`), so
    one key can reach several provider accounts and no others; anything else is `403 AccessDenied`.
  - `s3_gateway.default_upstream_profile` sets a server default, used only by credentials set to
    `--upstream server-default`.
  - A profile's changed sync strategy or conflict policy also applies to the buckets already created from it, unless
    `s3_gateway.reapply_upstream_profile_changes` is off or the credential says otherwise (`--reapply off`).
  - Pointing a credential at a profile needs management of the credential plus `admin.upstream.provision` and
    permission to use the provider credential, for whoever makes the change and for the credential's principal; the
    principal is checked again on every `CreateBucket`.
  - A provider credential can't be deleted while a profile uses it.

  See [Upstream Profiles](/s3-gateway/buckets#upstream-profiles).
- The `remote_cache` and `remote_proxy` bucket modes are documented as what they are: whether the gateway keeps a
  local copy of an object it fetched for a read. How a vault and its upstream bucket are kept in step is the vault's
  sync strategy, whatever the mode.

<!-- vl-release:entry version=1.24.1 -->
## 1.24.1 — macOS package for 1.24

_Released 2026-11-23_

- **The macOS package for 1.24 is available.** 1.24.0 shipped for Linux only: its macOS installer failed to build,
  because one source file relied on another file in the same build group for a declaration it needed, and new files
  in 1.24 moved it to a group of its own. This release publishes the 1.24 macOS package. It contains no other changes
  from 1.24.0.

<!-- vl-release:entry version=1.24.0 -->
## 1.24.0 — Scoped devices, and S3 gateway keys from Desktop

_Released 2026-11-23_

### S3 gateway

- **Vaulthalla Desktop can create, rotate and delete S3 gateway keys.** A paired Mac with full access no longer gets
  "approve it on this device or in the web console" for gateway keys: its device key already proves who it is, so
  your account's permissions are the only check, as for any other action you take in Desktop. The same applies to
  the other `secrets` operations (provider credentials). Scoped devices, devices reached through the relay and AI
  apps still can't do these, and the web console still asks for a step-up. Each one is recorded in the audit trail.
- **HEAD errors no longer carry a body.** A `HEAD` that failed (a missing key, for example) answered with an XML
  error body, which clients that keep the connection open (rclone, Go's HTTP client) read as the answer to their
  next request. It now answers with the status and `x-amz-request-id` only, as S3 does.

### AI apps

- **The MCP server shows its logo.** AI apps on the newest MCP revision now see Vaulthalla's icon, a short
  description and the website when they connect (`vh mcp` and paired devices).

### Devices

- **Paired devices can have limited access.** When you approve a pairing (in the console's pairing dialog or with
  `vh device approve --scope read|write`), you can now limit the device to reading, or to reading and changing, within
  your account's rights; a device can also ask for less when it pairs. `vh device list` and the console's device list
  show each device's access, and `vh device scope <device> <scope>` changes it (giving more access asks for
  confirmation). A limited device can't pair or approve other devices, back up or import vault keys, or manage remote
  connectors. Every existing pairing keeps full access. Vaulthalla Desktop support for choosing a scope for the AI apps
  it pairs comes in its own release.
- **Every scoped device is accountable in the audit trail.** The trail records the access a device asked for and was
  given, every change to it, the scope each of its actions ran under and every request its scope refused.
  `vh audit list --device <n>` shows one device's history, and `vh device scopes` lists exactly what each scope allows.

<!-- vl-release:entry version=1.23.0 -->
## 1.23.0 — Backblaze B2 support, and remotes you can attach, detach and limit

_Released 2026-11-22_

### Cloud storage

- **Give a local vault a bucket.** A vault created as a local vault can now become an S3/R2 vault in place:
  `vh vault remote attach <vault> --api-key <key> --bucket <name>`. The vault keeps its ID, keys, permissions, shares
  and files; its content is uploaded as encrypted objects under opaque names, and it then syncs like any S3/R2 vault.
  - The vault stays local and in use while the upload runs in the background, and the upload continues after a
    restart. Files that change meanwhile are sent again. Every object is verified, the vault's encrypted manifest is
    published and read back from the bucket, and only then does the vault switch to its bucket in one step. It starts
    in the `cache` sync strategy with every file still on disk.
  - The attach is refused, with the vault unchanged, unless the bucket is empty (every object version and delete
    marker counts) and unused by another vault, the bucket can hold the manifest (it is probed first), the vault holds
    no content in the legacy format (`vh vault format status`), no key rotation or salvage is running, and the vault
    has recovery material that doesn't depend on this server: a recovery recipient or an export of its current key.
  - `vh vault remote status <vault>` shows the state, the progress with the rate and the time left, the cost estimate
    and the last error; `vh status` shows a failed attach as degraded. The cost is checked against the price budget
    first (`--accept-unpriced` when the provider can't be priced).
  - If anything fails before the switch, the vault is still local and nothing of it changed: run the command again
    with the same API key and bucket to resume, or `vh vault remote abort <vault> --confirm <vault name>` to delete
    what was uploaded (only what the attach wrote, each object by its recorded version) and free the bucket.
  - A key rotation asked for during an attach waits until it has ended. Snapshots and local versions from before the
    attach stay local recovery points; the bucket's history starts with the attach. A gateway bucket bound to the
    vault serves it as a cached remote afterwards.
  - Attaching a bucket is decided by a person: agents can read the status but can't start an attach. From the web
    console and paired devices, attach and abort ask for a fresh sign-in confirmation (step-up).
  - `vaults.remote_attach.max_passes` (default 3) in `config.yaml` bounds how often changed files are sent again
    before the switch.
- **Recovery recipients on local vaults.** `vh vault keys recipient add` now works on a local vault. A local vault
  has no bucket, so its key envelopes are kept in the server's database; they restore its keys on the same host
  (`vh vault keys import --recovery-kit`) and are copied into the bucket when one is attached. They don't replace a
  backup of a local vault, whose files exist only on this server's disk.

- **Backblaze B2: a late manifest upload no longer stops sync.** Backblaze orders the versions of an object by when
  their upload started, not when it finished. A manifest upload whose answer was lost and that Backblaze completed
  late used to stop the vault's sync with `order_violation`; the server now recognises it as its own earlier attempt
  and removes it. If you restore a vault on Backblaze to another server, stop the old server first: one server
  writes a vault on such a bucket.
- **Uploads that hang no longer hold a sync pass.** Small uploads (the encrypted manifest, envelopes, files sent in
  one request) give up after 30 s without a connection or 60 s without progress, and the manifest's root after 60 s
  in all.

- **Backblaze B2 and other buckets without conditional writes.** Some writes must never overwrite another writer's
  object, and Vaulthalla sends them with `If-None-Match` / `If-Match`. Backblaze B2 refuses those headers
  (`501 NotImplemented`), so until now every sync pass of a vault on B2 that changed anything ended in an error,
  enrolling a recovery recipient there failed, and encrypting vaults with opaque storage couldn't keep their encrypted
  manifest (file names and folders) on B2 at all. Vaulthalla now probes each bucket once, when a vault is created on
  it or moved to it (existing vaults the first time they need it after the upgrade), and records what it supports.
  `vh vault storage probe <vault>` probes it again and shows the result; the probe writes a few bytes under
  `.vaulthalla/probe/` and deletes them.
  - On a bucket that keeps object versions (B2 keeps every version by default) every kind of vault works: without
    upstream encryption, encrypting from before release 1.22, and encrypting with opaque storage. An opaque vault's
    encrypted manifest root is written as a new version of `.vaulthalla/root`, and the server lists the root's versions
    once per publish to confirm that its version is the one that counts. That is one listing request more per publish
    than on AWS S3 or Cloudflare R2; a pass that changes nothing still costs one HEAD. Restarts, `vh vault recover`,
    recovery recipients, key rotation and `vh vault migrate-layout` work there.
  - Keep every version under `.vaulthalla/` on such a bucket: Vaulthalla removes the root and segment versions it no
    longer needs itself. A lifecycle rule that deletes old versions there can make the vault refuse its manifest.
  - A bucket with neither conditional writes nor versions can't hold an opaque vault's manifest: creating or moving
    an encrypting vault there is refused (`bucket_capability_insufficient`); an existing one keeps uploading files, its
    sync stops with `manifest_publish_unsupported`, and `vh status` shows it as degraded.
  - AWS S3 and Cloudflare R2 support conditional writes: nothing changes for them beyond the one probe.
  - A bucket probed as supporting conditional writes that later refuses one is never written without the condition:
    its vault's sync stops with `bucket_capability_changed`, operators are notified once, and it resumes after
    `vh vault storage probe`.
- **Who may publish a vault's manifest.** The encrypted manifest's root now names the servers that may publish it.
  After `vh vault recover` on another server, the restored server takes the vault over; if the old server still runs,
  it stops publishing that vault's manifest and alerts its operators (`manifest_superseded`) instead of merging its
  older view into the restored vault. Two more alerts protect manifests on buckets without conditional writes:
  `manifest_order_violation` (the provider reordered the root's versions after the fact) and
  `manifest_publish_mode_mismatch` (another server published the root in the other mode). Each stops the vault's
  manifest publishing until an operator looks.

- **Limit what an S3/R2 vault may do with its bucket.** `vh vault remote access <vault> --set read-only|none|full`
  [--reason <text>]:
  - `read-only`: files are read and fetched from the bucket as before, but nothing is uploaded, deleted or published
    there. Sync passes are skipped (`skipped: remote read-only` in the sync history), changes made on the server are
    kept and go up with the first pass once access is full again, and key rotations wait.
  - `none`: no request goes to the bucket at all. Files with a local copy keep working; files without one fail as
    unavailable.
  - `vh vault remote status` shows the access, why and who set it; `vh status` and the health page report a
    read-only or unavailable remote as degraded. The setting survives restarts and is removed when the vault is
    detached. Agents can't change it.

- **Make an S3/R2 vault local again.** `vh vault remote detach <vault> --confirm <vault name>` turns an S3/R2 vault
  into a local vault in place, keeping its ID, keys, permissions, shares and files, with a full copy on this server.
  - In the background, every file without a local copy is fetched from the bucket (checked against the price
    budget), every local copy is verified, and the vault's recovery envelopes are copied from the bucket into the
    server's database. Only then does the vault switch, in one step; until then it stays an S3/R2 vault and syncs as
    before. Files that change meanwhile are checked again.
  - The bucket and every object in it are left as they are: a detach never writes to or deletes from the bucket.
    Earlier versions whose contents only the bucket holds, and trashed files without a local copy, stay in the
    bucket; the status counts them before the switch.
  - Refused, with the vault unchanged, while an attach, a layout migration, a key rotation or a salvage runs, while
    legacy content remains, while event-driven sync is on, or while sync conflicts are open.
  - If anything fails before the switch, run the command again to resume, or abort it with
    `vh vault remote abort <vault> --confirm <vault name>`. `vh vault remote status` follows it; `vh status` shows a
    failed detach as degraded.
  - Provider versioning as the recovery mode becomes local snapshots, and a gateway bucket bound to the vault serves
    it as a local bucket afterwards. Detaching is decided by a person: agents can't start it.
- **Remote storage in the web console.** Vault → Settings → Remote storage attaches a bucket to a local vault (choose
  a credential and an empty bucket), shows the progress, aborts or resumes it, and detaches the bucket from an S3/R2
  vault. Attaching, detaching and aborting ask for a step-up confirmation.

### Fixes

- **Restored vaults.** After `vh vault recover`, deleting files no longer fails with an I/O error (the restored files
  are counted in the filesystem's totals), empty folders the restore created can be moved, and the vault keeps its
  original creation time.
- **Modification times.** A file keeps its modification time when its content is fetched from the bucket.

### AI apps

- **Groundwork for remote AI connectors (`vh connector`).** A super admin can now set up how hosted AI apps (Claude,
  ChatGPT) and AI tools on other computers will be allowed to connect to this server: the switch and the public
  https address (`vh connector enable --url https://<host>`), the widest access a connection may get (read and change
  by default, `vh connector set --max-scope`), and clients registered by hand. Connected apps are listed and
  disconnected with `vh connector list` and `vh connector revoke`. Nothing answers remote sign-ins yet: the sign-in
  endpoints come in a later release, so switching it on today exposes nothing. Off by default; agents can never use
  these commands.

<!-- vl-release:entry version=1.22.2 -->
## 1.22.2 — macOS package for 1.22

_Released 2026-11-06_

- **The macOS package for 1.22 is available.** 1.22.1 shipped for Linux only, because the macOS installer's release
  check failed on virtual Macs. Those have no Secure Enclave, and since 1.22 the server refuses to keep secrets in
  plain files unless `secrets.allow_development_file_backend` is set (only the check was wrong; the server behaved as
  designed). This release publishes the 1.22 macOS package. It contains no other changes from 1.22.1.

<!-- vl-release:entry version=1.22.1 -->
## 1.22.1 — MFA for administrators, step-up confirmation, opaque S3 storage and customer-held recovery

_Released 2026-11-06_

- **HTTPS by default on Linux.** A new install (and an upgraded host still on the unmodified packaged site) serves
  the web console over HTTPS with a certificate generated for the host, and `http://` redirects to `https://`.
  Browsers ask you to accept that certificate once; `sudo vh setup nginx` prints its SHA-256 fingerprint to compare.
  The package renews it on upgrades, and `sudo vh setup local-tls` does so on demand. For a certificate browsers
  trust right away, use `vh setup nginx --certbot` (now with HSTS) or `--certbot-dns-cloudflare`. A host behind
  another TLS terminator keeps plain HTTP with `vh setup nginx --plain-http`. A site you edited, or one
  `vh setup nginx` generated without a certificate, isn't changed on upgrade; the upgrade prints a reminder.
- The console and its file lanes now send `X-Content-Type-Options`, `Referrer-Policy: no-referrer` (share links
  carry their token in the address), `X-Frame-Options: DENY` and `frame-ancestors 'none'`.
- The web socket refuses connections opened by pages on other sites. If you serve the console from a different host
  than the daemon, list it under `websocket_server.allowed_origins`.
- **The S3 gateway now listens on loopback by default** (`127.0.0.1:39000`), and a config without a `host` setting
  never binds every interface. Remote S3 clients use the HTTPS S3 hostname (`vh setup nginx --s3-domain` or Caddy).
  Existing `config.yaml` files keep their settings.

- **Files in use are no longer stored as plaintext.** While a file is open through the mounted filesystem, and while
  an upload or `vh fs put` is in flight, its working copy on disk is now encrypted with a key that exists only in the
  daemon's memory and changes every time the daemon starts. Nothing a crash or power loss leaves behind can be read,
  and the next start deletes it.
- **If a change can't be saved back to its vault**, the daemon now keeps it (encrypted) and retries every minute, on
  the next save or close of the file, and once more when it shuts down; reopening the file shows the change, and a
  file deleted in the meantime comes back as a new file where it was. The log says when that happens and when it
  succeeds. **The trade-off:** such a change lives only as long as the daemon process. If the daemon stops before a
  retry succeeds, or crashes, the change is lost, and the log names how many files were affected at shutdown or at
  the next start. Earlier versions kept these changes in plaintext in `/var/lib/vaulthalla/.fuse-plaintext/unsaved/`
  across restarts; if you see a log warning that plaintext files are still there, recover what you need from them
  and delete them (the upgrade never deletes them).

- **Clearer wording about upstream encryption.** The console, the docs and the README now say exactly what an S3/R2
  vault with upstream encryption protects: file contents are encrypted before upload, while file and folder names are
  visible to your storage provider. The Encryption page adds a table of who can read what for local and S3/R2 vaults
  and states that a vault can't be restored from its bucket alone.

- **Groundwork for provider-blind storage.** Every vault and every file now gets a permanent random identifier, and
  each S3/R2 vault records its storage layout. `vh vault info` shows both, and the vault details the API returns
  include the layout: encrypting vaults report `path (v0)` (encrypted objects under their file paths, as before) and
  the others `transparent`. The layout follows the vault's upstream encryption setting; there is nothing to choose.
  Nothing changes in your buckets: object names, contents and sync behave exactly as before. The upgrade assigns the
  identifiers to existing vaults and files once, in the same database transaction as the schema change.

- **New file content is stored in an authenticated, chunked format (VHF1).** Every file written from this release
  on (saves through the mount, web and device uploads, resumable uploads, the S3 gateway, restores, sync downloads and
  key rotation) is sealed in VHF1: a 120-byte authenticated header that names the vault and the file's generation,
  then 64 KiB AES-256-GCM chunks, each authenticated with its position and with whether it is the last one. Truncated,
  reordered, spliced or swapped content is refused instead of served, and partial reads (video seeking, previews,
  downloads with a range, `preview.media.remote: ranged`) now authenticate every byte they return. Uploaded objects
  of encrypting S3/R2 vaults are the same bytes: still one object per file version (multipart is only transport, never
  one object per chunk), about 0.025 % larger for big files and 120 bytes larger for small ones; an empty file is a
  136-byte object.
- **Existing content keeps reading normally.** Files, local versions and snapshots written by earlier releases are
  converted to VHF1 in the background after the upgrade (see "Existing files and recovery points are converted to
  VHF1"); bucket objects of existing encrypted S3/R2 vaults keep their format until the layout migration of a later
  release. A later release retires the old format (#376). A resumable upload that was in progress during the upgrade
  finishes in the format it started in.
- The upgrade adds a generated `content_format` column to the file and recovery tables (one table rewrite); it changes
  no data.

- **Very large uploads to S3 and R2 no longer stop at about 48.8 GiB.** Multipart uploads now grow their part size
  with the object (5 MiB parts up to 48.8 GiB, larger parts above), so a single file can use the provider's full
  object size within the 10,000-part limit. Smaller uploads are unchanged.

- **Existing files and recovery points are converted to VHF1 in the background.** After the upgrade, the daemon
  re-seals every file, snapshot, local version and upstream backlog entry still stored in the legacy encryption format
  as VHF1, under the key version it already had: no key is rotated, and generations kept under a retired key stay
  under it. Each item is verified before its old form is removed (the old authentication tag over the whole file,
  then the new file read back in full with a matching plaintext digest), no plaintext is written to disk, and a crash
  at any point leaves everything readable and the conversion resumes. A snapshot that shares a file's bytes is
  converted once, with the file. The conversion pauses during a key rotation or salvage, is rate-limited
  (`vaults.format_conversion`: 32 MiB/s and 25 % of one CPU core by default), and `vh vault format status all` shows
  what is left per vault in items and bytes. S3/R2 vaults with upstream encryption convert their live files together
  with the bucket's layout migration in a later release; their recovery points convert now. Nothing needs to be done:
  converted files read exactly as before. The legacy format is retired in a later release (#376), which will refuse
  to install while anything legacy is left.

### Before you upgrade

- **Administrators must use a second factor.** Under the default `admins` policy, the super admin and every account
  whose role can change accounts, roles, settings or encryption keys must sign in with a passkey or an authenticator
  app. Their password-only sessions end at the first request after the upgrade, and the next sign-in walks them
  through setting one up. Passkeys need the console on a host name, not an IP address; an authenticator app works
  anywhere. Keep the recovery codes it shows you.
- **Sensitive actions ask you to confirm again.** Key export and import, account and role changes, secrets,
  settings and destructive actions need a fresh passkey or password-and-code confirmation in the console. `vh` on the
  server itself is unaffected.
- **Vaulthalla Desktop:** already-paired Macs keep syncing and backing up keys without prompts. Key import and vault
  removal started from Desktop are refused until Desktop supports device approvals; do them in the console or with
  `vh`.
- **Health may show `recovery_material_missing`.** An encrypted S3/R2 vault without a recovery recipient or a
  current key export now marks the node degraded until you add one (`vh vault keys recipient add`) or export its
  keys (`vh vault keys export`).
- **New encrypting S3/R2 vaults use the opaque layout** (no file names, paths or metadata visible to the provider).
  Existing vaults keep their layout until you move them with `vh vault migrate-layout <vault>`, which converts and
  verifies everything before cutover and removes the old objects only after a waiting period.
- **Local content converts in the background** to the authenticated VHF1 format after the upgrade, rate-limited;
  `vh vault format status all` shows progress.
- **Back up before upgrading,** as always: this release adds database migrations 117 to 131. To restore onto a new
  host later, keep the state directory or the exports from `vh secret export` (including `mfa-seal` and
  `mfa-pepper`).

### Also in this release

- Uploading a file of 5 MiB or more to an S3 or R2 vault could fail partway (a timeout, a SlowDown, a dropped
  connection) and still be treated as uploaded. Vaulthalla cancelled the incomplete upload at the provider but then
  carried on as if the file had arrived, so the bucket could be missing a file that the vault showed as synced. A
  failed part now fails the upload, and the file stays pending for the next sync pass.
- The installation guide now opens with an optional "Don't Trust Vaulthalla. Verify It." step. It shows how to
  clone the source and have your own AI coding agent audit it before you install, using the read-only prompt in
  `SECURITY_AUDIT_PROMPT.md`. The audit runs entirely on your side: nothing in Vaulthalla starts it or sends
  anything to Valkyrian Labs.
- Vaulthalla now starts its web console and HTTP listeners on hosts without outbound internet access. Until now
  the daemon downloaded password lists from GitHub every time it started, and on an offline, firewalled or
  air-gapped host that download failed and the web console and Desktop's HTTP lanes never came up. The lists now
  ship in the package (`/usr/share/vaulthalla/password-lists`) and change only with a release.
- Setting a password no longer fails when the server can't reach the Have I Been Pwned breach check. The check
  gives up after a few seconds, the bundled lists and the password rules decide, and the server log notes it. A
  password the service reports as breached is still refused.
- The access-token lifetime set in `config.yaml` (`auth.access_token_expiry_minutes`) now takes effect. The
  daemon was reading a different key, so a changed value was ignored and tokens always lasted 60 minutes.
  Configs that use the older `token_expiry_minutes` keep working, and the daemon logs a note to rename it.
- The sign-in cookie now lasts as long as `auth.refresh_token_expiry_days`. It was fixed at 7 days.
- Contributor docs: a security-first compatibility policy (`docs/contributors/compatibility-policy.md`). Security
  and recoverability of customer data take precedence over backward compatibility. Breaking changes are allowed
  where they remove a real risk, but never at the cost of data, keys or recovery material.
- The web console now signs you out after 30 minutes without use. Only keyboard, pointer and scroll input counts,
  so a tab left open in the background doesn't keep the session alive. After an idle sign-out, reloading the
  page shows the sign-in screen instead of signing you back in from the saved session. Change or turn off
  (`0`) the timeout with `services.connection_lifecycle_manager.idle_timeout_minutes` or under Settings →
  Services → Connections. Vaulthalla Desktop and share links aren't affected.
- Share links are now verified with a key that is sealed under the server's master key, like vault keys,
  instead of being stored in the database in readable form. The first start converts the existing key, so every
  existing link keeps working. **Downgrading to an earlier release after this one makes existing share links stop
  working** (they need to be created again). Share links also need the master key to be restored with a backup;
  see "Backup and recovery".
- Email-verified share links now work. Vaulthalla emails the 6-digit code to the address the visitor enters, if
  that address is on the link's list, through the email provider set up under `vh email` (Resend or SES). Until
  now no code was ever sent, so these links couldn't be opened. Every address gets the same reply, and the email
  contains only the code, with no file or folder names. Without email set up, Vaulthalla refuses to create
  email-verified links instead of making links nobody can open.
- A failed sign-in now always shows "Invalid username or password". The console used to say whether the account
  existed, was deactivated, or had a different password, which let anyone check which usernames exist. The exact
  reason is still in the server log.

### S3 gateway

- MinIO `mc` and the AWS Java SDK can now upload to the gateway over plain HTTP, for example to the direct listener
  at `http://127.0.0.1:39000`. Over HTTP these clients sign every chunk of the upload. The gateway checks each chunk
  against the one before it as the data arrives. It stores nothing until the whole upload has verified, so a chunk
  that is altered, missing or out of order fails the upload with `SignatureDoesNotMatch` and leaves any existing
  object untouched. Signed trailing checksums are verified too. `docs/s3-gateway/clients.md` lists the signing modes
  each client uses.
- An upload whose `aws-chunked` body is cut short or malformed now gets an S3 error: `IncompleteBody`, or
  `InvalidRequest` for bad framing or a chunk over 16 MiB. The gateway used to close the connection without answering.
- The S3 gateway checks request signatures with vl-sigv4, Valkyrian Labs' shared AWS Signature Version 4 library.
  AWS CLI, boto3, rclone and MinIO mc requests, presigned URLs included, are accepted exactly as before.
- Refused requests now carry the error code AWS S3 would send, so clients report the real cause instead of a
  signature mismatch: `RequestTimeTooSkewed` when the client's clock is off by more than 15 minutes (SDKs that correct
  their clock react to it), `InvalidAccessKeyId` for an unknown, disabled or expired gateway key,
  `AuthorizationHeaderMalformed` or `AuthorizationQueryParametersError` (HTTP 400) for a malformed signature,
  `XAmzContentSHA256Mismatch` when the body doesn't match its declared hash, and `AccessDenied` for an unsigned request
  or an expired presigned URL. A wrong secret is still `SignatureDoesNotMatch`.
- Requests that break SigV4 rules AWS S3 enforces are now refused too: an unsigned `Host` header, a credential date
  that differs from the request date, a presigned URL with `X-Amz-Expires=0` (it used to never expire), and a
  presigned URL that also carries an `Authorization` header. No client that works with AWS sends these.
- Requests whose credentials don't check out no longer cause a credential lookup: a request with a bad date, a stale
  timestamp or a mismatched body is refused before the gateway reads or decrypts any key.

### Under the hood

- Requests to S3, R2, SQS and STS for bucket administration, event notifications, full bucket listings and
  file-version recovery are now signed by vl-sigv4, Valkyrian Labs' shared AWS Signature Version 4 library, instead
  of a copy inside Vaulthalla. The signed requests are byte-for-byte the same, so nothing changes for providers or
  keys.
- Operator email sent through Amazon SES is signed by vl-sigv4 too. The requests are the same as before, so SES
  credentials and settings need no change.
  An SES endpoint configured with a path (an SES proxy such as `https://proxy.example.com/aws`) now works: sends
  through it used to fail with a signature mismatch because the path was left out of the signature.
- The everyday traffic of S3 and R2 vaults (uploads, downloads, listings, deletes, multipart uploads) is signed by
  vl-sigv4 as well, so all of Vaulthalla's AWS request signing now goes through that one library. The requests are
  the same as before. One rare failure is gone: a request signed at the very moment UTC midnight passed could carry
  two different dates and be refused by the provider; both dates now come from the same instant.

### Security

- **Tamper-evident audit trail.**
  - Every audit event is stored in the database as a link in a SHA-256 hash chain.
  - The server signs the end of the chain every 15 minutes and at shutdown, with its Ed25519 attestation key, and writes each signed head to `audit.log` (and syslog), so changed, inserted, reordered or removed events are detectable.
  - Review the trail in the console under **System › Audit trail**, or with `vh audit list|verify|export`. All of these need the **view audits** permission and are themselves recorded.
  - An export verifies offline with `tools/audit/verify_export.py`.
- **More events are recorded.**
  - Sign-ins (successful and refused, with the reason and address), sign-outs and idle sign-outs.
  - Password changes, role, assignment, override and group changes, and S3 gateway credential changes.
  - Deletes, renames, moves, copies and new folders from the web console. Files are named by entry id, never by name.
- **Retention and forwarding.**
  - Audit events are kept six years by default (`auditing.trail.retention_days`, minimum 30), the HIPAA documentation retention period.
  - `auditing.trail.syslog: true` also sends them to the local syslog for forwarding to a SIEM.
  - The unused `audit_log` table from early releases is removed. It was never written; any rows it held are kept as `audit_log_legacy`.

- **A lost master secret is never replaced silently.**
  - If the sealed secret that protects vault keys, provider API keys or S3 gateway credentials is missing while those records exist, Vaulthalla now refuses to generate a new one and says how to recover.
  - Before, it generated a new secret, which left every existing key undecryptable.
- **macOS: no silent fallback to unprotected files.**
  - Without a usable Secure Enclave, sealing refuses and health reports the backend as `unavailable`.
  - Breaking: a Mac that was running on the file fallback (an Intel Mac without T2, or a daemon outside launchd) must either move to a Mac with a Secure Enclave or set `secrets.allow_development_file_backend: true` in config.yaml. That setting is for development only. Existing secrets are kept as they are.
- **The sealing posture is visible.** `vh status`, health and the console show whether secrets are protected by `hardware` (a TPM or the Secure Enclave), `software` (swtpm) or `development` (files). The new `secrets.require_hardware: true` setting refuses anything but hardware sealing.

- **File names stay out of logs and URLs.**
  - `vaulthalla.log` and `audit.log` now name a file by its entry id (`entry 42`). A path with no entry yet appears as an opaque tag that is stable only while the daemon runs.
  - The new `logging.file_paths: full` setting adds vault paths back, for hosts that hold nothing sensitive.
  - The console addresses downloads and previews by entry id, so file names no longer reach web server access logs, proxies or browser history.
  - Breaking: scripts that read paths from `audit.log` must look them up by entry id (`vh fs`) or set `file_paths: full`.
- **Share links keep their token after `#`** (`https://host/share#vhs_…`). Browsers never send that part to the server or to other sites, so the token stays out of access logs and `Referer`. Links issued earlier keep working: they redirect once to the new form.
- **nginx access logs are redacted.** The Vaulthalla site (packaged, and generated by `vh setup nginx`) logs old `/share/<token>` paths as `/share/[redacted]`, replaces every query string with `?[redacted]`, and no longer logs `Referer`. Run `sudo vh setup nginx` to regenerate a site that `vh setup nginx` wrote before.

- **The S3 gateway no longer writes object data to disk as plaintext.**
  - Request bodies of streamed PUT and UploadPart requests are staged encrypted under a key that exists only in the daemon's memory, and deleted once the request is answered. Nothing a crash leaves behind can be read.
  - Multipart upload parts are stored encrypted under the vault's key, each bound to its vault, upload and part number, so an upload in progress can still be resumed after a restart or a vault key rotation. CompleteMultipartUpload streams the parts into the object without writing a plaintext copy.
  - A stored part that fails its integrity check makes CompleteMultipartUpload answer `InvalidPart`. Nothing is written, the upload stays open, and the client can upload that part again.
  - Part ETags, part sizes and object ETags are unchanged.
- **Upgrading converts what older versions left behind.**
  - On the first start, the daemon encrypts every part of in-progress multipart uploads that an older version stored as plaintext, after checking it against its recorded checksum, and then deletes the plaintext. Uploads in progress keep working.
  - A plaintext part that no longer matches its checksum is left as it is and logged. CompleteMultipartUpload refuses it, and it is deleted when the upload is aborted or expires.
  - Leftover plaintext request bodies (`<state dir>/s3-request-body/`) and the plaintext temporary file of an interrupted completion are deleted.
  - No operator action is needed. Downgrading after the conversion isn't supported: older versions can't read the encrypted parts, so complete or abort in-progress multipart uploads first.

- **Master secrets stay in locked memory and are wiped when released.**
  - The daemon's sealed master secrets (vault master, API key and S3 gateway masters, the JWT master, the DB password, the key attestation seed and the device identity), the share-token pepper and unwrapped vault keys are now held in memory that is kept out of swap where the OS allows it and zeroed before it is freed.
  - Code that uses them borrows them in place instead of copying them into ordinary buffers. The short-lived copies other libraries insist on are wiped on every path, including when an operation fails partway.
  - The DB password is no longer kept as plain text in the connection settings between connects.
  - Nothing changes in how secrets are sealed or stored, and no operator action is needed.

- **Optional: bind sealed secrets to Secure Boot (Linux, TPM PCR 7).**
  - Off by default. With `secrets.tpm_pcr_policy: pcr7` in config.yaml, secrets sealed from then on open only while the TPM's PCR 7 (the secure-boot state) is unchanged. The setting alone never rebinds existing secrets.
  - `sudo vh secret reseal --pcr7` binds the existing ones. It refuses unless a hardware TPM seals the secrets, every vault's keys have a confirmed backup and a `vh secret export all` is under 24 hours old. Each secret is sealed again beside the old one, opened and compared before it replaces it; no secret changes and nothing is re-encrypted.
  - After a firmware or Secure Boot change the bound secrets do not open. Vaulthalla refuses to start with an error naming PCR 7 and the recovery paths (the exports, or a recovery boot and `vh secret reseal --none`), and never creates replacements. The docs describe the update drill.
  - `vh secret policy`, `vh status` and health show the policy, and warn when secrets are PCR-bound and no export is newer than 30 days. macOS is unaffected: the Secure Enclave has no PCRs.

- **The vault master can be rotated.** `vh secret master rotate` replaces the installation secret that wraps every vault key, without re-encrypting any file.
  - The new wraps are staged and verified against each key's recorded key check before anything switches, and every key row switches in one step. An interrupted rotation resumes where it stopped.
  - The previous master is kept for a 7-day recovery window: `vh secret master rollback` returns to it, `vh secret master finalize` ends the window sooner. When the window ends, every key is verified again before the previous master is deleted.
  - Super admins only, from a terminal (never agents or the console), and every step is audited. `vh secret master status` shows the version and any rotation in progress.
  - A database backup taken before a rotation needs the previous master: after the window ends, restore it through the vault key exports.

- **The API key and S3 gateway masters can be rotated, and so can the JWT secret and the device identity.**
  - `vh secret master rotate --slot api-keys` and `--slot s3-gateway` replace the masters that wrap provider API key secrets (and Cloudflare provider tokens) and S3 gateway credential secrets, the same way as the vault master: staged, verified, switched in one step, with a 7-day recovery window (`rollback`, `finalize` and `status` take `--slot` too; `status --slot all` shows every master). The secrets themselves don't change and S3 clients keep their credentials. After the window, a database backup from before the rotation needs its API keys entered again and its gateway credentials reissued.
  - `vh secret jwt rotate` signs everyone out: a fresh JWT secret replaces the old one and every refresh token is revoked in one step, then every open console connection closes. Everyone signs in again. TOTP factors, recovery codes and share links are not affected.
  - `vh secret device-identity rotate` replaces the device listener's key. Every paired device is revoked and disconnected and pairs again with a new pairing code; a device is never trusted under the new identity silently.
  - Each is its own command with its own warning, for super admins from a terminal only (never agents or the console), and every attempt is audited (`secrets.master.*` with the slot, `secrets.jwt.rotate`, `secrets.device_identity.rotate`). None of them has a rollback except the master rewraps, inside their window.

- **See and sign out your sessions.**
  - **Account › Security › Sessions** lists every browser signed in to your account: where it signed in from, when, how, and when it was last used.
  - Sign out any one of them, or every other one at once. A signed-out browser loses access immediately, including previews, downloads and uploads already open in it.
- **Session fixation is closed.**
  - A connection now signs in once. Signing in again on a connection that is already signed in is refused (`already_signed_in`), and a session cookie is only ever adopted from its stored record, never from another open connection.
  - A sign-in cookie planted in someone's browser can no longer turn into their session when they sign in.
- **Groundwork for multi-factor sign-in.** Each session now records how its sign-in was proven (a password today), and every use of the session is checked against the account's sign-in policy. Nothing is required yet: this prepares the coming passkey and authenticator-code sign-in.

- **Groundwork for passkeys and security keys (not MFA yet).** The server now contains a WebAuthn verifier for
  registering passkeys and checking sign-in assertions (ES256, Ed25519 and RS256 keys of 2048 bits or more). Nothing
  uses it yet: passkey sign-in and enrollment arrive in a later release, and until then Vaulthalla has no multi-factor
  authentication.
- **New settings: `auth.webauthn.rp_id`, `rp_name` and `origins`** (**Settings › Security › Passkeys / security
  keys**, or `config.yaml`). Passkeys are tied to the host name people open the console at, so it is set explicitly
  and never taken from request headers. Leave `rp_id` empty (the default) until passkeys ship. `rp_id` must be a
  host name, never an IP address, and each origin must be exactly `https://host[:port]` under it
  (`http://localhost:<port>` for development). The daemon refuses to start, and the settings page refuses to save,
  when the values break these rules. Changing `rp_id` later makes passkeys registered for the old one unusable; the
  settings page warns before you save such a change.

- **Groundwork for multi-factor sign-in: factor storage.** The server can now store authenticator-app (TOTP) factors and one-time recovery codes, and keep passkeys on record. Nothing asks for a second factor yet: sign-in with passkeys and authenticator codes comes in a later release.
  - Authenticator seeds are sealed under a new internal key, `mfa_seal`, protected by this host's master key and bound to the account and factor they belong to. Recovery codes are stored only as keyed hashes under `mfa_pepper`, and each works once.
  - Neither key is ever regenerated while anything depends on it. If one can't be unsealed (for example a database restored without this host's sealed master), only that kind of factor stops working; passkeys and the local CLI recovery are unaffected.
  - Back them up with the other internal secrets: `vh secret export mfa-seal` and `vh secret export mfa-pepper` (both are included in `vh secret export all` once they exist).

- **Administrators now sign in with a second factor: a passkey or an authenticator app.**
  - Who must use one: the super admin and every account whose admin role can change accounts or admins, roles, settings, or export or rotate encryption keys (the `admins` policy, on new and upgraded installs). Other accounts may add one in **Account › Security**; once an account has a factor, it is always asked for.
  - **Breaking: existing administrator sessions end.** A session that signed in with a password alone is not carried over for an account that must use a second factor: its next request is refused, and the next sign-in leads through a guided setup. Desktop devices paired with the server are not affected and never ask for a second factor.
  - **First sign-in:** after the password, choose **Create passkey** (recommended: works with 1Password, your device's passkey manager, and security keys) or **Use an authenticator app** (the QR code is drawn in your browser). Then save the ten recovery codes shown once; confirming you saved them finishes the sign-in. Adding a second passkey (another device or 1Password) is suggested.
  - **Every later sign-in:** password, then the passkey, an authenticator code, or one of the recovery codes.
  - Until the second step succeeds, nothing is signed in: the half-finished sign-in can't be refreshed, reopened in another tab or used for downloads, and it ends after 5 minutes (10 while setting up), after 5 wrong attempts, or when the page closes. Repeated wrong codes on an account delay its next attempt (see the MFA policy notes).
  - **A recovery code** works once, signs out every other browser of the account (paired devices are left alone), and asks you to set up a new factor and new codes in **Account › Security**.
  - **Passkeys need the server's address configured** (Settings › Security, `auth.webauthn.rp_id` and `origins`). Without it, authenticator apps still work.
  - Keep the recovery codes somewhere other than your passkey manager. Without them, another administrator (or `vh user mfa reset` on the server) resets a lost second factor. The local `vh` CLI keeps working as before.

- **Sign in with a passkey alone.** The sign-in page has a **Sign in with passkey** button, and browsers that support it offer your passkeys right in the username field. Pick the passkey, unlock it (Touch ID, Windows Hello, your security key's PIN, or 1Password), and you're in: no username or password. It works with any passkey already added to your account (1Password, your device's passkey manager, or a security key), and counts as a full second-factor sign-in.
  - The passkey must be unlocked with a PIN or biometric (user verification). A passkey made for another server address is never accepted, and a failed attempt says only that the passkey couldn't sign you in.
  - Passkeys synced across devices (1Password, iCloud Keychain, Google Password Manager) work from every device that holds them.
  - Needs the server's address configured for passkeys (Settings › Security, `auth.webauthn.rp_id` and `origins`); without it passkey sign-in is unavailable and the password sign-in works as before. Paired Desktop devices are not affected.

- **Sensitive changes in the web console now ask you to confirm it's you (step-up).** Right before the change runs, a
  dialog asks for your passkey, or your password together with a code from your authenticator app. What asks:
  - changing accounts, roles, groups and their members, and creating or deleting accounts;
  - changing passwords, adding a second passkey or authenticator app, removing one (new: **Account › Security ›
    Remove**), and replacing recovery codes;
  - API keys, the email provider's credentials, S3 gateway credentials and turning on provider administration;
  - any **Settings** change (including the passkey settings `auth.webauthn`);
  - approving a new device and turning on remote device connections;
  - deleting a vault or a recovery point, suspending provider versioning, cleaning up, unprotecting or setting a
    destructive lifecycle rule on a bucket;
  - exporting or importing vault keys outside a paired device's automatic backup.
- Confirming covers similar changes in that browser tab for 5 minutes (`auth.mfa.step_up_ttl_seconds`, 60 to 900; reloading the page asks again). Device approvals, key
  operations and data removal confirm exactly one change each time. Signing in with a passkey or an authenticator code
  counts as a confirmation for the next 5 minutes.
- An account that doesn't need MFA and has no second factor confirms with its password, but never for vault keys,
  device approvals or removing data: add a passkey or an authenticator app for those.
- Recovery codes, a remembered session, and Vaulthalla Desktop's connection never count as a confirmation. Five failed
  confirmations within 15 minutes sign that browser out.
- **Not affected:** the local `vh` CLI (it is trusted as the server's own account) and Vaulthalla Desktop's sync and
  automatic 1Password key backup. Actions above that Desktop starts itself (removing a vault, importing keys) are
  refused until device approvals arrive in a later release; do them in the web console or with `vh`. Agent tools
  (`/mcp`, `vh mcp`) can't confirm and are refused these actions.

- **Multi-factor sign-in policy is now a setting** (**Settings › Security › Multi-factor sign-in**, `auth.mfa.policy`):
  `admins` (the default, unchanged), `all` (every account) or `optional` (nobody, except accounts you require). Raising it
  signs affected password-only sessions out at their next request; they set up a factor at their next sign-in.
  Weakening it is recorded in the audit trail and emailed to the security recipients
  (`operator_emails.recipients.security`).
  - New: hold administrators to **passkeys only** (`admin_webauthn_only`), or to **device-bound passkeys only**
    (`admin_device_bound_only`: security keys, not synced passkeys). Both need passkeys configured. An administrator
    whose only factor is no longer allowed is signed out and sets up a passkey at the next sign-in.
  - **Require MFA for one account** whatever the policy: on the account's page in **Users**, or `vh user mfa require
    <user>`.
- **Resetting a lost second factor.** An administrator who may reset an account's password can now reset its MFA
  (**Users › a user › Sign-in factors › Reset MFA**, with a reason; a super admin's only another super admin). On the
  server, `vh user mfa reset <user>` does the same, run as the Linux user bound to your own account or to one allowed
  to reset the target's password, never with `sudo`: it is the way back in for a sole super admin who lost every factor.
  A reset disables the account's passkeys and authenticator apps, voids its recovery codes, signs every session out
  and revokes its paired devices' key-backup grants (the devices stay paired and keep syncing). The account sets up a
  new factor at its next sign-in. A password reset never touches factors.
- **Signing in with a recovery code** now also revokes the key-backup grants of your paired devices, and lists them
  in **Account › Security** so you can revoke any you lost (nothing is revoked for you). Every other browser is still
  signed out.
- **Recovery cooldown:** for 24 hours after a recovery-code sign-in or an MFA reset (`auth.mfa.recovery_cooldown_hours`,
  1 to 168), key export, device approval, account and role administration, API keys and other secrets, and settings
  changes are refused for that account. A passkey or authenticator app set up during the recovery doesn't count as a
  confirmation for those until it ends. The local `vh` CLI is not held back.
- **Repeated wrong codes:** after 5 failed second factors in a row an account waits 1 minute before the next attempt,
  then 2, 4, 8 and at most 15 minutes. It is never locked. The 10th failure emails the account and the security
  recipients.
- **Emails:** the account (when it has an email address) and the security recipients are told about recovery-code
  sign-ins, MFA resets, repeated failures and suspended passkeys; the account alone about factors added, renamed or
  removed and new recovery codes. Operator email must be configured.
- Every recovery can be followed in the audit trail alone (`vh audit list --action auth.mfa.`), and `vh audit verify`
  checks it. See **Audit trail › Reconstruct an MFA recovery**.

- **Vaulthalla Desktop can get your approval for sensitive actions (device approvals, server side).** A paired Mac's
  connection still never counts as you being there. What counts:
  - **Touch ID on the Mac**, through a second key Desktop keeps in the Secure Enclave (its *approval key*), for
    vault-key operations and approving devices only. Each approval is signed for one action and one target, and expires
    after two minutes.
  - **Your passkey in the web console**, for anything else Desktop asks for: the request shows up for every console tab
    you're signed in to, and only a passkey can approve it (an authenticator code or a password can't).
- **Approve a new Mac from a Mac you already paired**, with Touch ID, instead of from the web console. Pairing from the
  console and with `vh device pair` (including `--json`) works as before.
- Desktop's sync, file access and automatic 1Password key backup still never ask for anything.
- Every approval, refusal and decision is recorded in the audit trail (`vh audit list --action device.approval.` and
  `--action auth.approval.`).
- The Desktop side (Touch ID prompts, registering the approval key, the console's Pending approvals list) ships in
  Vaulthalla Desktop and a later console update. Until then, do these actions in the web console or with `vh`.

- **Automatic 1Password key backup is now a key-backup grant you can see, confirm and turn off.** A grant lets one
  paired Mac back up the keys of the vaults it names with no prompt, on every reconnect and after every key rotation.
  Any other key export from the Mac (another vault, a manual export) needs your approval each time: Touch ID on the
  Mac or your passkey in the web console.
- **Nothing stops when you upgrade.** Every Mac already paired keeps backing up: it gets a *migrated* grant over
  exactly the vaults its account could export at upgrade time, never more. **Devices › My devices** shows a Key backup
  column: confirm the grant or turn it off. A Mac you pair from now on asks once, when you turn backup on.
- **A new vault is added deliberately.** A grant never widens on its own; Desktop asks once to add a vault.
- **A Mac sweeping keys is stopped.** More than 60 vault key exports in an hour pauses the grant and notifies you;
  confirm it to resume.
- **Grants end automatically** when the Mac is unpaired, the account is deactivated, deleted or loses the export
  permission, its MFA is reset, someone signs in with a recovery code, or the Mac hasn't connected for 90 days. After
  a recovery-code sign-in, the same Mac can turn its backup back on with Touch ID during the cooldown, for the same
  vaults only.
- Every grant change and every backup under a grant is in the audit trail (`vh audit list --action keys.backup.`).
- The Desktop side (turning backup on per vault, the confirm prompt) ships in Vaulthalla Desktop.

- **Recovery kits and recovery recipients for S3 vaults.** Create a recovery kit on your own computer with the new
  offline tool `vh-recovery kit create`, then enroll its public key on a vault with
  `vh vault keys recipient add <vault> --public-key <key>`. Vaulthalla wraps every key version of the vault to that key,
  now and at every future rotation, and stores the wrapped keys in the vault's own bucket (`.vaulthalla/key/`), so a
  rotation no longer leaves the newest key on the host alone until you export again. A rotation writes the new
  version's wrapped key before the new key encrypts anything; if the bucket can't be reached, the rotation doesn't
  start.
- **Recovery stays under your control.** The server only receives the public key; the kit's seed never leaves your
  device, wrapped keys go to the vault's bucket and nowhere else, and Valkyrian Labs receives no recovery keys or
  decryption authority. No account, payment, subscription or upgrade enrolls a recipient. `vh vault keys recipient
  list|revoke` show and revoke recipients; revoking stops new wrapped keys, and status tells you when a key rotation is
  needed to cut a revoked recipient off from new data. Enrolling and revoking work from the local `vh` CLI (and from a
  paired device once device approvals arrive), never from the web console or an agent.
- **`vh vault keys import <vault> --recovery-kit <kit>`** restores a vault's keys from its bucket after this host's
  vault master was lost. Only key versions this server's own records and signatures prove the vault had are restored;
  anything else in the bucket is ignored.
- **New health warning: `recovery_material_missing`.** A self-hosted S3 vault that encrypts its bucket and has neither
  a recovery recipient nor an export of its current key version now shows as degraded in `vh status`, the console's
  health and `vh vault keys status`. After upgrading, existing vaults without a current export show this until you
  enroll a recipient or export the keys (`vh vault keys export`). A key rotation makes an export stale.
- Key exports now include each signing key's public key (`attestation.public_key`). Older exports still import on the
  server that made them.

- **Restore a vault from its bucket and your recovery kit: `vh vault recover`.** When the server that ran an S3 vault is
  gone (its database, its TPM, everything), a new Vaulthalla server you run rebuilds the vault from the vault's bucket
  and your recovery kit (or a key export): files, folders, names, the trash, provider versions, snapshot records and
  every key version. No account or payment is needed, and nothing goes anywhere but your server and your bucket.
  `--dry-run` shows what a restore would do and writes nothing; the restored vault downloads a file only when it is
  read. See *Restore A Vault From Its Bucket* in the key export docs.
- **Only keys your material proves come back.** A key version is restored only when the original server's signature
  of it verifies against a signing key your kit (or export) pins; the new server's own keys never count, and a key
  someone planted in the bucket is ignored. Anything that can't be proven stops the restore, and `--salvage`
  re-encrypts what the supplied keys decrypt under a new key, without storing them. The kit's checkpoint protects
  against a bucket that presents an older state of the vault (`--accept-rollback` to restore it anyway).
- **New encrypting S3/R2 vaults use opaque storage.** Your storage provider only ever sees encrypted, opaquely named
  objects. It can't see your file names, folders or contents. It can see how many objects you store, their sizes and
  when they change. Vaults created before this release keep their current layout (names visible to the provider) until
  you migrate them with `vh vault migrate-layout` (below); nothing changes for them on upgrade.
- Pin each vault in your kit (`vh vault keys status <vault> --json`, then `vh-recovery kit add-vault`) and refresh it
  after a restore: the restored server signs the key versions it creates with its own key.

#### Restore drill (release gate for opaque storage)

The catastrophic restore drill of design spec 03 §7 passed on 2026-11-06 (`vhh drill recover`, fake S3 with
versioning): node A wrote 2,000 files (2,123 entries: nested folders, 0-byte, small and multipart-sized files, a
symlink, renamed files and folders, a purged file, overwrites, 5,920 provider versions, a snapshot, two key rotations,
a recovery recipient enrolled after the first, an export before the second, a checkpoint, an abandoned multipart
upload); node A's daemon, database, swtpm state and backing store were destroyed; node B, with its own database and
swtpm, restored the vault from the bucket and the kit in 4.2 s with 19 requests and 0 content bytes (2.8 MB of
manifest, 450 bytes of envelopes): every file's path, kind, size, mode, mtime, symlink target and bytes equal node A's,
key versions 1-3 verified against the kit's pinned key and shown with their origin, freshness verified against the
checkpoint; the restored vault rotated to version 4 and synced; a second restore on node C proved node A's versions
with the original kit and all four with a kit refreshed from node B. 30/30 checks, including the negative drills:
deleted root (versioned → the newest retained root; unversioned → blind rebuild under /Recovered), corrupt segments,
rollback refused against the checkpoint and accepted explicitly, wrong seed, a kit for another vault, an export alone
after a rotation (the later version reported missing, never invented), and kits with no, another node's or the
restoring node's own attestation keys (salvage only).

The same drill ran live on Cloudflare R2 the same day (`tools/harness/drill_recover_r2.sh`, 300 files, nodes A, B and C
as independent private instances on one host, bucket `vh-test-recover-drill` deleted afterwards): 16/16 checks; the
restore took 5.8 s and read 0 content bytes (469 kB of manifest) before the first file read, key versions 1-3 verified,
freshness verified.

- **Move older S3/R2 vaults to opaque storage: `vh vault migrate-layout`.** Encrypting vaults created before this
  release name each object after the file's path, so your storage provider sees file and folder names. Migrating one
  re-seals every object, every version your provider keeps and every pending upload under random ids in the newer
  encrypted format, under the same keys (not a key rotation). Afterwards the provider sees what it sees for new vaults:
  encrypted, opaquely named objects, their count, sizes and change times. Nothing migrates on upgrade: you start each
  vault yourself (`vh vault migrate-layout <vault>`), it runs in the background, and the vault's files stay readable and
  writable meanwhile (its sync waits until the migration is done). See *Migrating A Vault To Opaque Storage* in the
  encryption docs.
- **Every byte stays recoverable.** Each new object is authenticated before it is uploaded, the provider has to prove
  it holds exactly those bytes (or it is read back and decrypted), and a sample is always read back. If anything fails
  before the switch, the vault stays as it was and nothing is deleted: run the command again to resume. The cost is
  estimated and checked against your price budget before anything is written (`--accept-unpriced` when it can't be
  priced). The migration needs recovery material that doesn't depend on the server: a recovery recipient or a current
  key export.
- **The old objects go only when you say so.** They stay untouched in the bucket for 7 days after the switch
  (`vaults.layout_migration.cleanup_wait_days`). Then `--cleanup` lists what would be deleted and
  `--cleanup --confirm <vault name>` deletes exactly those versions, one by one. A bucket with a protection lock is
  never cleaned, and a version under Object Lock retention or a legal hold stays until its date. Versions that can't be
  migrated (an archive storage class, a key this server doesn't hold, another application's object) are kept and
  listed with the reason; the migration says `complete` only when no path-named object, version or delete marker is
  left.
- The server's health now reports `legacy_content`: whether any content in the earlier format is left on this server.
  A later release will refuse to upgrade while it is.
- Once a vault has been migrated, downgrading the package below this release is unsupported: earlier releases can't
  read opaque storage.

#### Layout migration drill

`vhh drill migrate` passed on 2026-11-06 (fake S3 with versioning, one private instance with its own database and
swtpm): a path_v0 vault of 300 files (301 path-named keys, 305 versions with an overwrite and a delete marker) was
migrated in 6 s while a sync pass ran and a writer kept writing through the FUSE mount (47 files written meanwhile);
it cut over with the manifest verified from the bucket alone, nothing path-named was deleted before the cleanup, every
file read back identical, the writer's files were all there, the cleanup was refused before the waiting period and,
after it, left no path-named key, version or delete marker (11/11 checks). On live Cloudflare R2
(`LiveR2.LayoutMigrationPrimitives`, a `vh-test-*` bucket deleted afterwards) a re-sealed object's ETag was the
predicted MD5 for a single and a multipart upload, so R2 needs no read-back beyond the sample.

- **A lost host master is no longer replaced silently.** The host master wraps the internal secrets: the MFA keys that seal TOTP seeds and hash recovery codes, the share-link pepper, email provider credentials and the JWT secret. When its sealed blob was missing, earlier versions created a new one without a word, which left the MFA keys and the share pepper unreadable for good (TOTP, recovery codes and share links then failed). Now Vaulthalla refuses to start while such secrets are on record, and the log names them and the way back: restore the state directory with its sealed blob, or give those secrets up explicitly ([A Lost Host Master](/vaults/secrets-and-key-export#a-lost-host-master)). A fresh install still creates the host master, and a database that holds only the JWT secret still starts (everyone signs in again).
  - **Restoring a database onto a new host** now includes that explicit step before the first start, after which users enroll TOTP and recovery codes again, share links are reissued and email credentials entered again. Vault keys are restored from their exports as before.

- **Restoring a database onto a new host no longer means enrolling everyone in two-factor sign-in again.** `vh secret set mfa-seal <file>` and `vh secret set mfa-pepper <file>` import the keys that `vh secret export` wrote, after checking them against what the database stores: the TOTP key must open a stored authenticator seed, and the recovery code key must reproduce the stored hash of one of your own recovery codes (`--code`). Only super admins can import, after a confirmation, and every attempt is recorded in the audit trail. A key that does not match is refused and changes nothing, a working key on the host is never replaced, and no key is ever printed. See [A Lost Host Master](/vaults/secrets-and-key-export#a-lost-host-master).

- **Thumbnail URLs no longer carry file names.** `POST /preview/batch` now answers with `entry=<id>` URLs instead of `path=` URLs, for vaults and share links, so file names stop leaving through thumbnail requests in proxy access logs, browser history and Referer headers. The ids resolve through the same permission checks as paths, and a share link still only reaches entries inside its scope.

### Reliability

- **Clean exits.** The server can no longer crash while exiting after a stop or restart when web or device sessions were still connected (seen as a segmentation fault on Linux and an abort on macOS).
- **Share-link uploads.** A share-link upload could rarely be refused with "Malformed share token prefix" while another request on the same link was being handled. Fixed.
- **Upstream event sync.** Stopping the server in the middle of applying bucket events no longer counts the interrupted object as a failed attempt; it is applied on the next start.

<!-- vl-release:entry version=1.21.1 -->
## 1.21.1 — macOS package and Homebrew casks for 1.21

_Released 2026-11-02_

The macOS installer package and the Homebrew casks of 1.21.0 were held back by a check in the release's cask test;
this release publishes them. Everything in 1.21.0 is included.

- The `vaulthalla` meta cask opens Vaulthalla Desktop once, on its first install. Uninstalling and reinstalling it
  doesn't open Desktop again; Desktop still sets itself up with this Mac's server whenever it starts.

<!-- vl-release:entry version=1.21.0 -->
## 1.21.0 — Secure Enclave keys, a live change feed and automatic Desktop pairing

_Released 2026-11-02_

### Master keys on macOS are sealed with the Secure Enclave

The macOS server now seals its master keys (the vault master key, the database password, API-key, S3 gateway and
device secrets) with the Mac's Secure Enclave, and `vh status` reports `secrets backend: secure-enclave`. Until now
they were plain `0600` files in the state directory, protected only by permissions and FileVault.

- **Upgrading keeps everything.** On its first start after the upgrade the daemon moves each existing key file into
  the Secure Enclave and deletes the plaintext file. No action is needed.
- **Only the daemon can open the keys**, and only on this Mac: they are bound to the context launchd starts it in, so
  not even root can open them from a terminal or `sudo`. Copying the state directory to another Mac no longer carries
  the keys with it; GPG-encrypted vault key and secret exports are the way to move or recover them. See macOS Key
  Recovery in the backup docs.
- **Restarts with FileVault on:** a cold boot waits at the FileVault login before any service runs. For an unattended
  restart use `sudo fdesetup authrestart`; Vaulthalla then starts at the login window, before anyone logs in.
- If the Secure Enclave can't be used (the daemon checks at startup), it keeps using key files, logs why, and
  reports `secrets backend: file`.

Linux TPM2 sealing is unchanged.

### Change feed for sync clients

Every change to a vault's files and folders is now recorded in a change journal, in the same database transaction as
the change itself, whichever way it was made: the mounted filesystem, uploads, the web console, sync, recovery or a
manual database edit. A new WebSocket command, `fs.changes.list`, returns what changed in a vault since a revision,
oldest first, so sync clients such as Vaulthalla Desktop's Finder integration can follow a vault without listing its
folders again.

- Anyone who can browse a vault can follow it, and sees only changes to entries they are allowed to see. A rename or
  move into or out of what they can see reads as a create or a delete.
- When a role, group membership or permission override changes what someone may see in a vault, their cursor
  expires and their client lists the vault again. So does a cursor older than the journal's retention (7 days or the
  last million changes).
- Clients can subscribe instead of polling: `fs.changes.subscribe` makes the server tell a connected session when a
  vault it follows has changed (`fs.changed`). Events are merged per vault for slow clients, and a subscription
  ends when its user loses access to the vault.
- The journal adds one row per change. The database migration (115) is safe on upgraded installs.

### Vaulthalla Desktop sets up this Mac's server on its own

`brew install --cask valkyrianlabs/tap/vaulthalla` now ends with Vaulthalla Desktop open and already connected to
the server on the same Mac. There is no pairing code to compare: your macOS account is the proof. Desktop (0.5.0 and
later) pairs through the server's own `vh` as you, so the device acts as the Vaulthalla user your account is bound to
(the person who installed the server is `admin`), and it shows up in your device list like any other.

- The meta cask opens Desktop once, on its first install; upgrades don't open it again. Desktop also does this
  whenever it starts, or when a server is installed on its Mac while it runs, so installing the two casks separately
  works too. A Mac with only one of them is unchanged.
- Nothing on the network is trusted more than before: it is the same number-matched pairing you could run in
  Terminal, approved over the local `vh` socket, and the connection is pinned to the server key `vh` reports.
- New for scripts: `vh device pair --json` opens your pairing window without waiting and prints its expiry, the
  device port, the node id and the server key.

### Fixes

- **Security: folder sizes no longer reveal hidden contents.** A folder's size (in the web console, `vh` and `stat`
  on the mount) now counts only what you are allowed to see in it. Super admins and vault owners still see the full
  totals (#269).
- **The mounted filesystem never leaves a request hanging.** If the database was briefly unreachable, `rm`, `mv` and
  `rmdir` on the mount could hang forever. They now fail with an error you can retry (#263).
- **Health dashboard: FUSE permission denials are no longer errors.** A system process with no Vaulthalla account
  that looks at the mount (an ssh login's MOTD scripts, for example), or a user refused by RBAC, is the filesystem
  enforcing access as designed. These now count as expected errors, so they no longer raise "FUSE alertable error
  rate is above 10%". They still appear under all errors and errors by errno.
- **CLI tables** line up with accented, CJK and emoji names, and never cut a character in half (#273).
- **macOS uninstall** says which service it is waiting on while it stops (up to 75 s), instead of pausing silently.

<!-- vl-release:entry version=1.20.2 -->
## 1.20.2 — The macOS package and Homebrew casks of 1.20.1

_Released 2026-11-01_

1.20.1 published its Debian packages and docs, but not its macOS package or Homebrew casks: a check in the release's
Homebrew smoke test named casks the way `brew list` doesn't accept, and the release stopped before publishing them.
1.20.2 publishes them. Everything in the 1.20.1 notes applies: `valkyrianlabs/tap/vaulthalla` is now a meta cask over
`vaulthalla-server` and `vaulthalla-desktop`, it needs `brew trust valkyrianlabs/tap` once, and if you installed the
old `vaulthalla` cask, uninstall it and install it again rather than `brew upgrade` it (vault data is kept).

<!-- vl-release:entry version=1.20.1 -->
## 1.20.1 — Vaulthalla on macOS installs as a meta cask

_Released 2026-11-01_

### Homebrew

`valkyrianlabs/tap/vaulthalla` is now a meta cask. It installs nothing itself and depends on
`valkyrianlabs/tap/vaulthalla-server` and `valkyrianlabs/tap/vaulthalla-desktop`, so the server and Vaulthalla
Desktop each install and upgrade to their own latest release. The server package no longer carries a copy of the
Desktop app: 1.20.0 shipped Desktop 0.2.0 inside it, and upgrading the old `vaulthalla` cask replaced a newer,
self-updated app with that copy. The casks no longer conflict with each other.

Homebrew loads a dependency cask only from a trusted tap, so the meta cask needs `brew trust valkyrianlabs/tap` once.
`vaulthalla-server` and `vaulthalla-desktop` named in full still need no trust step.

**If you installed the `vaulthalla` cask before 1.20.1**, move to the new one with an uninstall and a fresh install.
Both keep vault data, the database and configuration:

```bash
brew uninstall --cask valkyrianlabs/tap/vaulthalla
brew trust valkyrianlabs/tap
brew install --cask valkyrianlabs/tap/vaulthalla
```

Don't `brew upgrade` it: Homebrew installs the new dependencies first and then runs the old cask's uninstall, which
removes the server and the app it just installed. If that already happened, `brew reinstall --cask
valkyrianlabs/tap/vaulthalla-server valkyrianlabs/tap/vaulthalla-desktop` restores them, data intact.

The installer package (`vaulthalla-<version>-arm64.pkg`) installs the server only and no longer offers Vaulthalla
Desktop under Customize; download Desktop from its own releases.

<!-- vl-release:entry version=1.20.0 -->
## 1.20.0 — Direct device connections and resumable uploads

_Released 2026-11-01_

### Vaulthalla Desktop connects directly

Vaulthalla Desktop can now find the fastest way to reach a node on its own. A paired Mac asks the node where it can be
reached (`device.endpoints`): its addresses on this machine, the local network and VPNs such as Tailscale or
WireGuard, `<hostname>.local` where mDNS runs, and any names an operator lists under the new
`device_server.advertise` section of `config.yaml` (port forwards, tunnels, TLS passthroughs). The node never asks an
outside service for its public address. The web console's "Pair a device" dialog gets the same list, the node id and
the server key fingerprint, so a pairing link can carry them.

With remote connections on, the device listener now accepts IPv6 as well as IPv4 (`[::]`, falling back to
`0.0.0.0` where IPv6 is disabled); loopback-only listens on `::1` too. For super admins, `device.remote.status` adds
diagnostics: every bound address, the addresses devices are told, a read-only look at the host firewall (ufw,
firewalld, nftables, the macOS application firewall; "unknown" rather than a guess) and when a device last
connected from a public address. Paired devices can measure a route's throughput with the new `/transfer` probe,
sink and source lanes on the device listener; nothing they send is stored.

### Web console

- **Large uploads survive interruptions.** On servers that offer resumable uploads, the console sends files in parts
  of up to 64 MiB (under Cloudflare's 100 MB request limit), up to three at a time, each checked with a SHA-256
  digest on HTTPS. A dropped connection, a busy server or a daemon restart no longer restarts the file: the console
  waits, asks the server which bytes it already has and sends only the rest. After a page reload, choosing the same
  file again in the same place picks up where it stopped ("Resuming … already on the server"). Shared upload links
  get the same behavior. Older servers keep the previous whole-file uploads.
- When some files of a batch fail, the transfers panel now names each one and why (already exists, no room left in
  the vault, the vault key changed so the file must be uploaded again, and so on).
- **Pair a device** lists the addresses this server can be reached on (copyable) and offers **Open in Vaulthalla
  Desktop**, which fills in Desktop's Add Node sheet with those addresses and the server key. The six-digit code match
  stays the proof that you are pairing with the right server.

### Uploads resume where they stopped

Vaulthalla now offers resumable uploads (`/upload/sessions`, capability `http.upload.resumable`) on the web console
listener and on the Vaulthalla Desktop device listener, share links included. A client uploads a file in parts, in
any order and in parallel; every acknowledged part is durable, survives a dropped connection or a daemon restart,
and a client resuming asks which byte ranges the server holds and sends only the gaps. Resending a part is
harmless (same bytes are accepted, different bytes are refused), and an optional `Content-Digest` catches corruption
in transit.

- Files may now be as large as the vault format allows (about 64 GiB per file) instead of 8 GiB.
- Nothing is stored in plaintext while an upload is in flight: each part is encrypted the moment it arrives, and the
  server seals the file in the background as its parts come in, so finishing a large upload takes seconds instead of
  re-encrypting the whole file.
- Create-only and compare-and-swap replacement work per file, exactly as on `PUT /upload/content`; a file that
  appears at the target before the upload commits is reported, never overwritten or silently dropped.
- Sessions expire 24 hours after their last part (at most 7 days after they began) and their temporary data is
  removed. New `transfer:` settings in `config.yaml` tune part sizes and limits; out-of-range values are refused.

The existing upload lanes keep working unchanged for older clients.

<!-- vl-release:entry version=1.19.0 -->
## 1.19.0 — Clients and servers negotiate a protocol version

_Released 2026-10-30_

The server, the web console and Vaulthalla Desktop release on their own schedules, so a client now starts its
WebSocket session with `meta.hello` (on the web socket, once signed in: the server still tells no one its version
before login). It says which protocol versions it speaks; the server answers its product version,
the protocol version the session will use, the features it has (capabilities such as `fs.entry.metadata_version` or
`device.mcp`) and every command it offers. A client that has no version in common with the server gets a clear
`protocol_unsupported` answer naming the server's range instead of failing on a changed shape later. A paired device's
reported app version now stays current in the device list instead of keeping the version it paired with.

An unknown command now carries the error code `unknown_command` (the message is unchanged). The rules for what may
change within a protocol version are in [WebSocket Protocol](/reference/ws-protocol).

<!-- vl-release:entry version=1.18.0 -->
## 1.18.0 — Vaulthalla moves to the Valkyrian Labs organization

_Released 2026-10-30_

Vaulthalla's source, issues and roadmap now live under Valkyrian Labs LLC on GitHub:
[valkyrianlabs/vaulthalla-server](https://github.com/valkyrianlabs/vaulthalla-server) and
[valkyrianlabs/vaulthalla-desktop](https://github.com/valkyrianlabs/vaulthalla-desktop). Old `vaulthalla/server` links
redirect. Nothing changes for installs: the APT repository, `apt.vaulthalla.sh` and `brew install --cask
vaulthalla/tap/vaulthalla` keep working.

### S3 gateway behind Cloudflare

The S3 gateway now works through a proxied Cloudflare record with the AWS CLI's CRT transfer client. Cloudflare drops
`Content-Length: 0` from GET, HEAD and DELETE requests that the client signed with it, which failed with
`SignatureDoesNotMatch`; the gateway now treats the missing header as `0` when the request had no body. Every gateway
response also carries `Cache-Control: private, no-store`, so a CDN never caches an object or a presigned GET. See
[Behind Cloudflare Or Another CDN](/s3-gateway/setup#behind-cloudflare-or-another-cdn).

### Parallel uploads no longer exhaust the TPM

Under parallel S3 multipart uploads the daemon could log `Esys_Load failed ... out of memory for object contexts`:
several secrets were unsealed at once, and a TPM without a resource manager in front (the managed swtpm) holds only three
transient objects.
TPM operations now run one at a time, each flushing its objects before the next starts, and a TPM that another process
has momentarily filled is retried a few times instead of failing the request.

### Stats history no longer fills the database

The 5-minute trend rollups behind the health dashboard were kept for 365 days whatever `stats_snapshots.retention_days`
said, and on a busy install they grew to gigabytes. Each rollup tier now has its own setting:
`stats_snapshots.rollup_5m_retention_days` (default 30 days; the dashboard reads this tier only for windows up to 7
days) and `stats_snapshots.rollup_1h_retention_days` (default 365 days). Both are also under **Settings → Health
history**. The first daily purge after upgrading deletes the backlog; PostgreSQL keeps the freed space in the table file,
so [reclaim it once](/reference/configuration#reclaiming-disk-space-after-the-first-purge) with `VACUUM (FULL)` or
`pg_repack` during a maintenance window.

<!-- vl-release:entry version=1.17.0 -->
## 1.17.0 — macOS crash durability

_Released 2026-10-27_

On macOS, every write Vaulthalla needs to survive a power loss now reaches the disk itself, not just the drive's
volatile cache. Covered: file saves and seals, key rotation, recovery snapshots and versions, cloud hydration, `vh fs
put`, durable preview artifacts and the bootstrap secret. Plain `fsync` on macOS does not guarantee this, so an
interrupted write could previously leave a file that didn't match its database row. Linux behaviour is unchanged.

### No server mount on macOS

The macOS server never mounts vaults, and no longer carries the unused macFUSE build path. Finder access belongs to
Vaulthalla Desktop, which is building it on Apple's File Provider. `vh status` and the console's Runtime page now say
so on the mount line. If an older `config.yaml` on a Mac sets `mount.mode` to `multiuser` or `service_private`, the
daemon runs with the mount disabled and logs a warning instead of reporting degraded health. `vh fs`, the web console
and the S3 gateway remain the ways to reach vault files on a Mac. Linux is unchanged.

### Item versions for sync clients

Every file and folder the console, Desktop and other ws clients list or look up now carries a `metadata_version`, and
every file a `content_version`. The content version is exactly the strong ETag `/download/content` serves for the
file's current bytes, so a client can tell from a listing which files changed without asking for each one, and send it
back as a precondition. It changes on every write and stays the same across rename and move. The metadata version
changes on rename, move, mode change and any change of the modification time. An entry's id stays the same across
rename and move, so it can serve as a stable item identifier. Renaming or touching an empty file no longer changes its
ETag. Nothing else changes for existing clients: the fields are additive.

### Saving over a file from a client

A new upload lane, `PUT /upload/content`, lets Desktop and other clients of the HTTP and device lanes save a file of
any size, up to the 8 GiB upload limit, safely:

- **Replace** a file with `If-Match: <content_version>`. It succeeds only if nobody changed the file since that
  version. Otherwise it answers 412 with the current version, and nothing is lost. A file open through the mounted
  filesystem is never replaced underneath the program editing it.
- **Create** a file with `If-None-Match: *`. It succeeds only if nothing is there yet.

The body is streamed to disk, so memory use doesn't depend on the file size. The answer carries the file's new entry
and versions.

Uploads through `/upload/session` (the web console's uploads) no longer hold each file in memory while it is stored.
Their results are the same. A file whose upload request failed partway, for example on a dropped connection, can now
be sent again within the same upload session instead of restarting the whole session.

### Security

- **Folder listings hide what you may not see.** The web console and Desktop (`fs.dir.list`) and `vh fs ls` now leave
  out files and folders you aren't allowed to look up, as the mounted filesystem already did, and a folder's size and
  item counts no longer include them. The Linux mount hides two more cases it used to list: entries matched by a deny
  override whose pattern starts above the folder (such as `/**/secret.txt`), and every file for a role that can list
  folders but neither preview nor download files. Anyone who could see the names of entries they couldn't open no
  longer sees them.
- **Moving something into a folder now needs permission to create it there.** Moving or renaming a file or folder into
  another folder, in the web console, Desktop or the mounted filesystem, used to check only that you could move or
  rename the source. It now also needs what creating it in the destination needs: upload for a file, create-folder
  for a folder, and for a folder, the same for everything inside it. Refused moves change nothing; in the Linux mount
  they fail with "permission denied" (or "no such file or directory" for a folder you can't see). Renaming within the
  same folder works as before.

### A Valkyrian Labs product

Vaulthalla is now owned and published by Valkyrian Labs LLC, the company its creator founded to build it. The
license does not change: Vaulthalla stays free software under the AGPL, version 3 or later. The package's copyright
file, `NOTICE` and `TRADEMARKS.md` name Valkyrian Labs LLC as copyright holder and owner of the Vaulthalla name and
logo, and the copyright file now credits the third-party code bundled with the server.

### One package repository, one signing key

Vaulthalla now ships from the Valkyrian Labs APT repository, `apt.valkyrianlabs.com`, together with PDFium, the
libpqxx SDK and the other Valkyrian Labs tools, all signed by the Valkyrian Labs LLC key
(`494D 71A1 EEDD F87B D48E  5048 6D64 CB7B DFC3 0EC6`). `apt.vaulthalla.sh` keeps working: it now serves that same
index, so existing sources need no edits.

- **Existing installs:** run `sudo apt update && sudo apt upgrade` (or `apt-get dist-upgrade`; a plain `apt-get
  upgrade` holds `vaulthalla` back). `vaulthalla-archive-keyring` 2026.10.27-1 adds the Valkyrian Labs LLC key to
  `/usr/share/keyrings/vaulthalla.gpg`, which your `apt.vaulthalla.sh` source already trusts. If `apt update` reports
  `NO_PUBKEY 6D64CB7BDFC30EC6`, rerun `curl -fsSL https://apt.vaulthalla.sh/install.sh | bash`.
- **New installs** (`install.sh`, `bin/setup/install_deps.sh`, the manual steps in the docs) configure
  `apt.valkyrianlabs.com` with `/usr/share/keyrings/valkyrianlabs.gpg`. A source line written by an earlier
  `install.sh` is retired, so the host ends up with one entry for the one index; a hand-edited one is left alone.
- `vaulthalla` now recommends `valkyrianlabs-archive-keyring`, which keeps that key current through upgrades.

<!-- vl-release:entry version=1.16.0 -->
## 1.16.0 — Pair Vaulthalla Desktop, and let AI agents operate Vaulthalla

_Released 2026-10-22_

### Paired devices

The daemon now serves Vaulthalla Desktop through its own **device listener** on port 36972: TLS 1.3 with a
certificate on both sides, each side pinning the other's key. No browser cookie, nginx or certificate authority is
involved. The listener answers on **loopback only** until a super admin runs `vh device remote enable`, which opens
it to the network at once (no restart) and keeps it that way across restarts and upgrades; `vh device remote
disable` closes it again.

Any signed-in user can pair a Mac with their own account: `vh device pair` opens a 10-minute pairing window, lists
the Mac when it asks, and offers three codes. Pick the one the Mac shows; a wrong pick denies the request. A paired
device acts as its account with that account's permissions, and follows it: role changes apply at once,
deactivation refuses it, and a password reset or role change closes its open connections. Manage devices with
`vh device list | rename | revoke` (super admins: `vh device list --all`). Revoking is final: the device's
connections close immediately and its key is never accepted again.

A paired Mac also downloads, previews and uploads files over the same connection, with the same permission checks
as the web console (share links aren't offered there), and its AI agents can use **remote MCP** at `/mcp`: the same
tools, limits and confirmations as `vh mcp`. Agents can never approve pairing requests, turn remote connections on or
off, or export keys or secrets.

#### In the web console

**Devices** (in the main navigation and the account menu) lists your paired Macs with their platform, app version,
when they were paired and last seen, the last address and the device id, and lets you rename or revoke them. **Pair a
device** is one click: the dialog opens a pairing window, shows the Mac's request with three codes as large buttons,
and you click the one the Mac shows. A wrong click declines the request; if another user is pairing on the node at
the same time, the dialog says so and leaves their window alone. The dialog shows the address and port to enter
in Desktop and counts down by the server's clock. Closing the dialog closes your window.

Super admins also get **Devices → All devices**: every user's devices with their owners, and a **Remote connections**
card with the listener's live status (address, port, connections, any bind error, the server key fingerprint) and an
on/off switch. Settings → Device listener links there.

### Vault key backup, status and restore

`vh vault keys status` shows each vault's key backup state without printing key material: the current key version
and its **key check** (a public fingerprint that identifies a key without revealing it), the last exported version,
whether a rotation is under way, and every key version the vault still needs. Deleted vaults whose key is still
retained are included. A paired Vaulthalla Desktop uses the same information to back keys up to 1Password: it exports
over its paired connection and confirms each backup by its key check, and the server records the backup only if the
key is still current.

Key exports are now complete during a rotation: an export taken before the rotation finished re-encrypting the vault
used to omit the previous key, which still decrypts the files not yet re-encrypted. Every export now carries all
versions the vault needs (the current key, an unfinished rotation's previous key, and retired keys recovery data
uses), each with its key check, and a deleted vault's export carries them too. Keys still leave the server only
through the local `vh` CLI or a paired device, never the web console or an AI agent.

**Restoring keys.** `vh vault keys import <vault> --file <export>` is a recovery mechanism: it puts back key
versions a vault already had when this host can no longer use them, after the master key was lost or replaced (for
example a database restored onto a new host), after a database restore that predates a key rotation, or for a
deleted vault that can still be restored. It can't be used to set your own key: every export now carries the
server's **attestation** of each key version (a signature by a signing key sealed on the host, never exported), and
a version is restored only when its attestation verifies and the vault's records show it had that version. A key
the host can still use is never replaced, and a version the vault has no record of is refused. `vh` reads the export
on your side (`--file -` reads standard input, so a GPG export can be decrypted into a pipe). Writing asks you to type
the vault's name (`--confirm-name` without a terminal); the vault starts again right away. A paired Vaulthalla
Desktop restores from 1Password the same way. **Export your vault keys again after upgrading**: older exports carry
no attestations.

**Salvage.** A key version that can't be proven (an older export, another server's key) is reported as needing
salvage, and nothing is written for it. `--salvage` then makes a best effort: the server creates a fresh key of its
own, re-encrypts every file the supplied key decrypts under it (crash-safe, resumable), reports the files it couldn't
decrypt as unrecoverable, and never stores the supplied key. Files that exist only in an S3 bucket go through the
vault's price budget, and are reported as skipped with the estimate when it refuses.

**No new key over encrypted data (behavior change).** Vaulthalla used to create a fresh key at startup for a vault whose
key record was missing, even when the vault held encrypted files that key could never decrypt. Now such a vault (or one
whose key doesn't unseal, or whose files need a key version that is gone) does not start: `vh status` reports degraded and
names it, the console's health turns degraded, `vh vault keys status` says why, and the log names the import
command. New and empty vaults still get their first key automatically.

See [Secrets And Key Export](https://vaulthalla.io/docs/vaults/secrets-and-key-export).

### See every vault you can reach

`vh vault list --accessible` lists every vault you can reach and how: as its owner, through a vault role assigned to
you or to one of your groups, through your admin role, or as a super admin. Each vault says whether you can browse its
files and whether you can manage it, decided by the same permission checks that apply when you open it. `vh vault
list` is unchanged and still shows only the vaults your admin role lets you view, so an account whose access comes
from a vault role or from owning a vault finds those vaults with `--accessible`. Vaulthalla Desktop's file browser
uses the same list (ws `storage.vault.accessible.list`), and AI agents get it as the read-only tool
`vaults_accessible_list`.

**More than 100 vaults.** At startup the daemon brought up only the first 100 vaults (by id): after a restart, any
vault beyond those was unreachable on every surface until it was changed. `vh vault keys status all`, `vh vault keys
export all` and resolving an S3 gateway vault by name also stopped at 100. They all cover every vault now.

### Let Claude Code or Codex operate Vaulthalla

`vh mcp` is a Model Context Protocol server built into the `vh` CLI, and `vh skill install --agent claude|codex`
sets an agent up in one step: it writes a `vaulthalla` skill (safety guidance plus a reference of every command
agents may run) and registers the server with the agent's CLI, or prints the command when that CLI isn't installed.

- **The agent acts as you.** Every tool call is an ordinary, non-interactive `vh` command, so your Vaulthalla roles
  and permissions decide what works.
- **Destructive commands need your OK every time.** Deleting, revoking, purging, rotating keys or restoring over files
  is refused by the MCP server until the agent passes an explicit destructive acknowledgement, which it is told to
  give only after you approve, even where the command itself wouldn't ask without a terminal.
- **Confirmations stay with you.** A command that would ask you to confirm (deleting a user or vault, an encryption
  waiver, a restore over files, a bucket cleanup) refuses first; the agent has to show you the message and may only
  pass the confirmation after you approve. The server never adds `--yes` or `--accept-*` itself.
- **Keys and secrets stay out of reach.** Vault key export, secret export, `secrets update`, `setup`, `teardown`
  and `fs get|put` are never available to agents.
- Tools: `vh_help` to browse commands, `vh_read` for read-only commands, `vh_run` for the rest, and typed tools such
  as `users_create`, `vaults_delete` and `recovery_restore`. Each is marked read, write or destructive, so clients
  can run read-only tools freely and ask before destructive ones.

Calls run side by side, can be cancelled by the agent, and are abandoned after 10 minutes without a result
(`VAULTHALLA_MCP_TIMEOUT`).

See [AI Agents And MCP](https://vaulthalla.io/docs/admin/mcp-and-agents).

### Every command now says what it does

Each `vh` command declares whether it reads, writes or is destructive. The machine-readable contract
(`vh_usage --json`) carries it as `effect`.

### Every ws command is in the published contract

The ws contract the daemon publishes (`vh_usage --json`, identified by `meta.contract.get`) now describes every
command it answers on `/ws`: 223 commands, up from 76. File management, vaults and API keys, roles and permissions,
shares and share sessions, stats and dashboards, sync conflicts, pricing budgets, the S3 gateway, settings,
operator email, paired devices and vault key backup are covered, each with its payload, response, session
requirement, refusals and client timeout. Native clients can be generated from it, and the web console now takes
every command's timeout from the server.

The contract also publishes the shape of every object those commands send: 170 named models (users and roles,
vaults, devices, vault key status and exports, files and folders, share links, stats, recovery plans, upstream
buckets, S3 gateway credentials, budgets, settings sections and more), with unions and patch payloads spelled out.
A daemon unit test serializes each model with the real code and fails if the published shape and what is sent ever
differ. `meta.contract.get` adds `models_hash`.

Refusals are now machine-readable almost everywhere: file, share, pricing, email, settings, S3 gateway, vault and
dashboard commands answer refusals with a `data.code` (`denied`, `not_found`, `invalid`, `conflict`) instead of
bare text, with the same messages as before. The contract lists, per command, the questions it may ask before
proceeding (confirmations such as the encryption waiver) and which request field accepts each one.

Malformed or failing requests no longer leave clients waiting: a frame the daemon can't route is answered with an
error that carries the request's id, an internal fault answers the request it belongs to with an ordinary error
instead of an "Unknown" response, and a command sent without a payload is treated as an empty one. The contract
documents the request and answer frames.

### Security fixes

- **Global vault policy read in the right scope.** An account's global vault policy has three scopes: its own vaults,
  vaults owned by admins, and everyone else's. File access decided by that policy (when no vault role applies) always
  used the account's own-vault scope, for every vault. An account whose own-vault scope granted more than its scope
  for other accounts' vaults could therefore use those rights on other accounts' vaults, and one whose own-vault scope
  granted less was refused there. File access now uses the scope the vault falls under, the same rule vault
  management already used, on every surface (web console, `vh`, FUSE, downloads and uploads, paired devices, shares
  and the S3 gateway). The built-in roles give every scope the same rights, so accounts on them see no change; only
  accounts whose policy rows were edited per scope directly in the database are affected.

### Fixes

Event-driven sync for Cloudflare R2 buckets can now be turned on: subscribing a vault to its bucket's event
notifications failed against real Cloudflare with "R2 accepted the event rule … but does not list it", and the first
subscription on a new account could fail while Cloudflare was still creating the queue.

### Lab pentest fixture

The authorized lab pentest tools verify the installed command contract, complete disposable file operations,
and check known-content hashes. Transport errors no longer count as authorization denials, and skipped deletes
no longer count as passes. Published handoffs include their verification report and command contract, with
repeatable checksums and an offline readiness check. Snapshot names alone no longer claim a tested restore;
operators may explicitly record acceptance of disposable lab data loss instead.

<!-- vl-release:entry version=1.15.0 -->
## 1.15.0 — File recovery: snapshots, local versioning and provider versioning

_Released 2026-10-17_

Vaulthalla can now bring back earlier versions of files and folders. Each vault chooses a recovery preference in
**Vault settings → Recovery** or with `vh vault recovery set <vault> --mode …`:

- **Local snapshots.** Explicit, named recovery points of a file or a whole folder, taken with **Recovery history →
  Create snapshot** or `vh snapshot create <vault> <path> --name …`. Snapshots are stored encrypted, deduplicated (an
  unchanged file costs nothing twice), count against an optional snapshot quota and the vault quota, and survive the
  deletion of the files they captured. Nothing is ever snapshotted automatically.
- **Provider versioning (AWS S3).** For S3 vaults, the bucket itself keeps every version. Vaulthalla turns versioning
  on only after showing an estimate of what it will cost — **Provider Versioning — Estimated Monthly Cost** — and
  after you acknowledge it (and, when costs can't be estimated, a separate acknowledgement of unpriced recurring
  charges). AWS versioning can't be undone, only suspended; Vaulthalla says so before you enable it, never suspends it
  on its own, and never deletes old versions when you remove a vault. You choose how long old versions are kept
  (30, 90 or 365 days, or indefinitely). Cloudflare R2 doesn't support object versioning and is refused.
- **Local versioning** (optional, any vault). Every change to a file keeps its previous version on this server, with
  limits you set (keep the last N, a maximum age, a size quota). For S3 vaults these versions also queue up while the
  provider is unreachable and are sent in order once it is back, so a versioned bucket ends up with the full history.

**Recovery history.** Right-click a file or folder in the web console (or `vh recovery list <vault> <path>`) to see
its snapshots, local versions and provider versions. Restoring always shows a preview first — what will be created,
overwritten or skipped, and what it costs — and asks you to type RESTORE before anything is overwritten. A folder can
be restored to a point in time from provider versions; that is a reconstruction from each file's version timestamps,
not an atomic snapshot, and the preview says so. Restoring from the provider in a smart-cache vault copies the old
version inside the bucket: nothing is downloaded to list versions and nothing is uploaded twice.

**Costs you can see.** The cost panel in **Sync & cost** and `vh recovery costs <vault>` show the estimated monthly
versioning surcharge, month to date, the 30-day forecast, how much history is retained, and what drives its growth.
Estimates are computed on this server from its own measurements and the signed price catalog — no usage is sent
anywhere — and they are labelled as estimates, not invoices. You can set a monthly threshold; going over it raises a
notification and never blocks writes.

**Fixes.** Editors can save over files on the mount again (renaming a temporary file over the original failed with an I/O error); with local versioning on, the version the save replaces is kept. Vault keys load again after a restart in the middle of a key rotation. S3 bucket listings past 1,000
objects no longer fail their signature. Deleting a folder no longer leaves its subfolders cached. A sync pass whose
bucket listing fails part-way now stops instead of working from a partial view, and S3 vaults with more than 1,000
objects index all of them. Unsent versions of a deleted file no longer stay pending in `vh vault recovery status`:
maintenance sends them to a versioned bucket (the file stays deleted) or drops them where there is no history to keep.

<!-- vl-release:entry version=1.14.1 -->
## 1.14.1 — APT signing key kept current through upgrades

_Released 2026-10-16_

`vaulthalla` now depends on `vaulthalla-archive-keyring`, which owns `/usr/share/keyrings/vaulthalla.gpg`: the
`signed-by=` key that `install.sh` and the documented manual setup have always configured. When the repository's
signing key is renewed (for example a new expiry date), the keyring package updates it on the next upgrade, so
existing installs keep verifying `apt.vaulthalla.sh` without downloading the key again or editing their APT sources.

**Upgrading.** `sudo apt upgrade` (or `apt-get dist-upgrade`) installs the new dependency. A plain `apt-get upgrade`
never installs new packages and holds `vaulthalla` back until you run one of those, or
`sudo apt install vaulthalla-archive-keyring` first. The signing key fingerprint is
`0657 4F63 2342 3EBC 99A1  DF7B E906 C69B 29C0 E706`.

No daemon, database or configuration changes.

<!-- vl-release:entry version=1.14.0 -->
## 1.14.0 — Managed S3 and R2 buckets, and event-driven sync

_Released 2026-10-16_

AWS S3 and Cloudflare R2 credentials can now administer their account. Turn it on for an existing credential with
`vh upstream admin enable <key>` (or the credential's **Provider administration** panel), and Vaulthalla can list the
account's buckets, create a new bucket when you create a vault, adopt an existing bucket after a read-only admission
check, keep its own lifecycle rule on the buckets it manages, and delete buckets it created when you explicitly ask.
One access-key pair per account does everything; who may do what is decided by the new `admin.upstream` permissions
(view, configure, provision, protect, unprotect, destroy), granted to the built-in roles as documented.

**Protection locks.** `vh upstream protect <key> <bucket> --reason …` excludes a bucket from everything Vaulthalla
does: no probes, adoption, vault binding, lifecycle or event rules, sync reads or writes, emptying or deletion,
including scheduled jobs, retries and work already running. The lock belongs to the bucket (provider, account and
name), not the credential, survives restarts and credential re-creation, and is loaded before the server makes any
upstream request. Removing it needs its own permission and an explicit, audited confirmation.

**Event-driven sync.** `vh upstream events enable <vault>` subscribes a vault's bucket to a Vaulthalla-owned queue
(AWS S3 → SQS, Cloudflare R2 → Queues with HTTP pull), and files written to the bucket by other tools reach the vault
within seconds: each event is stored before its queue message is acknowledged, deduplicated and ordered, applied to
the remote index, and only the changed keys are synced (about one HEAD and one GET per new object, one HEAD per
removal), under the vault's request and price budgets. Other applications' notification rules are preserved; only
Vaulthalla's own rules and queues are ever removed. Removals upstream now delete the vault's copy when it hasn't
changed since the last sync and the provider confirms the object is gone. If events may have been lost (dead-lettered
messages, or a delivery gap longer than the queue keeps messages), the next sync lists the bucket again instead of
trusting events. `vh upstream events status` shows queue health, backlog and errors; `repair` fixes
failed provisioning. R2 event delivery needs one Cloudflare API token (Queues: Edit, Workers R2 Storage: Edit), stored
sealed on the same credential; the R2 S3 key pair can't sign Cloudflare's account API.

**Safety.** Creating a bucket never takes over an existing one: name collisions are refused without changing
anything, and an existing bucket must be adopted explicitly. Deleting or detaching a vault leaves its bucket and
objects in place. Deleting a bucket is a separate operation, only for buckets Vaulthalla created and no vault uses,
after a preflight with object and version counts and a typed confirmation, and it reports partial results honestly.
Every control-plane change is in the upstream audit log (`vh upstream audit`), which shows each reader only the
credentials they may view. Bucket names and regions are validated before any request, and a bucket's identity (and so
its lock) follows the credential's endpoint, whatever provider label the credential was saved under.

Existing credentials and vaults are unchanged until you turn administration on: plain credentials make no
administrative calls. Also fixed: an object overwritten upstream by another tool could fail to sync on vaults that
don't encrypt upstream. On vaults that do, an object without Vaulthalla metadata over an encrypted file is still
treated as tampering unless the vault's event subscription imports foreign objects (the default for adopted buckets;
other vaults that encrypt upstream ignore foreign objects unless you choose `--foreign-objects import`).

<!-- vl-release:entry version=1.13.0 -->
## 1.13.0 — Vaulthalla on macOS

_Released 2026-10-13_

Vaulthalla now installs on Apple Silicon Macs (macOS 14 or later) as a system service, from an installer package or
Homebrew (`brew install --cask vaulthalla/tap/vaulthalla`). Both run the same package: it creates a hidden
`_vaulthalla` service account, keeps vault data, sealed secrets and a private PostgreSQL database in
`/Library/Application Support/Vaulthalla` where only that account can read them, and starts the server, the web
console and the database at boot through launchd, before anyone logs in. The person installing it is enrolled for
`vh` and becomes the CLI `admin` (change it later with `vh`). Upgrading reinstalls over the top and keeps every vault;
`/Library/Application Support/Vaulthalla/uninstall.sh` removes it and keeps the data unless given `--purge`.
On macOS the vault isn't mounted in Finder yet: use the web console, the S3 gateway or `vh fs`.

HTTPS on macOS is one command: `sudo vh setup caddy --domain vault.home.arpa` serves the console, WebSockets,
uploads and downloads (and, with `--s3-domain`, the S3 gateway) through Caddy, running as the service account.
Internal names (`.home.arpa`, `.internal`, `.lan`, `.local`, `.test`) get certificates from Vaulthalla's own CA, which is
name-constrained to your hostnames so trusting it on a device can't let it vouch for any other site; `--trust` trusts
it on the Mac, and the command prints how to trust it on phones and other computers. Public names get Let's Encrypt
certificates, through Cloudflare DNS with `--dns-cloudflare` (the same credentials file `vh setup nginx` uses on
Linux) when the Mac isn't reachable from the internet, or use your own certificate with `--cert`/`--key`. Caddy renews
certificates by itself; `vh setup caddy --status` shows what is served, and `vh teardown caddy` removes it.

The package isn't signed by Apple yet. Opened from Finder, macOS blocks it the first time: choose **Open Anyway** in
System Settings → Privacy & Security, then run it again. `sudo installer -pkg vaulthalla-<version>-arm64.pkg -target /`
and the Homebrew cask install it without that prompt.

Existing behavior on Ubuntu installs is unchanged. Internals that touched Linux-only system calls now sit behind small
platform interfaces, so one code base builds and passes its tests on both systems.

New: `vh fs ls`, `vh fs get` and `vh fs put` read and write vault files over the control socket, without a mount, with
the same permissions as the web console. Downloads to a file are written atomically and only when complete; uploads
are stored only when every byte arrives, and `--overwrite` refuses to replace a file that changed meanwhile. This is
an interim path for macOS until its FUSE mount can map local users to their own Vaulthalla identities.

Fixes found along the way:

- `vh … --help` no longer reads an uninitialized color theme while rendering help text.
- The `vh` client and daemon compute the control-socket address length portably and refuse socket paths that are
  too long instead of truncating them.
- On the FUSE mount, an exchange-rename (`renameat2(RENAME_EXCHANGE)`) is now refused instead of silently
  overwriting the second file.
- Binding the first CLI user to the `admin` account no longer attempts a group change the unprivileged daemon could
  never make (membership is already checked when `vh` connects).

<!-- vl-release:entry version=1.12.3 -->
## 1.12.3 — Trustworthy integration testing, an admin-role fix and typed console errors

_Released 2026-10-12_

##### Fixed

- **Admin roles:** deleting an admin role that accounts still hold is refused again. The check counted the wrong
  table, so a held role could be deleted, which silently removed the admin role from every account that had it; an
  unused role could also be refused for no reason.
- **Web console:** moving, renaming or copying into a folder that doesn't exist (or from a missing source) now says
  "not found" instead of a generic error.

##### Web console follows the server's command definitions

- The console's command types are generated from the daemon's own command definitions, so the two can't drift
  apart unnoticed.
- After a daemon upgrade, an open console page notices that the server's commands changed and suggests reloading
  (once, without interrupting anything). This uses a new read-only command, `meta.contract.get`, which needs a
  signed-in session and returns no secrets.

##### For contributors: an integration engine for the real daemon

- `vaulthalla-server` can run as a fully private test instance (`VH_TEST_MODE=1`): its own database, paths, ports,
  CLI socket and FUSE mount. It refuses to start if anything would point at a real install. `vh` honours
  `VAULTHALLA_CLI_SOCKET` to talk to such an instance.
- Tests are isolated from the development install. `make test` (DB-backed unit tests) and `make itest` (integration
  proofs) each run against a database created for that run and dropped afterwards, with private paths and nothing
  installed. The old `make run_test`, which installed a test build over the system binaries, rotated a shared test
  password into the daemon's environment file and could reach the development database, is gone (`run_test` now
  runs `make itest`). One-time setup: `sudo tools/harness/bootstrap.sh`.
- Test mode can no longer fall back to the configured database: it needs its connection settings in the environment,
  and the test-only wipe helpers refuse any database that isn't a test database.
- `tools/harness` drives many independent CLI, web-console (ws), HTTP and FUSE sessions against a private instance,
  checks every result against an authorization model, canaries and cross-surface parity, records a replayable trace,
  shrinks failures and keeps them as regressions. See `.claude/context/testing.md`.

<!-- vl-release:entry version=1.12.2 -->
## 1.12.2 — Identity checks from memory and cheaper previews

_Released 2026-10-11_

Every FUSE operation, preview, download, S3 request and permission check used to reload the caller's account (and,
for most permission checks, the vault owner's) from the database, together with the full member list of every group
the account belonged to. Accounts and groups now live in memory as one shared object each, kept current as they
change, so those checks no longer wait on the database.

##### Faster

- FUSE operations (`stat`, `ls`, `open`, reads and writes) no longer query the database to identify the caller or to
  check vault permissions.
- Thumbnail grids, previews, downloads and S3 gateway requests no longer reload accounts per request.
- Requests signed in by the session cookie (thumbnails, previews, downloads) check the session with one database read
  instead of three; the session signing key stays in memory instead of being read and unsealed for every request.
  Revoked sessions are still refused at the next request.
- Listing a folder in the FUSE mount (`ls`) checks the database with one query instead of reloading the folder and
  each of its subfolders, and no longer scans every cached entry to find the folder's contents.
- Adding, overwriting or deleting a file updates the totals of every folder above it in one statement instead of
  two per level.

##### Changes take effect at once

- A rename, a role change, a vault role or permission override, a group membership or a group's vault role, made
  from the CLI or the web console, applies to the very next request everywhere: open web sessions, the S3 gateway
  and the FUSE mount included, without waiting for a session to refresh.
- Changes made directly in the database (for example with `psql`) are picked up within about a second.
- **Security:** a deactivated account could still use the FUSE mount through its Linux UID; it is now refused at the
  next operation, like everywhere else. Deleted and deactivated accounts are refused at the next request even on
  connections that were already open.
- Password hashes are no longer kept in memory with the account; logins and password changes read them from the
  database each time.

##### Previews and thumbnails

- The file grid's readiness check (`/preview/batch`) answers from the cache index in one query instead of reading
  and decrypting every cached thumbnail just to say it exists.
- A file that can't be previewed (corrupt or over a limit) is reported as such once; the grid used to keep asking
  for it.
- Opening an image also leaves its grid thumbnails behind, and concurrent requests for the same file share one
  decode instead of each decoding it. The image or PDF page you opened is sent as soon as it is ready; its grid
  thumbnails are finished right after, from the same decode.
- Background thumbnail generation (uploads, cloud sync, grid fills) has its own render budget and can no longer
  make the image viewer wait or answer "busy".
- Serving a cached preview costs one database round trip instead of six, and PDF page previews no longer read a
  second cache entry for the page count.
- The grid asks for thumbnails sized for its tiles (256 px, 512 px on high-density screens) instead of stretching
  128 px images. Thumbnails are smaller to store and send (4:2:0 chroma), and transparent PNGs render on white
  instead of black. Existing thumbnails are regenerated on first view.
- Cached previews are no longer flushed to disk one by one (they are verified on every read and regenerated if a
  crash damaged one), which makes generating thumbnails much lighter on slow disks.

##### Fixes

- Overwriting a file from the web console or the API now updates the folder sizes the file browser shows right away;
  they could stay stale.
- Vault roles now grant their sync permissions. A member whose vault role (their own, or a group's) allows triggering
  a sync, editing sync settings or signing the encryption waiver can now do so on that vault; before, only admin
  vault globals counted, so built-in roles such as contributor, editor and manager could not trigger a sync on
  someone else's vault.
- S3/R2 vaults using the `keep_remote` or `keep_newest` conflict policy no longer download a file again on every sync
  after downloading it once. A file neither side changed since its last sync is left alone under every policy.

<!-- vl-release:entry version=1.12.1 -->
## 1.12.1 — Restarts in about a second

_Released 2026-10-11_

`systemctl restart vaulthalla`, package upgrades and `make dev` used to take 5 seconds on a freshly started daemon
and, once it had been running for a while, 30 seconds ending in a forced kill. The daemon now stops in tens of
milliseconds and a full restart takes about a second.

- **No more 30-second hang on stop.** The thread pools could lend a worker to another pool; stopping them then
  waited forever on a worker parked on the wrong queue, until systemd killed the process. Workers are no longer lent,
  and every pool stops within a deadline.
- **Stopping no longer waits out timers.** Services, the watchdog and the sync scheduler wake the moment a stop is
  requested instead of finishing their current sleep, and all services stop in parallel (FUSE last).
- **A held mount can't block shutdown.** If something still has the mount open (a shell sitting in
  `/mnt/vaulthalla`, an open file), the daemon aborts its FUSE connection after one second instead of hanging; the
  journal names the connection it aborted.
- **A hard limit.** From the first SIGTERM the daemon exits within 10 seconds whatever it is doing, including a
  startup stuck on an unreachable database; a second SIGTERM exits at once.
- **Faster startup.** The daemon no longer computes four deliberately slow password hashes on every start.
- The Runtime health page no longer shows the "Borrowed" worker column (workers are not lent anymore).

<!-- vl-release:entry version=1.12.0 -->
## 1.12.0 — Current PDFium and libpqxx 8, with sturdier database connections

_Released 2026-10-10_

This release moves Vaulthalla onto the two libraries it builds for itself, now published only on apt.vaulthalla.sh:
PDFium tracking Chrome Stable (Chromium 155) and libpqxx 8. apt.vaulthalla.sh is now a required package source;
the upgrade pulls in the new PDFium runtime (`libpdfium8059`) and no longer needs a libpqxx runtime package.

#### Upgrading

- Upgrade with `sudo apt update && sudo apt upgrade` (or `apt full-upgrade`, or `apt install vaulthalla`). Plain
  `apt-get upgrade` keeps Vaulthalla back because the release adds a new dependency (`libpdfium8059`).
- `libpdfium-2025` and `libpqxx-7.10` are no longer needed and `apt autoremove` offers to remove them. They are no
  longer published, so keep them until you are sure you won't roll back to an earlier release.
- libpqxx 8 requires PostgreSQL 11 or newer; a remote database server older than that is refused at startup.
- An IPv6 `database.host` may be written with or without brackets (`::1` or `[::1]`).

#### PDF previews

- PDF previews and thumbnails render with current PDFium. Documents that use predefined CJK character maps now
  render their text; the previous build left it blank.
- Pages render straight into the preview image: about half the memory per page and noticeably faster renders, with
  identical output.

#### Database connections

- A database server or network that stops answering without closing the connection is now detected within about a
  minute (TCP keepalives), and the connection is replaced instead of a request waiting for the kernel's two-hour
  timeout.
- A connection that libpqxx reports as unusable after an error (for example a COMMIT whose outcome is unknown) is
  replaced before it can serve another request.
- Vaulthalla's sessions show up as `vaulthalla` in `pg_stat_activity`.

<!-- vl-release:entry version=1.11.2 -->
## 1.11.2 — Sync conflict resolution, recoverable vault deletion, Health access and streaming folder downloads

_Released 2026-10-10_

This release adds a way to resolve sync conflicts, resolves the open product decisions on vault deletion, stats access, sharing settings, folder deletion
and copying, and makes folder downloads stream at any size.

#### Upgrade notes

- **Two settings were renamed.** `sharing.enable_public_links` is now `sharing.enable_email_validated`, and
  `s3_gateway.default_remote_sync_strategy` / `default_remote_conflict_policy` moved to `vaults.s3`. Your
  `config.yaml` is not rewritten: the old names keep working and the daemon logs a deprecation warning at startup.
  Rename them when convenient; saving settings from the console writes the new names.
- **Deleting a vault is now a schedule, not an immediate delete.** `vh vault delete` and the console make the vault
  disappear at once and purge its data when `vaults.retention_window` ends (default 5 minutes); until then
  `vh vault restore` brings it back. A deleted vault's name, mount name and bucket stay reserved until it is purged.
  Scripts that delete vaults keep working; `--now` and keeping an S3 vault's encrypted objects without an exported
  key need `--yes` / `--accept-key-loss` when there is no terminal. Migration 106 adds the deletion records.
- **A user whose API keys are still bound to a vault can't be deleted**, including vaults deleted but not yet purged.
- **New S3/R2 vaults default to the `ask` conflict policy** (`vaults.s3.default_remote_conflict_policy`). Existing
  vaults keep theirs. Migration 107 adds the new "resolve sync conflicts" vault permission and grants it to every
  role that can trigger a sync.
- **Health has its own permission.** Migration 105 adds "view stats" (`admin.stats.view`) and grants it to the admin,
  auditor, platform operator and super admin roles, plus any custom role that could already see Health.
- **`rmdir` on the mount refuses a folder that still has contents** (`ENOTEMPTY`). It used to delete the contents.
- **Copying needs create permission where the copy lands** and download permission on what is copied. The built-in
  `reader` role (no upload) can no longer copy.

#### Sync conflicts

- Under the `ask` policy, a file changed both in the vault and in the bucket since they last agreed is recorded as
  a conflict, once, and waits for a decision while everything else keeps syncing. A change on only one side syncs
  normally, and a conflict closes itself if both copies become identical again.
- Resolve conflicts with **Keep local** or **Keep remote** on the console's Sync Conflicts page (a button in the top
  bar and a System page, shown only when there is something to resolve): select several or all, filter by vault,
  and click a conflict to compare both copies side by side (images, media, a text diff, or the metadata). The bucket
  copy is fetched only when you open it, within the vault's request and price budgets; copies over 32 MiB aren't
  previewed.
- From the CLI: `vh sync resolve` (or `vh resolve`) opens an interactive session in a terminal; `--list`,
  `<id...> --keep-local|--keep-remote` and `--vault X --all` script it.
- Resolving needs the new vault permission `vault.sync.action.resolve_conflicts` plus Overwrite on the file. A
  decision is refused if either copy changed after the conflict was recorded.

#### Vault deletion

- Deleting a vault no longer leaves its data behind. It disappears from listings, the mount, shares, sync and the S3
  gateway at once, stays restorable for `vaults.retention_window` (`vh vault restore`, or Vaults → Deleted vaults),
  and is then purged: local data always, and the bucket's objects too when you chose that at delete time.
- **Delete now** skips the restore window after one extra confirmation. It never shortens the key retention window.
- Encryption keys of deleted vaults are kept for `vaults.tpm_retention_window` (90 days), or
  `vaults.s3.tpm_retention_window` (180 days) for S3 vaults, and stay exportable with `vh vault keys export`. A small
  record of the vault (name, key, dates) remains after the purge.
- Deleting an S3 vault asks whether to delete the bucket's objects too. Keeping encrypted objects whose key was never
  exported needs an explicit acknowledgement on the CLI and in the console, because without the key they can never be
  decrypted again. `vh vault keys export` now records each export, and every delete warns when a vault's key was never
  exported. Existing installs have no export records yet, so the first delete of each encrypted vault warns.
- New: `vh vault deleted` lists vaults waiting for their purge, `vh vault restore` brings one back, and `vh vault delete`
  takes `--now`, `--delete-upstream` / `--keep-upstream`, `--accept-key-loss` and `--yes`.

#### Health and stats

- The built-in admin role can open Health and see the health dot. Health, the health dot and every server, daemon
  and system statistic follow `admin.stats.view` instead of a full-admin check.
- A vault's owner sees that vault's statistics without an admin role; other people's vaults stay private.
- The 24-hour trend view reads the same 5-minute data as the 7-day view, so it is never larger than the week.
- Unknown values are shown as unknown: cost figures without a monthly budget are no longer a fake $0.00, and the
  file-metadata cache no longer reports "0 B of 0 B". The preview cache reports its configured size from startup.

#### Sharing and settings

- Operators can turn share links off: `sharing.enabled` turns off every link, and `sharing.enable_anonymous` and
  `sharing.enable_email_validated` turn off one kind each. Links already handed out stop working while their switch
  is off and work again when it is turned back on. The console hides what is turned off.
- New S3/R2 vaults take their sync strategy and conflict policy from `vaults.s3.default_remote_sync_strategy`
  (`cache`) and `vaults.s3.default_remote_conflict_policy` (`keep_local`) when none is given, from the CLI or the
  console.
- `websocket_server.max_connections` (default 1024) now limits open console and share connections. Connections over
  the limit get `503` and the console reconnects.

#### Web console

- Icons are cyan again, matching the console's accent. They rendered black everywhere; status icons keep their
  status colors.

#### Files

- Deleting a file no longer deletes the folder it was in or that folder's parents, in the console, on the mount,
  through the S3 gateway or by sync. Delete the folder itself to remove it.
- Copying a folder copies everything inside it, and every copied file opens immediately (copied files used to have
  no content until a sync pass that never ran). Copies are checked against permissions for every item and against
  the vault's quota, and a failed copy leaves nothing behind.
- Folder downloads stream as a ZIP at any size: the 256 MiB and 4096-file limits are gone and the browser shows the
  archive's size and progress from the start. File names keep their Unicode characters and leading dots inside the
  ZIP. Folders with more than 50,000 items are refused with a clear message in the transfer panel, and a file that
  can't be read mid-download fails the download instead of saving a damaged archive.
- On share links, a folder download counts as one download, and the console's pre-download check never counts.

<!-- vl-release:entry version=1.10.2 -->
## 1.10.2 — Security and stability fixes

_Released 2026-10-09_

This release fixes authorization, account lifecycle and filesystem-cache defects found while provisioning an
authorized penetration-test fixture, plus the open log-hygiene and API-consistency bugs.

#### Sharing and authorization

- **Public share links work on any folder or file, not just the vault root.** The share permission check evaluated
  the share path in the wrong path space, so every subfolder or file target was refused with
  `missing_share_public_permission`. In the same path, a share path that matched another vault's mount name was
  judged against that other vault's root. Links are now checked against the vault they belong to, the filesystem
  permission check refuses any entry from a different vault, and a link whose `root_entry_id` doesn't match its
  path, vault or type is refused when it is created.
- **The mount no longer confirms that hidden paths exist.** Inside a vault, a path you have no permission to see now
  consistently answers `No such file or directory`, whichever operation reaches the daemon first. Paths you can see
  but can't act on still answer `Permission denied`.
- **The mount no longer serves cached metadata across users.** The kernel caches lookups and file attributes for all
  users of the mount, so a user without access could `stat` a path another user had just opened (for up to a minute
  after it was created). Every lookup and `stat` is now checked for the calling user. Files you may download are now
  also visible to you in lookups and directory listings even when your role grants no preview.

#### Accounts

- **Deleting a user no longer fails** for anyone who has shared, used a share link, uploaded into someone else's
  vault, kept file versions or held a lock. Attribution and audit records keep their history without the identity
  link. File locks and the public share links the user created are removed with the account.

#### Filesystem

- **Recreating a vault with a deleted vault's name starts empty.** The filesystem cache kept a deleted vault's
  entries, so uploads into a new vault with the same name failed with `Upload target already exists` until the
  daemon restarted. Renaming a vault also moves its cached entries to the new mount name.

#### Logs and operations

- Rate-limited and unauthorized web-console requests log one warning per client and command per minute, plus a
  "suppressed N more" summary, instead of one line per request. The rate-limit message names the right limiter.
- Expected refusals (permission denied, not found, invalid input) are no longer logged as database errors, and a
  failed refresh-token check logs its reason.
- Stopping or upgrading the package no longer marks `vaulthalla-web.service` as failed.

#### Breaking: S3 gateway and pricing WebSocket payloads

- `s3.gateway.credentials.*` commands no longer accept a bare `id`. Name the credential with `credential_id` (or
  `access_key` / `name`), a role override with `override_id`, and a permission with `permission_id` (or
  `permission_qualified` / `permission_name`). A payload that carries `id` is refused with an `invalid` error naming
  the expected field. The bundled web console already sends the explicit fields. `vh s3-gateway creds role override
  remove` also takes `--override-id`.
- The same rule now applies to pricing: `pricing.budget.override.approve` / `.deny` take `override_id` and
  `pricing.notifications.ack` takes `notification_id`. A bare `id` (or a missing field) is refused with `invalid`.

<!-- vl-release:entry version=1.10.1 -->
## 1.10.1 — Simpler Cloudflare DNS-01 setup for the S3 domain

_Released 2026-10-09_

#### `--certbot-dns-cloudflare` takes the credentials file directly

Publishing the S3 gateway on its own hostname used to take two flags. Now the credentials file is the value of
`--certbot-dns-cloudflare`:

```bash
sudo vh setup nginx --domain vault.example.com --s3-domain s3.vault.example.com \
  --certbot-dns-cloudflare /etc/vaulthalla/certbot/cloudflare.ini
```

The older form, `--certbot-dns-cloudflare --cloudflare-credentials <path>`, still works, and
`--cloudflare-credentials <path>` on its own now also selects DNS-01 mode. If both flags are given with different
paths, setup refuses to run instead of guessing.

#### The credentials file is documented

`vh setup nginx --help` and the [S3 Gateway Setup](https://vaulthalla.io/docs/s3-gateway/setup) guide now explain
the whole setup:

- the file holds `dns_cloudflare_api_token = <token>`, a Cloudflare API token with **Zone → DNS → Edit** on the
  zones of both hostnames;
- how to create it as a root-only `0600` file;
- why it has to stay in place after setup (certbot reads it again on every renewal);
- why `--s3-domain` needs DNS-01. Vaulthalla renders both HTTPS hosts itself, and DNS-01 is the mode that issues
  one certificate covering both, without opening port 80.

The S3 gateway guide no longer shows `--s3-domain` with `--certbot`, which setup has always refused.

#### `vh setup` help no longer needs sudo

`vh setup nginx --help` (and `--help` on `setup db`, `setup remote-db` and the `teardown` commands) asked for sudo,
and under sudo printed the lifecycle helper's terse internal help instead of the documented one. Help now comes
from the same command reference as every other `vh` command, without sudo. If the daemon is not reachable, for
example before `vh setup db`, `sudo vh setup … --help` still prints the helper's own help.

<!-- vl-release:entry version=1.10.0 -->
## 1.10.0 — Rich previews, streaming downloads and safer key rotation

_Released 2026-10-08_

### Security fixes in previews and share links

- **Previews now follow vault permissions.** Rendered previews require the same vault access as downloads, and
  someone who cannot read a vault can no longer tell which paths exist in it.
- **Preview-only share links stay preview-only.** They show rendered images and PDF pages, but never hand out a
  file's original bytes (or a converted copy of something only a download link should get).
- **Nothing decrypted is left on disk for previews.** PDF and image previews render in memory, cached previews are
  encrypted with the vault key (old unencrypted thumbnails are deleted on upgrade and regenerate), and the daemon
  tells nginx not to buffer decrypted responses to disk. New installs also disable proxy buffering in the nginx
  site; an existing site file is not modified and relies on that header.
- **Hostile images and PDFs are bounded:** oversized images are refused from their header before decoding
  (`preview.max_render_pixels`, 64 MP by default), at most four renders run at once, and a file that fails to
  render is not retried until it changes.
- **A crash restarts the daemon instead of hanging the mount.** A race in file-type detection could crash the
  daemon under concurrent uploads; it is fixed, and a crash now exits and restarts cleanly rather than leaving
  `/mnt/vaulthalla` (and `apt`) stuck.

### Long generated passwords are accepted again

Changing a password (including the first-login change of the `admin` password) refused most long, randomly
generated passwords with "New password does not meet password policy". The dictionary check rejected any
password that contained a common word of three or more letters anywhere inside it, so a 64-character password
from a password manager almost always failed on some fragment like `doc` or `bet`, and the longer the password,
the more likely it was to be refused.

The dictionary check now refuses a password only when the password itself is a dictionary word, ignoring case
and any digits or symbols around it (`Sunshine2024!` is still refused). Registration and password changes now
apply the same policy:

- 8 to 128 characters.
- Passwords shorter than 20 characters need at least one letter and one digit. Longer passwords and
  passphrases (`correct-horse-battery-staple`) don't.
- Not a dictionary word, not on the common-password lists, and not found in public breaches.

When a password is refused, the error now says which rule it broke.

### Downloads stream, with seeking and no size cap

Downloads are streamed straight from the encrypted vault instead of being decrypted into memory first: the first
byte arrives immediately, memory use no longer grows with file size, and the old 256 MiB download limit is gone
(folder downloads as ZIP are still limited). Range requests, `HEAD`, ETags and conditional requests work, so
video and audio seek, resumable download tools resume, and the browser can revalidate instead of refetching.
Integrity is still checked: each file version is authenticated once before ranged reads are served from it.
Busy servers answer new HTTP connections beyond `http_preview_server.max_connections` with a retryable 503
instead of slowing everyone down.

### Safer vault key rotation

**Vault key rotation can no longer strand files on a dropped key.** A rotation now finishes only when every encrypted file was re-encrypted and committed; if any file fails, is open, or changes mid-way, the previous key stays loaded (so everything stays readable) and the next sync retries. Each file's new ciphertext is written to a durable side file and swapped in only after the database records its new IV, and an interrupted rotation is repaired on the next sync or restart by keeping whichever copy authenticates. Cloud vaults in Cache mode now rewrite their local copies too, remote-only files are re-encrypted without writing anything locally, and empty files no longer abort a rotation. File overwrites through the web and API also replace ciphertext atomically.

### Cloud vaults: local copies first, remote-only files readable

**Reading a cloud file that is stored locally no longer downloads it from S3.** Share-link downloads and previews and the built-in S3 gateway read the local encrypted copy, which costs no requests or egress (gateway range requests read only the requested bytes). **Files that exist only in the bucket (Cache mode) can now be previewed and downloaded:** the first read fetches the object once, after the same price-budget check sync uses and under a strict request cap, verifies it in full, and keeps it as a local encrypted copy (an object stored unencrypted upstream is encrypted on the way in; nothing decrypted touches the disk). Budget refusals are reported as unavailable instead of spending. Operators who would rather not keep copies can opt into metered range reads (`preview.media.remote: ranged`; note that individual ranges are not integrity-checked) or turn remote reads off (`off`). Fetched copies are not evicted yet.

### STEP/STP models in the 3D viewer (optional package)

Install `vaulthalla-preview-cad` to preview STEP and STP CAD models: the server converts each model to glTF once, and the web console shows it in the 3D viewer. Conversion runs in a separate, sandboxed helper process, never inside the daemon: it gets the file's bytes over a private channel (nothing decrypted is written to disk), cannot open files for writing, reach the network, start programs or interfere with the daemon, and is killed if it exceeds its memory, CPU-time, thread, wall-clock or output limits (`preview.derive.*` in `config.yaml`). A malformed or hostile model fails that one conversion and nothing else. The sandbox needs a kernel with Landlock enabled: without it the helpers refuse to run and conversions report "converter unavailable" (the daemon log says why). Helpers run only from root-owned locations, and `preview.derive.helper_dir` can be changed only in `config.yaml`, not from the web console.

`vaulthalla-preview-cad` and `vaulthalla-preview-media` are separate packages that `vaulthalla` only suggests, so the core package still installs without Open CASCADE or FFmpeg's libraries. Every new `preview.*` setting is optional; the shipped `config.yaml` lists them, commented out, with their defaults.

#### Optional media helper (`vaulthalla-preview-media`)

- A new optional helper probes video and audio files (container, codecs, duration, and whether Chrome, Firefox
  and Safari can play them directly), renders poster frames, and transcodes to browser-safe H.264/AAC as
  fragmented MP4 or HLS. It runs out of process, reads plaintext only through the daemon's range channel (no
  plaintext temp files, and MP4 files with the index at the end are read in place), and sandboxes itself before
  touching input. Output size, duration, dimensions and wall time are capped.
- Hardware encoding (`preview.media.hwaccel`: VAAPI, Quick Sync, NVENC) is probed and falls back to software on
  any failure. Hardware paths have not yet been validated on real GPUs; software (libx264) is the tested path.

#### Converted previews are cached encrypted

- Converted models, posters and transcodes are produced once per file version by a small background queue
  (`preview.derive.max_concurrency` at a time, at most `preview.derive.max_queue` waiting) and stored encrypted
  with the vault key. Editing a file makes the old conversion invalid automatically; deleting a file (moving it
  to the trash included) or removing a vault deletes its conversions; a finished key rotation drops conversions
  sealed under the old key. A file that cannot be converted is not retried until it changes (or for
  `preview.derive.failure_ttl_hours`).
- The cache stays within `caching.max_size_mb`, and conversions unused for `caching.thumbnails.expiry_days` are
  removed. On the first start after upgrading, thumbnails that older versions stored unencrypted are deleted;
  they are regenerated, encrypted, when next viewed.

### Web console
#### Previews in the web console

The preview sheet now opens far more than images and PDFs, in the console and on share links:

- **Video and audio** play in the browser with seeking, straight from the encrypted vault (no autoplay). When
  your browser can't decode a format you get a Download button and, when the optional media converter is
  installed on the server, a "Convert for playback" option.
- **PDFs** page through every page (buttons or PageUp/PageDown), fitted to the page or the width.
- **3D models** (GLB, glTF, STL, OBJ, and STEP when the optional CAD converter is installed) open in an interactive viewer you can
  orbit, pan and zoom. The viewer only downloads when you open a model.
- **Text, code and Markdown** files open as text (Markdown rendered safely: no embedded HTML, no remote images).
  In the console you can edit and save them in place; if someone else saved the file since you opened it, you
  choose whether to reload their version, overwrite it, or copy your text, and nothing is lost silently.
- **SVG and WebP** images show as they are.
- Share links respect their permissions: a preview-only link shows image and PDF previews, and explains that
  video, audio, 3D and text need a link that allows downloads.
- Downloads of any size stream directly; the console checks a download with a lightweight request first instead
  of starting it twice.

#### 3D models in the browser

GLB, glTF, STL and OBJ files open in an interactive 3D viewer: drag to orbit, right-drag or Ctrl-drag to pan,
scroll or pinch to zoom, with Fit, Reset, a model-sized ground grid, a wireframe toggle and a readout of meshes,
triangles, vertices, materials and bounding-box size. glTF files that keep their buffers and textures in separate
files, and OBJ files with a `.mtl` material library and textures, load those files from the same vault folder
(a missing texture shows the model untextured instead of failing). Draco- and meshopt-compressed glTF work offline:
their decoders ship with the console, and the viewer never contacts a third-party host (a model that points at
another host is not followed). Models over 20 million triangles, and glTF files that require KTX2/Basis compressed
textures, show an explanation instead of freezing the tab. The viewer (Babylon.js) loads only when a model is
opened, so the file browser and share pages load no extra JavaScript for it.

<!-- vl-release:entry version=1.9.2 -->
## 1.9.2 — Quiet package upgrades

_Released 2026-10-05_

`apt upgrade` no longer prints a fifteen-line status report for Vaulthalla. A clean upgrade now prints one line:

```
[vaulthalla] Upgraded 1.9.1-1 -> 1.9.2-1: services restarted, daemon healthy. Log: /var/log/vaulthalla-package.log
```

A second `Action:` line appears only when something is waiting on you (for example, the generated web `admin` password file still exists). Warnings still print, one line each. A hard failure, such as the daemon not running after the restart, a missing CLI socket, no TPM backend or a failed database bootstrap, prints an error and the full summary. Fresh installs and reinstalls still print the full summary with the database, TPM, nginx and web console next steps.

Every step, the full summary and systemctl output are now kept in `/var/log/vaulthalla-package.log` (root-readable, rotated at 1 MiB, removed on purge). To see everything on the terminal, run `sudo env VH_PACKAGE_VERBOSE=1 dpkg-reconfigure vaulthalla`. `apt remove` now prints a single line when the services stop cleanly.

<!-- vl-release:entry version=1.9.1 -->
## 1.9.1 — A rebuilt web console, readable files on the mount, correct times on non-UTC servers

_Released 2026-10-04_

### The web console, rebuilt

The web console has a new look and a new structure. It keeps the dark theme with cyan accents, now with one
consistent visual language on every page, and it is much lighter: pages load about a third less JavaScript,
and the console only asks the daemon for what the page on screen needs.

- **One navigation for everything.** A single sidebar groups the console into Files, Shares, Vaults, Access
  (users, groups, roles), Storage & cost (provider credentials, cost control, S3 gateway) and System (health,
  notifications, settings). It only shows what your role can use. Press `⌘K` / `Ctrl+K` anywhere to jump to a
  page, vault, user or action.
- **Files.** Upload with the new Upload button (files or whole folders) or drop several files and folders at
  once; every dropped item now arrives. Rename, move, copy and delete from a menu on each row, by right click, or
  from the keyboard (arrows, Enter, F2, Delete, Ctrl+A); deleting always asks first. Folder paths are part of the
  address, so back, refresh and links to a folder work. Large folders stay fast. Transfers show progress, speed
  and time left, can be cancelled, retry briefly interrupted files, and the browser warns before you close a tab
  mid-upload. A refused download (for example over the size limit) is reported in the transfers panel instead of
  replacing the page.
- **Vaults** open as one page with tabs: overview (live stats), access (assign, change and remove roles for users
  and groups, plus path-scoped permission overrides), shares, sync & cost, gateway and settings.
- **Health** (formerly the dashboard) shows only what the daemon reports: when a value is unknown or the daemon
  is unreachable it says so, and never shows green. Polling stops when you leave the page or hide the tab.
  The daemon's own health ratings were corrected too: a value it can't measure (slow queries without
  `pg_stat_statements`, connection errors) is rated unknown instead of healthy, the oldest database transaction
  warns only after an hour (it used to warn on every idle install), and FUSE errors that are part of normal
  operation (a lookup of a name that doesn't exist yet) no longer raise a warning.
- **Shares.** Recipients get the same file browser, with paths in the address. The new "Upload dropbox" preset
  lets people send files into a folder without seeing what's already there. Rotating or revoking a link asks first.
- **Safer by default.** Every destructive action asks for confirmation. Logging out clears everything the browser
  held for the session, and the access token is no longer stored in the browser. When the daemon restarts, the
  console says it is reconnecting instead of sending you to the login page.
- **Fixes:** users can be deactivated again (choosing "Inactive" used to save the user as active); editing a user
  no longer fails; any admin role can be assigned; "Last login" shows "Never" instead of 1969; the version in the
  sidebar is the real one; vault owners show on the vault list; light-mode browsers no longer get an unreadable
  login page.
- **Password age is recorded.** The daemon now stores when each account's password was last set (by the user,
  by an admin reset, on the CLI or with `vh setup set-super-admin-password`), so the console can show it. It was
  always empty before. Accounts whose password hasn't changed since the upgrade show no date.
- Old console addresses (for example `/dashboard`, `/api-keys`, `/pricing-budget`, `/operator-email`) redirect to
  their new pages.

### Files on the mount are always readable, and always encrypted on disk

Vault files are stored encrypted on disk, and the mount at `/mnt/vaulthalla` is where you read them in plain form.
Until now the mount handed out the stored bytes as they were. Any file uploaded through the web console, synced
down from S3, or renamed or moved (on the mount or in the console) read back as **encrypted bytes** with `cat`,
editors, `tar` or `rsync`. Files written through the mount were left **unencrypted** on disk until something renamed
them. Web downloads were never affected.

- The mount now decrypts files when they are opened and encrypts changes when they are closed or synced
  (`fsync`). `close` returns once the change is encrypted on disk, so the console shows it right away. Renaming or
  moving a file no longer re-encrypts it.
- `ls -l`, `stat` and `du` report the real file size. They used to show 0 for files written through the mount and
  the encrypted size (16 bytes more) for others, after a restart.
- `truncate` works on the mount. It used to be silently ignored.
- Opening a file for writing now needs write permission on it, and a refused write changes nothing. A user with
  read-only access could open a file for writing, and a refused write had already been written to disk.
- **On the first start after the upgrade** each vault's files are checked once: files left unencrypted are
  encrypted, and wrong sizes are corrected. This takes longer on vaults with many files written through the
  mount, and an S3 vault may upload those files once more. Nothing needs to be done by hand.
- Temporary decrypted copies (for downloads and previews) are now readable only by the daemon.
- `ls -l` and `stat` on the mount pick up changes made elsewhere (a file replaced in the console, a sync download)
  right away. They used to keep showing the old size until the kernel dropped the file from its cache.
- A vault no longer disappears from the mount when the kernel frees cached directory entries (under memory
  pressure, or `echo 2 > /proc/sys/vm/drop_caches`). The vault and everything in it used to answer "No such file or
  directory" until the daemon restarted.

### Faster page loads, previews and downloads

Every check of a signed-in session cost the daemon about half a second, because session tokens were stored with
the same slow hash as passwords. A console page load paid that twice, and every preview, download and upload
paid it once. Session tokens are now stored as a SHA-256 digest, which is the right tool for long random values
the server mints itself, so the check takes well under a millisecond. Existing sessions keep working: each
stored token is upgraded the first time it is used.

The console also stopped asking the daemon about the session before loading every page. It only checks that you
have a session cookie; the console then confirms the session over its connection, sends you to the login page if
it was revoked, and shows its reconnecting state (not the login page) while the server is unreachable.

The cost-alerts bell is lighter and more accurate. It fetches the 8 newest open alerts and a summary from the
server instead of 50 alerts every minute, and its count and colour cover every open alert you can see, so an
older critical alert is never hidden. When more alerts are open than shown, "View all N alerts" opens Cost
control.

### An optimized, hardened daemon

The daemon and CLI in the packages are now compiled with full optimization (`-O3`) and Debian's standard hardening:
`_FORTIFY_SOURCE=3`, stack protector, stack clash protection, control-flow protection, and full RELRO. Packages up
to 1.8.x shipped them unoptimized and without those protections, because of a build-configuration mistake, so this
release is faster across the board (the server binary is also about 30% smaller).

### Times on servers outside UTC

On a server whose PostgreSQL time zone isn't UTC, most times the daemon reported were off by the UTC offset: a
file uploaded a minute ago showed as "7 hours ago" on a Mountain Time host, and `vh user list` printed local times
marked as UTC. The daemon now talks to PostgreSQL in UTC, and the upgrade converts every stored time to a
time-zone-aware value.

- **Before you upgrade:** the upgrade reads times already in the database as the database's current time zone
  (`SHOW timezone` in `psql`). If you changed that setting after installing, times written before the change stay
  off by the difference.
- The first start after the upgrade rewrites the tables that hold times once, so it takes longer on large
  installs. Servers already on UTC skip the rewrite.

### API keys

- Editing an API key in the web console now changes the key in place. It keeps its id, and every vault that
  uses it keeps its S3 binding. Saving an edit used to delete the key and create a new one, which silently
  removed the bucket binding (and upstream encryption setting) from every vault using the key. Leave the secret
  empty to keep the stored one. New credentials are checked against the provider before they are saved, and
  running vaults switch to them right away.
- Removing an API key that a vault still uses is refused, on the CLI and in the web console, and the message
  names those vaults. Deleting a user is refused the same way while another vault still uses one of their API
  keys. The database enforces this as well: a schema migration changes the vault-to-key reference from
  "delete the vault's binding" to "refuse".

### Uploads and downloads

- Browser uploads no longer fail after 30 minutes. An upload session used to expire 30 minutes after it
  started, so long uploads on slow links failed at the end and lost their partial data. A session now stays
  open while data keeps arriving, expires after 30 minutes without activity, and ends after 24 hours at most.
- Downloads keep their file names. Names with non-ASCII characters (`naïve 日本.pdf`) arrive intact in current
  browsers, and names that start with a dot (`.env`) keep the dot instead of downloading as `env`.

### Link shares

- Folders that received uploads through a share link can be deleted again. Deleting such a folder (or anything
  above it) used to fail with a database error; the link's upload history is now kept without its folder.
- The "Upload Dropbox" share role is upload-only on new installs: recipients can upload but can't list the
  folder, so they don't see each other's submissions. Existing installs keep their `share_upload_dropbox` role
  unchanged. To make it upload-only there too, run `vh role vault update share_upload_dropbox --deny-dirs-list`.

### Vault permission overrides

Path-scoped allow/deny overrides on a vault role assignment (for example "deny downloads under `/finance/**`")
can now be listed, added, changed and removed from a vault's Access tab, not only with `vh vault role override`.

### Folder sizes and item counts

- Moving or renaming a file or folder into another folder now updates the size and item count of both folders
  (and the folders above them), as uploads always did. A folder that received files by a move used to show
  "0 items", and the folder they came from kept counting them. Copies and deletes update them too.
- Moving or renaming a folder into another folder now works when the folder it leaves holds anything else. It
  used to fail with an I/O error. Files inside a folder moved under a newer folder keep working: their location
  on disk was worked out from the wrong folder order.
- Deleting an empty folder (or one holding only empty folders) from the web console removes it. It used to stay
  listed after its contents on disk were gone.
- Counts that are already wrong on an existing install are not recomputed by this release.

### Vault sizes and quotas

- Each vault now reports its own size. Every vault used to report the size of the whole storage directory,
  which is mostly the default vault's data, so an empty vault (or an S3 vault with nothing cached locally) showed
  the default vault's usage in the vault overview, the Health storage view and `stats.vault`.
- Vault quotas are checked against that vault's own data. A vault with a quota used to be charged for every other
  vault's files and the preview cache, so uploads and syncs into it could be refused as over quota while it was
  nearly empty.
- For an S3 vault the reported size is what is stored on this server (the local cache), not the bucket's total.
- The vault list now includes each vault's owner name.

### Idle CPU

The daemon no longer keeps one CPU core busy while it waits for the next vault sync. A background loop
re-checked the sync schedule nonstop, so an idle server showed a constant load of about 1.0 with one core at
100% (1.8.0 and earlier). It now sleeps until the next sync is due and still starts on-demand syncs
immediately.

<!-- vl-release:entry version=1.8.0 -->
## 1.8.0 — One rulebook for the CLI and the web console

_Released 2026-10-03_

The CLI and the web console now share one implementation of every account, role, group, vault, API key, S3
gateway, budget and settings operation, so both apply the same permission rules. The audit that started this
found eleven places where the two disagreed; all are closed.

### Before you upgrade

- **The universal admin password is gone.** If the web `admin` account still uses the old default password,
  the first start of 1.8.0 replaces it with a random one, ends admin's web sessions and writes the new password
  to `/var/lib/vaulthalla/super_admin_initial_password`. Read it with
  `sudo cat /var/lib/vaulthalla/super_admin_initial_password`. Passwords you set yourself are not touched.
- New installs get a random admin password in the same file. Change it with `vh setup set-super-admin-password`
  (run as the Linux user bound as the super admin, without `sudo`), or keep it and delete the file. Nothing
  forces a password change at sign-in any more.
- Deleting a user now asks first, and their vaults are destroyed unless you transfer them:
  `vh user delete <user> --transfer-to <other>`. Scripts need `--yes`.

### Security

- Admin accounts are judged by what their role actually grants. Nobody can assign a role above their own, or
  manage an account whose role exceeds theirs; the super admin can't be renamed or have its password reset by
  others.
- Deleting, deactivating, re-roling or resetting a user ends that user's sessions immediately, and deactivated
  users can't sign in.
- List commands refuse SQL injected through `--sort`.
- S3 gateway role grants can't exceed the person granting them, bucket names aren't revealed before
  authorization, and a vault name never resolves to another owner's vault.
- Vault budgets need vault edit rights, so an owner can't drop a budget an administrator set. Only administrators
  can transfer vault ownership.

### Fixes

- Accounts on built-in roles can use their vaults through their role's global policy again. Every account had
  been written with an empty one, which also left the S3 gateway bucket list empty. Startup repairs existing
  accounts.
- Vault changes take effect without a restart, and `vh status` and the web console agree when PostgreSQL is down.
- Login rate limiting sees real client addresses behind nginx (#125), and login bursts no longer stall other
  connections (#132). Intermittent nginx 502s during the periodic session sweep are fixed.
- Stopping the S3 gateway or preview service no longer risks a crash while connections are open.
- Role permission flags, `vh role admin create --from` and vault role overrides work as documented, and unknown
  CLI options are rejected instead of ignored.

### New

- The web console's delete-user dialog asks the same question as the CLI and can transfer the user's vaults; the
  vault form picks a new owner by username.
- New roles can start from an existing one (`--from`, or "Start from" in the web console) and then keep their own
  copy of its permissions.
- `vh setup nginx` warns before exposing the console while the generated admin password's plaintext file still
  exists, and offers to change the password or delete the file.
- `vh user update --disable|--enable`; `vh user create` creates the user's default vault, as the web console does.
