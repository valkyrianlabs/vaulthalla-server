## Free this server's disk of files that are safely in the bucket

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

**Fixed:** a file whose content is only in the bucket, or a folder with such a file, couldn't be renamed or moved in vaults
with opaque object names.
