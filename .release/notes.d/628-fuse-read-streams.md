## The mount streams files that are only read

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
