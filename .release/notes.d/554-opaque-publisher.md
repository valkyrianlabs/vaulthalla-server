## Vaults

- **A server can now publish a vault to its opaque copy on a linked server.** Once a linked server has accepted an
  opaque copy, `vh mirror opaque sync <link>` (or Sync now in the console's Opaque copies panel) sends it the vault's
  current files exactly as they are encrypted here, the vault's encrypted manifest and the recovery envelopes that wrap
  its keys to its recovery recipients, exactly as an encrypted bucket holds them. Only ids, sizes, hashes, numbers and
  ciphertext cross: no file or folder names, paths, user names or usable keys. A copy that missed changes gets every
  manifest generation it lacks, in order (an in-between generation whose files have been overwritten here since is sent
  without them, and `info` says from which generation on the copy is restorable in full); it is told how many generations to keep, and objects none of those
  generations name are deleted there. `vh mirror opaque info <vault>` shows how publishing goes for each copy (never
  published, publishing, up to date, behind or failed, with the reason; the last generation sent and when; objects and
  bytes sent). Version and snapshot history are not sent in this release, and publishing runs when you sync: nothing
  publishes in the background yet. A vault with the cache sync strategy, whose files may exist only in its bucket, can't
  be offered or published to an opaque copy (`opaque_bucket_only_files`).
