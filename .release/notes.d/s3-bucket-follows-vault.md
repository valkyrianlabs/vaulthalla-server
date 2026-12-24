## S3 gateway

### A bucket lists its vault's files as they are

A bucket now reads its vault at every request. Before, a listing was served from a copy of the vault's file list that
was filled in the first time each file was seen and never corrected, and for some vaults it was filled from the wrong
source. What that fixes:

- **Vaults whose upstream objects have opaque names are listed by path.** A bucket bound to such a vault listed the
  provider's object names (`o/…`) instead of the files, left out every file that wasn't uploaded yet, and listed
  nothing under a folder. It now lists every file under its path, uploaded or not, on the server's disk or only in the
  upstream bucket, and an object name is no key: asking for one answers `NoSuchKey`.
- **Changes made elsewhere show at once.** A file added, replaced, renamed, moved or deleted through the mount, the web
  console, the CLI or a sync is right in the next LIST, HEAD and GET, in local and remote-backed buckets alike. Before,
  a replaced file kept the size and ETag it was first listed with (a film listed while it was still being copied
  stayed at that size, and clients read it short), a renamed file stayed listed under its old name as well, and a
  folder emptied elsewhere stayed a prefix.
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
