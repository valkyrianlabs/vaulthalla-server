## Files

- **An overwrite shortly after the server starts no longer leaves a file unreadable.** Until a vault's first sync pass
  after a start, a write over an existing file in a folder (S3 gateway, API) could be stored beside the file instead of
  in it. The file then failed with `Content header failed authentication (generation_mismatch)`, and its vault's sync
  failed on it every time. The new content was not lost, and neither was the previous version.
- **If you have such a file,** write it again after upgrading: the new write replaces it and the vault syncs again.
- **Two writers creating the same file at the same moment** no longer mix up their contents: one creates it, the other
  overwrites it or is told it exists.
