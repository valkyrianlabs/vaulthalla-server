- FUSE: a read-only open of a file in the current storage format is served as a positioned, authenticated stream over
  the encrypted file instead of decrypting the whole file into a working copy: first byte at once, seeks anywhere, no
  scratch space. Opens for writing, files with a working copy and files in the older format behave as before (#628).
- FUSE: a file that is open only for reading no longer refuses conditional uploads and restores or defers new content
  from sync and mirror applies and the re-encryption after a key rotation; the reader keeps the version it opened.
  Deletes that arrive by sync or from a linked server, and freeing files from the server's disk, still wait for a file
  that is being read (#628).
- Docs: serve a media library (Jellyfin, Plex) from a vault with a read-only service account (#628).
