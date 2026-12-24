## macOS

- Rotated logs are compressed on a Mac. The default, `zstd`, isn't part of macOS, so they stayed uncompressed; without
  it the server uses `gzip` now.
- A stopping server no longer logs `[PeerLinks] Shutdown failed: mutex lock failed`. Its links were already closed.
