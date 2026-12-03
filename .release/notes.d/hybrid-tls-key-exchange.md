### Hybrid TLS key exchange where OpenSSL offers it

- The device listener and links between servers now prefer the hybrid key exchange `X25519MLKEM768` when the server's OpenSSL offers it (OpenSSL 3.5 and later), with the classical groups after it. It is a preference: a Desktop, browser or server that doesn't offer it connects as before, and on OpenSSL 3.0 nothing changes.
- `vh device list --json` (and the websocket `device.list`) shows the key exchange group of each device's latest connection since the daemon started, as `tls_group`; `vh peer list` and `peer.list` show each connected link's.
