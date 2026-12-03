- Device listener, relayed streams and server links: X25519MLKEM768 first in the TLS 1.3 group list when the runtime
  OpenSSL offers it (probed once), classical groups after it; on OpenSSL 3.0 no group list is set. The negotiated group
  is recorded per connection: `tls_group` in device.list (in memory) and in peer.list link health.
