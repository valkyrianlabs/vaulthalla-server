## Vaults

- **Linked servers can now move an opaque vault's ciphertext between them.** A linked server can now send its
  objects and encrypted manifest generations to the server that hosts its opaque copy, and read them back, whole or
  from where an interrupted transfer stopped. It uses the same pinned connection as the server mirror's file
  transfers. Only the vault's key owner is served. Each request carries the vault's uid, an object id or a generation
  number, sizes and hashes, and nothing else. The hosting server checks every byte against the stated size and hash,
  and tells the sender to try again later while it is dumping the vault. Nothing sends anything over it yet: this is
  the transport a later change will use to keep an encrypted copy of a vault on another server.
