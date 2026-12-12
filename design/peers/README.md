# Linked servers and the server mirror

Design documents, never published (they live outside `docs/`). Phase 0 of the server mirror plan of 2026-11-25.
Phase 1a, the link (link.md), and the server mirror (mirror.md) are built and ship switched on (the `peers.experimental`
switch they were built behind was removed on 2026-11-27); a server that links nothing does nothing for them.

| Document | One line |
|---|---|
| [link.md](link.md) | Two servers pair, directly or through a Desktop paired with both, and keep one mutually authenticated connection. A linked server is its own kind of principal |
| [discovery.md](discovery.md) | How linked servers advertise signed price catalogs and limit discovery distance |
| [identity.md](identity.md) | Permanent ids for accounts, remote accounts, who owns and may use a mirrored vault, making two servers one deployment, audits across both |
| [mirror.md](mirror.md) | One vault on two servers: the core commits every change first, the mirror follows its replication log; changes made on the mirror; read-only while the link is down; moving the core; leaving a mirror; remotes |
| [spikes/](spikes/README.md) | What was checked in the code first, including a test run on dev |

Related: [`../storage/remotes.md`](../storage/remotes.md) (several equal remotes per vault) and
[`../cloud/mirrors.md`](../cloud/mirrors.md) (the older, experimental bucket-based replicas, which are a different
feature).

Order of work: the link and the identity foundation, then mirroring local vaults, then vaults with a remote and
forced promotion, then the full deployment mirror. Several remotes per vault is a separate track.
