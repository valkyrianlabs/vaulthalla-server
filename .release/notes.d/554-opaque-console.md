## Vaults

- **Opaque copies in the web console.** On **System › Linked servers › Mirrored vaults**, **Offer an opaque copy**
  offers one of this server's vaults to a linked server: it lists the servers that can hold one now and says why the
  others can't (link down, a version without opaque copies, or the vault is held there already), takes an optional
  number of manifest generations to keep, and states in plain words what the other server will hold and never get
  before you confirm (the console asks you to confirm it's you). **End copy** on an accepted copy asks whether the
  other server removes it or keeps it, closed, with no answer chosen for you; removing it asks you to confirm it's you.
  The row shows Ending until the other server is told. Refusals from the server are shown in plain words. Recovering a
  vault from a copy stays on the command line (`vh vault recover --from-copy` or `--from-dump`).
- **A user guide for opaque copies:** [Opaque Copies](https://vaulthalla.io/docs/server/mirroring/opaque-copies) explains when to use one instead of a
  mirror, exactly what the server that holds a copy can and cannot see, how to set one up, watch it, recover from it,
  end or remove it, what to do if it is replaced or rolled back, and its limits. The encryption page's "Who Can Read
  What" lists the server that holds an opaque copy.
