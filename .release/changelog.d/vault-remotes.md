- Add migration 203: a vault's bucket is a `vault_remote` row, and everything recorded about a bucket names it. A vault
  has at most one, as before. The migration runs in one transaction, checks its row counts and has no downgrade: restore
  a database dump to go back.
- Detaching a vault removes its pending manifest publish, and versions of the old bucket no longer show as recovery
  points of a bucket attached later.
