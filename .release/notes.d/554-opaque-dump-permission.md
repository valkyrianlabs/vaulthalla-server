## Roles

- **Dump opaque vaults** (`admin.mirror.dump_opaque`): a new admin permission that lets an admin who is not a super admin
  list the opaque vaults the server holds for other servers (`vh vault opaque list`, `info`) and dump their ciphertext
  (`vh vault opaque dump`), orphaned copies included, from `vh` on that server only: never over a link, and never by an
  agent. Super admins hold it; no other built-in role does. It shows in the role editor and `vh role admin` output.
