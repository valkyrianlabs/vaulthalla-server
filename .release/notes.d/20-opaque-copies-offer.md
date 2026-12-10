## Opaque copies

- **Offer, accept, watch.** On the server that owns the keys, run `vh mirror opaque offer <vault> --to <server>`, or use
  **Offer an opaque copy** on **System › Linked servers › Mirrored vaults**, which says which servers can take a copy
  and what they will hold, and asks you to confirm it's you. A super admin of the other server accepts or declines
  (`vh mirror opaque pending`, `vh mirror opaque accept <link>`, or **Opaque copies offered to this server** in the
  console); nothing accepts an offer on its own. Publishing then runs in the background (`OpaqueCopyPublisher`) and
  retries a copy it can't reach. `vh mirror opaque info <vault>` and the console show each copy's state and last error;
  `vh mirror opaque sync <link>` or **Sync now** publishes at once. The health findings
  `system.storage.opaque_copy_behind` and `system.storage.opaque_copy_removed` report copies that need you.
- **Who may offer and end copies:** the vault's owner, a super admin, or an admin whose role holds the new permission
  **Offer vaults as opaque copies** (`admin.mirror.offer_opaque`) and who may edit the vault and assign its vault roles
  to that server; never an AI agent, a scoped device or a relayed device. A paired Vaulthalla Desktop (a full-access
  device connected directly) can offer a vault, end a copy with its removal and remove a copy held on its server
  without a console approval; the permissions still decide, and each use is audited.
- **Limits.** A vault with the `cache` sync strategy is refused (`opaque_bucket_only_files`). A key rotation re-uploads
  every object. While a vault has an open offer or copy, switching its core role with a mirror, or a take over, is
  refused (`opaque_link_exists`).
