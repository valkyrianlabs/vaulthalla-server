- Proxy Mirror: a linked server hands out packages and share links of type download of another one: peer.proxy.set, `vh peer proxy-mirror`,
  peer.proxy.offer, .visit and .fetch between the servers (feature proxy_mirror), event peer.proxy.asked, PUT /peer/proxy/<request> on the
  device listener, and migrations 208, 218 and 220 (peer.proxy_*, share_link.via_node_id and .address, share_package.front_node_id and
  .address) (#671)
- share.through.options: every address a link can have, and what is in the way; `through` in share.link.create, .update, package.create,
  .update and in their answers. A link that moves gets a new token (#671)
- `vh share servers | create | list | move | end`, not offered to agents (#671)
- New vault permission share.through_server for files and folders (bit 19), needed to share through a linked server.
  Migration 208 adds it to the catalog and changes no role and no account. Refusal code proxy_denied.
