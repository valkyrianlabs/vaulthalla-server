- Proxy Mirror: a linked server hands out packages and share links of another one: peer.proxy.set, `vh peer proxy-mirror`,
  peer.proxy.offer, .visit and .fetch between the servers (feature proxy_mirror), event peer.proxy.asked, PUT /peer/proxy/<request> on the
  device listener, and migrations 208, 218 and 220 (peer.proxy_*, share_link.via_node_id and .address, share_package.front_node_id and
  .address) (#671)
- The share page goes through as a whole: `via` in share.session.open and share.email.challenge.*, then fs.list, fs.metadata, /download,
  /preview and /upload/sessions of that visitor are answered by the linked server. The bytes of an upload are fetched from the one with the public address
  (GET /peer/proxy/<request>); connections between the two are kept for the next request (#671)
- A link that asks for an address says nothing about what it leads to before the address is confirmed: root_path is "/" and the label null until then (#671)
- share.through.options: every address a link can have, and what is in the way; `through` in share.link.create, .update, package.create,
  .update and in their answers. A link that moves gets a new token (#671)
- `vh share servers | create | list | move | end`, not offered to agents (#671)
- New vault permission share.through_server for files and folders (bit 19), needed to share through a linked server.
  Migration 208 adds it to the catalog and changes no role and no account. Refusal code proxy_denied.
