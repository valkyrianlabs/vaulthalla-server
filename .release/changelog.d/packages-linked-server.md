- Proxy Mirror: a linked server hands out packages and share links of another one: peer.proxy.set, `vh peer proxy-mirror`,
  peer.proxy.offer, .visit and .fetch between the servers (feature proxy_mirror), event peer.proxy.asked, PUT /peer/proxy/<request> on the
  device listener, and migrations 208, 218 and 220 (peer.proxy_*, share_link.via_node_id and .address, share_package.front_node_id and
  .address) (#671)
- The share page goes through as a whole: `via` in share.session.open and share.email.challenge.*, then fs.list, fs.metadata, /download,
  /preview and /upload/sessions of that visitor are answered by the linked server. The bytes of an upload are fetched from the one with the public address
  (GET /peer/proxy/<request>); connections between the two are kept for the next request (#671)
- A link that asks for an address says nothing about what it leads to before the address is confirmed: root_path is "/" and the label null until then (#671)
- What goes through a Proxy Mirror, for super admins of the server with the public address: peer.proxy.list and peer.proxy.stop,
  `vh peer proxy-mirror --links | --stop | --allow-link`, audited as proxy.link.stop and proxy.link.allow; peer.proxy.links and `stopped` in
  peer.proxy.offer between the servers; problem code `stopped`. Migration 221: proxy_link, share_traffic, peer.proxy_speed and
  .proxy_stopped (#671)
- Speed limit for what a server sends through a linked one: `speed` in peer.proxy.set, `vh peer proxy-mirror --speed 5MB` (#671)
- A quota for what a server hands out for linked ones: `sharing.enable_max_share_bandwidth` (off), `sharing.max_share_bandwidth_volume` and
  `sharing.max_share_bandwidth_period`; refused before the first byte with 503, `X-Vaulthalla-Quota` and `Retry-After`, audited as
  proxy.quota.refused. share.through.room, `quota` in peer.proxy.list, peer.proxy.room and peer.proxy.refused between the servers, events
  share.quota.noticed and share.download.refused, `transfers.refused`, migration 222 (share_refusal) (#671)
- share.through.options: every address a link can have, and what is in the way; `through` in share.link.create, .update, package.create,
  .update and in their answers. A link that moves gets a new token (#671)
- `vh share servers | create | list | move | end`, not offered to agents (#671)
- New vault permission share.through_server for files and folders (bit 19), needed to share through a linked server.
  Migration 208 adds it to the catalog and changes no role and no account. Refusal code proxy_denied.
