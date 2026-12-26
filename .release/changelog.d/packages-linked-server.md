- A linked server hands out packages of another one that has no public address: peer.packages.set, `vh peer packages`,
  peer.package.offer, .visit and .fetch between the servers, PUT /peer/package/<request> on the device listener, and
  migration 208 (peer.packages_serve_url, packages_send, packages_offer_url; share_package.front_node_id).
- New vault permission share.through_server for files and folders (bit 19), needed to send a package through a linked server.
  Migration 208 adds it to the catalog and changes no role and no account. Refusal code package_server_denied;
  package.options has server_vaults, a package via_denied.
