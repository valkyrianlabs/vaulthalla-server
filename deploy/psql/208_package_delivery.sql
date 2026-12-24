-- Packages handed out by a linked server (design/sharing/linked-delivery.md).
--
-- peer.packages_serve_url      this server hands out that one's packages, at this address of its own; null: it doesn't.
-- peer.packages_send           this server's packages may be handed out by that one.
-- peer.packages_offer_url      the address that one last said it hands them out at (peer.package.offer); null: it doesn't.
-- share_package.front_node_id  the linked server whose address the package's link has; null: this server's own. By node
--                              id, not by link: unlinking and linking the same server again keeps it.

ALTER TABLE peer
    ADD COLUMN packages_serve_url TEXT CHECK (packages_serve_url LIKE 'https://%' AND char_length(packages_serve_url) <= 200),
    ADD COLUMN packages_send      BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN packages_offer_url TEXT CHECK (packages_offer_url LIKE 'https://%' AND char_length(packages_offer_url) <= 200);

ALTER TABLE share_package
    ADD COLUMN front_node_id TEXT CHECK (char_length(front_node_id) BETWEEN 1 AND 64);
