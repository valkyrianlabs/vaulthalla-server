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

-- The permission it takes to send files of a vault through a linked server (vl-rbac's share.through_server, bit 19 of both
-- masks, beside the ones to share by link at 17 and 18). The catalog is seeded from core only on a fresh database, so it is
-- listed here for upgraded ones. Nobody gets it with the upgrade: no role and no account's rights are touched.
INSERT INTO permission (name, description, category, bit_position)
VALUES ('vault.fs.files.share.through_server',
        'Allows sending gifts through a linked server, on top of the right to share by link. The files pass through the other '
        'server''s memory decrypted, and whoever controls that server could read them; they aren''t written to its disk.',
        'vault', 19),
       ('vault.fs.directories.share.through_server',
        'Allows sending gifts through a linked server, on top of the right to share by link. The files pass through the other '
        'server''s memory decrypted, and whoever controls that server could read them; they aren''t written to its disk.',
        'vault', 19)
ON CONFLICT DO NOTHING;
