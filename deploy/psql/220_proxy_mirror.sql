-- Proxy Mirror (#671, design/sharing/proxy-mirror.md): one linked server hands out links and gifts of another at its own public
-- addresses. Replaces the first form of it in 208, which had one address for each pair.
--
-- peer.proxy_serve, proxy_allow              what an admin here said: this server hands out that one's links; that one may hand
--                                            out this server's. Null: nobody answered yet, which is how a request of the other
--                                            server is known.
-- peer.proxy_peer_serves, proxy_peer_allows  the same of the other server, as it last said (peer.proxy.offer)
-- peer.proxy_addresses                       its public addresses, the first one is its default
-- share_link.address                         the address a link was given, a package's as well; null: the first one of the server
--                                            it opens at

ALTER TABLE peer
    ADD COLUMN proxy_serve       BOOLEAN,
    ADD COLUMN proxy_allow       BOOLEAN,
    ADD COLUMN proxy_peer_serves BOOLEAN,
    ADD COLUMN proxy_peer_allows BOOLEAN,
    ADD COLUMN proxy_addresses   JSONB NOT NULL DEFAULT '[]' CHECK (jsonb_typeof(proxy_addresses) = 'array');

UPDATE peer
SET proxy_serve       = CASE WHEN packages_serve_url IS NOT NULL THEN TRUE END,
    proxy_allow       = CASE WHEN packages_send THEN TRUE END,
    proxy_peer_serves = CASE WHEN packages_offer_url IS NOT NULL THEN TRUE END,
    proxy_addresses   = CASE WHEN packages_offer_url IS NOT NULL THEN jsonb_build_array(packages_offer_url) ELSE '[]' END
WHERE packages_serve_url IS NOT NULL OR packages_send OR packages_offer_url IS NOT NULL;

ALTER TABLE peer
    DROP COLUMN packages_serve_url,
    DROP COLUMN packages_send,
    DROP COLUMN packages_offer_url;

ALTER TABLE share_link
    ADD COLUMN address TEXT CHECK (address LIKE 'https://%' AND char_length(address) <= 200),
    DROP CONSTRAINT share_link_via_check,
    ADD CONSTRAINT share_link_via_check CHECK (via_node_id IS NULL OR target_type <> 'package');

UPDATE permission
SET description = 'Allows sharing through a linked server (Proxy Mirror), on top of the right to share by link. The files pass through '
                  'the other server''s memory decrypted, and whoever controls that server could read them; they aren''t written to its disk.'
WHERE name IN ('vault.fs.files.share.through_server', 'vault.fs.directories.share.through_server');
