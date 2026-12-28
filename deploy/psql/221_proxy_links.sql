-- What goes through a Proxy Mirror, and ending it there (#671, design/sharing/proxy-mirror.md).
--
-- proxy_link            at the server with the public address: a link or a gift of a linked one that it hands out. Only what it takes
--                       to show and to end one: no token, no name, no path
--   node_id             the server that has the files. Not its `peer` row: a stop outlasts unlinking and linking again
--   kind                the link's type, or 'package'
--   used_at             when something of it was last asked for
--   stopped_at, _by     an admin of this server ended it here; it stays ended until one allows it again
-- share_traffic         bytes to and from visitors of links and gifts, by the hour. node_id '': this server's own, all in one row
-- peer.proxy_speed      bytes a second that this server sends through that one, for everything together; null: no limit
-- peer.proxy_stopped    ids of this server's links that the other one ended at its end, as it last said (peer.proxy.offer)

CREATE TABLE proxy_link
(
    node_id    TEXT        NOT NULL,
    link_id    UUID        NOT NULL,
    kind       VARCHAR(16) NOT NULL CHECK (kind IN ('download', 'upload', 'access', 'package')),
    address    TEXT,
    expires_at TIMESTAMPTZ,
    seen_at    TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    used_at    TIMESTAMPTZ,
    stopped_at TIMESTAMPTZ,
    stopped_by TEXT,
    PRIMARY KEY (node_id, link_id)
);

CREATE TABLE share_traffic
(
    hour    TIMESTAMPTZ NOT NULL,
    node_id TEXT        NOT NULL,
    link_id TEXT        NOT NULL,
    bytes   BIGINT      NOT NULL CHECK (bytes >= 0),
    PRIMARY KEY (hour, node_id, link_id)
);

ALTER TABLE peer
    ADD COLUMN proxy_speed   BIGINT CHECK (proxy_speed > 0),
    ADD COLUMN proxy_stopped JSONB NOT NULL DEFAULT '[]' CHECK (jsonb_typeof(proxy_stopped) = 'array');
