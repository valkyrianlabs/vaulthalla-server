-- A download or an upload that a linked server had no room for (#671, design/sharing/proxy-mirror.md "The quota").
--
-- share_refusal    at the server that has the files: the last one of each link, as the server that hands it out told it
--   node_id        that server
--   needs, left    bytes: what it would have taken, and what was left of `volume`
--   period         1d, 1w, 1m
--   room_at        when there should be enough again; null: never, with the setting it has
--   reference      what the visitor was shown, and the other server wrote down

CREATE TABLE share_refusal
(
    share_id   UUID        PRIMARY KEY REFERENCES share_link (id) ON DELETE CASCADE,
    node_id    TEXT        NOT NULL,
    refused_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    upload     BOOLEAN     NOT NULL,
    needs      BIGINT      NOT NULL CHECK (needs >= 0),
    room_left  BIGINT      NOT NULL CHECK (room_left >= 0),
    volume     BIGINT      NOT NULL CHECK (volume > 0),
    period     VARCHAR(4)  NOT NULL CHECK (period IN ('1d', '1w', '1m')),
    room_at    TIMESTAMPTZ,
    reference  VARCHAR(16) NOT NULL,
    told_at    TIMESTAMPTZ
);
