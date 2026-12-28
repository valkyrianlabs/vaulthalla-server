-- Whether what was given really arrived (#673, design/sharing/transfers.md).
--
-- share_transfer           one download through a share link or a package, over however many connections, visits and restarts it
--                          takes. The server that has the vault keeps it, also when a linked one hands the download out.
--   visitor                who, for telling one download from another: the visitor's session, or a digest of the link, the
--                          address and the browser on a link that anybody may open
--   sent                   the bytes that went out, "0-100,200-300": what was sent twice counts once
--   served                 how many went out in all: what was sent twice counts twice
--   state, reason          running, interrupted, complete; and why it stopped
--   notice, noticed_at     what its sender was told
-- share_link.notify        whether its maker wants to be told

CREATE TABLE share_transfer
(
    id          BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    share_id    UUID        NOT NULL REFERENCES share_link (id) ON DELETE CASCADE,
    event       VARCHAR(32) NOT NULL,
    visitor     TEXT        NOT NULL,
    email       TEXT,
    user_agent  TEXT,
    entry_id    INTEGER     REFERENCES fs_entry (id) ON DELETE SET NULL,
    path        TEXT        NOT NULL,
    name        TEXT        NOT NULL,
    etag        TEXT        NOT NULL,
    size_bytes  BIGINT      NOT NULL CHECK (size_bytes >= 0),
    sent        TEXT        NOT NULL DEFAULT '',
    served      BIGINT      NOT NULL DEFAULT 0,
    speed       BIGINT      NOT NULL DEFAULT 0,
    state       VARCHAR(16) NOT NULL DEFAULT 'running' CHECK (state IN ('running', 'interrupted', 'complete')),
    reason      VARCHAR(16) NOT NULL DEFAULT 'none'
        CHECK (reason IN ('none', 'left', 'stalled', 'link_closed', 'server_stopped', 'unreadable')),
    resumes     INTEGER     NOT NULL DEFAULT 0,
    started_at  TIMESTAMPTZ NOT NULL,
    moved_at    TIMESTAMPTZ NOT NULL,
    ended_at    TIMESTAMPTZ,
    notice      VARCHAR(16) CHECK (notice IN ('interrupted', 'complete')),
    noticed_at  TIMESTAMPTZ
);
CREATE INDEX idx_share_transfer_share ON share_transfer (share_id, moved_at DESC);
CREATE INDEX idx_share_transfer_open ON share_transfer (state) WHERE state <> 'complete';
CREATE INDEX idx_share_transfer_noticed ON share_transfer (noticed_at) WHERE noticed_at IS NOT NULL;
CREATE INDEX idx_share_transfer_entry ON share_transfer (entry_id) WHERE entry_id IS NOT NULL;

ALTER TABLE share_link ADD COLUMN notify BOOLEAN NOT NULL DEFAULT TRUE;
