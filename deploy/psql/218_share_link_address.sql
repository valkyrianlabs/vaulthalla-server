-- Share links at a linked server's address (#670, design/sharing/links.md), as packages have had since 208.
--
-- share_link.via_node_id   the linked server whose address the link has, by node id; null: this server's own. Only for a link
--                          that is just a download: the other server passes on a download and nothing else. A package's is
--                          share_package.front_node_id, and the two are read in one row.

ALTER TABLE share_link
    ADD COLUMN via_node_id TEXT CHECK (char_length(via_node_id) BETWEEN 1 AND 64),
    ADD CONSTRAINT share_link_via_check CHECK (via_node_id IS NULL OR (link_type = 'download' AND target_type <> 'package'));
