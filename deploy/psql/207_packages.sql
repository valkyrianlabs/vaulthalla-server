-- Packages (design/sharing/packages.md): files and folders of one vault, put together for one person, who gets them as
-- one finished download.
--
-- share_link.target_type 'package'   what opens a package: its token, expiry, sessions, email codes and counts. Such a
--                                    link grants no operation, so everything a share link opens stays closed to it, and
--                                    no list of share links shows it.
-- share_package                      whom it is for, and who packed it: its files are served by that person's rights.
-- share_package_pick                 what was picked, as the picker shows it again: entries taken in or left out, the
--                                    nearest one on an entry's path deciding. Its place is kept too (the folder, and the
--                                    path as it was): programs that save a file by writing a new one in its place must
--                                    not turn "left out" into "taken in".
-- share_package_member               what was packed: the files and folders of the download, in order, under their paths
--                                    in it. A rename or a move keeps them; a deleted file leaves its row without an entry.
--                                    Its sender is told what became of them: `source` is where each lay in the vault,
--                                    `rewritten_at` when its content was first written after that.

ALTER TABLE share_link DROP CONSTRAINT IF EXISTS share_link_target_type_check;
ALTER TABLE share_link
    ADD CONSTRAINT share_link_target_type_check CHECK (target_type IN ('file', 'directory', 'package')),
    ADD CONSTRAINT share_link_package_check
        CHECK (target_type <> 'package' OR (allowed_ops = 0 AND link_type = 'access' AND root_path = '/'));

CREATE TABLE share_package
(
    share_id         UUID PRIMARY KEY REFERENCES share_link (id) ON DELETE CASCADE,
    recipient        VARCHAR(160) NOT NULL DEFAULT '',
    sender           VARCHAR(160) NOT NULL DEFAULT '',
    message          TEXT         NOT NULL DEFAULT '' CHECK (char_length(message) <= 2000),
    -- Who may open it with a one-time code; none: whoever has the link (share_link.access_mode says the same).
    emails           TEXT[]       NOT NULL DEFAULT '{}',
    packed_by        INTEGER      REFERENCES users (id) ON DELETE SET NULL,
    packed_at        TIMESTAMPTZ  NOT NULL DEFAULT CURRENT_TIMESTAMP,
    published_at     TIMESTAMPTZ,  -- null: a draft, which nobody can open yet
    last_download_at TIMESTAMPTZ
);
CREATE INDEX idx_share_package_packed_by ON share_package (packed_by) WHERE packed_by IS NOT NULL;

CREATE TABLE share_package_pick
(
    share_id UUID    NOT NULL REFERENCES share_package (share_id) ON DELETE CASCADE,
    position INTEGER NOT NULL CHECK (position >= 0),
    entry_id INTEGER REFERENCES fs_entry (id) ON DELETE SET NULL,
    included BOOLEAN NOT NULL,
    folder_id INTEGER REFERENCES fs_entry (id) ON DELETE SET NULL,
    path     TEXT    NOT NULL,
    PRIMARY KEY (share_id, position)
);
CREATE INDEX idx_share_package_pick_entry ON share_package_pick (entry_id) WHERE entry_id IS NOT NULL;
CREATE INDEX idx_share_package_pick_folder ON share_package_pick (folder_id) WHERE folder_id IS NOT NULL;

CREATE TABLE share_package_member
(
    share_id  UUID    NOT NULL REFERENCES share_package (share_id) ON DELETE CASCADE,
    position  INTEGER NOT NULL CHECK (position >= 0),
    entry_id  INTEGER REFERENCES fs_entry (id) ON DELETE SET NULL,
    directory BOOLEAN NOT NULL,
    path      TEXT    NOT NULL CHECK (path <> '' AND path NOT LIKE '/%'),
    modified  BIGINT  NOT NULL,  -- Unix seconds, as packed: a rename doesn't change a byte of the download
    source    TEXT    NOT NULL,
    rewritten_at TIMESTAMPTZ,
    PRIMARY KEY (share_id, position)
);
CREATE INDEX idx_share_package_member_entry ON share_package_member (entry_id) WHERE entry_id IS NOT NULL;

-- Every write path changes the file's row, so a trigger there misses none (as the change journal, migration 115). New
-- content is another size, or a new IV and a new hash under the same key version. What only seals the same content again
-- doesn't count: a key rotation changes the key version, a format conversion leaves the hash, and the first sealing of a
-- file that was just written has no IV before.
CREATE OR REPLACE FUNCTION vh_share_package_rewritten() RETURNS TRIGGER AS $$
BEGIN
    UPDATE share_package_member SET rewritten_at = CURRENT_TIMESTAMP
    WHERE entry_id = NEW.fs_entry_id AND rewritten_at IS NULL;
    RETURN NULL;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS vh_share_package_rewritten ON files;
CREATE TRIGGER vh_share_package_rewritten AFTER UPDATE ON files FOR EACH ROW
    WHEN (OLD.size_bytes IS DISTINCT FROM NEW.size_bytes OR
          (COALESCE(OLD.encryption_iv, '') <> '' AND OLD.encryption_iv IS DISTINCT FROM NEW.encryption_iv AND
           OLD.content_hash IS DISTINCT FROM NEW.content_hash AND
           OLD.encrypted_with_key_version IS NOT DISTINCT FROM NEW.encrypted_with_key_version))
    EXECUTE FUNCTION vh_share_package_rewritten();
