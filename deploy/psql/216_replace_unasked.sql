-- "Don't ask me again in this vault", in the window before an upload replaces a file (ops::replace, .claude/context/trash.md).
--
-- replace_unasked   Vaults in which a person who doesn't want the question (users.ask_before_replace, migration 210) isn't
--                   asked even where the trash can't keep what an upload replaces. Gone when they want the question again.

CREATE TABLE replace_unasked
(
    user_id  INTEGER     NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    vault_id INTEGER     NOT NULL REFERENCES vault (id) ON DELETE CASCADE,
    since    TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (user_id, vault_id)
);
CREATE INDEX idx_replace_unasked_vault ON replace_unasked (vault_id);
