-- Who a share link is for, as its sender typed it (#669). Until now only a hash of each address was kept, so nobody could be
-- told who may open a link, or change the list without typing all of it again. Packages have kept theirs from the start.
--
-- share_validated_recipient.email   the address, trimmed and in lower case; null for one that was added before this, until
--                                   its owner asks for a code.

ALTER TABLE share_validated_recipient
    ADD COLUMN email TEXT CHECK (char_length(email) BETWEEN 3 AND 254);
