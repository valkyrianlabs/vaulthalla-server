- web: one dialog for all share links, also to change one; "Download link..." is part of it (#669)
- web: gifts and share links share the "Who can open it?" part, for one person or several (#672)
- share.link.create and .rotate_token return url_path, the address to send; share links list their recipients and role (#669)
- /download/link takes the session of a visitor who confirmed their address, and sends whoever opens a link that has a page to
  that page (303) (#669)
- share.session.open takes the session_token of an earlier visit (#669)
- Migration 217 adds share_validated_recipient.email. Changing a link so that somebody loses it ends its visits (#669)
