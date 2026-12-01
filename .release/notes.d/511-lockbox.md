## Lockbox

The server side of Lockbox, a way to request credentials from someone outside your server, is in place. A lockbox is a
one-time link to a page that asks for the named fields you chose. The person's browser seals what they type to a key
only you hold, the link closes, and the server keeps the sealed answer in memory until you collect it. The server never
sees the values and never writes the sealed answer to disk, so a restart before you collect means sending a new lockbox.

This release carries the commands, the public `/lockbox` page and the `lockbox` admin permission (super admins hold it).
Creating and opening lockboxes arrives with the console's Lockboxes page and Vaulthalla Desktop.

New settings under `lockbox:` in `config.yaml`: `enabled`, `default_expiry_days`, `max_expiry_days`,
`sealed_retention_days` and `max_active_per_user`.

Share sessions and their audit records now carry the visitor's real address behind nginx or Caddy, instead of the
proxy's.
