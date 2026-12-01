## Lockbox

The server side of Lockbox, a way to request credentials from someone outside your server, is in place. A lockbox is a
one-time link to a page that asks for the named fields you chose. The person's browser seals what they type to a key
only you hold, the link closes, and the server keeps the sealed answer in memory until you collect it. The server never
sees the values and never writes the sealed answer to disk, so a restart before you collect means sending a new lockbox.

The web console has a **Lockboxes** page (next to Shares) for accounts whose admin role allows it (super admins do):
build the request from presets or your own fields, protect it with your passkey or a passphrase, copy the one-time
link, then open the answer in the browser and delete it from the server. The console makes the key in the browser and
locks it before the server stores it. Creating and opening lockboxes in Vaulthalla Desktop, where the key never leaves
the Mac, comes in a Desktop release. See [Lockbox](/lockbox).

New settings under `lockbox:` in `config.yaml`: `enabled`, `default_expiry_days`, `max_expiry_days`,
`sealed_retention_days` and `max_active_per_user`.

Share sessions and their audit records now carry the visitor's real address behind nginx or Caddy, instead of the
proxy's.
