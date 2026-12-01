- Add Lockbox, one-time sealed credential requests: `lockbox.*` ws commands, the public `/ws/lockbox` socket and
  `/lockbox` page, capability `lockbox.v1`, and config `lockbox.*`.
- Add the web console's Lockboxes page and console opener (key wrapped by a passkey or a passphrase), and docs.
- Add migration 175: table `lockbox` and `admin_role.lockbox_permissions` (super_admin holds `use` and `manage_all`).
- Record the forwarded client address, not the proxy peer, in share sessions and share audit rows.
