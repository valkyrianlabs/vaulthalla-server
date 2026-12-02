### A vault this server takes over is owned by an account of this server

- `vh mirror takeover` (and the console's **Take over as core**) now gives the vault an owner on this server in the same step: the account named with the new `--owner`, else its owner if that is an active account here already, else you. Before, the vault kept the old core's person as its owner, an account that can never sign in here, until it was detached.
- If that account already owns a vault of the same name, the take over is refused and nothing changes; name another owner or rename the other vault.
- A planned switch does the same on the server that becomes the core: it keeps the owner if that is an active account there, otherwise its built-in `admin` owns the vault. A name `admin` already holds abandons the switch with the reason `mirror_owner_name_taken`.
- When the old core follows again, it shows the new owner as an account of the new core.
- The websocket `mirror.takeover` command takes an optional `owner` and answers `owner_id` and `previous_owner`.
