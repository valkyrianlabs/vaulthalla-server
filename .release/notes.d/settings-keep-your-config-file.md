## Settings

### Saving a setting leaves the rest of `config.yaml` alone

Saving one setting used to rewrite the whole file: your comments were gone, and settings the console doesn't show went
back to their defaults. Now only the value you change is written.

- **Settings that were lost:** any save in the console switched Lockbox back on if you had turned it off, and reset `vaults.read_grants`,
  `vaults.opaque`, `vaults.format_conversion`, `vaults.layout_migration` and `vaults.remote_attach`. Until the next
  restart it also turned `secrets.require_hardware` off. If you had changed one of these and saved something in the
  console since, check it in `config.yaml`.
- **Your own edits:** if you changed the file by hand and haven't restarted yet, your edits stay. Only a change to that
  same setting is refused, with a message that says so.
- **Crashes and full disks:** a save that fails or is cut off leaves the old file in place.
- **Restart notes:** Settings no longer asks for a restart after changing idle sign-out or the largest file to preview.
  Both apply right away.
