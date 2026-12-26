- Settings: saving a setting changes that one value in config.yaml and keeps comments, unknown keys and hand edits.
- Settings: a save no longer resets lockbox, vaults.read_grants, vaults.opaque, vaults.format_conversion,
  vaults.layout_migration and vaults.remote_attach to their defaults, nor secrets, mount and cloud in memory.
- config.yaml is never left half written: a save that fails or is cut off by a crash ends in the old file.
- Web console: idle sign-out and the preview size limit no longer ask for a restart.
