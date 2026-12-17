## AI agents

AI apps can now work with the files in your vaults. Through `vh mcp` and the remote MCP endpoint for paired Macs,
an agent gets the same file tools Vaulthalla Desktop offers for its own vaults: `fs_list` (with search), `fs_read`,
`fs_write`, `fs_mkdir`, `fs_copy`, `fs_rename` and `fs_delete`. They act as your account, with your permissions.
Files your account can't see stay out of reach and out of sight.

An agent never overwrites a file blindly. To replace one it must pass the version it last read, and if the file
changed since, nothing is written. Deleting needs your OK, like any destructive command. A device with a read scope
gets only `fs_list` and `fs_read`; a write scope adds everything but `fs_delete`.
