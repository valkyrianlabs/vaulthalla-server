### One sync strategy less: `sync` is now called `mirror`

S3 and R2 vaults have three sync strategies: `hybrid`, `cache` and `mirror`. `sync` and `mirror` had come to do the same, so only
one name is left. The console, Desktop, `vh` and its completion offer these three.

- **Existing vaults keep working as they did.** A `sync` vault is shown as `mirror`.
- **`sync` is still accepted** in scripts, over the API and in `config.yaml`, and means `mirror`.
- **Experimental: vaults shared by several servers** (`vh vault join`). A `mirror` vault now takes the other server's changes,
  deletions included, as `sync` did. What the other server deletes waits in this server's trash for at least 24 hours. When a server
  joins, health, `vh status` and the vault's **Sync & cost** tab say so for a week. Each server now keeps its own strategy: until now
  the joining server's replaced the first one's. A server that never joined, or one that runs with a copy of this server's
  database, still stops the sync. Upgrade all servers of such a vault together: while one is older, each writes the manifest again
  in every sync.
- **Vaulthalla Desktop 0.16 and older** ask for the conflict setting **Keep local** before they add a second bucket to such a vault
  or save its sync settings while it has several. In an encrypted vault, the only kind that can have several, the setting has no effect.
