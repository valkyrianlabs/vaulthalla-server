## Vaults

- **A server can now hold a vault it has no usable keys for, as ciphertext only (an opaque vault).** This is the storage side
  of keyless copies: the node that owns a vault's keys will be able to keep a copy on another node that can't read it.
  The hosting node stores opaque objects and encrypted manifest generations, checks every byte it receives against
  the stated size and hash, accepts a new manifest generation only when it follows the current one (a replayed,
  conflicting or out-of-order one is refused), and deletes objects only when the key owner says so. It knows the
  vault's public name, how much it stores and who owns its keys, and it can dump the whole vault as ciphertext that
  the key owner can restore without it. It holds no usable keys and no file names, and every other feature (files, previews,
  the mount, `vh fs`, the S3 gateway, shares, key export and rotation, sync) refuses an opaque vault with the error
  code `opaque_vault` (exit code 77 in the CLI, HTTP 403).
- An accepted opaque copy offer from a linked server creates one (see the opaque copy notes). A vault whose keys
  Vaulthalla Desktop owns can't be hosted on a server yet. Existing vaults are unchanged.
