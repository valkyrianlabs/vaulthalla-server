## Documentation

- The documentation at vaulthalla.io/docs is reorganised around the task a reader came for: install commands and quick
  answers come first, procedures are numbered steps, and options, roles and permissions, states, paths, exit codes and
  symptom/cause/fix lists are tables. Administration has a landing page, and macOS is described consistently
  (Secure Enclave key sealing, production status).
- **New: Linked Servers And Mirrored Vaults.** From two servers to a mirrored vault: linking, the linked server's vault
  role, offering and accepting a vault, working in the copy, held changes, versions on the mirror, key rotation and
  deleting a mirrored vault, and a page with every mirror state, what it means and the way out (link down, resync,
  switch, take over, the old core returning, detach, relink).
- **New: Server Health.** Every health finding class with its severity and where to look, acknowledging versus
  silencing, and `vh health` exit codes for monitoring.
- Corrected: role and override examples use the real `--allow-<permission>` / `--deny-<permission>` flags, and paired
  devices are described with their scopes.
