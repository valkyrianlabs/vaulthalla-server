- Fix: every change of a vault's settings leaves one audit event with the vault and each setting from what to what, refused changes included; they
  show in Health's events, only to accounts that may see the vault.
- Fix: `vh secrets set` leaves an audit event (`secrets.set`) that names the secret and never its value.
- Chore: a contract check compares the settings that wait for a restart in the audit trail with the console's.
