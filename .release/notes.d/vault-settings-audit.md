## Audit trail

Every change of a vault's settings is now in the audit trail and under **What happened** on the Health page, with the vault and each setting's
old and new value: `cooper changed vault 'Photos' (4): quota from 10GB to 20GB`. It makes no difference whether the change came from the
console, `vh` or Vaulthalla Desktop, and a refused change is recorded too. Only accounts that may see the vault see these events.

`vh secrets set` leaves an event that names the secret, never its value.

The local limit of a vault is now part of `vault.settings.change`; it was `vault.local_limit.set`. Recovery settings have the action
`vault.recovery.set`. If you filter a forwarded trail by action, adapt the filter.
