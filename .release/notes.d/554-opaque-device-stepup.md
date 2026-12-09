## Vaults

- **Vaulthalla Desktop offers and removes opaque copies without a console approval.** A paired Desktop (a full-access
  device connected directly) can offer a vault as an opaque copy, end a copy with its removal and remove a copy held
  here on its own connection, without asking for a person's approval in the web console. The account's permissions
  still decide who may, the recovery cooldown still holds an offer back, and each use is in the audit trail
  (`auth.stepup.grant`, `method: device_session`). Nothing else changes for paired devices: keyed mirrors, deleting a
  vault, key export and recovery still need an approval, and AI agents, scoped devices and devices connected through the
  relay still can't do any of it. The web console still asks you to confirm it's you.
