- Take over and the planned switch give the vault a local owner in the transaction that makes this server its core
  (named account, else a local active owner, else the person taking over, else the built-in admin); the change is the
  new term's first logged change, so the old core shows it too. Audited with mirror.takeover and mirror.switch.
- `vh mirror takeover --owner` and ws `mirror.takeover` `owner`; the answer adds `owner_id` and `previous_owner`.
- A name the new owner already holds refuses the take over (conflict) or abandons the switch at its prepare
  (`mirror_owner_name_taken`), before anything changes.
