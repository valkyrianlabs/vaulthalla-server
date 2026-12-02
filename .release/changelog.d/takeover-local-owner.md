- Take over and the planned switch give the vault a local owner in the transaction that makes this server its core
  (named account, else a local active owner, else the person taking over, else the built-in admin); the change is the
  new term's first logged change, so the old core shows it too. Audited with mirror.takeover and mirror.switch.
- `vh mirror takeover --owner` and ws `mirror.takeover` `owner`; the answer adds `owner_id` and `previous_owner`.
- A name the new owner already holds refuses the take over (conflict) or abandons the switch at its prepare
  (`mirror_owner_name_taken`), before anything changes.
- A relink gives the vault a local owner too, in the transaction that prepares the new core (the person relinking there,
  unless its owner is a local, active account); a name that account holds refuses the relink before either server changes
  anything (`mirror_owner_name_taken` on `mirror.relink.apply`, `mirror.relink.approve`, `peer.mirror.relink.propose`,
  `peer.mirror.relink.prepare`), and a detach whose new owner holds the vault's name is refused (conflict) with nothing
  changed instead of failing on the database constraint.
