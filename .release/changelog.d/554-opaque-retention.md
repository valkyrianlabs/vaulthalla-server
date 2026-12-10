- Add retention for opaque copies whose link has ended (#554, mirror/opaque/Retention.hpp): the key owner's ask in days
  (per linked server, per copy; off by default) and the holder's policy (per linked server, per copy: keep_removed,
  its own days, at_end discard | hold; defaults: removals followed, none, hold). The longer period applies from the
  copy's close; a closed copy has a discard date only with a period and discard.
- Add retain_days to peer.opaque.offer, .retention (whose retention member became optional) and .end, the holder's
  report (keep_removed, retain_days, at_end) to the .generations, .retention and .end replies and discard_at to .end's
  reply and the orphan list's entries; hello feature opaque_retention. No new wire command.
- Keep a copy the owner asks to remove, closed with its retention clock, when the holder keeps that server's removed
  copies; the owner's row ends kept with the date (or held).
- Add the retention sweeper on the holder (start-up and every minute from the offer service): discards orphans past
  their date only (never a linked copy, a claim in place or over the link, a dump), settles their ended rows removed
  (retention_expired), audited opaque.copy.discard.
- Add vh mirror opaque retain <link> and retain-default <server> (--ask, --keep-removed, --days, --at-end), ws
  mirror.opaque.retain, mirror.opaque.retain_default and mirror.opaque.retain_default.set (super admins; data-destroy
  step-up in the console when at_end turns to discard), the retain member of OpaqueMirrorLink (models
  OpaqueCopyRetention, OpaqueCopyPolicy, OpaqueServerRetention), discard_at on OpaqueVaultReadout and the orphan list.
- Add migration 196: opaque_peer_retention; opaque_link retain_days, retain_days_override, retain_days_told,
  holder_keep_removed, holder_days, holder_at_end, holder_reported_at, copy_discard_at; opaque_vault owner_retain_days,
  keep_removed, own_days, own_days_override, at_end.
- Add admin.mirror.dump_opaque (bit 3 of admin_role.mirror_permissions, migration 197; granted to super_admin only):
  ops::opaque_vaults list, get and dump admit an admin holding it besides super admins (the dump still refuses agents
  and has no ws command); role editor label "Dump opaque vaults".
