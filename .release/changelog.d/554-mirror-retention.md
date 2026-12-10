- Add retention for orphaned keyed mirrors (#554, mirror/retention/Retention.hpp): the core's ask in days (per linked
  server, per mirror once begun; off by default) and the mirror node's policy (per linked server, per mirror:
  keep_removed, which per linked server stays peer.keep_vaults, its own days, at_end discard | hold; defaults: removals
  follow keep_vaults, none, hold). The longer period applies from mirror_vault.orphaned_at, set on every orphaning
  path; an orphaned copy has a removal date only with a period and discard. The period rule is shared with opaque
  copies (mirror/RetentionRule.hpp), and so is the flag and report parsing.
- Add retain_days to peer.mirror.offer, .grant (re-sent when the ask changes) and .cancel (the ask as it stood when
  the core cancelled), and the mirror node's report (keep_removed, retain_days, at_end) to their answers, with
  discard_at on .cancel's for a kept copy; hello feature mirror_retention. No new wire command.
- A mirror's own keep_removed now decides a removal the core asks for (peer.mirror.cancel) and what a deletion notice
  says happens to the copy, before the link's keep_vaults.
- Add the retention sweeper on the mirror node (the start service's tick: start-up and at most once a minute): removes
  orphaned copies past their date through removeOrphaned's path (stepMutex, still orphaned and due), never while a
  relink, detach, copy job, start or switch of it is open; audited mirror.copy.discard. The copy job now inserts under
  the start's lock.
- Add vh mirror retain <vault> and retain-default <server> (--ask, --keep-removed, --days, --at-end), ws mirror.retain,
  mirror.retain_default and mirror.retain_default.set (super admins; data-destroy step-up in the console when at_end
  turns to discard on the mirror node), the retain member of mirror.get and mirror.list rows (models MirrorRetention,
  MirrorCopyPolicy, MirrorServerRetention).
- Add migration 198: mirror_peer_retention; mirror_vault ask_days, ask_override, ask_told, holder_keep_removed,
  holder_days, holder_at_end, holder_reported_at, core_ask_days, keep_removed, own_days, own_days_override, at_end,
  orphaned_at (set on rows already orphaned); mirror_offer retain_days, holder_keep_removed, holder_days, holder_at_end,
  holder_reported_at, copy_discard_at.
