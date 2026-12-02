- Identity checks on vaults (design/core/identity-gates.md): vault.require_identity_check, identity_allow_s3 and
  identity_allow_shares (migration 178, additive, all off; carried by the mirror's vault document) and
  auth.identity_check.{idle_seconds, all_vaults}. One decision (auth::identity::admit) after RBAC in the vault resolver:
  step_up_required family identity for unverified web and device sessions (their HTTP lanes share the sign-in's state),
  identity_check_required_person for agents, identity_check_required_console for the host CLI, closed for FUSE, the S3
  gateway and share links only when allowed.
- New ws commands auth.identity.status, auth.identity.lock, auth.stepup.cancel, vault.identity.status,
  vault.identity.set; vaults carry identity_check; the device approval key may answer identity; vh vault identity
  status|set. Wrong identity answers pause checks (identity_check_paused) instead of revoking the session.
- Change-journal pushes for a protected vault go only to sessions identity verified at the moment of the push (they
  stop on lock or idle expiry); vault.identity.status lists what turning the check on would cut off.
- Web console: the identity check in place when a protected vault opens (cancel returns to the previous page and
  keeps the session), lock state and Lock now in vault lists and headers, a vault Identity check settings section, the
  node-wide switch and idle period under Settings > Security, and the server's bypass warnings on S3 gateway and
  share-link screens.
