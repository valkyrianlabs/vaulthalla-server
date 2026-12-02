- Identity checks on vaults (design/core/identity-gates.md): vault.require_identity_check, identity_allow_s3 and
  identity_allow_shares (migration 178, additive, all off; carried by the mirror's vault document) and
  auth.identity_check.{idle_seconds, all_vaults}. One decision (auth::identity::admit) after RBAC in the vault resolver:
  step_up_required family identity for unverified web and device sessions (their HTTP lanes share the sign-in's state),
  identity_check_required_person for agents, identity_check_required_console for the host CLI, closed for FUSE, the S3
  gateway and share links only when allowed.
- New ws commands auth.identity.status, auth.identity.lock, auth.stepup.cancel, vault.identity.status,
  vault.identity.set; vaults carry identity_check; the device approval key may answer identity; vh vault identity
  status|set. Wrong identity answers pause checks (identity_check_paused) instead of revoking the session.
