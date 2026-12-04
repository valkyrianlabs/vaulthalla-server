- Account recovery policy: a newer verified policy that names a recipient the accepted policy doesn't is stored in
  `cloud_account_policy_waiting` (migration 179) instead of becoming the floor; no grant is added and nothing is
  wrapped to it until `vh cloud key confirm-policy <fingerprint>` or ws `cloud.key.policy.confirm` (paired device,
  keys step-up; console refused `cloud_key_requires_device`; MCP excluded). Its removals are revoked at once; a policy
  without new recipients is accepted as before. The waiting row is re-verified against the pin on every read.
  `cloud.key.status` gains `waiting_policy`; health `cloud_account_key` gains `cloud_recovery_policy_pending`; audit
  `cloud.policy.pending`, `cloud.policy.confirm`, `cloud.policy.dropped`.
