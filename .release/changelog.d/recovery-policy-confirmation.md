- Account recovery policy: a newer verified policy that names a recipient the accepted policy doesn't is stored in
  `cloud_account_policy_waiting` (migration 180). A super admin approves it with
  `vh cloud key confirm-policy <sha256> <deployment-id>` or from a paired device with `cloud.key.policy.confirm`
  and a signature bound to the deployment, policy sequence and digest. Immediate withdrawals remain effective
  until a policy authorizes the recipient again. The waiting row is re-verified against the pin on every read.
  `cloud.key.status` gains `waiting_policy`; health `cloud_account_key` gains `cloud_recovery_policy_pending`; audit
  `cloud.policy.pending`, `cloud.policy.confirm`, `cloud.policy.dropped`.
