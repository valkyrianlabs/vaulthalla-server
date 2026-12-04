- Managed storage: console enrollment requests (migration 179 `cloud_storage_request`; ws `cloud.storage.request.approve`
  and `.cancel`; `vh cloud storage approve|cancel`; capability `cloud.storage.enrollment_requests`), approved by `vh`
  or a paired device with a keys step-up bound to the request, its vault or the policy and the pinned account key; 72 h
  expiry; void on another pinned account key. `cloud.storage.switch` on, `.offer.accept` and `.new_vaults` on ask a
  keys step-up on a paired device and record a request from the console.
- Managed storage: `cloud_storage_account.new_vaults` defaults to FALSE for new configurations; turning it on records
  its consent (`new_vaults_by`, `_at`, `_channel`, `_generation`, `_fingerprint`) and another pinned account key
  suspends it. Migration 179 leaves existing rows unchanged; a carried-over policy is bound to the pinned key on the
  service's first pass.
