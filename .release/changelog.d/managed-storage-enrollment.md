- Managed storage: console enrollment requests (migration 179 `cloud_storage_request`; ws `cloud.storage.request.approve`
  and `.cancel`; `vh cloud storage approve|cancel`; capabilities `cloud.storage.enrollment_requests` and
  `cloud.storage.enrollment_device_approval`). Approve or cancel on the host, or from a paired device with a signature
  bound to the action, request, vault or policy and pinned account key. Requests expire after 72 hours and are void
  when another account key is pinned. `cloud.storage.switch` on, `.offer.accept` and `.new_vaults` on ask for
  a device signature from a paired device and record a request from the console.
- Managed storage: `cloud_storage_account.new_vaults` defaults to FALSE for new configurations; turning it on records
  its consent (`new_vaults_by`, `_at`, `_channel`, `_generation`, `_fingerprint`) and another pinned account key
  suspends it. Migration 179 leaves existing rows unchanged; a carried-over policy is bound to the pinned key on the
  service's first pass.
