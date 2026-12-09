- Add the opaque copy publisher service (OpaqueCopyPublisher, #554): woken by the filesystem change journal's
  sequencing passes (ChangeLog observer; the ws change push sequences while it is set), debounced 2 s capped at 30 s,
  one chain publish per vault and one delivery per copy at a time, copies delivered independently, exponential backoff
  with jitter (30 s doubling to 15 min, never before a busy copy's Retry-After), resume on start, an immediate retry of
  copies behind for a transport reason when their link comes up (peer::LinkService link-up observer; once per
  scheduled attempt).
- Tell the publisher of re-seals the journal does not record (ChangeLog::notifyResealed): a key rotation pass, sidecar
  recovery and the at-rest repair. The idle sequencing check is one statement.
- Add migration 188: opaque_link_publish.attempts, next_attempt_at and behind_since.
- Retry generation_refused (after one re-read of the host's head) and publish_error with backoff instead of failing;
  add the publish reasons peer_revoked and host_copy_missing (not retried).
- Route vh mirror opaque sync and ws mirror.opaque.sync through the service while it runs; a manual sync retries a
  failed copy and skips a backoff.
- Add the health finding system.storage.opaque_copy_behind (failed copies at once as an error; copies behind for more
  than a day as a warning).
- Add next_attempt_at, attempts and behind_since to the OpaqueCopyPublish model, vh mirror opaque info and the console.
