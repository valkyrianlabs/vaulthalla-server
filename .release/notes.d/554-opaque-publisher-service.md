## Vaults

- **Opaque copies are now kept up to date in the background.** After a vault with an accepted opaque copy changes, its
  key owner publishes it to the copy on its own, a few seconds after the last change (a burst of changes is one
  publish), without anyone running `vh mirror opaque sync`; when the server starts, a copy that is behind catches up
  without waiting for a change. Each copy is published on its own, so a linked server that is slow or down holds back
  no other. A copy that can't be reached, is busy or refused a generation is tried again after 30 seconds, then twice
  as long each time up to 15 minutes, never before the time a busy copy asks for, and at once when a link that was down
  comes back up; a key rotation is published like a change. A copy that failed for a reason that
  needs a person (for example `host_copy_missing`: the other server no longer holds it, or `peer_revoked`) is not
  retried until you fix the cause and sync it. `vh mirror opaque info <vault>` and the console's Opaque copies panel
  show when the next attempt is due and the last error, and `vh mirror opaque sync` (or Sync now) still runs at once,
  after a publish already under way, never beside it. The health finding `system.storage.opaque_copy_behind` is raised as
  an error as soon as a copy has failed, and as a warning for a copy that has not been current for more than a day. The
  publisher shows in `vh status` as the `OpaqueCopyPublisher` service.
