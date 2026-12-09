- Add ending an opaque copy (#554 slice G1): vh mirror opaque end <link> --remove-copy | --keep-copy and ws
  mirror.opaque.end {link, remove_copy}; the core's row goes ending (told by the offer service, retried) then ended with
  the host's copy outcome; publishing stops at once (the publish record is dropped under the link row's lock, the
  record's writes are guarded by it, a delivery under way stops before its next message) and the vault's opaque chain
  is dropped when its last copy ends.
- Add removing a hosted opaque copy: vh mirror opaque remove <link> and ws mirror.opaque.remove (super admins,
  data-destroy step-up in the console); the owner is told with peer.opaque.removed and its row ends host_removed; new
  health class system.storage.opaque_copy_removed.
- Add the peer wire commands peer.opaque.end (core -> host) and peer.opaque.removed (host -> core) to the opaque
  allowlist; a closed opaque vault (opaque_vault.closed_at) refuses every owner instruction and lane read.
- Refuse a host's acceptance of an offer the core cancelled meanwhile (opaque_offer_withdrawn); the host removes the
  empty copy it just created, or keeps and closes one that holds data.
- End every open opaque link of an unlinked peer at both ends (core rows ended, host copies closed and kept).
- Require opaque_copies (remove | keep) to delete a vault with opaque copies (ws storage.vault.remove, vh vault delete
  --remove-copies | --keep-copies); recorded at the schedule, carried out at the purge, cleared by a restore; publishing
  pauses while the vault is pending deletion. Deleting an opaque vault held here is refused naming vh mirror opaque
  remove.
- Add migration 190: opaque_link remove_copy, copy_outcome, purge_copy and the states ending, ended, removed;
  opaque_vault.closed_at.
- Tests: bind ws handler results to a named local before range-for loops over their members in the opaque offer and
  publisher suites (the temporaries were destroyed before the loops ran; found under ASan).
