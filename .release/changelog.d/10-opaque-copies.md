- Add opaque vaults and opaque copies (#553, #554, #555; design/encryption/04-opaque-vaults.md): a linked server holds
  a vault as ciphertext only (vault.type 'opaque', no vault_keys row, no file tree), checked by size and BLAKE2b-256,
  a manifest generation accepted only as head + 1 naming the head's hash, retention the smaller of the owner's
  vaults.opaque.retained_generations and the host's vaults.opaque.max_retained_generations (both default 5).
- Refuse an opaque vault everywhere else with one typed refusal, opaque_vault (CLI exit 77, HTTP 403, FUSE EPERM),
  with a database backstop on keys, entries, trash, sync, upstream, S3 gateway buckets and shares.
- Add migrations 184-190 and 192-197: opaque_vault, opaque_manifest_generation, opaque_object, opaque_link,
  opaque_link_publish (retry, head_hash, claim fields), opaque teardown states, claim verifier, claim envelope,
  opaque_rebind, holder binding, opaque_peer_retention and retention columns, and the admin permissions
  admin.mirror.offer_opaque (bit 2) and admin.mirror.dump_opaque (bit 3), granted to super_admin only.
- Add CLI commands: vh vault opaque list | info | dump; vh mirror opaque offer | cancel | info | list | pending |
  accept | decline | sync | end | remove | orphans | retain | retain-default; vh vault recover --from-copy |
  --from-dump | --from-held | --from-orphan (--generation, --export, --keep-copy); vh vault delete --remove-copies |
  --keep-copies.
- Add ws commands vault.opaque.list, vault.opaque.get, mirror.opaque.offer, .cancel, .get, .list, .pending, .accept,
  .decline, .sync, .end, .remove, .orphans, .retain, .retain_default and .retain_default.set; vault.recover takes
  opaque_link, opaque_vault, opaque_orphan, opaque_keep_copy and generation; storage.vault.remove takes opaque_copies.
  The dump has no ws command and is refused to agents.
- Add peer wire commands peer.opaque.offer, .answer, .cancel, .objects, .generations, .delete, .retention, .end,
  .removed, .verifier, .orphans, .claim, .claim.end, .claim.envelopes, .rebind and .rebind.state, built and parsed
  against one allowlist (mirror/opaque/Wire.hpp), and hello features opaque_copy, opaque_claim, opaque_claim_kit,
  opaque_keep_copy and opaque_retention.
- Add the opaque object lane on the device listener (PUT, ranged GET, HEAD of /peer/opaque/<uid>/o|m/...; the key
  owner from the caller's peer row, the same 404 for every other caller; kept connections closed after 1000 requests or
  20 s idle).
- Add the opaque publisher (one chain per vault from its local files, no version history) and the OpaqueCopyPublisher
  service (debounced, per-copy backoff 30 s to 15 min, retry on link-up), and replay detection of the host's chain.
- Add the claim verifier and claim envelopes (KEV1 purpose 3, label vh.kev1.claim), bound to the holder's pinned
  attestation key; claim budgets of 5 per copy and 10 per server an hour with a 15-minute cool-down.
- Add retention for closed opaque copies (the owner's ask, the holder's keep_removed, days and at_end) and the holder's
  retention sweeper.
- Add refusal codes opaque_vault, opaque_vault_busy, opaque_not_supported, opaque_link_exists, opaque_already_held,
  opaque_offer_withdrawn, opaque_bucket_only_files, opaque_copy_in_use, opaque_generation_incomplete,
  opaque_object_damaged, opaque_copy_being_claimed, opaque_claim_refused, opaque_claim_cooling_down,
  opaque_claim_unverifiable, opaque_claim_key_missing, opaque_claim_kit_mismatch, opaque_claim_key_unpinned,
  opaque_claim_key_stale, opaque_keep_copy_salvage, opaque_keep_copy_not_head and opaque_rebind_abandoned; publish
  reasons host_chain_rolled_back, host_chain_diverged, host_copy_missing, peer_revoked and host_removed.
- Add health classes system.storage.opaque_copy_behind and system.storage.opaque_copy_removed; count opaque vaults in
  stats.system.storage.
- Add audit events opaque.claim.refused, .granted, .ended, .envelopes and .rebound, opaque.mirror.rebound and
  opaque.copy.discard; a paired full-access, directly connected device's session satisfies the step-up of
  mirror.opaque.offer, mirror.opaque.end with remove_copy and mirror.opaque.remove (auth.stepup.grant method
  device_session).
- Console: offer and end dialogs and the opaque copies list on the Mirrored vaults page, hosted opaque vaults on the
  Vaults page, the mirror permissions in the role editor.
- Docs: docs/mirroring/opaque-copies.md; "no usable keys" in the CLI, console and docs, and the encryption-claims lint
  flags the retired sealed-vault term and "no keys" without "usable".
- Add the two-daemon drill vhh drill opaque.
