- Recovery kits hold one manifest checkpoint per bucket (`bucket_checkpoints`; the kit stays version 1), written by
  `vh-recovery kit add-vault` and used by `vh vault recover` and ws `vault.recover` for the bucket they read.
- Add `bucket_checkpoints` to `vh vault keys status --json` and ws `vault.keys.status`. `checkpoint` is null for a vault with
  several buckets, and Vaulthalla Cloud recovery gets none for such a vault.
- `vh vault recover` no longer reports "verified" for a checkpoint that doesn't say which bucket it is of, unless the bucket's
  history leads back to it; `--accept-rollback` accepts a contradiction with such a checkpoint.
- Update the bundled vl-keykit to 0.6.0.
