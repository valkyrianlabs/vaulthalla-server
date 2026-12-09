## Vaults

- **A vault can now be recovered from its opaque copy.** `vh vault recover --from-copy <link> --kit <kit>` rebuilds a
  lost vault from the opaque copy a linked server holds for this server, and `vh vault recover --from-dump <archive>
  --kit <kit>` rebuilds it from a `vh vault opaque dump` made on the hosting server and carried over by hand, which
  works after the original server is gone completely and needs no change on the host. The vault comes back as a local
  vault, with the same recovery kit or key export, proofs, salvage rule and step-up as a recovery from an encrypted
  bucket. Every file of the chosen manifest generation (`--generation`, the copy's newest one by default) is downloaded
  and checked against the encrypted manifest before anything is written, and a failed or interrupted recovery leaves
  nothing behind. A generation whose content the copy no longer holds is refused with the number of files it lacks
  and their paths; no file is ever restored empty or left out silently. `--dry-run` reports all of this without writing.
  Version history is not part of a copy. The console's `vault.recover` command takes the link too (`opaque_link`); a
  dump is restored with the CLI only.
- **A copy that replays an older state is caught.** The server that owns a vault now records the hash of the newest
  manifest generation each copy holds, and checks the copy's chain against it when the link comes up, before every
  publish and before a recovery over the link. A copy that serves an older generation (`host_chain_rolled_back`) or a
  different chain (`host_chain_diverged`) stops publishing until someone acts, says why in `vh mirror opaque info`,
  raises the health finding `system.storage.opaque_copy_behind` at once, and is left as it is on both servers;
  `vh mirror opaque sync` checks it again. Limit: from a dump, or after the owning server lost its records, nothing records what the copy held
  last, so a copy that serves an older generation it still keeps can't be told from its newest one; the recovery report
  says the freshness is unverified.
- **A bucket recovery no longer guesses past a failed read.** If reading the bucket's manifest root fails while
  `vh vault recover` picks the key that opens it (a network or provider error), the recovery now stops with that error
  so you can run it again, instead of continuing in a way that could rebuild the vault without its names and folders.
