## Vaults

- **A kept opaque copy can be claimed on the server that holds it.** When a copy's link has ended (its owner ended it
  keeping the copy, or the two servers were unlinked), a super admin of the holding server who has the vault's recovery
  kit or key export can restore it there as an ordinary vault: `vh vault recover --from-held <copy> --kit <kit>`, where
  `<copy>` is the opaque vault's number from `vh vault opaque list`. Before, this took a dump, removing the copy and a
  recovery from the dump. The claim runs the same recovery as from a dump (the same proofs, salvage rule, step-up,
  `--generation`, `--into` and `--dry-run`, every file checked before anything is written, a generation whose content
  the copy lacks refused with the files it lacks, freshness unverified), reading the copy straight from the server's
  own store. Once the vault is written the opaque copy is gone and its link row says `claimed`; a claim that fails or is
  interrupted at any point leaves the copy exactly as it was, so it can be claimed again, dumped or removed. A copy
  still in use by its owner is refused (`opaque_copy_in_use`), and so is one being dumped (`opaque_vault_busy`). A
  claim makes the holding server hold the vault's keys: you give them to it with the claim. The console's
  `vault.recover` command takes the copy too (`opaque_vault`).
