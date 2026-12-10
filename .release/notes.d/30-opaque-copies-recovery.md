## Opaque copies

- **Recover a vault from a copy**, from `vh`, with the vault's recovery kit (or a key export). Every file of the chosen
  generation (`--generation`, the newest by default) is checked before anything is written, an incomplete generation is
  refused with the files it lacks, and `--dry-run` writes nothing. Users, shares and roles are not in a copy.
  - **Over the link**, while your server is still the copy's key owner:
    `vh vault recover --from-copy <link> --kit <kit>` (a salvage, `--salvage`, on the server that published it).
  - **From a dump**, after the original server is gone: the holder's operator runs
    `vh vault opaque dump <vault> ./vault.tar`, and you run `vh vault recover --from-dump ./vault.tar --kit <kit>`.
  - **In place on the holder**, for a copy whose link has ended: a super admin there runs
    `vh vault recover --from-held <vault> --kit <kit>`, and that server then holds the vault's keys.
  - **An orphan, from another linked server** that the holder lets share vaults with it
    (`vh mirror accept-all <server> on`, set on the holder): `vh mirror opaque orphans <server>`, then
    `vh vault recover --from-orphan <server>:<copy> --kit <kit> [--export <export>]`. No ciphertext leaves the holder
    until the claim is proven against the copy's claim verifier, which the holder checks without learning the key. The
    kit alone works for a copy that holds claim envelopes, otherwise a key export is needed
    (`opaque_claim_key_missing`). The proof is bound to the holder's identity key as the two servers pinned it, so it
    can't be used at another server. Wrong attempts are limited and audited with numbers only.
  - **Keep the holder as your copy:** add `--keep-copy` to an orphan claim, and the holder becomes your restored
    vault's opaque copy without a new upload. Refused for a salvage or an older generation; the copy's older
    generations are dropped.
- **Freshness.** Over the link, a rolled-back copy is caught. From a dump, a claim in place or an orphan, the report
  says freshness is unverified.
