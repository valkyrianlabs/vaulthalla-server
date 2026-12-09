## Storage costs

- **Breaking: the price budget option `--no-require-verified-catalog` is gone.** Since 1.36.0 every price catalog the
  server uses is strictly verified, so a budget policy that said it did not require a verified catalog changed
  nothing: the server was already strict. The option is now removed everywhere: the flag on `vh pricing budget
  set-global`, `set-provider` and `set-vault` and on `vh s3-gateway budget set-key` and `set-key-vault`, the
  **Require a verified catalog** switch in the web console's budget policy dialog, the **Verified** column of
  `vh pricing budget list`, and the `require_verified_catalog` field of the WebSocket budget commands
  (`pricing.budget.policy.upsert`, `s3.gateway.budget.policy.upsert`) and of every budget policy they return.
  Every policy requires a verified catalog, with no way to turn it off.
  - **Your policies are kept.** On upgrade every budget policy keeps its scope, mode, currency, limits, stale-catalog
    settings and ledger. A policy that had the option turned off is now strict like every other, which is how the
    server already treated it, so no budget decides differently.
  - **What to do:** remove `--no-require-verified-catalog` from any script that sets budgets; `vh` now rejects it as an
    unknown option. A WebSocket client that still sends `require_verified_catalog` has it ignored. A client that reads
    the field from a budget policy no longer finds it: upgrade Vaulthalla Desktop to a release that no longer needs it
    (released together with this server release) before or when you upgrade the server, or its Cost screen can't
    show budget policies.
  - Price estimates still say whether their catalog was verified (`catalog_verified`, the "Catalog verified" line);
    it is always yes.
