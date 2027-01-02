## Health

**A provider that stops answering no longer holds a sync for good.** Listing, asking about, copying or deleting an object, and downloads
had no time limit, so a bucket that took a request and then said nothing kept its vault's sync busy until a restart. Now a request that
moves nothing for 60 seconds ends (10 minutes where the provider copies or joins a large object), and the sync fails with "The provider
didn't answer in time."

**A new API key counts at once.** After you changed a key's secret, region or address, syncs could go on with the old one for up to five
minutes, so a repaired key seemed not to work.

**The reason for a failed sync is the same sentence everywhere.** The console showed the log's line in some places ("S3 GET failed for
.vaulthalla/root: …"). A vault's page, its **Sync** page and the findings under **Health** now say what the command line says, such as
"The provider's certificate isn't trusted here."

**The likely cause looks at each vault on its own.** With several vaults failing, a changed API key could be missed, and another vault's
setting named instead.

`vh diag logs` keeps the names of Vaulthalla's own objects in a bucket and curl's error numbers, which it had taken for paths and secrets.
