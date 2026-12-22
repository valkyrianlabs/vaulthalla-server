## Upgrade notes

This release changes how the database records a vault's bucket, in preparation for vaults with more than one. Nothing
changes in how vaults work, and no bucket is contacted by the upgrade. The change can't be undone by installing an older
version: take a database dump before upgrading if you may need to go back.
