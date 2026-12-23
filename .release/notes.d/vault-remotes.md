## Upgrade notes

This release changes how the database records a vault's bucket. Nothing changes for vaults with one bucket, and no bucket
is contacted by the upgrade. The change can't be undone by installing an older version: take a database dump before
upgrading if you may need to go back.
