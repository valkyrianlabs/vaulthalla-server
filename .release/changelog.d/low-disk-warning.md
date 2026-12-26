- `disk.keep_free` (default 5 GB, or 5 % of a smaller disk) stays free on the disk of the vaults: new files are refused and
  downloads wait below it. It was a fixed 10 MB.
- Health finding `system.storage.low_disk`, also in `vh status` and `vh trash server`.
