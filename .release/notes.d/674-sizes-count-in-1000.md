## Storage

### Sizes mean the same everywhere

The web console, `vh` and Vaulthalla Desktop now count sizes in 1000 and write them as kB, MB, GB and TB, the way disks are sold and
macOS counts. The same file no longer has one size in the browser and another in Desktop. Nothing about your files changed: the
console shows larger numbers than before (677 GB instead of 630 GB) for the same bytes. (#674)

- **Your limits keep their size, to the byte.** A quota, a limit for a vault's disk space, a download cap or a value in `config.yaml`
  that was 25 GiB still is, and is now shown as 26.8 GB. Where you edit it, the unit GiB stays selected until you choose another.
  No file is rewritten.
- **New names in `config.yaml` take a size with its unit:** `caching.max_size: 10GB`. The old names, such as `caching.max_size_mb`,
  stay valid and keep counting in 1024. When you change such a value in the console, its line gets the new name. The list is under
  Sizes in the configuration reference.
- **`vh` takes `10GB` and counts it in 1000.** `10G` means the same now; it used to be 10 GiB. For a script that needs the old number
  of bytes, write `10GiB`. A size `vh` can't read is refused. `--quota 10GB` was taken for 10 bytes.
- **The request budget presets** cap a sync's downloads at 1, 10 and 100 GB. A vault that has the earlier 1, 10 or 100 GiB keeps it.
- **Cost estimates fit the providers' own units.** Amazon S3 and Wasabi bill a GB of 1,073,741,824 bytes. Estimates for them were 7 % too
  high, for Wasabi up to 10 %.
- **Without a value of your own,** the preview cache now ends at 10 GB (it was 10.7 GB), and the server's log at 1 GB (it was 1.07 GB).
