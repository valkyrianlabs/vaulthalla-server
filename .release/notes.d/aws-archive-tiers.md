## S3 vaults

**Every useful AWS storage class.** A vault on AWS S3 can now store its files as One Zone-IA, Intelligent-Tiering, Glacier
Instant Retrieval, Glacier Flexible Retrieval or Glacier Deep Archive, besides Standard and Standard-IA:

```bash
vh vault create tapes --s3 --api-key aws-main --bucket vh-tapes --storage-tier deep_archive
```

- Choosing a tier (command line and web console) says what it means: how long a restore takes, the minimum billing
  period, and that a change applies to files uploaded from then on.
- Only file contents take the tier. The objects Vaulthalla opens and syncs the vault from always stay readable at once.
- Files in Glacier Flexible Retrieval and Deep Archive can't be read from the bucket until the provider has restored them.
  `vh fs restore <vault> <path>` shows how many files are archived and how long a restore takes, and requests it with
  `--yes`. The provider bills for it; Vaulthalla never requests one by itself.
- Reading an archived file says so everywhere (web console, share and direct links, `vh fs get`, the mount, the S3
  gateway, AI agents) instead of failing without a reason, and sync skips it.
- Add `s3:RestoreObject` to the bucket credential's permissions to use `vh fs restore`.
- The price catalog has no prices for the new tiers yet: their cost is reported as unknown. A price budget in `enforce`
  mode refuses work it can't price, so use `report` or `warn` for these vaults.
