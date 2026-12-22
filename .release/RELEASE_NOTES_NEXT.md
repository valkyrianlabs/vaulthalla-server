# AWS without access keys, and storage tiers by directory

## AWS without access keys

S3 vaults and SES email can now sign in to AWS with IAM Roles Anywhere. Vaulthalla trades a certificate for temporary
credentials and renews them, so no long-lived access key is created or stored. This is now the recommended way to
connect to AWS.

- **Set up:** in the console, add an AWS credential and choose **Set up in AWS**. The AWS console opens with everything
  filled in: create the stack, paste the code it shows, and Vaulthalla opens a new vault on the bucket. AWS can create the
  bucket too. On the command line, `vh api-key create <name> --provider aws` does the same.
- **Convert:** `vh aws setup <key>` also prepares an existing AWS access key. It converts in place, its vaults stay bound to
  it, and its stored secret is deleted once AWS accepts the certificate.
- **Certificates:** Vaulthalla creates and manages the certificate. If you run your own certificate authority, it can read
  certificate files that your tooling renews.
- **SES email:** the same link under Notifications, or `vh email provider ses set`.

`vh api-key update` now changes a key from the command line. AWS access keys keep working; the health page and `vh api-key
list` point to the conversion. See [AWS With IAM Roles Anywhere](https://vaulthalla.io/docs/server/vaults/aws-roles-anywhere).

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
- `vh fs restore` needs `s3:RestoreObject` on the bucket. The setup link grants it; add it to the policy of an older
  access key.
- The price catalog has no prices for the new tiers yet: their cost is reported as unknown. A price budget in `enforce`
  mode refuses work it can't price, so use `report` or `warn` for these vaults.

**Storage tiers by directory.** One vault can now keep part of its files in another storage class than the rest, such as
old tapes in Glacier Deep Archive and everything else in Standard:

```bash
vh fs tier set media /tapes deep_archive
```

- Files added below the directory take its tier, on every way in. The nearest directory with a tier decides, else the
  vault's own. The tier stays with the directory when it is renamed or moved.
- `vh fs tier show` tells which tier a path has, where it is set, and which storage class a file has now.
- Files that are already stored stay as they are. `vh fs tier apply` rewrites them inside the bucket; it first shows how
  many there are and what replacing them early costs, and does it only with `--yes`.
- Changing it needs the same permission as the vault's own tier. It isn't in the web console yet.
- With a directory in a tier the price catalog has no price for, the cost of uploads to that vault is reported as
  unknown, and a price budget in `enforce` mode refuses them.
