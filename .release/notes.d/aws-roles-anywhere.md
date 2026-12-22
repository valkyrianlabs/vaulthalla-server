## AWS without access keys

S3 vaults and SES email can now sign in to AWS with IAM Roles Anywhere. Vaulthalla trades a certificate for temporary
credentials and renews them, so no long-lived access key is created or stored. This is now the recommended way to
connect to AWS.

- **Set up:** `vh aws setup <key name>` prints the AWS commands to run, then the `vh api-key create` command to finish
  with. The console offers the same under Credentials.
- **Convert:** `vh aws setup <key>` also prepares an existing AWS access key. It converts in place, its vaults stay bound to
  it, and its stored secret is deleted once AWS accepts the certificate.
- **Certificates:** Vaulthalla creates and manages the certificate. If you run your own certificate authority, it can read
  certificate files that your tooling renews.
- **SES email:** `vh aws setup --email`, then `vh email provider ses set`.

`vh api-key update` now changes a key from the command line. AWS access keys keep working; the health page and `vh api-key
list` point to the conversion. See [AWS With IAM Roles Anywhere](https://vaulthalla.io/docs/server/vaults/aws-roles-anywhere).
