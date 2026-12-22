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
