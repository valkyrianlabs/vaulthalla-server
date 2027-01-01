---
title: AWS With IAM Roles Anywhere
navTitle: AWS Roles Anywhere
description: Connect Vaulthalla to AWS S3 and SES without a long-lived access key, using a certificate and temporary credentials.
order: 222
status: published
tags:
  - vaults
  - s3
  - aws
  - security
---

# AWS With IAM Roles Anywhere

IAM Roles Anywhere lets a server outside AWS sign in with a certificate instead of an access key. Vaulthalla uses it for
S3 vaults and for SES email. It is the recommended way to connect to AWS:

- No AWS access key is created, copied or stored. An access key works for whoever holds it until someone deletes it.
- AWS issues temporary credentials that expire, by default after an hour. Vaulthalla renews them.
- The role trusts one certificate name, so each API key gets its own permissions.

Vaulthalla makes and manages the certificate for you. The setup takes a few minutes in the AWS console, signed in as an
administrator. Vaulthalla never sees that sign-in.

:::toc[On this page]{depth="2" theme="compact"}
:::

## Set up a new key

:::steps

### Start in Vaulthalla

In the web console, open **Provider credentials**, choose **Add credential** and pick AWS. Enter a name, the bucket's region
and the bucket. To make a new bucket, tick **Create this bucket in AWS**. Then choose **Set up in AWS**.

Or on the server, in one command that asks for the same things and prints the link:

```bash
vh api-key create archive --provider aws
```

The first setup creates this server's certificate authority. Its private key is encrypted in Vaulthalla's database and
never leaves it.

### Create the stack in AWS

The link opens the AWS console on a CloudFormation stack with everything filled in. Sign in as an administrator, tick the
box about IAM resources and choose **Create stack**. It takes under a minute and creates:

1. a **trust anchor**, which holds this server's public certificate,
2. a **role** that only certificates issued for this key can assume, with a policy for the one bucket,
3. a **profile**, which offers the role to Roles Anywhere, and
4. the **bucket**, if you asked for it.

### Paste the setup code

When the stack is complete, open its **Outputs** tab, copy **SetupCode** and paste it into Vaulthalla. It holds three ARNs
and no secret.

Vaulthalla gets a session from AWS and asks AWS which account it reached before it saves the key. The web console then opens
a new vault on that bucket. On the command line, [create it](/vaults/s3-r2-vaults#create-an-upstream-backed-vault) with
`--api-key archive`.

:::

The policy covers S3 only: the bucket, its versioning and its lifecycle rules. A vault with event-driven sync also needs
these permissions, which you add to the role's `vaulthalla` policy in AWS IAM:

- on the bucket: `s3:GetBucketNotification` and `s3:PutBucketNotification`
- on `arn:aws:sqs:*:<account>:vaulthalla-*`: `sqs:CreateQueue`, `sqs:GetQueueUrl`, `sqs:GetQueueAttributes`,
  `sqs:SetQueueAttributes`, `sqs:ReceiveMessage`, `sqs:DeleteMessage`, `sqs:ChangeMessageVisibility` and
  `sqs:DeleteQueue`

Deleting the stack removes the access and never deletes the bucket.

### With the AWS CLI

`vh aws setup` prints the same setup as AWS CLI commands. Paste them into one shell that is signed in to AWS as an
administrator, such as AWS CloudShell. The last one prints the `vh` command to finish with.

```bash
vh aws setup archive --region us-east-1 --bucket my-bucket --commands
```

China and GovCloud regions have no link; use the commands there. Without `--bucket`, replace `YOUR-BUCKET` in the printed
policy with the bucket's name.

## Convert an access key

A key that uses an AWS access key converts in place. Its vaults keep working and stay bound to it.

```bash
vh api-key list
vh aws setup 42
```

Open the printed link, create the stack, then run the printed `vh api-key update` command with its SetupCode. If the key's
vaults use more than one bucket, first add the others to the role's `vaulthalla` policy in AWS IAM. Vaulthalla checks that the new
credentials work and can list every bucket the key's vaults use. Then it switches and deletes the stored secret. If a
check fails, the access key stays in use.

Afterwards, delete the access key in AWS IAM. To go back, give the key a new access key:
`vh api-key update 42 --access <access-key> --secret`, which asks for the secret key.

## SES email

SES email uses the same certificate with its own role:

```bash
vh aws setup --email --region us-east-1
vh email provider ses set --region us-east-1 --setup-code <code>
vh email test --send --to ops@example.com
```

A stored SES access key is deleted once AWS has accepted the certificate. See [Operator Emails](/admin/operator-emails).

## Sessions and renewal

For each session, Vaulthalla issues a certificate that is valid for one hour and whose private key is never stored. It
trades that certificate for AWS credentials, keeps them in memory and renews them before they expire. An upload that takes
longer than a session continues with the renewed one.

The profile sets how long a session lasts. `--duration` on the key asks for another length, from 900 to 43200 seconds. A
length over one hour also needs a higher maximum session duration on the role.

## Use your own certificate files

If you already run a certificate authority, register it as the trust anchor and give Vaulthalla the files your tooling
renews:

```bash
vh api-key create archive --provider aws \
  --trust-anchor <arn> --profile <arn> --role <arn> \
  --certificate /etc/vaulthalla/aws/client.pem \
  --private-key /etc/vaulthalla/aws/client.key \
  --chain /etc/vaulthalla/aws/chain.pem
```

- The files must belong to the account Vaulthalla runs as and be closed to everyone else (`chmod 600`). Otherwise
  Vaulthalla refuses them and says which one.
- They are read again for every session, so replacing them is all a renewal takes.
- Vaulthalla warns operators from 14 days before the certificate expires.
- Only super admins can set certificate files. `vh api-key update <key> --managed` goes back to managed certificates.

Your role's trust policy should name your certificate's subject, as the printed one does for a managed certificate.

## Replacing the certificate

This server's certificate authority is valid for ten years. Replace it before then, or whenever you think its key may
have been exposed. The three ARNs stay the same.

:::steps

### Make a new one

```bash
vh aws authority rotate
```

It prints an `aws rolesanywhere update-trust-anchor` command that puts both certificates in the trust anchor. The old one
stays in use.

### Update the trust anchor

Run the printed command in a shell signed in to AWS.

### Switch over

```bash
vh aws authority confirm
```

Vaulthalla gets a session with the new certificate for every key that uses it, then deletes the old private key. It prints
the command that takes the old certificate out of the trust anchor. If AWS does not accept the new certificate yet, the
old one stays in use. `vh aws authority cancel` drops the new one.

:::

Losing the certificate authority never loses data. If its key can't be opened, for example after moving to another host
without its sealed keys, run `vh aws authority remove`, then set each key up again.

## When AWS refuses

Vaulthalla never falls back to other credentials. If a renewal fails, it keeps using the current session until it
expires and tries again every few minutes. After that, vaults that use the key can't reach the bucket: files already on
the server stay readable, the rest are unavailable, and nothing is lost. Operators get an email when renewals start
failing and when access stops. The [health page](/admin/health) shows AWS's own message.

::docs-table[Roles Anywhere problems]{kind="problems"}
| Symptom | Cause | Fix |
| --- | --- | --- |
| `AccessDeniedException` with `Untrusted certificate` | The trust anchor does not hold this server's certificate, or is disabled. | Compare it with `vh aws authority show`, then set the key up again. |
| `AccessDeniedException` with `Unable to assume role` | The role's trust policy names another certificate, or the profile does not list the role. | Use the name the setup was made for. `vh aws setup <key> --commands` prints the trust policy to compare with. |
| The certificate is not valid before a time in the future, or has expired | This server's clock is wrong. | Correct the clock. AWS also refuses requests more than a few minutes off. |
| `IAM Roles Anywhere could not be reached` | Outgoing HTTPS to `rolesanywhere.<region>.amazonaws.com` is blocked. | Allow it, along with the S3 or SES endpoint. |
| The key works, but a bucket answers `AccessDenied` | The role's policy names another bucket. | Correct the role's `vaulthalla` policy in AWS IAM. |

:::related
- [vh aws](/cli/aws) Every option of the setup and certificate commands.
- [vh api-key](/cli/api-key) Create, convert and inspect credentials.
- [S3 And R2 Vaults](/vaults/s3-r2-vaults) Create a vault on the bucket.
:::
