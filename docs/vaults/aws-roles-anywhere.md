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

Vaulthalla makes and manages the certificate for you. You need the AWS CLI and an administrator sign-in for the setup
only; Vaulthalla never sees that sign-in.

:::toc[On this page]{depth="2" theme="compact"}
:::

## Set up a new key

:::steps

### Print the AWS commands

On the Vaulthalla server, choose a name for the key, the bucket's region and the bucket:

```bash
vh aws setup archive --region us-east-1 --bucket my-bucket
```

The first setup creates this server's certificate authority. Its private key is encrypted in Vaulthalla's database and
never leaves it.

### Run them in AWS

Paste the commands into one shell that is signed in to AWS as an administrator, such as AWS CloudShell. They create:

1. a **trust anchor**, which holds this server's certificate,
2. a **role** that only certificates issued for this key can assume, with a policy for the bucket, and
3. a **profile**, which offers the role to Roles Anywhere.

Without `--bucket`, replace `YOUR-BUCKET` in the printed policy with the bucket's name.

The printed policy covers S3 only: the bucket, its versioning and its lifecycle rules. A vault with event-driven sync also
needs these permissions, which you add to the role's `vaulthalla` policy in AWS IAM:

- on the bucket: `s3:GetBucketNotification` and `s3:PutBucketNotification`
- on `arn:aws:sqs:*:<account>:vaulthalla-*`: `sqs:CreateQueue`, `sqs:GetQueueUrl`, `sqs:GetQueueAttributes`,
  `sqs:SetQueueAttributes`, `sqs:ReceiveMessage`, `sqs:DeleteMessage`, `sqs:ChangeMessageVisibility` and
  `sqs:DeleteQueue`

### Create the key

The last command prints the `vh` command to run, with the three ARNs filled in:

```bash
vh api-key create archive --provider aws \
  --trust-anchor arn:aws:rolesanywhere:us-east-1:111122223333:trust-anchor/<id> \
  --profile arn:aws:rolesanywhere:us-east-1:111122223333:profile/<id> \
  --role arn:aws:iam::111122223333:role/<name>
```

Vaulthalla gets a session from AWS and asks AWS which account it reached before it saves the key. Use the same name you
gave `vh aws setup`: the role trusts the certificate name that belongs to it.

:::

Then [create the vault](/vaults/s3-r2-vaults#create-an-upstream-backed-vault) with `--api-key archive`.

The web console does the same under **Provider credentials**: choose AWS, copy the commands and paste the three ARNs.

## Convert an access key

A key that uses an AWS access key converts in place. Its vaults keep working and stay bound to it.

```bash
vh api-key list
vh aws setup 42
```

Run the printed AWS commands, then the `vh api-key update` command they end with. Vaulthalla checks that the new
credentials work and can list every bucket the key's vaults use. Then it switches and deletes the stored secret. If a
check fails, the access key stays in use.

Afterwards, delete the access key in AWS IAM. To go back, give the key a new access key and secret:
`vh api-key update 42 --access <access-key> --secret <secret-key>`.

## SES email

SES email uses the same certificate with its own role:

```bash
vh aws setup --email --region us-east-1
vh email provider ses set --region us-east-1 \
  --trust-anchor <arn> --profile <arn> --role <arn>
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
without its sealed keys, run `vh aws authority remove`, then `vh aws setup` for each key.

## When AWS refuses

Vaulthalla never falls back to other credentials. If a renewal fails, it keeps using the current session until it
expires and tries again every few minutes. After that, vaults that use the key can't reach the bucket: files already on
the server stay readable, the rest are unavailable, and nothing is lost. Operators get an email when renewals start
failing and when access stops. The [health page](/admin/health) shows AWS's own message.

::docs-table[Roles Anywhere problems]{kind="problems"}
| Symptom | Cause | Fix |
| --- | --- | --- |
| `AccessDeniedException` with `Untrusted certificate` | The trust anchor does not hold this server's certificate, or is disabled. | Compare it with `vh aws authority show`, then run the commands from `vh aws setup` again. |
| `AccessDeniedException` with `Unable to assume role` | The role's trust policy names another certificate, or the profile does not list the role. | Run `vh aws setup <key>` and compare the role's trust policy with the printed one. |
| The certificate is not valid before a time in the future, or has expired | This server's clock is wrong. | Correct the clock. AWS also refuses requests more than a few minutes off. |
| `IAM Roles Anywhere could not be reached` | Outgoing HTTPS to `rolesanywhere.<region>.amazonaws.com` is blocked. | Allow it, along with the S3 or SES endpoint. |
| The key works, but a bucket answers `AccessDenied` | The role's policy names another bucket. | Correct the role's `vaulthalla` policy in AWS IAM. |

:::related
- [vh aws](/cli/aws) Every option of the setup and certificate commands.
- [vh api-key](/cli/api-key) Create, convert and inspect credentials.
- [S3 And R2 Vaults](/vaults/s3-r2-vaults) Create a vault on the bucket.
:::
