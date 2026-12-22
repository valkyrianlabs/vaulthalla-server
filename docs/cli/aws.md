---
title: vh aws
navTitle: aws
description: Reference for vh aws - set up IAM Roles Anywhere and manage the certificate this server signs in to AWS with.
order: 116
status: published
tags:
  - cli
  - reference
  - aws
---

# vh aws

`vh aws` prepares IAM Roles Anywhere for AWS API keys and SES email, and manages this server's certificate for it. For
the whole procedure, see [AWS With IAM Roles Anywhere](/vaults/aws-roles-anywhere).

```bash
vh aws setup archive --region us-east-1 --bucket my-bucket
vh aws authority show
```

:::toc[On this page]{depth="2" theme="compact"}
:::

## Commands

::docs-table[vh aws]{#vh-aws-commands kind="commands" from="cli:aws" complete}
| Command | Arguments | Aliases | Effect | Summary |
| --- | --- | --- | --- | --- |
| `setup` | `<api_key>` |  | write | Print a link that sets up AWS for an API key, or SES email, to sign in with IAM Roles Anywhere. |
| `authority` |  | `ca` |  | This server's certificate authority for AWS: the certificate your trust anchor holds. |

## `vh aws setup`

::usage[vh aws setup [<api_key>] [--email] [--region <region>] [--bucket <bucket>] [--create-bucket] [--commands] [--template] [--json]]

Name an existing AWS key to convert it, or the key you are about to create. The link opens the AWS console on a
CloudFormation stack with everything filled in. Nothing in AWS changes until you create the stack there. AWS then shows a
SetupCode for `vh api-key create --setup-code`; the command prints that line too.

The link names one exact version of the template, kept where AWS can read it. `--template` prints the same bytes from this
server, so you can read or compare it first. `--commands` prints AWS CLI commands that need no template; they reuse a trust
anchor another key of this server already has in that region. In China and GovCloud regions there is no link, and the
commands are printed instead.

::docs-table[vh aws setup]{kind="options" from="cli:aws setup" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--region` |  | `region` |  | AWS region (default: the key's, or SES email's). |
| `--bucket` |  | `bucket` |  | Bucket the key may use. |
| `--create-bucket` |  | `flag` |  | Let AWS create the bucket too (private). |
| `--email` |  | `flag` |  | Set up SES email instead of an API key. |
| `--commands` |  | `flag` |  | Print AWS CLI commands instead of the link. |
| `--template` |  | `flag` |  | Print the CloudFormation template behind the link, and nothing else. |
| `--json` | `-j` | `flag` |  | Output in JSON format. |

## `vh aws authority`

::docs-table[vh aws authority]{#vh-aws-authority-commands kind="commands" from="cli:aws authority" complete}
| Command | Arguments | Aliases | Effect | Summary |
| --- | --- | --- | --- | --- |
| `show` |  | `info` | read | Show the certificate's name, SHA-256 fingerprint and expiry, and what signs in with it. |
| `rotate` |  |  | write | Make a new certificate authority and print the AWS command that adds it to your trust anchor. |
| `confirm` |  |  | write | Switch to the new certificate authority after AWS accepted a session with it for every key that uses it. |
| `cancel` |  |  | write | Drop the new certificate authority of an unfinished rotation. |
| `remove` |  | `delete` | destructive | Delete the certificate authority. |

`rotate`, `confirm`, `cancel` and `remove` are for super admins and are not available to agents.

### `vh aws authority show`

::usage[vh aws authority show [--pem] [--json]]

::docs-table[vh aws authority show]{kind="options" from="cli:aws authority show" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--pem` |  | `flag` |  | Print only the certificate (both, while a rotation waits). |
| `--json` | `-j` | `flag` |  | Output in JSON format. |

### `vh aws authority rotate`

::usage[vh aws authority rotate [--json]]

The old certificate stays in use until you run `vh aws authority confirm`. See
[Replacing the certificate](/vaults/aws-roles-anywhere#replacing-the-certificate).

### `vh aws authority confirm`

::usage[vh aws authority confirm [--json]]

If AWS refuses the new certificate for a key the old one still works for, the command names that key and changes nothing.

### `vh aws authority cancel`

::usage[vh aws authority cancel [--json]]

### `vh aws authority remove`

::usage[vh aws authority remove [--yes]]

Refused while a key or SES email uses the certificate, unless its private key can no longer be opened.
