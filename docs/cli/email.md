---
title: vh email
navTitle: email
description: Reference for vh email - operator email provider credentials, settings, recipients, alerting, diagnostics and delivery history.
order: 132
status: published
tags:
  - cli
  - reference
---

# vh email

`vh email` configures the emails the server sends its operators: alerts, the weekly recap and security notices.
AWS SES signs in with [IAM Roles Anywhere](/vaults/aws-roles-anywhere#ses-email), without a stored access key. Other
provider credentials are typed without an echo, or read from [standard input](/cli#secrets), and stored encrypted. See [Operator Emails](/admin/operator-emails).

```bash
vh email provider resend set
vh email provider use resend
vh email doctor
vh email test --dry-run
vh email test --send --to ops@example.com
vh email history --limit 100
```

:::toc[On this page]{depth="2" theme="compact"}
:::

## Commands

::docs-table[vh email]{#vh-email-commands kind="commands" from="cli:email" complete}
| Command | Arguments | Aliases | Effect | Summary |
| --- | --- | --- | --- | --- |
| `provider` |  |  |  | Manage operator email provider credentials. |
| `set` | `<field> <value>` |  | write | Set core operator email config values. |
| `recipients` | `<group> <action> <email>` |  | write | List or update operator email recipient groups. |
| `weekly` | `<action> <field> <value>` |  | write | Manage weekly recap email preferences. |
| `security` | `<action> <field> <value>` |  | write | Manage operator security alert preferences. |
| `alerting` | `<action> <field> <value>` |  | write | Manage watchdog alerting policy for operator emails. |
| `doctor` |  |  | read | Inspect operator email configuration without exposing secrets. |
| `test` |  |  | write | Render or send a test operator email. |
| `history` |  |  | read | Show recent operator email delivery records. |

## `vh email provider`

::docs-table[vh email provider]{#vh-email-provider-commands kind="commands" from="cli:email provider" complete}
| Command | Arguments | Aliases | Effect | Summary |
| --- | --- | --- | --- | --- |
| `resend` |  |  |  | Manage Resend email provider credentials. |
| `ses` |  |  |  | Manage SES email provider credentials. |
| `use` | `<provider>` |  | write | Select the active email provider. |

### `vh email provider resend`

::docs-table[vh email provider resend]{#vh-email-provider-resend-commands kind="commands" from="cli:email provider resend" complete}
| Command | Arguments | Aliases | Effect | Summary |
| --- | --- | --- | --- | --- |
| `set` |  |  | write | Store the Resend API key, encrypted. |

### `vh email provider resend set`

::usage[vh email provider resend set [--api-key] [--yes]]

`--yes` only answers the question whether to replace a stored key. The new key is still asked for, or read from standard input:

```bash
vh email provider resend set --yes < resend.key
```

::docs-table[vh email provider resend set]{kind="options" from="cli:email provider resend set" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--api-key` |  | `flag` |  | Prompt for the Resend API key. |
| `--yes` |  | `flag` |  | Replace an already stored key without asking; the new one is still asked for. |

### `vh email provider ses`

::docs-table[vh email provider ses]{#vh-email-provider-ses-commands kind="commands" from="cli:email provider ses" complete}
| Command | Arguments | Aliases | Effect | Summary |
| --- | --- | --- | --- | --- |
| `set` |  |  | write | Set how SES email signs in to AWS: IAM Roles Anywhere (recommended) or an encrypted access key. |

### `vh email provider ses set`

::usage[vh email provider ses set [options]]

With `--setup-code`, SES email signs in with IAM Roles Anywhere; `vh aws setup --email` prints the link that makes the code.
`--trust-anchor`, `--profile` and `--role` take the same three ARNs one by one. Vaulthalla gets a session from AWS before it saves anything, and deletes a stored SES
access key afterwards. Without options the command asks which way to sign in and does the whole setup. Access keys are typed
without an echo. Without a terminal, `--access --secret` reads both from [standard input](/cli#secrets): the ID, then the secret on a line
of its own.

::docs-table[vh email provider ses set]{kind="options" from="cli:email provider ses set" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--setup-code` |  | `code` |  | SetupCode AWS shows after `vh aws setup`, instead of the three ARNs. |
| `--trust-anchor` |  | `arn` |  | IAM Roles Anywhere trust anchor ARN (`vh aws setup` prints how to make one). |
| `--profile` |  | `arn` |  | IAM Roles Anywhere profile ARN. |
| `--role` |  | `arn` |  | ARN of the IAM role to use. |
| `--duration` |  | `seconds` |  | Session length in seconds, 900 to 43200 (default: the profile's own). |
| `--certificate` |  | `file` |  | PEM certificate file of your own PKI, instead of the certificates Vaulthalla issues. |
| `--private-key` |  | `file` |  | PEM private key file for `--certificate` (mode 0600). |
| `--chain` |  | `file` |  | PEM file with the intermediate certificates of `--certificate`. |
| `--region` |  | `region` |  | AWS region SES sends from. |
| `--managed` |  | `flag` |  | Go back from certificate files to the certificates Vaulthalla issues. |
| `--access` |  | `flag` |  | Ask for the SES access key ID; without `--secret` only for that. |
| `--secret` |  | `flag` |  | Ask for the SES secret access key; without `--access` only for that. |
| `--yes` |  | `flag` |  | Replace already stored credentials without asking; the new ones are still asked for. |

### `vh email provider use`

::usage[vh email provider use <provider>]

## `vh email set`

::usage[vh email set <field> <value>]

## `vh email recipients`

::usage[vh email recipients <group> <action> <email>]

## `vh email weekly`

::usage[vh email weekly <action> <field> <value>]

## `vh email security`

::usage[vh email security <action> <field> <value>]

## `vh email alerting`

::usage[vh email alerting <action> <field> <value>]

## `vh email doctor`

::usage[vh email doctor]

## `vh email test`

::usage[vh email test [--to <email>] [--dry-run] [--send]]

::docs-table[vh email test]{kind="options" from="cli:email test" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--to` |  | `email` |  | Override the test recipient for rendering. |
| `--dry-run` |  | `flag` |  | Render and validate without sending. |
| `--send` |  | `flag` |  | Send the rendered test email through the configured provider. |

## `vh email history`

::usage[vh email history [--limit <count>]]

::docs-table[vh email history]{kind="options" from="cli:email history" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--limit` |  | `count` |  | Maximum records to display. |
