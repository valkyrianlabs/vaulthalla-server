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
Provider credentials are entered at a hidden prompt and stored encrypted. See [Operator Emails](/admin/operator-emails).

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
| `set` |  |  | write | Set the encrypted Resend API key using a hidden prompt. |

### `vh email provider resend set`

::usage[vh email provider resend set [--api-key] [--yes]]

::docs-table[vh email provider resend set]{kind="options" from="cli:email provider resend set" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--api-key` |  | `flag` |  | Prompt for the Resend API key. |
| `--yes` |  | `flag` |  | Replace an already stored key without asking. |

### `vh email provider ses`

::docs-table[vh email provider ses]{#vh-email-provider-ses-commands kind="commands" from="cli:email provider ses" complete}
| Command | Arguments | Aliases | Effect | Summary |
| --- | --- | --- | --- | --- |
| `set` |  |  | write | Set encrypted SES credentials using hidden prompts. |

### `vh email provider ses set`

::usage[vh email provider ses set [--access] [--secret] [--yes]]

::docs-table[vh email provider ses set]{kind="options" from="cli:email provider ses set" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--access` |  | `flag` |  | Prompt only for the SES access key ID. |
| `--secret` |  | `flag` |  | Prompt only for the SES secret access key. |
| `--yes` |  | `flag` |  | Replace already stored credentials without asking. |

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
