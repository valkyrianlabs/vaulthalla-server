---
title: Operator Emails
description: Configure and troubleshoot Resend or AWS SES operator notifications.
order: 10
status: published
tags:
  - admin
  - email
  - operations
---

# Operator Emails

Vaulthalla sends operator email through Resend or AWS SES. The runtime uses this channel for watchdog alerts, weekly digests, and security notifications. Email-validated [share links](/sharing) use the same provider for their verification codes.

:::toc[On this page]{depth="3" theme="compact"}
:::

## Quick answer: set up and test email

:::steps

### Set the provider and recipients

Edit `config.yaml`. Set `email.provider` to `resend`, `ses` or `none`:

```yaml
email:
  enabled: true
  provider: resend
  from: "Vaulthalla <ops@example.com>"
  base_url: "https://vault.example.com"

operator_emails:
  enabled: true
  recipients:
    alerts:
      - ops@example.com
    weekly:
      - ops@example.com
    security:
      - security@example.com
```

### Store the provider credentials

```bash
vh email provider resend set
vh email provider ses set
```

Run the one for your provider. The SES command prints a link that sets up AWS, so SES email signs in with
[IAM Roles Anywhere](/vaults/aws-roles-anywhere#ses-email) and no AWS access key is stored. Do not put API keys, SES access keys, or secret keys in `.env` files or provider credential files.

### Check and send a test

```bash
vh email doctor
vh email test --dry-run
vh email test --send --to ops@example.com
vh email history --limit 100
```

:::

If a step fails, see [Troubleshooting](#troubleshooting).

## From a paired Mac

A super admin can also change the email settings in Vaulthalla Desktop, on a Mac paired with full access and connected
directly. The Mac's pairing and the account's rights decide; nothing has to be approved in the web console. Desktop needs a
version with an **Email** page.

- That includes who receives security notices, and whether they are sent at all. Every change to the email settings, from a
  Mac, the web console or `vh`, is in the [audit trail](/admin/audit-trail) as `email.settings.change`: who, from which
  device, which settings, and how many security recipients were added or removed. A new API key or SES access key is recorded
  too. Addresses and keys are never in it.
- Vaulthalla doesn't email the recipients you remove.
- The address Resend is reached at (`email.resend.endpoint`) can't be changed from a Mac without an approval, because the
  stored API key is sent there.
- After a recovery-code sign-in or an MFA reset, a Mac waits for the
  [recovery cooldown](/admin/mfa#recovery-cooldown) to end.
- AI agents, devices with limited access and devices connected through the relay can't change them.

## Notification Types

::docs-table[Notification types]{kind="generic"}
| Notification | Recipients | Behavior |
| --- | --- | --- |
| Watchdog alerts | `operator_emails.recipients.alerts` | Deduplicated and rate-limited by runtime health fingerprint. |
| AWS sign-in alerts | `operator_emails.recipients.alerts` | A Roles Anywhere session can't be renewed or has ended, or a certificate file expires within 14 days. |
| Weekly digests | `operator_emails.recipients.weekly` | Deduplicated by week start. |
| Security alerts | `operator_emails.recipients.security` | Admin role create, update and delete events, sent from both the shell command path and the websocket handler path after the database mutation succeeds. |
| Account security notices (multi-factor sign-in) | `operator_emails.recipients.security`, plus a copy to the account's own address when it has one | A recovery-code sign-in, an MFA reset, ten failed second factors in a row, a passkey suspended as a possible clone, and the MFA policy weakened (security recipients only). |
| Downloads of share links and gifts | The account that made the link, when it has an address | A download is complete, or has been interrupted for half an hour. At most 20 a day for one link; each link has a switch for it. See [See Whether It Arrived](/sharing#see-whether-it-arrived). |
| Links refused by a linked server's quota | The account that made the link, when it has an address | A download or an upload didn't start, because the [public server's quota](/mirroring/proxy-mirror#a-quota-on-the-public-server) had no room for it. Once an hour at most for one link. |
| This server's own quota for links | Alert recipients | Four fifths of it are used, all of it is, or something of a linked server was refused. |

The account alone is told when one of its factors is added, renamed or removed, or new recovery codes are saved. Account notices need `security_alerts.enabled`; the [audit trail](/admin/audit-trail) records every one of these events either way.

Security alert controls:

```yaml
operator_emails:
  security_alerts:
    enabled: true
    admin_role_changes: true
```

## Privacy

Operator emails never include raw secrets, provider credentials, auth tokens, session tokens, share tokens, raw IP addresses, or user agents.

Admin role security alerts include only the action, role id/name/description, a capped permission flag summary, actor username/user id, source path, timestamp, instance name, and optional base URL.

## Troubleshooting

::docs-table[Email problems]{kind="problems"}
| Symptom | Cause | Fix |
| --- | --- | --- |
| No email is sent | Email disabled, provider `none`, missing recipients, missing secrets manager, or a provider failure. These are recorded as suppressed or failed delivery attempts. | Run `vh email doctor`, then inspect `vh email history --limit 100`. |
| SES sends fail with `no AWS session for SES email` | AWS refused the certificate, or could not be reached. The message ends with AWS's own reason. | See [When AWS refuses](/vaults/aws-roles-anywhere#when-aws-refuses). |
| Security alerts are missing | A switch or recipient is not set. | Confirm `operator_emails.enabled`, `operator_emails.security_alerts.enabled`, `operator_emails.security_alerts.admin_role_changes`, and at least one `operator_emails.recipients.security` recipient. |
| Creating an email-validated share fails with `share_email_unavailable` | Email is not enabled. | Finish the setup above, then retry. |

:::related
- [Sharing](/sharing#operator-email-dependency) Email-validated links depend on this provider.
- [Multi-Factor Sign-In](/admin/mfa) The account notices MFA sends.
- [Configuration](/reference/configuration#operator-email) The `email` and `operator_emails` keys.
:::
