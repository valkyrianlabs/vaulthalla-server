---
title: Automatic Fixes
navTitle: Automatic Fixes
description: Which causes of failed syncs Vaulthalla fixes by itself, which fixes it only offers, how you see what it did, and how to switch it off.
order: 10
status: published
tags:
  - admin
  - health
  - sync
  - troubleshooting
---

# Automatic Fixes

Some causes of a failed sync are over before anybody looks, or need the same small step every time. Vaulthalla knows a few of
them. It fixes what it safely can by itself, and offers the rest on the finding, where a person applies it.

It goes by the recorded [failure code](/admin/failure-codes), never by the text of a message. The list is part of the release: it
can't be changed by a setting or from outside, only switched off.

## What It Does By Itself

::docs-table[Automatic fixes]{kind="generic"}
| Rule | When | What it does |
| --- | --- | --- |
| `outage_cleared` | The provider, or the network on the way to it, didn't answer. After a failure each next sync waits longer, up to an hour | Asks the provider's address whether it answers again, without signing in: first after a minute, then less and less often, at most every ten minutes. Once it answers, the next sync runs at once |
| `sign_in_again` | AWS refuses the temporary sign-in of a key that uses [IAM Roles Anywhere](/vaults/aws-roles-anywhere), before its time is over | Signs in again with this server's certificate. The old sign-in is given up only once AWS has issued the new one. Then the next sync runs at once |
| `plan_again` | Another server wrote to the bucket during the sync, or it isn't certain that this server's own index arrived there | Runs the next sync at once. It reads the bucket's state first and plans from that |

Each of them starts a sync that would have run anyway, only earlier. None deletes or replaces a file, and none changes a setting: not
the schedule, a pause, a storage tier, a cost limit, a credential or a mount. The sync keeps to the vault's request limit and your
[budgets](/admin/s3-cost-guardrails) like any other. If the cause was another one, it fails as it would have failed later.

**Each is tried once.** If the next sync doesn't succeed, the same fix isn't tried again until the bucket has had a sync that
succeeded, and never twice within an hour. A paused bucket and a vault whose sync is off are left alone.

## What It Offers

::docs-table[Offered fixes]{kind="generic"}
| Rule | When | What the button does |
| --- | --- | --- |
| `use_region` | AWS says that the bucket is in another region than its API key has, names the region, and only this bucket uses the key | Gives the API key that region and its address, then syncs. It needs the permission to edit the key, and may ask you to confirm who you are |
| `restart_sync` | A sync runs but has moved nothing for an hour | Ends it, as stopping the server would, and starts the next one. What it had sent stays sent. If the old sync hasn't ended after 15 minutes, the finding says that only a restart of Vaulthalla can end it |

You find the button in the finding's details under **System › Health**. In a terminal:

```bash
vh diag fix system.storage.sync_failing   # what is offered for the finding
vh diag fix 4711                          # what is offered for sync run 4711
```

Whoever applies one needs the permission to start a sync of the vault.

## See What It Did

- The finding's details say what was done and when: "Fixed by itself at 14:03: the provider answered again, so the sync ran at once."
  Or "Tried at 14:03 to sync at once, as the provider answered again. It did not help." When the next sync then stopped for another
  reason, they name it.
- `vh health` says the same, and lists what was fixed in the last day.
- **What happened** in a finding's details, a metric's chart and `vh health events` have an entry for each.
- The [audit trail](/admin/audit-trail) records `diag.fix.apply` when one is applied and `diag.fix.outcome` with what became of it,
  each with the rule, the vault and who it was. What runs by itself is recorded as `system:fixes`.
- `vh diag rules` lists the rules, whether each is on, and how often it was applied and helped.

## Switch It Off

In the web console, open **Settings › Monitoring › Fixes**. In `config.yaml`:

```yaml
fixes:
  automatic: false        # nothing is done by itself; the same fixes are offered instead
  rules:
    outage_cleared: false # this one is neither done nor offered
```

A change in the web console applies at once. Every key is in the [configuration reference](/reference/configuration#fixes).

## What It Leaves To You

Vaulthalla doesn't pause a bucket, free space on a full disk, or correct for a wrong clock by itself. A wrong clock also dates your
files wrongly, and the newest version of a file wins, so set the clock right first ([Failure Codes](/admin/failure-codes)).
