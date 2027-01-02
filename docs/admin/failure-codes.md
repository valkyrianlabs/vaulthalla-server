---
title: Failure Codes
navTitle: Failure Codes
description: Every code Vaulthalla gives a failed or stalled sync, a failed operation or an interrupted upload, what it means, whether trying again can help, and what to do.
order: 9
status: published
tags:
  - admin
  - health
  - sync
  - troubleshooting
---

# Failure Codes

When a sync, one of its operations, a move, a copy or an upload through a share link fails, Vaulthalla records why as a
**code**, such as `s3.access_denied`. The code stays the same whatever the message says, so you can search for it here or match on
it in a script. Each failure also says at which step it happened, what kind of cause it has, whether trying again can help, and
what the storage provider answered.

You find it:

- in the web console, on a sync run's details, on a vault's **Overview** and on the findings of **System › Health**, with the
  message itself under **Details**;
- with `vh vault sync runs <vault>` and `vh health`, and as `failure` with `--json`.

**Retry** says whether trying again can help without anybody doing something. Syncs are tried again either way.

Failures that an older version recorded have no code and show their message as before.

## The Bucket's Answers

What the storage provider said. Its HTTP status, its own code and its request id are shown with the failure, as its support asks for them.

::docs-table[The Bucket's Answers]{kind="generic"}
| Code | What it means | Cause | Retry | What to do |
| --- | --- | --- | --- | --- |
| `s3.access_denied` | The bucket refused access. | Permission | no | Look at the key's permissions with the provider, and at the bucket's policy. Some providers answer so when a spending cap is reached |
| `s3.bad_credentials` | The provider doesn't accept the vault's API key. | Credentials | no | Replace the vault's API key: it was deleted, turned off or copied incompletely |
| `s3.expired_credentials` | The provider says the sign-in has expired. | Credentials | yes | Vaulthalla signs in again by itself. If it goes on, check the sign-in by certificate and this server's clock |
| `s3.clock_skew` | This server's clock is too far from the provider's. | Something this server depends on | no | Set this server's clock: `timedatectl` on Linux, **Date & Time** on a Mac |
| `s3.wrong_region` | The bucket is in another region, or behind another address, than the API key says. | A setting | no | Correct the API key's region or endpoint |
| `s3.no_such_bucket` | The bucket doesn't exist. | A setting | no | Check the bucket's name and the key's account. Vaulthalla never makes a deleted bucket again by itself |
| `s3.no_such_key` | An object that should be in the bucket isn't there. | Content that doesn't match | yes | Something else removed the object. The next sync looks again and says what is missing |
| `s3.changed` | An object in the bucket changed meanwhile. | Something this server depends on | yes | Something else writes to the bucket. The next sync decides with what is there now |
| `s3.archived` | An object is in an archive class and has to be restored first. | Needs a person | no | Ask for it back first: `vh fs restore` |
| `s3.slow_down` | The provider asked for fewer requests. | A limit of the provider | yes | Nothing, if it passes. Otherwise sync less often or fewer vaults at a time |
| `s3.quota_exceeded` | The account with the provider has reached a limit. | A limit of the provider | no | Raise the limit with the provider, or make room |
| `s3.too_large` | The provider doesn't take an object of this size. | A limit of the provider | no | The file is larger than the provider stores as one object |
| `s3.unavailable` | The provider had an error of its own. | A fault at the provider | yes | Wait; the provider's status page tells more. The request id is what its support asks for |
| `s3.request_timeout` | The provider gave up waiting for the rest of a request. | Network | yes | Check the upload speed and stability of this server's connection |
| `s3.unsupported` | The provider doesn't support something that Vaulthalla needs. | Something this server depends on | no | Check what the provider supports: [S3 And R2 Vaults](/vaults/s3-r2-vaults) |
| `s3.rejected` | The provider rejected a request. | Unknown | no | Read the provider's code and message under the words |
| `s3.bad_answer` | The provider's answer made no sense. | A fault at the provider | yes | Check the endpoint: a proxy or a sign-in page may be answering instead of the provider |

## AWS Sign-In

Only for API keys that sign in [by certificate](/vaults/aws-roles-anywhere) instead of with a secret.

::docs-table[AWS Sign-In]{kind="generic"}
| Code | What it means | Cause | Retry | What to do |
| --- | --- | --- | --- | --- |
| `aws.sign_in_refused` | AWS refused the sign-in by certificate. | Credentials | no | Check the role, the profile and the trust anchor in AWS |
| `aws.sign_in_unreachable` | AWS didn't answer the sign-in by certificate. | Network | yes | Check that this server reaches `rolesanywhere.<region>.amazonaws.com` |
| `aws.certificate` | This server has no usable certificate for AWS. | Credentials | no | Check the certificate the API key names, and when it expires |

## The Network

The provider was never reached, or the connection broke.

::docs-table[The Network]{kind="generic"}
| Code | What it means | Cause | Retry | What to do |
| --- | --- | --- | --- | --- |
| `net.dns` | The provider's address couldn't be looked up. | Network | yes | Check this server's DNS and the endpoint's spelling |
| `net.connect` | No connection to the provider could be made. | Network | yes | Check the firewall, and the endpoint's port |
| `net.timeout` | The provider didn't answer in time. | Network | yes | Check the connection. A provider under load answers late too. A request that moves nothing for 60 seconds is given up |
| `net.lost` | The connection to the provider was lost. | Network | yes | Nothing, if it passes. Otherwise look for a proxy or firewall that cuts long connections |
| `net.tls` | No secure connection to the provider could be made. | Network | yes | Check the endpoint's `https://` and port, and for a proxy that inspects traffic |
| `net.certificate` | The provider's certificate isn't trusted here. | Something this server depends on | no | Install the certificate authority the provider uses on this server, or its updates |
| `net.failed` | A request to the provider didn't go through. | Network | yes | Read the line under the words |

## This Server's Disk And Database

Nothing is wrong with the bucket.

::docs-table[This Server's Disk And Database]{kind="generic"}
| Code | What it means | Cause | Retry | What to do |
| --- | --- | --- | --- | --- |
| `disk.full` | There isn't enough space on this server's disk or in the vault's quota. | This server's disk | no | Make room, or raise the vault's quota |
| `disk.permission` | This server may not use one of its own files. | This server's disk | no | Check who owns Vaulthalla's folders. Nothing but the service should change them |
| `disk.read_only` | This server's disk is read-only. | This server's disk | no | The system may have made it read-only after an error: look at its log before mounting it again |
| `disk.missing` | A file that should be on this server's disk isn't there. | This server's disk | no | Something outside Vaulthalla removed it. A vault with a bucket fetches it again |
| `disk.io` | This server's disk reported an error. | This server's disk | no | Check the disk's health and save what is on it |
| `disk.failed` | A file on this server's disk couldn't be used. | This server's disk | no | Read the line under the words |
| `system.resources` | This server ran out of memory or open files. | Something this server depends on | yes | Look at what uses this server's memory, and at the service's limits |
| `db.unavailable` | This server couldn't reach its database. | The database | yes | Check that PostgreSQL runs and that this server reaches it |
| `db.busy` | The database had no connection or memory to spare. | The database | yes | Look at PostgreSQL's connection limit, and at `database.pool_size` |
| `db.conflict` | Two changes got in each other's way in the database. | The database | yes | Nothing: it is tried again |
| `db.full` | The database's disk is full. | The database | no | Make room on the database's disk |
| `db.failed` | The database refused a change. | The database | no | Read the line under the words, and tell us about it if it happens again |

## Content And Keys

Vaulthalla checks content before it uses it.

::docs-table[Content And Keys]{kind="generic"}
| Code | What it means | Cause | Retry | What to do |
| --- | --- | --- | --- | --- |
| `integrity.mismatch` | Content isn't what it should be, and wasn't used. | Content that doesn't match | no | Look at the file's other copies and versions. Nothing was overwritten |
| `key.missing` | This server doesn't have the vault's key that is needed. | A setting | no | Bring the key back: `vh vault keys import` |
| `content.unavailable` | Content isn't on this server and couldn't be fetched. | Unknown | yes | Check that the vault may fetch from its bucket |
| `content.changed` | A file was changed or in use meanwhile. | Needs a person | yes | Nothing, or close the file where it is open |

## Limits And Rules

Nothing broke: a limit, a setting or a safety check stopped it.

::docs-table[Limits And Rules]{kind="generic"}
| Code | What it means | Cause | Retry | What to do |
| --- | --- | --- | --- | --- |
| `budget.requests` | The vault's limit of requests in one run was reached. | A setting | yes | The next sync goes on. Raise the limit if it never catches up: [Request Budgets](/cost-control/request-budgets) |
| `budget.price` | A budget for storage costs doesn't allow it. | A setting | no | Raise the budget, or allow the run once: [S3 Cost Guardrails](/admin/s3-cost-guardrails) |
| `bucket.restricted` | The bucket is paused or read-only. | A setting | no | Resume the bucket, or give Vaulthalla write access to it again |
| `bucket.protected` | The bucket is protected on this server, and nothing may be changed in it. | A setting | no | An administrator can lift the protection |
| `bucket.replaced` | The bucket isn't the one this vault knew. | Needs a person | no | Decide what should happen: upload everything again, or disconnect the bucket |
| `bucket.unverified` | It couldn't be told whether the bucket is this vault's. | Needs a person | no | Check that the bucket is the right one. A higher limit of listing requests lets Vaulthalla look |
| `bucket.ahead` | The bucket holds a newer state than this server remembers. | Needs a person | no | Take in the bucket's state: `vh vault remote catch-up` |
| `index.stale` | What is known of the bucket is older than it may be. | A setting | yes | Let Vaulthalla list the bucket: `vh vault sync reconcile` |
| `config.unsupported` | The vault's settings ask for something that doesn't work together. | A setting | no | Change the setting that the line under the words names |
| `files.need_decision` | Files wait for a decision. | Needs a person | no | Decide in the vault's sync conflicts |

## The Encrypted Index

Vaults with encrypted names keep an index of themselves in the bucket, which several servers may share.

::docs-table[The Encrypted Index]{kind="generic"}
| Code | What it means | Cause | Retry | What to do |
| --- | --- | --- | --- | --- |
| `manifest.refused` | The vault's index in the bucket doesn't follow from what this server knew of it. | Content that doesn't match | no | Check whether the bucket was restored from a backup, or whether another server writes it |
| `manifest.conflict` | Another server wrote the vault's index at the same time. | Something this server depends on | yes | Nothing: the next sync goes on from what is there |
| `manifest.unsettled` | It isn't certain that the vault's index arrived in the bucket. | Network | yes | Nothing: the next sync looks |
| `manifest.incomplete` | The vault's index in the bucket couldn't be read completely. | Content that doesn't match | yes | If it goes on, something removed a part of the index from the bucket |
| `manifest.stopped` | What another server wrote to the bucket couldn't be taken over yet. | Something this server depends on | yes | Nothing, if it passes. Otherwise read the line under the words |
| `server.outdated` | Another server of this vault needs this one to be upgraded. | A setting | no | Upgrade this server |

## Moves, Copies And Uploads

What somebody asked for and didn't get, on the web console, `vh`, the mounted folder or a share link.

::docs-table[Moves, Copies And Uploads]{kind="generic"}
| Code | What it means | Cause | Retry | What to do |
| --- | --- | --- | --- | --- |
| `fs.exists` | Something with this name is there already. | Needs a person | no | Choose another name or folder |
| `fs.not_found` | The source or the target folder is gone. | Needs a person | no | Look again: somebody moved or deleted it |
| `fs.not_empty` | The target folder isn't empty. | Needs a person | no | Empty the folder, or choose another |
| `fs.cross_vault` | Files can't go from one vault to another this way. | Needs a person | no | Copy the files there instead |
| `fs.into_itself` | A folder can't go into itself. | Needs a person | no | Choose another folder |
| `fs.denied` | The account may not do this here. | Permission | no | Ask whoever runs the vault for the permission |
| `fs.read_only` | The vault is read-only here. | A setting | no | Make the change on the server that owns the vault |
| `upload.interrupted` | The upload ended before all of it had arrived. | Network | yes | Upload it again |

## Everything Else

::docs-table[Everything Else]{kind="generic"}
| Code | What it means | Cause | Retry | What to do |
| --- | --- | --- | --- | --- |
| `unknown` | Something failed that Vaulthalla has no name for yet. | Unknown | no | Read the line under the words. If it happens again, tell us about it |
| `internal.error` | Vaulthalla did something it shouldn't have. | A fault in Vaulthalla | no | Tell us about it, with the line under the words |

## Related Pages

- [Server Health](/admin/health) What the console's health findings mean.
- [Sync](/vaults/sync) How a vault and its bucket stay the same.
