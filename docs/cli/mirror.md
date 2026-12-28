---
title: vh mirror
navTitle: mirror
description: Reference for vh mirror - mirror a vault between this server and a linked one, accept offers, handle held changes, switch or take over the core.
order: 126
status: published
tags:
  - cli
  - reference
---

# vh mirror

`vh mirror` keeps a copy of a vault on a [linked server](/cli/peer). One server is the vault's core; the other holds a
copy and the vault's keys. Changes made on the copy are sent to the core, which may refuse them: a refused change is
*held* on the copy, with its reason, until a super admin retries, saves or discards it. Most commands are for super
admins and are recorded in the audit trail.

```bash
vh mirror add <vault> --to <peer>              # on the core
vh mirror pending                              # on the other server
vh mirror accept <offer>
vh mirror list
vh mirror held
vh mirror switch <vault>                       # move the core role by agreement
vh mirror detach <vault>                       # keep a copy as a standalone vault
```

When the core is gone for good, `vh mirror takeover` makes the copy the core; `vh mirror relink` mirrors a vault again
with a server that still holds it and resolves how the two trees drifted. `vh mirror opaque` offers a vault to a linked
server as an opaque copy, ciphertext only; the vault is published to it after every change, and `vh mirror opaque sync`
publishes at once.

The guide: [Mirroring A Vault](/mirroring/mirroring-a-vault), and [Mirror States And Recovery](/mirroring/states-and-recovery)
for what each state means and the way out.

:::toc[On this page]{depth="2" theme="compact"}
:::

## Commands

::docs-table[vh mirror]{#vh-mirror-commands kind="commands" from="cli:mirror" complete}
| Command | Arguments | Aliases | Effect | Summary |
| --- | --- | --- | --- | --- |
| `add` | `<vault>` | `start` | write | Start mirroring one of this server's vaults to a linked server: this server stays the vault's core, the other gets a copy and the vault's keys. |
| `pending` |  | `offers` | read | List the vaults linked servers offer this server that wait for a super admin's answer, and the relinks they ask of this server's vaults (vh mirror relink `<vault>` --accept \| --decline \| --approve): who asks, which vault, what accepting lets them see, the outcome to approve. |
| `accept` | `<offer>` |  | write | Accept an offer: the other server then sends the vault's keys, this server proves each against the key it pinned when the servers were linked, and creates the vault (empty until its tree is copied). |
| `decline` | `<offer>` |  | write | Decline an offer; the other server is told. |
| `cancel` | `<vault>` | `remove` | destructive | End a vault's mirror, at any step. |
| `list` |  | `ls` | read | List the mirrored vaults here (this server's role, the linked server, the grant), the starts in progress, and the vaults detached here (standalone now; the re-key pass is recommended). |
| `info` | `<vault>` | `status, show` | read | Show one vault's mirror: this server's role, the linked server, the state, the grant and what step a start is at. |
| `accept-all` | `<peer> <state>` |  | write | Whether this server accepts every vault a linked server offers without asking (off by default). |
| `mirror-all` | `<peer> <state>` |  | write | On the core: whether this server mirrors every vault it owns to a linked server, new ones included (off by default). |
| `keep-removed` | `<peer> <state>` |  | write | Whether this server keeps the vaults a linked server (their core) removes: with it on, a removal the core asks for leaves the copy here as an orphaned copy (off by default). |
| `retain` | `<vault>` |  | write | How long one vault's mirror is kept once orphaned. |
| `retain-default` | `<peer>` |  | write | This server's keyed mirror retention settings for one linked server: the default for each mirror, which vh mirror retain overrides. |
| `held` |  |  | read | List the changes made here to a vault this server mirrors that its core refused (held: the entry went back to the core's state and the change is kept, with the reason) or turned into a conflict copy. |
| `discard` | `<held>` |  | destructive | Drop a held change (or dismiss a conflict copy's record); nothing in the vault changes. |
| `retry` | `<held>` |  | write | Send a held change to the vault's core again, as the person who made it (after the core's grant changed, say); it comes back in the log, or is held again. |
| `save` | `<held> <dest>` |  | read | Save the person's version of a held write (decrypted) to a local file; nothing in the vault changes. |
| `detach` | `<vault>` |  | write | Leave a mirror with its files: a copy of another server's vault held here (live, stopped, diverged, expired or orphaned; link up, down or gone) becomes a standalone vault on this server, without asking the core, which is told when it is reachable. |
| `versions` | `<vault> <state>` |  | write | Whether this server keeps versions of what a vault's core replaces or deletes (a vault held here as another server's mirror; off by default): before the core's change is applied here, the file's prior version is kept, bounded by the limits (when turning it on, unset ones default to the last 10 versions per file for 30 days; 0 is no limit of that kind). |
| `resync` | `<vault>` |  | write | Start a copy that stopped (diverged, expired or stopped) over from its core's tree, without making it again: files whose bytes are here already are not fetched; changes still pending, this server's version of a file the core's replaces and anything the core's tree does not hold are kept as held changes (vh mirror held). |
| `switch` | `<vault>` |  | write | Move a mirrored vault's core role to the other server by agreement, asked on either server: the core stops taking changes (the vault is read-only on both servers for moments), the mirror applies its last change with the same digest and nothing pending, then the roles swap in the next term. |
| `takeover` | `<vault>` |  | write | On a mirror whose core is gone or cannot be reached: take over as the vault's core. |
| `relink` | `<vault>` | `reconnect` | write | Mirror a vault again with a linked server that holds it too since a mirror between them ended (detached, the core ended it or the servers were unlinked, an old core rejoining or forked after a take over), and resolve how the two trees drifted. |
| `opaque` |  |  |  | Opaque copies: a linked server holds one of this server's vaults as ciphertext only, with no usable keys, names or paths. |

## `vh mirror add`

::usage[vh mirror add <vault> --to <server> [--json]]

::docs-table[vh mirror add]{kind="options" from="cli:mirror add" complete}
| Option | Aliases | Type | Default | Required | Summary |
| --- | --- | --- | --- | --- | --- |
| `--to` |  | `server` |  | yes | The linked server to mirror it to. |
| `--json` | `-j` | `flag` |  | no | Output in JSON format. |

## `vh mirror pending`

::usage[vh mirror pending [--json]]

::docs-table[vh mirror pending]{kind="options" from="cli:mirror pending" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--json` | `-j` | `flag` |  | Output in JSON format. |

## `vh mirror accept`

::usage[vh mirror accept <offer> [--json]]

::docs-table[vh mirror accept]{kind="options" from="cli:mirror accept" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--json` | `-j` | `flag` |  | Output in JSON format. |

## `vh mirror decline`

::usage[vh mirror decline <offer> [--json]]

::docs-table[vh mirror decline]{kind="options" from="cli:mirror decline" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--json` | `-j` | `flag` |  | Output in JSON format. |

## `vh mirror cancel`

::usage[vh mirror cancel <vault> [--offer <offer>] [--remove-copy] [--json]]

::docs-table[vh mirror cancel]{kind="options" from="cli:mirror cancel" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--offer` |  | `offer` |  | The offer's number or uid instead of a vault. |
| `--remove-copy` |  | `flag` |  | On the core: ask the mirror to remove its copy (it keeps it, orphaned, without this or when it keeps removed vaults). |
| `--json` | `-j` | `flag` |  | Output in JSON format. |

## `vh mirror list`

::usage[vh mirror list [--json]]

::docs-table[vh mirror list]{kind="options" from="cli:mirror list" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--json` | `-j` | `flag` |  | Output in JSON format. |

## `vh mirror info`

::usage[vh mirror info <vault> [--json]]

::docs-table[vh mirror info]{kind="options" from="cli:mirror info" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--json` | `-j` | `flag` |  | Output in JSON format. |

## `vh mirror accept-all`

::usage[vh mirror accept-all <peer> <state> [--json]]

::docs-table[vh mirror accept-all]{kind="options" from="cli:mirror accept-all" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--json` | `-j` | `flag` |  | Output in JSON format. |

## `vh mirror mirror-all`

::usage[vh mirror mirror-all <peer> <state> [--json]]

::docs-table[vh mirror mirror-all]{kind="options" from="cli:mirror mirror-all" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--json` | `-j` | `flag` |  | Output in JSON format. |

## `vh mirror keep-removed`

::usage[vh mirror keep-removed <peer> <state> [--json]]

::docs-table[vh mirror keep-removed]{kind="options" from="cli:mirror keep-removed" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--json` | `-j` | `flag` |  | Output in JSON format. |

The same setting as `vh mirror retain-default <peer> --keep-removed`; a mirror's own `vh mirror retain <vault>
--keep-removed` overrides it.

## `vh mirror retain`

::usage[vh mirror retain <vault> [--ask <days>] [--keep-removed <state>] [--days <days>] [--at-end <action>] [--json]]

How long one vault's mirror is kept once orphaned ([How Long An Orphaned Mirror Is Kept](/mirroring/mirroring-a-vault#how-long-an-orphaned-mirror-is-kept)).
On the core, only `--ask`: the days the mirror is asked to keep its copy once orphaned (`off`, or `default` for the
linked server's ask from `retain-default`), once the mirror has begun; the mirror is told with the next grant. On the
server that holds the copy, only its own policy for it, each overriding the linked server's (`default` goes back to
it): `--keep-removed on` keeps the copy, orphaned, when its core asks to remove it, `--days` is this server's own
retention (`none` leaves it to the core's ask; the longer of the two applies, counted from when the copy was orphaned),
`--at-end discard` removes the orphaned copy with its keys when the retention ends and `hold` (the default) keeps it with
no deadline. Each server refuses the other's options. Without options it shows the mirror: on the core its ask, whether
the mirror acknowledged it and what the mirror reported it will do (and, for a mirror that ended with its copy kept, its
removal date or that it is held); on the mirror the core's ask, the policy with where each part comes from and, once
orphaned, the removal date or that it is held. Taking an orphaned copy over stays `vh mirror detach`. Super admins only;
in the web console `--at-end discard` asks you to confirm it's you.

::docs-table[vh mirror retain]{kind="options" from="cli:mirror retain" complete}
| Option | Aliases | Type | Default | Required | Summary |
| --- | --- | --- | --- | --- | --- |
| `--ask` |  | `days` |  | no | As core: days the mirror node is asked to keep a mirror once orphaned (1 to 36500), off, or default (the linked server's setting). |
| `--keep-removed` |  | `state` |  | no | As mirror node: keep a mirror its core asks to remove, orphaned (on, off, or default (the linked server's setting)). |
| `--days` |  | `days` |  | no | As mirror node: this server's own retention in days (0 to 36500), none, or default (the linked server's setting). |
| `--at-end` |  | `action` |  | no | As mirror node: when the retention ends, discard or hold, or default (the linked server's setting). |
| `--json` | `-j` | `flag` |  | no | Output in JSON format. |

## `vh mirror retain-default`

::usage[vh mirror retain-default <peer> [--ask <days>] [--keep-removed <state>] [--days <days>] [--at-end <action>] [--json]]

This server's settings for the linked server `<peer>`, both sides: `--ask`, what it asks that server to keep this
server's mirrors for once orphaned (default off); `--keep-removed` (the same setting as `vh mirror keep-removed`),
`--days` and `--at-end`, what it does with the mirrors it holds for that server (defaults: removals followed, no own
retention, hold). A mirror's own setting (`vh mirror retain`) overrides each. Without options it shows them. Super
admins only; in the web console `--at-end discard` asks you to confirm it's you.

```bash
vh mirror retain-default vps --ask 30
vh mirror retain-default vps --keep-removed on --days 60 --at-end discard
```

::docs-table[vh mirror retain-default]{kind="options" from="cli:mirror retain-default" complete}
| Option | Aliases | Type | Default | Required | Summary |
| --- | --- | --- | --- | --- | --- |
| `--ask` |  | `days` |  | no | As core: days the mirror node is asked to keep a mirror once orphaned (1 to 36500), off, or default. |
| `--keep-removed` |  | `state` |  | no | As mirror node: keep a mirror its core asks to remove, orphaned (on, off, or default). |
| `--days` |  | `days` |  | no | As mirror node: this server's own retention in days (0 to 36500), none, or default. |
| `--at-end` |  | `action` |  | no | As mirror node: when the retention ends, discard or hold, or default. |
| `--json` | `-j` | `flag` |  | no | Output in JSON format. |

## `vh mirror held`

::usage[vh mirror held [--vault <vault>] [--all] [--json]]

::docs-table[vh mirror held]{kind="options" from="cli:mirror held" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--vault` |  | `vault` |  | One vault only (its number here). |
| `--all` |  | `flag` |  | Include the ones discarded or retried. |
| `--json` | `-j` | `flag` |  | Output in JSON format. |

## `vh mirror discard`

::usage[vh mirror discard <held> [--json]]

::docs-table[vh mirror discard]{kind="options" from="cli:mirror discard" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--json` | `-j` | `flag` |  | Output in JSON format. |

## `vh mirror retry`

::usage[vh mirror retry <held> [--json]]

::docs-table[vh mirror retry]{kind="options" from="cli:mirror retry" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--json` | `-j` | `flag` |  | Output in JSON format. |

## `vh mirror save`

::usage[vh mirror save <held> <dest>]

## `vh mirror detach`

::usage[vh mirror detach <vault> [options]]

::docs-table[vh mirror detach]{kind="options" from="cli:mirror detach" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--owner` |  | `user` |  | The new owner: a sign-in account here (default: you). |
| `--name` |  | `name` |  | With --copy: the new vault's name (default: "`<name>` copy"). |
| `--dry-run` | `--preview` | `flag` |  | Show what detaching would give, and change nothing. |
| `--copy` |  | `flag` |  | Write a new, separate vault from the held copy instead, which stays as it is. |
| `--status` |  | `flag` |  | With --copy: the newest copy's progress. |
| `--cancel` |  | `flag` |  | With --copy: stop the running copy and remove its partial vault. |
| `--json` | `-j` | `flag` |  | Output in JSON format. |

## `vh mirror versions`

::usage[vh mirror versions <vault> <state> [--keep-last <n>] [--max-age-days <days>] [--quota <size>] [--json]]

::docs-table[vh mirror versions]{kind="options" from="cli:mirror versions" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--keep-last` |  | `n` |  | Versions kept per file. |
| `--max-age-days` |  | `days` |  | Days a version is kept. |
| `--quota` | `--quota-bytes` | `size` |  | What the vault's versions may take, e.g. 20GB. |
| `--json` | `-j` | `flag` |  | Output in JSON format. |

## `vh mirror resync`

::usage[vh mirror resync <vault> [--json]]

::docs-table[vh mirror resync]{kind="options" from="cli:mirror resync" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--json` | `-j` | `flag` |  | Output in JSON format. |

## `vh mirror switch`

::usage[vh mirror switch <vault> [--accept-no-access] [--json]]

::docs-table[vh mirror switch]{kind="options" from="cli:mirror switch" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--accept-no-access` |  | `flag` |  | Go ahead even though the old core would hold no role on the vault on its new core (its people could not read it there until one is set). |
| `--json` | `-j` | `flag` |  | Output in JSON format. |

## `vh mirror takeover`

::usage[vh mirror takeover <vault> --confirm <name> [--owner <user>] [--json]]

::docs-table[vh mirror takeover]{kind="options" from="cli:mirror takeover" complete}
| Option | Aliases | Type | Default | Required | Summary |
| --- | --- | --- | --- | --- | --- |
| `--confirm` |  | `name` |  | yes | The vault's name, typed exactly. |
| `--owner` |  | `user` |  | no | The owner here: a sign-in account here (default: its owner when that is an active account here, else you). |
| `--json` | `-j` | `flag` |  | no | Output in JSON format. |

## `vh mirror relink`

::usage[vh mirror relink <vault> [options]]

::docs-table[vh mirror relink]{kind="options" from="cli:mirror relink" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--with` |  | `server` |  | The linked server holding the vault too. |
| `--keep` |  | `side` |  | The hard override: this or theirs, whose tree wins everywhere. |
| `--choose` |  | `choices` |  | Choices: uid=this\|theirs\|both\|default, kind:`<kind>`=..., all=... (comma-separated). |
| `--core` |  | `side` |  | Which server becomes the core: this or theirs. |
| `--default` |  | `choice` |  | The choice for entries left unset: this, theirs, both or core. |
| `--show` |  | `kind` |  | List the drifted entries of one kind (or all). |
| `--offset` |  | `n` |  | With --show or --review: skip this many entries. |
| `--confirm` |  | `name` |  | The vault's name, typed exactly (to apply). |
| `--review` |  | `flag` |  | Compare and list the drifted entries to choose for each. |
| `--apply` |  | `flag` |  | Carry the saved plan out. |
| `--status` |  | `flag` |  | The plan or the relink running, without comparing again. |
| `--discard` |  | `flag` |  | End the relink here: the plan, or the request (the other server is told). |
| `--accept` |  | `flag` |  | Asked by a linked server: let it compare its copy with this vault (names, places, hashes; no contents). |
| `--decline` |  | `flag` |  | Asked by a linked server: decline its request or its outcome (nothing changes on either server). |
| `--approve` |  | `flag` |  | Asked by a linked server: approve the outcome it proposes (with --confirm `<name>`). |
| `--json` | `-j` | `flag` |  | Output in JSON format. |

## `vh mirror opaque`

An opaque copy is one of this server's vaults held by a linked server as ciphertext only: the other server would hold
its ciphertext, sizes, hashes, display name and this server's node id and key fingerprint, and no usable keys, file
names or paths. This server stays the vault's key owner. The vault's owner, a super admin, or an admin whose role holds
"Offer vaults as opaque copies" (`admin.mirror.offer_opaque`) with the right to edit the vault and assign its vault
roles offers it; a super admin on the other server accepts or declines. Nothing accepts an opaque copy on its own.

:::callout[What this release sends]{variant="warning"}
An accepted copy gets the vault's current files: each file's encrypted content exactly as this server stores it, the
encrypted manifest that describes the vault (generations numbered by this server), and the recovery envelopes that
wrap the vault's keys to its recovery recipients, exactly as an encrypted bucket holds them. Version and snapshot
history are not sent. Publishing runs in the background a few seconds after the vault changes (and when the server
starts, for a copy that is behind); `vh mirror opaque sync`, or Sync now in the console, runs it at once. The key
owner ends a copy with `vh mirror opaque end`; the server that holds it can delete it at any time with `vh mirror
opaque remove`. Both servers must run this release (`opaque_not_supported` otherwise).
:::

```bash
vh mirror opaque offer 3 --to vps          # on the vault's key owner
vh mirror opaque pending                   # on the other server
vh mirror opaque accept 5
vh mirror opaque info 3                    # back on the key owner
vh mirror opaque sync 5                    # publish the vault to the accepted copy
vh mirror opaque end 5 --remove-copy       # end it; the other server deletes its copy
```

While a vault has an open opaque copy offer or link, a planned switch of its core role (`vh mirror switch`) and a take
over are refused with `opaque_link_exists`, and a server that holds or is offered an opaque copy of a vault is not
offered a keyed mirror of it too (`opaque_already_held`).

::docs-table[vh mirror opaque]{#vh-mirror-opaque-commands kind="commands" from="cli:mirror opaque" complete}
| Command | Arguments | Aliases | Effect | Summary |
| --- | --- | --- | --- | --- |
| `offer` | `<vault>` |  | write | Offer one of this server's vaults to a linked server as an opaque copy: it will hold the vault's ciphertext, sizes, hashes, display name and this server's node id and key fingerprint, and no usable keys, names or paths. |
| `cancel` | `<link>` |  | destructive | On the core: end an opaque copy offer the other server has not accepted yet; it goes there too once that server is told. |
| `end` | `<link>` |  | destructive | On the core: end an accepted opaque copy, whatever state its publishing is in (current, behind or failed, a copy that rolled back or diverged included) and whether or not its vault still exists. |
| `remove` | `<link>` | `rm` | destructive | On the server that holds an opaque copy: delete it and everything of it, whatever its state (linked, ended and kept, or left behind by an unlink). |
| `info` | `<vault>` | `status, show` | read | Show one vault's opaque copies on this server, its core: every offer and link, its state, what it states the other server holds, and for an accepted copy how publishing goes (never published, publishing, current, behind or failed with the reason; the last generation sent and when; objects and bytes sent; when a copy that is behind is tried again, or that a failed one waits on a person). |
| `sync` | `<link>` | `publish` | write | Sync now, on the core: the vault's encrypted manifest takes a new generation when the vault changed, then the accepted copy gets every generation it lacks, each after the objects it names (the vault's encrypted files as they are at rest, manifest segments, recovery envelopes wrapped to the vault's recovery recipients). |
| `list` |  | `ls` | read | List every opaque copy offer and link on this server: the ones it made as a vault's core and the ones linked servers made it, finished ones included. |
| `pending` |  | `offers` | read | List the opaque copies linked servers offer this server that wait for a super admin: who offers it, its display name, size and the boundary it states. |
| `accept` | `<link>` |  | write | Accept an opaque copy offer: checked again (the key fingerprint against the key pinned when the servers were linked, the vault's uid, space), then an empty opaque vault is created here for the other server. |
| `decline` | `<link>` |  | write | Decline an opaque copy offer; the other server is told. |
| `orphans` | `<peer>` |  | read | List the orphaned opaque copies a linked server holds: copies whose link has ended (their key owner ended them and kept them there, or the servers were unlinked), shown only when that server lets this one share vaults with it (vh mirror accept-all <this server> on, set there). |
| `retain` | `<link>` |  | write | How long one opaque copy is kept once its link ends. |
| `retain-default` | `<peer>` |  | write | This server's opaque copy retention settings for one linked server: the default for each copy, which vh mirror opaque retain overrides. |

### `vh mirror opaque offer`

::usage[vh mirror opaque offer <vault> --to <server> [--retention <count>] [--json]]

Each refusal names its code: `opaque_not_key_owner` (the vault is held here for another server), `opaque_already_held`,
`legacy_content` (convert gcm0 and unencrypted files first), `opaque_bucket_only_files` (a vault with the cache sync
strategy keeps its files in its bucket: switch it to sync or mirror first), `peer_link_down`, `opaque_not_supported` and
others.
`--retention` is the number of manifest generations the copy keeps; without it, `vaults.opaque.retained_generations`
from `config.yaml` (default 5). An offer nobody answers expires after 7 days.

::docs-table[vh mirror opaque offer]{kind="options" from="cli:mirror opaque offer" complete}
| Option | Aliases | Type | Default | Required | Summary |
| --- | --- | --- | --- | --- | --- |
| `--to` |  | `server` |  | yes | The linked server to offer it to. |
| `--retention` |  | `count` |  | no | Manifest generations the copy keeps (1 to 1000). |
| `--json` | `-j` | `flag` |  | no | Output in JSON format. |

### `vh mirror opaque cancel`

::usage[vh mirror opaque cancel <link> [--json]]

`<link>` is the offer's number on this server (`vh mirror opaque list`) or its uid.

::docs-table[vh mirror opaque cancel]{kind="options" from="cli:mirror opaque cancel" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--json` | `-j` | `flag` |  | Output in JSON format. |

### `vh mirror opaque end`

::usage[vh mirror opaque end <link> --remove-copy | --keep-copy [--json]]

Run on the vault's key owner. Exactly one of `--remove-copy` (the server that holds the copy deletes it) or
`--keep-copy` (it keeps the ciphertext, closed: nothing reads or writes it any more, until its operator removes it) is
required; there is no default. Publishing to the copy stops at once. The copy shows `ending` in `vh mirror opaque info`
until the other server has been told, which is retried while it is unreachable, then `ended` with what became of the
copy (`removed`, `kept`, or `missing` when that server held no such copy). If the two servers are unlinked before that,
the copy ends here with `unlinked_before_told`: the other server was never told and keeps the copy until its operator
removes it.

It works whatever state publishing is in. A copy that rolled back or diverged (`host_chain_rolled_back`,
`host_chain_diverged`) or that the other server no longer holds (`host_copy_missing`) is resolved this way: end it with
`--remove-copy`, then offer the vault to that server again. After `--keep-copy`, a new offer of the vault to the same
server is refused with `opaque_vault_exists` until that server's operator removes the kept copy. Running it again with
the same choice changes nothing; another choice is refused (`opaque_copy_ending`, `opaque_copy_ended`). An offer that
was never accepted is cancelled instead (`opaque_offer_open`). The same people as `offer` may end a copy (a super admin
once the vault is gone); in the console, `--remove-copy` asks for a data-destroy confirmation bound to the copy.

::docs-table[vh mirror opaque end]{kind="options" from="cli:mirror opaque end" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--remove-copy` |  | `flag` |  | Delete the copy on the server that holds it. |
| `--keep-copy` |  | `flag` |  | Leave the copy on the server that holds it, closed. |
| `--json` | `-j` | `flag` |  | Output in JSON format. |

### `vh mirror opaque remove`

::usage[vh mirror opaque remove <link> [--json]]

Run on the server that holds the opaque copy. It deletes the copy and everything of it (its encrypted files, manifest
generations and anything not yet published), whatever its state: linked, ended and kept, or left behind when the two
servers were unlinked. The key owner is told when it still publishes to the copy (again later if it is unreachable);
nobody's consent is waited for. The key owner's `vh mirror opaque info` then shows the copy ended with `host_removed`,
and its health check reports it until the vault is offered to that server again. Refused while the copy is being dumped
(`opaque_vault_busy`: try again after). Super admins only. `vh vault delete` refuses an opaque copy and names this
command.

::docs-table[vh mirror opaque remove]{kind="options" from="cli:mirror opaque remove" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--json` | `-j` | `flag` |  | Output in JSON format. |

### `vh mirror opaque info`

::usage[vh mirror opaque info <vault> [--json]]

::docs-table[vh mirror opaque info]{kind="options" from="cli:mirror opaque info" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--json` | `-j` | `flag` |  | Output in JSON format. |

### `vh mirror opaque sync`

::usage[vh mirror opaque sync <link> [--json]]

`<link>` is the accepted copy's number on this server (`vh mirror opaque info <vault>`) or its uid. The vault's
encrypted manifest takes a new generation if the vault changed since the last one; the copy then gets every generation
it lacks, oldest first, each after the encrypted files, manifest segments and recovery envelopes it names that the copy
does not hold yet. The copy is told how many manifest generations to keep (`--retention` at the offer, else
`vaults.opaque.retained_generations` as it is now), and objects no generation it keeps names are deleted there. Only ids,
sizes, hashes, generation numbers and ciphertext cross: no file or folder names, paths, user names or usable keys.

The outcome is the copy's publish state, which `info` shows: `current`; `behind` when the link is down
(`peer_link_down`), the server did not answer (`host_unreachable`), the copy is being dumped there (`host_busy`: it is
not asked again before the time it named), a file changed while it was sent (`content_changed`: the newest generation
is only ever sent whole), the server refused a generation again after this server re-read its head
(`generation_refused`) or this server could not publish (`publish_error`); `failed` with a reason that needs a person,
such as `legacy_content`, `opaque_bucket_only_files`, `peer_revoked` (the link was revoked), `host_copy_missing` (the
other server no longer holds the copy), `host_chain_rolled_back` (the copy serves an older manifest generation than the
one this server recorded there) or `host_chain_diverged` (the copy holds a manifest generation this server did not
publish). Before it sends anything, every publish checks the copy's generations against what this server recorded
there; a copy that rolled back or diverged gets nothing, and the record and the copy are left as they are. A copy that is behind gets the generations it missed, in order. An in-between generation whose files have
been overwritten here since is sent without their old content; `info` then says from which generation on the copy is
restorable in full.

In the background, the publisher service (`OpaqueCopyPublisher` in `vh status`) publishes a vault 2 seconds after its
last change, at most 30 seconds after the first of a burst. A copy that is `behind` is tried again after 30 seconds,
then twice as long each time up to 15 minutes (up to a quarter less, at random), never before a busy copy's retry time;
`content_changed` is published again within seconds at first. `info` shows the next attempt and how many failed in a
row; a success starts over. When the other server's link comes back up, each copy it holds is first checked the same
way (one that rolled back or diverged fails at once), then a copy that is `behind` because the link was down or the
server did not answer is tried at once (once per scheduled attempt). A `failed` copy is not retried until
you fix the cause and run `vh mirror opaque sync`, which also skips the wait of one that is `behind`; a copy that rolled
back or diverged stays `failed` while the other server's copy is still wrong. A key rotation is
published like a change. The health finding `system.storage.opaque_copy_behind` (`vh health`) is an error as soon as a
copy has failed, and a warning for a copy that has not been current for more than a day while it is retried.

::docs-table[vh mirror opaque sync]{kind="options" from="cli:mirror opaque sync" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--json` | `-j` | `flag` |  | Output in JSON format. |

### `vh mirror opaque list`

::usage[vh mirror opaque list [--json]]

::docs-table[vh mirror opaque list]{kind="options" from="cli:mirror opaque list" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--json` | `-j` | `flag` |  | Output in JSON format. |

### `vh mirror opaque pending`

::usage[vh mirror opaque pending [--json]]

::docs-table[vh mirror opaque pending]{kind="options" from="cli:mirror opaque pending" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--json` | `-j` | `flag` |  | Output in JSON format. |

### `vh mirror opaque accept`

::usage[vh mirror opaque accept <link> [--json]]

The new opaque vault's key owner is the linked server the offer came over, by its record here; it shows in
`vh vault opaque list`. It is empty until the key owner publishes to it, which starts at once.

::docs-table[vh mirror opaque accept]{kind="options" from="cli:mirror opaque accept" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--json` | `-j` | `flag` |  | Output in JSON format. |

### `vh mirror opaque decline`

::usage[vh mirror opaque decline <link> [--json]]

::docs-table[vh mirror opaque decline]{kind="options" from="cli:mirror opaque decline" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--json` | `-j` | `flag` |  | Output in JSON format. |

### `vh mirror opaque orphans`

::usage[vh mirror opaque orphans <peer> [--json]]

The orphaned opaque copies the linked server `<peer>` holds, as it shows them to this server: copies whose link has
ended, kept there closed. That server answers only when it lets this server share vaults with it (its super admin ran
`vh mirror accept-all <this server> on` there; `opaque_orphans_not_shared` otherwise), and shows for each its number
there, display name, size, object and manifest generation counts, the former key owner's node id, and whether it can be
claimed over the link (it holds a claim verifier) and whether the vault's recovery kit alone can claim it (it holds
claim envelopes too; otherwise the claim needs a key export). Nothing else of a copy is shown, and none of its ciphertext. Claim one
with [`vh vault recover --from-orphan <peer>:<copy>`](/cli/vault#vh-vault-recover). Super admins only.

::docs-table[vh mirror opaque orphans]{kind="options" from="cli:mirror opaque orphans" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--json` | `-j` | `flag` |  | Output in JSON format. |

### `vh mirror opaque retain`

::usage[vh mirror opaque retain <link> [--ask <days>] [--keep-removed <state>] [--days <days>] [--at-end <action>] [--json]]

How long one copy is kept once its link ends ([How Long A Copy Is Kept](/mirroring/opaque-copies#how-long-a-copy-is-kept)).
On the server that owns the vault's keys, only `--ask`: the days the server holding the copy is asked to keep it
(`off`, or `default` for the linked server's ask from `retain-default`); that server is told at once when it is
reachable. On the server that holds the copy, only its own policy for it, each overriding the linked server's (`default`
goes back to it): `--keep-removed on` keeps the copy when its owner asks to remove it, `--days` is this server's own
retention (`none` leaves it to the owner's ask; the longer of the two applies, counted from when the copy closed),
`--at-end discard` discards it when the retention ends and `hold` (the default) keeps it with no deadline. Each server
refuses the other's options. Without options it shows the copy: on the key owner its ask, whether the other server was
told and what that server reported it will do (and, for a copy that ended and was kept, its discard date or that it is
held); on the server that holds it the owner's ask, the policy with where each part comes from and, once closed, the
discard date or that it is held. Super admins only; in the web console `--at-end discard` asks you to confirm it's you.

::docs-table[vh mirror opaque retain]{kind="options" from="cli:mirror opaque retain" complete}
| Option | Aliases | Type | Default | Required | Summary |
| --- | --- | --- | --- | --- | --- |
| `--ask` |  | `days` |  | no | As key owner: days the holder is asked to keep a copy once its link ends (1 to 36500), off, or default (the linked server's setting). |
| `--keep-removed` |  | `state` |  | no | As holder: keep a copy its owner asks to remove (on, off, or default (the linked server's setting)). |
| `--days` |  | `days` |  | no | As holder: this server's own retention in days (0 to 36500), none, or default (the linked server's setting). |
| `--at-end` |  | `action` |  | no | As holder: when the retention ends, discard or hold, or default (the linked server's setting). |
| `--json` | `-j` | `flag` |  | no | Output in JSON format. |

### `vh mirror opaque retain-default`

::usage[vh mirror opaque retain-default <peer> [--ask <days>] [--keep-removed <state>] [--days <days>] [--at-end <action>] [--json]]

This server's settings for the linked server `<peer>`, both sides: `--ask`, what it asks that server to keep this
server's copies for once their link ends (default off); `--keep-removed`, `--days` and `--at-end`, what it does with the
copies it holds for that server (defaults: removals followed, no own retention, hold). A copy's own setting
(`vh mirror opaque retain`) overrides each. Without options it shows them. Super admins only; in the web console
`--at-end discard` asks you to confirm it's you.

```bash
vh mirror opaque retain-default vps --ask 30
vh mirror opaque retain-default vps --keep-removed on --days 60 --at-end discard
```

::docs-table[vh mirror opaque retain-default]{kind="options" from="cli:mirror opaque retain-default" complete}
| Option | Aliases | Type | Default | Required | Summary |
| --- | --- | --- | --- | --- | --- |
| `--ask` |  | `days` |  | no | As key owner: days the holder is asked to keep a copy once its link ends (1 to 36500), off, or default. |
| `--keep-removed` |  | `state` |  | no | As holder: keep a copy its owner asks to remove (on, off, or default). |
| `--days` |  | `days` |  | no | As holder: this server's own retention in days (0 to 36500), none, or default. |
| `--at-end` |  | `action` |  | no | As holder: when the retention ends, discard or hold, or default. |
| `--json` | `-j` | `flag` |  | no | Output in JSON format. |
