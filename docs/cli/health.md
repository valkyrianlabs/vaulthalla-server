---
title: vh health
navTitle: health
description: Reference for vh health - list the server's health findings and why they are there, see what happened, acknowledge them, and silence a class of finding.
order: 128
status: published
tags:
  - cli
  - reference
---

# vh health

`vh health` lists what the server reports as wrong (its health findings) and what was said about them. `vh health`
alone is `vh health list`. Listing needs the `admin.stats.view` admin permission; acknowledging and silencing need
`admin.stats.manage` and are recorded in the audit trail. The web console shows the same findings in its Health area.

```bash
vh health
vh health events --since 24h
vh health ack <class>
vh health silence <class> --for 7d
vh health unsilence <class>
```

An acknowledgement ends when the finding clears or gets worse; a silence never covers the finding getting worse.

Every finding class, its severity and where to look: [Server Health](/admin/health).

:::toc[On this page]{depth="2" theme="compact"}
:::

## Commands

::docs-table[vh health]{#vh-health-commands kind="commands" from="cli:health" complete omit="--json"}
| Command | Arguments | Aliases | Effect | Summary |
| --- | --- | --- | --- | --- |
| `list` |  | `ls, show` | read | The health findings that are active now, each with its state (active, acknowledged, silenced), the numbers behind it, since when it is open and what to try, and the silences that are set. |
| `events` |  | `history, timeline` | read | What happened on this server, newest first: Vaulthalla started or its version changed, a finding began, changed severity or ended, a sync failed, the configuration was changed. |
| `ack` | `<class>` | `acknowledge` | write | "I have seen this": mark an active finding acknowledged. |
| `silence` | `<class>` | `mute` | write | "Do not tell me about this": silence a class of finding, active or not, for a time or until it is turned back on. |
| `unsilence` | `<class>` | `unmute` | write | Turn a class of finding back on: remove its silence or acknowledgement. |

::docs-table[vh health]{kind="options" from="cli:health" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--json` |  | `flag` |  | Print the result as JSON (the ws shapes). |

## `vh health list`

::usage[vh health list [--json]]

Exit status: `0` when nothing asks for a person, `1` when an unattended warning does, `2` when an unattended error
does, so `vh health` can drive a monitoring check.

::docs-table[vh health list]{kind="options" from="cli:health list" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--json` |  | `flag` |  | Print the result as JSON (the ws shapes). |

## `vh health events`

::usage[vh health events [--since <time>] [--until <time>] [--limit <n>] [--json]]

What happened near a time, not what caused what: [Server Health](/admin/health#what-happened-near-a-time).

::docs-table[vh health events]{kind="options" from="cli:health events" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--since` |  | `time` | `24h` | From this time: a time ago (30m, 24h, 7d), YYYY-MM-DD or "YYYY-MM-DD HH:MM" (UTC), or Unix seconds. |
| `--until` |  | `time` |  | Before this time, written the same way (default: now; at most 90 days after --since). |
| `--limit` |  | `n` | `100` | How many events (1..500). |
| `--json` |  | `flag` |  | Print the result as JSON (the ws shapes). |

## `vh health ack`

::usage[vh health ack <class> [--note <text>] [--json]]

::docs-table[vh health ack]{kind="options" from="cli:health ack" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--note` |  | `text` |  | A note shown with the mark (up to 500 characters). |
| `--json` |  | `flag` |  | Print the result as JSON (the ws shapes). |

## `vh health silence`

::usage[vh health silence <class> [--for <duration>] [--severity <level>] [--note <text>] [--json]]

::docs-table[vh health silence]{kind="options" from="cli:health silence" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--for` |  | `duration` |  | How long: a number with m, h or d (30m, 24h, 7d). Without it: until turned back on. |
| `--severity` |  | `level` |  | The worst severity it covers: warning or error (default: what the class has now, or the worst it can have). |
| `--note` |  | `text` |  | A note shown with the mark (up to 500 characters). |
| `--json` |  | `flag` |  | Print the result as JSON (the ws shapes). |

## `vh health unsilence`

::usage[vh health unsilence <class> [--json]]

::docs-table[vh health unsilence]{kind="options" from="cli:health unsilence" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--json` |  | `flag` |  | Print the result as JSON (the ws shapes). |
