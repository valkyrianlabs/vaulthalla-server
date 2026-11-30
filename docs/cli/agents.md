---
title: vh mcp and vh skill
navTitle: mcp, skill
description: Reference for vh mcp and vh skill - the local MCP server for AI agents and the Vaulthalla agent skill.
order: 134
status: published
tags:
  - cli
  - reference
---

# vh mcp and vh skill

`vh mcp` runs a Model Context Protocol server on standard input and output for an AI agent on this host; every tool
call is an ordinary non-interactive `vh` command run as you, so your permissions apply unchanged. `vh skill install`
writes the Vaulthalla agent skill and registers `vh mcp` with the agent. Neither needs the daemon to start.

```bash
vh skill install --agent claude                    # skill + `claude mcp add --scope user vaulthalla -- vh mcp`
vh skill install --agent codex --scope project     # ./.agents/skills/vaulthalla
vh skill install --agent claude --no-register --force
vh mcp                                             # the stdio MCP server an agent starts
```

Key and secret export, `secrets update`, the master secret, JWT and device identity rotations, `setup`, `teardown`
and `fs get|put` are never available to agents. See [AI Agents And MCP](/admin/mcp-and-agents); apps on other
computers use [remote connectors](/cli/connector).

:::toc[On this page]{depth="2" theme="compact"}
:::

## `vh mcp`

::usage[vh mcp]

## `vh skill`

::docs-table[vh skill]{#vh-skill-commands kind="commands" from="cli:skill" complete}
| Command | Arguments | Aliases | Effect | Summary |
| --- | --- | --- | --- | --- |
| `install` |  |  | write | Write the 'vaulthalla' agent skill (SKILL.md plus a command reference) and register `vh mcp` with the agent's CLI when it is installed (otherwise the registration command is printed). |

### `vh skill install`

::usage[vh skill install --agent claude|codex [--scope user|project] [--no-register] [--force]]

::docs-table[vh skill install]{kind="options" from="cli:skill install" complete}
| Option | Aliases | Type | Default | Required | Summary |
| --- | --- | --- | --- | --- | --- |
| `--agent` |  | `claude\|codex` |  | yes | The agent to install for. |
| `--scope` |  | `user\|project` | `user` | no | Install for your user (default) or for the current project directory. |
| `--no-register` |  | `flag` |  | no | Only write the skill; don't register the MCP server. |
| `--force` |  | `flag` |  | no | Replace an existing skill (and, for Codex without its CLI, write the MCP config). |
