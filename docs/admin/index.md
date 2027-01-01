---
title: Administration
navTitle: Administration Overview
description: Manage users, roles, sign-in security, devices, AI agents, notifications, the S3 gateway, server health and linked servers.
order: 4
status: published
tags:
  - admin
---

# Administration

Everything an operator manages after install: who has access, how they sign in, which devices and agents may connect, and how the server is monitored.

## People and access

:::cards{columns="2" cardTheme="muted"}

:::card[Users, Groups, And Roles]{href="/admin/users-groups-roles" linkScope="title"}
Create accounts and groups, choose admin and vault roles, and see the permission names each can hold.
:::

:::card[Multi-Factor Sign-In]{href="/admin/mfa" linkScope="title"}
Require passkeys or authenticator apps, set the policy, and recover a lost second factor.
:::

:::card[Audit Trail]{href="/admin/audit-trail" linkScope="title"}
Review, verify, export and forward the tamper-evident record of who did what.
:::

:::

## Devices and agents

:::cards{columns="2" cardTheme="muted"}

:::card[Paired Devices]{href="/admin/devices" linkScope="title"}
Pair Vaulthalla Desktop, manage approvals and key backups, and revoke devices.
:::

:::card[Direct Device Connections]{href="/admin/direct-connections" linkScope="title"}
Let Desktop reach the node from outside your network over port 36972 or a TLS passthrough on 443.
:::

:::card[AI Agents And MCP]{href="/admin/mcp-and-agents" linkScope="title"}
Let Claude Code, Codex or another MCP client operate Vaulthalla with your permissions.
:::

:::

## Operations

:::cards{columns="2" cardTheme="muted"}

:::card[Server Health]{href="/admin/health" linkScope="title"}
The findings the server reports, and how to acknowledge and silence them.
:::

:::card[Automatic Fixes]{href="/admin/automatic-fixes" linkScope="title"}
What the server does about failed syncs by itself, what it offers, and how to switch it off.
:::

:::card[Failure Codes]{href="/admin/failure-codes" linkScope="title"}
Why a sync or an operation failed: every code, what it means and what to do.
:::

:::card[Linked Servers And Mirrored Vaults]{href="/mirroring" linkScope="title"}
Link two servers and keep a copy of a vault on the second.
:::

:::card[Operator Emails]{href="/admin/operator-emails" linkScope="title"}
Set up Resend or AWS SES for alerts, weekly digests and security notices.
:::

:::card[S3 Gateway Administration]{href="/admin/s3-gateway" linkScope="title"}
Manage gateway credentials, bucket bindings, budgets and client snippets.
:::

:::card[S3 Cost Guardrails Runbook]{href="/admin/s3-cost-guardrails" linkScope="title"}
Run S3 and R2 sync safely with request budgets, inventory imports and dry-runs.
:::

:::
