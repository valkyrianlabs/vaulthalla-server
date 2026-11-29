---
title: vh secrets
navTitle: secrets
description: Reference for vh secrets - set and export internal secrets, rotate the data-wrapping masters, the JWT secret and the device identity, and bind sealed secrets to TPM PCR 7.
order: 129
status: published
tags:
  - cli
  - reference
---

# vh secrets

`vh secrets` (alias `vh secret`, used in the examples) manages the internal secrets the daemon uses: the database password, the JWT
secret that signs sessions, the MFA keys, and the masters that wrap vault keys, provider API key secrets and S3 gateway
credential secrets. Vault encryption keys have their own export, [vh vault keys](/cli/vault#vh-vault-key).

```bash
vh secret set jwt-secret /root/jwt-secret
vh secret export all --recipient <gpg-fingerprint> --output /var/lib/vaulthalla/vaulthalla-secrets.json.gpg
vh secret master status --slot all                    # every data-wrapping master: version, rotation, window
sudo vh secret master rotate [--slot vault|api-keys|s3-gateway] [--window-hours <hours>]
vh secret master rollback|finalize [--slot vault|api-keys|s3-gateway]
sudo vh secret jwt rotate                             # everyone signs in again
sudo vh secret device-identity rotate                 # every paired device pairs again
vh secret policy                                      # PCR 7 binding of the sealed secrets, last export, warnings
sudo vh secret reseal [--pcr7|--none]                 # rebind every sealed secret to secrets.tpm_pcr_policy
```

The master, JWT, device identity and reseal commands are for super admins, each asking to confirm (`--yes` without a
terminal), and none of these commands is available to agents. Treat exports as sensitive: prefer `--recipient`. See
[Rotate The Vault Master](/vaults/secrets-and-key-export#rotate-the-vault-master) and the sections after it.

:::toc[On this page]{depth="2" theme="compact"}
:::

## Commands

::docs-table[vh secrets]{#vh-secrets-commands kind="commands" from="cli:secrets" complete}
| Command | Arguments | Aliases | Effect | Summary |
| --- | --- | --- | --- | --- |
| `update` | `<secret> <file>` | `set, modify, edit` | write | Set or update an internal secret. |
| `export` | `<secret>` | `get, download` | read | Export an internal secret (to stdout, or to an --output file the daemon writes: absolute path, mode 0600). |
| `master` |  |  |  | Rotate a data-wrapping master: the vault master (every vault key; never file contents), the API key master (provider API key secrets) or the S3 gateway master (gateway credential secrets). |
| `jwt` |  |  |  | The JWT secret that signs sessions. |
| `device-identity` |  |  |  | The device listener's identity (device_tls), pinned by every paired Desktop. |
| `policy` |  |  | read | Show how the sealed secrets of this host are bound: the configured policy (secrets.tpm_pcr_policy: none or pcr7), the policy each sealed secret carries, whether a hardware TPM seals them, when the last `vh secret export all` was taken, and any warning (a PCR 7 binding with no export newer than 30 days, secrets that do not match the configured policy). |
| `reseal` |  |  | destructive | Reseal every sealed secret of this host under the policy config.yaml names (secrets.tpm_pcr_policy: none or pcr7, read when the daemon started) at the current PCR values. |

## `vh secrets update`

::usage[vh secrets update <secret> <file> [--code <recovery-code>] [--yes]]

`secret set` (an alias of `secrets update`) reads the secret value from the file path you pass.

::docs-table[vh secrets update]{kind="options" from="cli:secrets update" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--code` |  | `recovery-code` |  | mfa-pepper only: one of your own recovery codes (used or unused, it is not spent); the imported key must reproduce its stored hash. |
| `--yes` |  | `flag` |  | Don't ask for confirmation. |

## `vh secrets export`

::usage[vh secrets export <secret> [--recipient <gpg-fingerprint>] [--output <file>]]

`vh secret export all` records that an export was taken, which `reseal --pcr7` requires within 24 hours.

::docs-table[vh secrets export]{kind="options" from="cli:secrets export" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--recipient` | `-r` | `gpg-fingerprint` |  | GPG fingerprint to encrypt the exported key (if blank will not encrypt). |
| `--output` | `-o` | `file` |  | Output file for the exported key (if blank will print to stdout). |

## `vh secrets master`

::docs-table[vh secrets master]{#vh-secrets-master-commands kind="commands" from="cli:secrets master" complete}
| Command | Arguments | Aliases | Effect | Summary |
| --- | --- | --- | --- | --- |
| `status` |  | `show` | read | Show a master secret (the vault master unless --slot says otherwise): its version, how it is sealed, and any rotation in progress (the version being staged and how many rows are staged) or recovery window (the previous version, until when it is kept, how many rows still hold a retained wrap). |
| `rotate` |  |  | destructive | Replace a data-wrapping master without changing what it protects. |
| `finalize` |  |  | destructive | End the recovery window now: verify every row under the current master (--slot, default vault), then delete the previous master and the retained wraps. |
| `rollback` |  |  | destructive | Inside the recovery window: return every row to the previous master (--slot, default vault; from the retained wraps, verified first) and delete the newer one. |

### `vh secrets master status`

::usage[vh secrets master status [--slot <slot>] [--json]]

::docs-table[vh secrets master status]{kind="options" from="cli:secrets master status" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--slot` |  | `slot` | `vault` | Which master: vault (vault_master, the default), api-keys (ak_master), s3-gateway (s3gw_master), or all. |
| `--json` | `-j` | `flag` |  | Output the list in JSON format. |

### `vh secrets master rotate`

::usage[vh secrets master rotate [--slot <slot>] [--window-hours <hours>] [--batch <rows>] [--yes] [--json]]

::docs-table[vh secrets master rotate]{kind="options" from="cli:secrets master rotate" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--slot` |  | `slot` | `vault` | Which master: vault (vault_master, the default), api-keys (ak_master: provider API key secrets), s3-gateway (s3gw_master: S3 gateway credential secrets). |
| `--window-hours` | `--window` | `hours` | `168` | Recovery window in hours (1 to 2160). |
| `--batch` |  | `rows` | `200` | Key rows per staging transaction (1 to 10000). |
| `--yes` |  | `flag` |  | Don't ask for confirmation. |
| `--json` | `-j` | `flag` |  | Output the list in JSON format. |

### `vh secrets master finalize`

::usage[vh secrets master finalize [--slot <slot>] [--yes] [--json]]

::docs-table[vh secrets master finalize]{kind="options" from="cli:secrets master finalize" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--slot` |  | `slot` | `vault` | Which master: vault (vault_master, the default), api-keys (ak_master: provider API key secrets), s3-gateway (s3gw_master: S3 gateway credential secrets). |
| `--yes` |  | `flag` |  | Don't ask for confirmation. |
| `--json` | `-j` | `flag` |  | Output the list in JSON format. |

### `vh secrets master rollback`

::usage[vh secrets master rollback [--slot <slot>] [--yes] [--json]]

::docs-table[vh secrets master rollback]{kind="options" from="cli:secrets master rollback" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--slot` |  | `slot` | `vault` | Which master: vault (vault_master, the default), api-keys (ak_master: provider API key secrets), s3-gateway (s3gw_master: S3 gateway credential secrets). |
| `--yes` |  | `flag` |  | Don't ask for confirmation. |
| `--json` | `-j` | `flag` |  | Output the list in JSON format. |

## `vh secrets jwt`

::docs-table[vh secrets jwt]{#vh-secrets-jwt-commands kind="commands" from="cli:secrets jwt" complete}
| Command | Arguments | Aliases | Effect | Summary |
| --- | --- | --- | --- | --- |
| `rotate` |  |  | destructive | Replace the JWT secret that signs every session with a fresh one. |

### `vh secrets jwt rotate`

::usage[vh secrets jwt rotate [--yes] [--json]]

::docs-table[vh secrets jwt rotate]{kind="options" from="cli:secrets jwt rotate" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--yes` |  | `flag` |  | Don't ask for confirmation. |
| `--json` | `-j` | `flag` |  | Output the list in JSON format. |

## `vh secrets device-identity`

::docs-table[vh secrets device-identity]{#vh-secrets-device-identity-commands kind="commands" from="cli:secrets device-identity" complete}
| Command | Arguments | Aliases | Effect | Summary |
| --- | --- | --- | --- | --- |
| `rotate` |  |  | destructive | Replace the device listener's identity (the TLS key every paired Desktop pins) with a fresh one. |

### `vh secrets device-identity rotate`

::usage[vh secrets device-identity rotate [--yes] [--json] [--revoke-peers]]

::docs-table[vh secrets device-identity rotate]{kind="options" from="cli:secrets device-identity rotate" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--yes` |  | `flag` |  | Don't ask for confirmation. |
| `--json` | `-j` | `flag` |  | Output the list in JSON format. |
| `--revoke-peers` |  | `flag` |  | Emergency: tell no linked server and unlink every one (the identity key may be compromised). |

## `vh secrets policy`

::usage[vh secrets policy [--json]]

::docs-table[vh secrets policy]{kind="options" from="cli:secrets policy" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--json` | `-j` | `flag` |  | Output the list in JSON format. |

## `vh secrets reseal`

::usage[vh secrets reseal [--pcr7] [--none] [--yes] [--json]]

`reseal` and `policy` are the opt-in TPM PCR 7 binding:
[Bind Secrets To Secure Boot](/vaults/secrets-and-key-export#bind-secrets-to-secure-boot-tpm-pcr-7).

::docs-table[vh secrets reseal]{kind="options" from="cli:secrets reseal" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--pcr7` |  | `flag` |  | Assert that secrets.tpm_pcr_policy is pcr7 (the command reseals to what config.yaml says). |
| `--none` |  | `flag` |  | Assert that secrets.tpm_pcr_policy is none (removes the PCR 7 binding). |
| `--yes` |  | `flag` |  | Don't ask for confirmation. |
| `--json` | `-j` | `flag` |  | Output the list in JSON format. |
