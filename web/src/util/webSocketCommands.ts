import { LocalDiskVault, RemoteSyncPolicy, S3Vault, Vault } from '@/models/vaults'
import type { VaultDeletion, VaultRemovalPlan } from '@/models/vaultDeletion'
import type {
  SyncConflict,
  SyncConflictResolution,
  SyncConflictResolveResponse,
  SyncConflictSummary,
} from '@/models/syncConflicts'
import { VaultStats } from '@/models/stats/vaultStats'
import { VaultActivity } from '@/models/stats/vaultActivity'
import { VaultRecovery } from '@/models/stats/vaultRecovery'
import { VaultSecurity } from '@/models/stats/vaultSecurity'
import { VaultShareStats } from '@/models/stats/vaultShareStats'
import { VaultSyncHealth } from '@/models/stats/vaultSyncHealth'
import { APIKey } from '@/models/apiKey'
import type { AuthSession } from '@/models/authSession'
import type {
  AdminStatus,
  AdmissionReport,
  AuditEntry,
  BucketRow,
  BucketState,
  CleanupPlan,
  CleanupResult,
  EventStatus,
  ForeignObjects,
  Inspection,
  Inventory,
  LifecyclePatch,
  Provision,
} from '@/models/upstream'
import type {
  ProviderRetentionInput,
  RecoveryCostReport,
  RecoveryDisclosure,
  RecoveryPlan,
  RecoveryPoint,
  RecoveryPointDetail,
  RecoveryRestoreResult,
  RecoveryStatus,
  RecoveryUpdate,
} from '@/models/recovery'
import type { GroupRecord, UserRecord } from '@/features/access/types'
import type { Device } from '@/models/device'
import type { ProviderName } from '@/features/credentials/types'
import { Permission } from '@/models/role'
import type { WsContract } from '@/util/generated/wsContract'
import { ServerPolicy, Settings, SettingsSection } from '@/models/settings'
import { File } from '@/models/file'
import { Directory } from '@/models/directory'
import {
  DashboardPreference,
  DashboardPreferencePayload,
  DashboardPreferenceUpdatePayload,
} from '@/models/dashboard/dashboardPreferences'
import { CacheStats } from '@/models/stats/cacheStats'
import { ConnectionStats } from '@/models/stats/connectionStats'
import { DashboardOverview, DashboardOverviewRequest, type DashboardSeverity } from '@/models/stats/dashboardOverview'
import { DbStats } from '@/models/stats/dbStats'
import { FuseStats } from '@/models/stats/fuseStats'
import type { RolesAnywhere } from '@/features/aws/rolesAnywhere'
import { OperationStats } from '@/models/stats/operationStats'
import { RetentionStats } from '@/models/stats/retentionStats'
import { StatsTrends } from '@/models/stats/statsTrends'
import { StorageBackendStats } from '@/models/stats/storageBackendStats'
import { SystemHealth } from '@/models/stats/systemHealth'
import { ThreadPoolManagerStats } from '@/models/stats/threadPoolStats'
import { AdminRoleDTO, VaultRoleDTO } from '@/models/permission'
import {
  ShareDownloadCancelResponse,
  ShareDownloadChunkResponse,
  ShareDownloadStartResponse,
  ShareEmailChallengeConfirmResponse,
  ShareEmailChallengeStartResponse,
  ShareLinkCreatePayload,
  ShareLinkCreateResponse,
  ShareLinkListResponse,
  ShareLinkResponse,
  ShareLinkTokenResponse,
  ShareLinkUpdatePayload,
  ShareLinkUpdateResponse,
  ShareListResponse,
  ShareMetadataResponse,
  SharePreviewResponse,
  ShareSessionOpenResponse,
  ShareUploadCancelResponse,
  ShareUploadFinishResponse,
  ShareUploadStartResponse,
} from '@/models/linkShare'
import {
  OperatorEmailConfigPatch,
  OperatorEmailConfigResponse,
  OperatorEmailHistoryRecord,
  OperatorEmailSecretPayload,
  OperatorEmailTestPayload,
  OperatorEmailTestResponse,
} from '@/models/operatorEmail'
import {
  PriceBudgetPolicy,
  PriceBudgetPolicyPayload,
  PriceBudgetPreflightPayload,
  PriceBudgetPreflightResult,
  PriceBudgetScope,
  PriceBudgetStatus,
} from '@/models/pricing/priceBudget'
import { PriceBudgetLedgerEntry } from '@/models/pricing/priceBudgetLedger'
import { PriceNotification, type PriceNotificationSummary } from '@/models/pricing/priceNotification'
import { PriceOverride, PriceOverrideRequestPayload } from '@/models/pricing/priceOverride'
import { PricingBudgetStats } from '@/models/stats/pricingBudgetStats'
import {
  S3GatewayBucketBinding,
  S3GatewayBucketBindPayload,
  S3GatewayBudgetPolicyDisablePayload,
  S3GatewayBudgetPolicyPayload,
  S3GatewayCreateLocalBucketPayload,
  S3GatewayCreateRemoteCachePayload,
  S3GatewayCredential,
  S3GatewayCredentialCreatePayload,
  S3GatewayCredentialDefaultVaultRole,
  S3GatewayCredentialDefaultVaultRoleOverride,
  S3GatewayCredentialDefaultVaultRoleOverridePayload,
  S3GatewayCredentialDefaultVaultRolePayload,
  S3GatewayCredentialScopeUpdatePayload,
  S3GatewayCredentialSelectedVault,
  S3GatewayCredentialSelectedVaultPayload,
  S3GatewayCredentialVaultRoleAssignment,
  S3GatewayCredentialVaultRoleAssignmentPayload,
  S3GatewayCredentialVaultRoleOverride,
  S3GatewayCredentialVaultRoleOverridePayload,
  S3GatewayStatus,
} from '@/models/s3Gateway'

interface VaultCommonFields {
  name: string
  description?: string
  quota?: number
  owner_id?: number
  slug?: string
  fuse_name?: string | null
}

// One vault role assignment: the subject on a vault.
interface VaultSubjectPayload {
  vault_id: number
  subject_type: 'user' | 'group'
  subject_id: number
}

export interface VaultRoleOverrideDTO {
  id: number
  assignment_id: number
  permission: { id?: number; qualified: string; description?: string; slug?: string }
  effect: 'allow' | 'deny'
  enabled: boolean
  glob_path: string
}

export interface RolePermissionValue {
  qualified: string
  value: boolean
}

export interface RoleCreatePayload {
  name: string
  description?: string
  permissions: RolePermissionValue[]
}

export interface RoleUpdatePayload {
  id: number
  name?: string
  description?: string
  permissions?: RolePermissionValue[]
}

// Commands covered by the server-owned contract (core/usage, generated into util/generated/wsContract.ts) are
// type-checked against it by util/wsContractCheck.ts; plain ones take the contract's type directly.
export interface WebSocketCommandMap {
  // The daemon's contract identity; the console compares ws_hash with WS_CONTRACT_HASH after connecting.
  'meta.contract.get': WsContract['meta.contract.get']
  // The protocol handshake (signed-in sessions, as meta.contract.get): server version, negotiated protocol,
  // capabilities, commands.
  'meta.hello': WsContract['meta.hello']

  // Auth
  // The access token arrives in the response envelope (`token`), not in data.
  'auth.login': { payload: { name: string; password: string }; response: { user: UserRecord } }

  'auth.register': {
    // role: an admin role name or id. The password is required here (only the CLI can generate one).
    payload: { name: string; email?: string; password: string; is_active?: boolean; role: string }
    response: { user: UserRecord }
  }

  // A patch. Role changes and deactivation end the account's sessions. Never send server-owned fields: core refuses
  // linux_uid, updated_by, protected, is_protected and system_only, and passwords go through change_password.
  'auth.user.update': {
    payload: { id: number; name?: string; email?: string | null; role?: string; is_active?: boolean }
    response: { user: UserRecord }
  }

  'auth.user.change_password': {
    payload: { id: number; old_password?: string; new_password: string }
    response: { user: UserRecord }
  }

  // Validates the envelope token; the payload is not read.
  'auth.isAuthenticated': { payload: null; response: { isAuthenticated: boolean; user?: UserRecord } }

  'auth.refresh': { payload: null; response: { user: UserRecord } }

  'auth.logout': WsContract['auth.logout']

  // Real user input on the console (lib/activity.ts); resets the idle sign-out clock (#319).
  'auth.activity': WsContract['auth.activity']

  // May carry slim users (admin_role without permissions): use only the role's id and name from it.
  'auth.users.list': { payload: null; response: { users: UserRecord[] } }

  'auth.user.get': { payload: { id: number }; response: { user: UserRecord } }

  // Without confirm the reply is an error with data.code 'user_delete' and the question to ask. The user's vaults
  // are destroyed unless transfer_to names who gets them.
  'auth.user.delete': {
    payload: { id: number; confirm?: boolean; transfer_to?: number | null }
    response: { user_id: number }
  }

  'auth.user.get.byName': { payload: { name: string }; response: { user: UserRecord } }

  // Security posture for the signed-in account: the super admin's initial password file while its generated
  // password is still in use and the file is still on disk, else null. A warning, never a gate.
  'auth.security.status': { payload: null; response: { initial_password_file: string | null } }

  // The caller's own signed-in web sessions (#354): ids are opaque handles, never the refresh token's id.
  'auth.sessions.list': { payload: null; response: { sessions: AuthSession[] } }

  // Exactly one of id / all_others. Revoked sessions end at once (sockets closed, cookies refused).
  'auth.sessions.revoke': WsContract['auth.sessions.revoke']

  // MFA (#357). auth.login may refuse with mfa_required / mfa_enrollment_required and data.pending (models/mfa.ts):
  // the socket is then pending, runs only these, and finishes with auth.mfa.verify or auth.mfa.recovery.acknowledge.
  'auth.mfa.verify': WsContract['auth.mfa.verify']
  'auth.mfa.cancel': WsContract['auth.mfa.cancel']
  'auth.mfa.status': WsContract['auth.mfa.status']
  'auth.mfa.webauthn.register.options': WsContract['auth.mfa.webauthn.register.options']
  'auth.mfa.webauthn.register.finish': WsContract['auth.mfa.webauthn.register.finish']
  'auth.mfa.totp.enroll.start': WsContract['auth.mfa.totp.enroll.start']
  'auth.mfa.totp.enroll.confirm': WsContract['auth.mfa.totp.enroll.confirm']
  'auth.mfa.factor.rename': WsContract['auth.mfa.factor.rename']
  'auth.mfa.factor.remove': WsContract['auth.mfa.factor.remove']
  'auth.mfa.recovery.generate': WsContract['auth.mfa.recovery.generate']
  'auth.mfa.recovery.acknowledge': WsContract['auth.mfa.recovery.acknowledge']
  // #360: another account's MFA (users-manage; a super admin's only by a super admin).
  'auth.mfa.admin.status': WsContract['auth.mfa.admin.status']
  'auth.mfa.admin.require': WsContract['auth.mfa.admin.require']
  'auth.mfa.admin.reset': WsContract['auth.mfa.admin.reset']
  // Discoverable passkey sign-in (#358): an anonymous connection, a passkey alone (features/auth/passkeySignIn.ts).
  'auth.passkey.options': WsContract['auth.passkey.options']
  'auth.passkey.login': WsContract['auth.passkey.login']
  // Step-up (#359): a command that answered step_up_required is confirmed here, then resent (lib/stepUp.ts).
  'auth.stepup.begin': WsContract['auth.stepup.begin']
  'auth.stepup.finish': WsContract['auth.stepup.finish']
  // A dismissed step-up prompt (audited; never signs anything out). Identity checks (design/core/identity-gates.md):
  // this sign-in's verified state for protected vaults, and ending it now ("Lock now").
  'auth.stepup.cancel': WsContract['auth.stepup.cancel']
  'auth.identity.status': WsContract['auth.identity.status']
  'auth.identity.lock': WsContract['auth.identity.lock']
  // Device approvals (#361): a paired device's request for a person's approval (pushed as auth.approval.pending),
  // answered with a passkey only (approve without credential first returns the WebAuthn request options).
  'auth.approval.list': WsContract['auth.approval.list']
  'auth.approval.approve': WsContract['auth.approval.approve']
  'auth.approval.deny': WsContract['auth.approval.deny']

  // Vault commands

  'storage.vault.list': { payload: null; response: { vaults: Vault[] } }

  // Every vault the caller reaches (owner, vault role, group role, admin policy, super admin), with browse/manage as
  // the server's resolvers decide them. Vaulthalla Desktop's file browser reads it; the console doesn't yet.
  'storage.vault.accessible.list': WsContract['storage.vault.accessible.list']

  // owner_id, description and quota (bytes, 0 = unlimited) are optional on both types. There is no mount point
  // input: the daemon picks a vault's backing directory itself.
  'storage.vault.add': {
    payload:
      | (VaultCommonFields & { type: 'local' })
      | (VaultCommonFields & {
          type: 's3'
          api_key_id: number
          bucket: string
          storage_tier_id?: string | null
          encrypt_upstream?: boolean
          sync?: Partial<RemoteSyncPolicy>
          accept_encryption_waiver?: boolean
          // #237: create a managed bucket or adopt an existing one (admin-enabled credentials). Absent or mode
          // 'existing' binds `bucket` as before. Refusals with data.code 'upstream_adoption' (resend with
          // provision.accept_adoption).
          provision?: Provision
          // #547: the pricing source question's answer (super admins, while pricing.source.get says undecided).
          pricing_source?: 'sovereign' | 'cloud-fallback' | 'sovereign_with_cloud_fallback' | null
        })
    response: { vault: LocalDiskVault | S3Vault }
  }

  // A patch: fields left out keep their current values; a vault's type can never change. A refusal with data.code
  // 'encryption_waiver' means the bucket already holds data; resend with accept_encryption_waiver once the person
  // accepts the message.
  'storage.vault.update': {
    payload: Partial<VaultCommonFields> & {
      id: number
      is_active?: boolean
      api_key_id?: number
      bucket?: string
      storage_tier_id?: string | null
      encrypt_upstream?: boolean
      sync?: Partial<RemoteSyncPolicy>
      accept_encryption_waiver?: boolean
      local_limit_bytes?: number | null
    }
    response: { vault: LocalDiskVault | S3Vault }
  }

  // Safe deletion (#162): schedules the deletion (restorable until the retention window ends) or, with `now`, purges on
  // the next pass; on a vault already pending deletion, `now` purges it. Refusals with data.code
  // 'vault_upstream_key_loss' (resend with accept_key_loss) or 'vault_delete_now' (resend with confirm_now).
  'storage.vault.remove': {
    payload: {
      id: number
      now?: boolean
      delete_upstream?: boolean
      confirm_now?: boolean
      accept_key_loss?: boolean
      mirror_copy?: 'remove' | 'leave'
      opaque_copies?: 'remove' | 'keep'
    }
    response: { deletion: VaultDeletion | null }
  }

  // What a delete would do (windows, provider, whether the key was ever exported). Changes nothing.
  'storage.vault.remove.plan': { payload: { id: number }; response: { plan: VaultRemovalPlan } }

  // Deletions the caller could have made: pending, purging, and purged ones (tombstones), newest first.
  'storage.vault.deleted.list': { payload: null; response: { deleted: VaultDeletion[] } }

  'storage.vault.restore': { payload: { id: number }; response: { vault: LocalDiskVault | S3Vault } }

  'storage.vault.get': { payload: { id: number }; response: { vault: LocalDiskVault | S3Vault } }

  'storage.vault.sync': { payload: { id: number; remote_id?: number | null }; response: { status: 'started' | 'rerun_queued' } }

  // Sync conflicts (#187): open conflicts recorded under the `ask` policy, only in vaults where the caller holds
  // vault.sync.action.resolve_conflicts. Resolving is per item (one failure never aborts the batch).
  'sync.conflicts.summary': { payload: null; response: SyncConflictSummary }
  'sync.conflicts.list': { payload: { vault_id?: number | null }; response: { conflicts: SyncConflict[] } }
  'sync.conflicts.resolve': {
    payload: { resolution: SyncConflictResolution; conflict_ids: number[] }
    response: SyncConflictResolveResponse
  }
  // Live progress of a vault's sync rounds and how complete each bucket's copy is (design/sync/progress.md); the
  // unsolicited sync.progress.changed is handled in features/vaults/progress/push.ts.
  'sync.progress.get': WsContract['sync.progress.get']
  'sync.progress.subscribe': WsContract['sync.progress.subscribe']
  'sync.progress.unsubscribe': WsContract['sync.progress.unsubscribe']
  // What changed in a bucket without Vaulthalla (models/outside.ts). The code outside_upload asks for `confirm`.
  'sync.outside.list': WsContract['sync.outside.list']
  'sync.outside.files': WsContract['sync.outside.files']
  'sync.outside.decide': WsContract['sync.outside.decide']
  'sync.outside.hold': WsContract['sync.outside.hold']
  'sync.hybrid.review': WsContract['sync.hybrid.review']
  'sync.hybrid.convert': WsContract['sync.hybrid.convert']
  'sync.bucket.get': WsContract['sync.bucket.get']
  'sync.bucket.resend': WsContract['sync.bucket.resend']
  'sync.parity.get': WsContract['sync.parity.get']
  'sync.parity.missing': WsContract['sync.parity.missing']

  // API Key commands

  // Older daemons send `keys` as a JSON-encoded string, newer ones as an array: parse with parseApiKeyList()
  // (features/credentials/types.ts).
  'storage.apiKey.list': { payload: null; response: { keys: string | APIKey[] } }

  // owner_id defaults to the caller; region to "auto". The credentials are checked against the provider first. Either
  // access_key, secret_access_key and endpoint, or (AWS) roles_anywhere.
  'storage.apiKey.add': {
    payload: {
      name: string
      provider: ProviderName
      access_key?: string
      secret_access_key?: string
      endpoint?: string
      region?: string
      owner_id?: number | null
      roles_anywhere?: RolesAnywhere | null
    }
    response: { api_key: APIKey }
  }

  // Edit in place: same id, so vaults bound to the key keep their binding. Fields left out keep their value; an
  // empty or missing secret_access_key keeps the stored secret. Daemons before 1.9 answer "Unknown command".
  'storage.apiKey.update': {
    payload: {
      id: number
      name?: string
      provider?: ProviderName
      region?: string
      endpoint?: string
      access_key?: string
      secret_access_key?: string
      // Turns an AWS access key into a Roles Anywhere key and deletes its stored secret; access_key with
      // secret_access_key turns it back.
      roles_anywhere?: RolesAnywhere | null
    }
    response: { api_key: APIKey }
  }

  // Refused (data.code 'invalid') while any vault still uses the key.
  'storage.apiKey.remove': { payload: { id: number }; response: Record<string, never> | null }

  // What prepares IAM Roles Anywhere in AWS for a key (by id, or by name before it exists) or SES email: a link that opens
  // the AWS console filled in (null where AWS has none), and the same as AWS CLI commands.
  'aws.setup': {
    payload: {
      name?: string
      id?: number
      email?: boolean
      region?: string
      bucket?: string
      create_bucket?: boolean
    }
    response: { subject: string; region: string; console_url: string | null; commands: string; existing: boolean }
  }

  'storage.apiKey.get': { payload: { id: number }; response: { api_key: APIKey } }

  // Upstream control plane (#237) and event-driven sync (#96): ops::upstream. Authority is admin.upstream.*
  // (view, configure, provision, protect, unprotect, destroy) plus the key's own keys.api permission.
  // NeedsConfirmation codes: upstream_unprotect, upstream_destructive_lifecycle, upstream_adoption, upstream_cleanup.

  // provider_token: the Cloudflare account API token (R2 Queues + event notifications); never sent back.
  'upstream.admin.enable': {
    payload: { api_key_id: number; provider_token?: string; clear_provider_token?: boolean }
    response: { admin: AdminStatus }
  }
  'upstream.admin.disable': { payload: { api_key_id: number }; response: { admin: AdminStatus } }
  // probe re-checks the credential against the provider (configure); without it, the last probe (view).
  'upstream.admin.status': { payload: { api_key_id: number; probe?: boolean }; response: { admin: AdminStatus } }

  // One page of the account's ListBuckets merged with what Vaulthalla knows. No bucket-specific calls.
  'upstream.bucket.list': {
    payload: { api_key_id: number; token?: string; max?: number; state?: BucketState; filter?: string }
    response: { inventory: Inventory }
  }
  'upstream.bucket.protect': {
    payload: { api_key_id: number; bucket: string; reason: string }
    response: { bucket: BucketRow }
  }
  'upstream.bucket.unprotect': {
    payload: { api_key_id: number; bucket: string; confirm?: boolean }
    response: { bucket: BucketRow }
  }
  'upstream.bucket.inspect': { payload: { api_key_id: number; bucket: string }; response: { inspection: Inspection } }
  'upstream.bucket.lifecycle.set': {
    payload: { api_key_id: number; bucket: string } & LifecyclePatch
    response: { inspection: Inspection }
  }
  'upstream.bucket.adopt.preflight': {
    payload: { api_key_id: number; bucket: string; max_objects?: number; sample_heads?: number }
    response: { report: AdmissionReport }
  }
  'upstream.bucket.detach': { payload: { api_key_id: number; bucket: string }; response: { bucket: BucketRow } }
  'upstream.bucket.cleanup.preflight': {
    payload: { api_key_id: number; bucket: string }
    response: { plan: CleanupPlan }
  }
  'upstream.bucket.cleanup': {
    payload: { api_key_id: number; bucket: string; confirm_token: string; delete_bucket?: boolean }
    response: { result: CleanupResult }
  }

  'upstream.events.enable': {
    payload: { vault_id: number; prefix?: string; foreign_objects?: ForeignObjects }
    response: { events: EventStatus }
  }
  'upstream.events.disable': { payload: { vault_id: number }; response: { events: EventStatus } }
  'upstream.events.repair': { payload: { vault_id: number }; response: { events: EventStatus } }
  'upstream.events.status': { payload: { vault_id?: number }; response: { events: EventStatus[] } }

  'upstream.audit.list': { payload: { bucket?: string; limit?: number }; response: { entries: AuditEntry[] } }

  // File recovery: ops::recovery (core/include/ops/Recovery.hpp). Reads need filesystem Read on the point's path
  // (points you can't read are omitted / not_found); the vault policy needs vault sync.config view/edit, provider
  // versioning also admin.upstream.configure. NeedsConfirmation codes: RECOVERY_CODES in models/recovery.ts.
  'recovery.list': {
    payload: {
      vault_id: number
      path?: string
      refresh_provider?: boolean
      include_snapshots?: boolean
      include_versions?: boolean
      include_provider?: boolean
      limit?: number
    }
    response: { points: RecoveryPoint[] }
  }
  'recovery.inspect': { payload: { recovery_id: string }; response: { detail: RecoveryPointDetail } }
  'recovery.snapshot.create': {
    payload: { vault_id: number; path: string; name?: string }
    response: { detail: RecoveryPointDetail }
  }
  'recovery.point.delete': { payload: { recovery_id: string; confirm?: boolean }; response: { recovery_id: string } }
  // A point to restore (recovery_id), or a point in time (vault_id + path + at). Never atomic unless plan.atomic.
  'recovery.plan': {
    payload: {
      recovery_id?: string
      vault_id?: number
      path?: string
      at?: string | number
      destination?: string
      prune?: boolean
      refresh_provider?: boolean
    }
    response: { plan: RecoveryPlan }
  }
  'recovery.plan.get': { payload: { plan_id: number }; response: { plan: RecoveryPlan } }
  'recovery.restore': {
    payload: { plan_id: number; token?: string; accept_unverified?: boolean }
    response: { result: RecoveryRestoreResult }
  }
  'recovery.costs': { payload: { vault_id: number }; response: { costs: RecoveryCostReport } }
  'vault.recovery.status': {
    payload: { vault_id: number; refresh_provider?: boolean }
    response: { status: RecoveryStatus }
  }
  // mode provider_versioning needs disclosure_token from vault.recovery.disclosure, shown to a person first.
  'vault.recovery.update': { payload: { vault_id: number } & RecoveryUpdate; response: { status: RecoveryStatus } }
  'vault.recovery.disclosure': {
    payload: { vault_id: number; provider_retention?: ProviderRetentionInput }
    response: { disclosure: RecoveryDisclosure }
  }
  'vault.recovery.suspend': { payload: { vault_id: number; confirm?: boolean }; response: { status: RecoveryStatus } }

  // Roles and Permissions

  // permissions is a complete snapshot: every admin permission as {qualified, value}, or core refuses the edit.
  'role.admin.add': { payload: RoleCreatePayload; response: { role: AdminRoleDTO } }

  // A patch for name/description; permissions, when present, is a complete snapshot. Core refuses edits to
  // super_admin and to the actor's own role, and grants beyond the actor's own permissions.
  'role.admin.update': { payload: RoleUpdatePayload; response: { role: AdminRoleDTO } }

  'role.admin.delete': { payload: { id: number }; response: { role: number } }

  'role.admin.get': { payload: { id: number }; response: { role: AdminRoleDTO } }

  'role.admin.get.byName': { payload: { name: string }; response: { role: AdminRoleDTO } }

  'roles.admin.list': { payload: null; response: { roles: AdminRoleDTO[] } }

  // Role definitions only; assigning a role to a subject on a vault is role.vault.assign.
  'role.vault.add': { payload: RoleCreatePayload; response: { role: VaultRoleDTO } }

  'role.vault.update': { payload: RoleUpdatePayload; response: { role: VaultRoleDTO } }

  'role.vault.delete': { payload: { id: number }; response: { role_id: number } }

  'role.vault.get': { payload: { id: number }; response: { role: VaultRoleDTO } }

  'role.vault.get.byName': { payload: { name: string }; response: { role: VaultRoleDTO } }

  'roles.vault.list': { payload: null; response: { roles: VaultRoleDTO[] } }

  'roles.vault.list.assigned': { payload: { id: number }; response: { assigned_roles: VaultRoleDTO[] } }

  'role.vault.assign': {
    payload: VaultSubjectPayload & { id: number }
    response: { assignment: VaultRoleDTO }
  }

  'role.vault.unassign': {
    payload: VaultSubjectPayload
    response: { unassigned: boolean }
  }

  // Path-scoped allow/deny overrides on one assignment (same ops as `vh vault role override ...`).
  'role.vault.overrides.list': { payload: VaultSubjectPayload; response: { overrides: VaultRoleOverrideDTO[] } }

  // permissions: value true = allow, false = deny. pattern is a vault-relative glob ("/docs/**").
  'role.vault.overrides.add': {
    payload: VaultSubjectPayload & { permissions: { qualified: string; value: boolean }[]; pattern: string; enabled?: boolean }
    response: { overrides: VaultRoleOverrideDTO[] }
  }

  'role.vault.overrides.update': {
    payload: VaultSubjectPayload & { override_id: number; effect?: 'allow' | 'deny'; pattern?: string; enabled?: boolean }
    response: { override: VaultRoleOverrideDTO }
  }

  'role.vault.overrides.remove': {
    payload: VaultSubjectPayload & { override_id: number }
    response: { removed: boolean }
  }

  'permission.get': { payload: { id: number }; response: { permission: Permission } }

  'permission.get.byName': { payload: { name: string }; response: { permission: Permission } }

  'permissions.list': { payload: null; response: { permissions: Permission[] } }

  // The tamper-evident audit trail (#323): admin.audits.view.
  'audit.list': WsContract['audit.list']
  'audit.verify': WsContract['audit.verify']
  'audit.export': WsContract['audit.export']

  // Health findings (design/health/findings.md): admin.stats.view reads; acknowledging and silencing take
  // admin.stats.manage and a human (paired devices and agents are refused).
  'health.findings.list': WsContract['health.findings.list']
  'health.events.list': WsContract['health.events.list']
  'health.finding.acknowledge': WsContract['health.finding.acknowledge']
  'health.finding.silence': WsContract['health.finding.silence']
  'health.finding.unsilence': WsContract['health.finding.unsilence']
  // Push: the server then sends unsolicited { command: 'health.changed', data: { revision, overall_status,
  // error_count, warning_count, unattended_error_count, unattended_warning_count } }, or data
  // { revision, subscribed: false } once the account can no longer see the findings. Then call health.findings.list.
  'health.subscribe': WsContract['health.subscribe']
  'health.unsubscribe': WsContract['health.unsubscribe']

  // Settings
  'settings.get': { payload: null; response: { settings: Settings } }

  // Any signed-in user: which share links the operator allows and the defaults for new vaults.
  'settings.policy.get': { payload: null; response: { policy: ServerPolicy } }

  // A JSON merge patch (RFC 7386) onto the current config: send only what changed; null removes an optional key.
  'settings.update': { payload: Partial<Record<keyof Settings, SettingsSection>>; response: { settings: Settings } }

  // The first-time setup guide (super admins). `origin`: this console's address, which passkeys need.
  'settings.change.get': WsContract['settings.change.get']
  'settings.change.question': WsContract['settings.change.question']
  'settings.change.review': WsContract['settings.change.review']
  'settings.change.save': WsContract['settings.change.save']
  'settings.change.undo': WsContract['settings.change.undo']
  'setup.guide.get': WsContract['setup.guide.get']
  'setup.guide.state': WsContract['setup.guide.state']
  'setup.guide.answer': WsContract['setup.guide.answer']
  'setup.guide.recommended': WsContract['setup.guide.recommended']
  'setup.guide.update': WsContract['setup.guide.update']

  // Operator email administration
  'email.config.get': { payload: null; response: OperatorEmailConfigResponse }

  'email.config.update': { payload: OperatorEmailConfigPatch; response: OperatorEmailConfigResponse }

  'email.provider.secret.set': { payload: OperatorEmailSecretPayload; response: { secrets: OperatorEmailConfigResponse['secrets'] } }

  'email.test.send': { payload: OperatorEmailTestPayload; response: OperatorEmailTestResponse }

  'email.history': { payload: { limit?: number }; response: { history: OperatorEmailHistoryRecord[] } }

  // S3 price budget command center
  'pricing.budget.policy.list': {
    payload: { vault_id?: number | null; gateway_credential_id?: number | null; include_inactive?: boolean }
    response: { policies: PriceBudgetPolicy[] }
  }

  'pricing.budget.policy.upsert': { payload: PriceBudgetPolicyPayload; response: { policy: PriceBudgetPolicy } }

  'pricing.budget.policy.disable': {
    payload: { scope: PriceBudgetScope; provider_key?: string | null; vault_id?: number | null; gateway_credential_id?: number | null }
    response: { disabled: boolean }
  }

  'pricing.budget.ledger.list': {
    payload: { vault_id?: number | null; gateway_credential_id?: number | null; limit?: number }
    response: { ledger: PriceBudgetLedgerEntry[] }
  }

  'pricing.budget.status': {
    payload: { vault_id?: number | null; gateway_credential_id?: number | null; limit?: number; include_inactive?: boolean }
    response: PriceBudgetStatus
  }

  'pricing.budget.preflight': { payload: PriceBudgetPreflightPayload; response: PriceBudgetPreflightResult }

  'pricing.budget.override.request': { payload: PriceOverrideRequestPayload; response: { override: PriceOverride } }

  'pricing.budget.override.approve': { payload: { override_id: number }; response: { override: PriceOverride } }

  'pricing.budget.override.deny': {
    payload: { override_id: number; reason?: string | null }
    response: { override: PriceOverride }
  }

  'pricing.budget.override.list': {
    payload: { vault_id?: number | null; limit?: number; include_expired?: boolean }
    response: { overrides: PriceOverride[] }
  }

  'pricing.notifications.list': {
    payload: { vault_id?: number | null; limit?: number; include_acknowledged?: boolean }
    // `summary` always covers every open alert in scope, whatever `limit` and `include_acknowledged` are.
    response: { notifications: PriceNotification[]; summary: PriceNotificationSummary }
  }

  // The pricing source policy (#547): where this server may get storage prices from, and the catalog's state.
  'pricing.source.get': WsContract['pricing.source.get']
  'pricing.source.set': WsContract['pricing.source.set']
  'pricing.status': WsContract['pricing.status']

  'pricing.notifications.ack': {
    payload: { notification_id: number; vault_id?: number | null }
    response: { notification: PriceNotification }
  }

  // S3 gateway management

  's3.gateway.status': { payload: null; response: { status: S3GatewayStatus } }

  's3.gateway.credentials.create': {
    payload: S3GatewayCredentialCreatePayload
    response: { credential: S3GatewayCredential; secret_access_key: string }
  }

  's3.gateway.credentials.upstream.set': WsContract['s3.gateway.credentials.upstream.set']
  's3.gateway.upstreamProfiles.list': WsContract['s3.gateway.upstreamProfiles.list']
  's3.gateway.upstreamProfiles.create': WsContract['s3.gateway.upstreamProfiles.create']
  's3.gateway.upstreamProfiles.update': WsContract['s3.gateway.upstreamProfiles.update']
  's3.gateway.upstreamProfiles.delete': WsContract['s3.gateway.upstreamProfiles.delete']

  's3.gateway.credentials.list': {
    payload: { include_disabled?: boolean }
    response: { credentials: S3GatewayCredential[] }
  }

  's3.gateway.credentials.revoke': {
    payload: { access_key?: string; name?: string }
    response: { revoked: boolean }
  }

  's3.gateway.credentials.scope.update': {
    payload: S3GatewayCredentialScopeUpdatePayload
    response: { credential: S3GatewayCredential | null }
  }

  's3.gateway.credentials.defaultRole.get': {
    payload: { credential_id?: number; access_key?: string; name?: string; credential_name?: string }
    response: { credential: S3GatewayCredential; default_role: S3GatewayCredentialDefaultVaultRole | null }
  }

  's3.gateway.credentials.defaultRole.set': {
    payload: S3GatewayCredentialDefaultVaultRolePayload
    response: { credential: S3GatewayCredential; default_role: S3GatewayCredentialDefaultVaultRole | null }
  }

  's3.gateway.credentials.defaultRole.clear': {
    payload: { credential_id?: number; access_key?: string; name?: string; credential_name?: string }
    response: { cleared: boolean; credential: S3GatewayCredential }
  }

  's3.gateway.credentials.selectedVaults.list': {
    payload: { credential_id?: number; access_key?: string; name?: string; credential_name?: string }
    // warnings: a selected vault needs an identity check (design/core/identity-gates.md).
    response: { credential: S3GatewayCredential; selected_vaults: S3GatewayCredentialSelectedVault[]; vaults?: S3GatewayCredentialSelectedVault[]; warnings?: string[] }
  }

  's3.gateway.credentials.selectedVaults.replace': {
    payload: Omit<S3GatewayCredentialSelectedVaultPayload, 'vault_id' | 'vault_name' | 'vault' | 'enabled'>
    response: { credential: S3GatewayCredential; selected_vaults: S3GatewayCredentialSelectedVault[]; vaults?: S3GatewayCredentialSelectedVault[]; warnings?: string[] }
  }

  's3.gateway.credentials.selectedVaults.add': {
    payload: Omit<S3GatewayCredentialSelectedVaultPayload, 'vault_ids' | 'selected_vault_ids'>
    response: { credential: S3GatewayCredential; selected_vault: S3GatewayCredentialSelectedVault; warnings?: string[] }
  }

  's3.gateway.credentials.selectedVaults.remove': {
    payload: Omit<S3GatewayCredentialSelectedVaultPayload, 'vault_ids' | 'selected_vault_ids' | 'enabled'>
    response: { removed: boolean; credential: S3GatewayCredential; vault?: { id: number; name: string } | null }
  }

  's3.gateway.credentials.defaultRole.overrides.list': {
    payload: { credential_id?: number; access_key?: string; name?: string; credential_name?: string }
    response: { credential: S3GatewayCredential; default_role: S3GatewayCredentialDefaultVaultRole | null; overrides: S3GatewayCredentialDefaultVaultRoleOverride[] }
  }

  's3.gateway.credentials.defaultRole.overrides.add': {
    payload: Omit<S3GatewayCredentialDefaultVaultRoleOverridePayload, 'override_id'>
    response: { override: S3GatewayCredentialDefaultVaultRoleOverride }
  }

  's3.gateway.credentials.defaultRole.overrides.remove': {
    payload: Pick<S3GatewayCredentialDefaultVaultRoleOverridePayload, 'credential_id' | 'access_key' | 'name' | 'credential_name' | 'override_id'>
    response: { removed: boolean; credential: S3GatewayCredential }
  }

  's3.gateway.credentials.roles.list': {
    payload: { credential_id?: number; access_key?: string; name?: string; credential_name?: string }
    // warnings: an assigned vault needs an identity check (design/core/identity-gates.md).
    response: { credential: S3GatewayCredential; roles: S3GatewayCredentialVaultRoleAssignment[]; assignments?: S3GatewayCredentialVaultRoleAssignment[]; warnings?: string[] }
  }

  's3.gateway.credentials.roles.assign': {
    payload: S3GatewayCredentialVaultRoleAssignmentPayload
    response: { assignment: S3GatewayCredentialVaultRoleAssignment; role?: S3GatewayCredentialVaultRoleAssignment; warnings?: string[] }
  }

  's3.gateway.credentials.roles.revoke': {
    payload: Omit<
      S3GatewayCredentialVaultRoleAssignmentPayload,
      'vault_role_id' | 'vault_role_name' | 'role_id' | 'role_name' | 'role' | 'enabled'
    >
    response: { revoked: boolean; credential: S3GatewayCredential; vault?: { id: number; name: string } | null }
  }

  's3.gateway.credentials.roles.overrides.list': {
    payload: Pick<S3GatewayCredentialVaultRoleOverridePayload, 'credential_id' | 'access_key' | 'name' | 'credential_name' | 'vault_id' | 'vault_name' | 'vault'>
    response: { credential: S3GatewayCredential; vault?: { id: number; name: string } | null; overrides: S3GatewayCredentialVaultRoleOverride[] }
  }

  's3.gateway.credentials.roles.overrides.add': {
    payload: Omit<S3GatewayCredentialVaultRoleOverridePayload, 'override_id'>
    response: { override: S3GatewayCredentialVaultRoleOverride }
  }

  's3.gateway.credentials.roles.overrides.remove': {
    payload: Pick<
      S3GatewayCredentialVaultRoleOverridePayload,
      'credential_id' | 'access_key' | 'name' | 'credential_name' | 'vault_id' | 'vault_name' | 'vault' | 'override_id'
    >
    response: { removed: boolean; credential: S3GatewayCredential; vault?: { id: number; name: string } | null }
  }

  // warnings: a bound vault needs an identity check, which the S3 gateway bypasses (design/core/identity-gates.md).
  's3.gateway.buckets.list': { payload: null; response: { buckets: S3GatewayBucketBinding[]; warnings?: string[] } }

  's3.gateway.buckets.bind': { payload: S3GatewayBucketBindPayload; response: { bound: boolean; warnings?: string[] } }

  's3.gateway.buckets.unbind': { payload: { bucket_name: string }; response: { unbound: boolean } }

  's3.gateway.buckets.createLocal': {
    payload: S3GatewayCreateLocalBucketPayload
    response: { bucket: S3GatewayBucketBinding }
  }

  's3.gateway.buckets.createRemoteCache': {
    payload: S3GatewayCreateRemoteCachePayload
    response: { bucket: S3GatewayBucketBinding }
  }

  's3.gateway.budget.policy.list': {
    payload: { gateway_credential_id?: number | null; vault_id?: number | null; include_inactive?: boolean }
    response: { policies: PriceBudgetPolicy[] }
  }

  's3.gateway.budget.policy.upsert': { payload: S3GatewayBudgetPolicyPayload; response: { policy: PriceBudgetPolicy } }

  's3.gateway.budget.policy.disable': { payload: S3GatewayBudgetPolicyDisablePayload; response: { disabled: boolean } }

  's3.gateway.budget.ledger.list': {
    payload: { gateway_credential_id?: number | null; vault_id?: number | null; limit?: number }
    response: { ledger: PriceBudgetLedgerEntry[] }
  }

  's3.gateway.budget.status': {
    payload: { gateway_credential_id?: number | null; vault_id?: number | null; limit?: number }
    response: Pick<PriceBudgetStatus, 'policies' | 'ledger' | 'trends'>
  }

  // Dashboard preferences

  'dashboard.preferences.get': { payload: DashboardPreferencePayload; response: { preferences: DashboardPreference } }

  'dashboard.preferences.update': { payload: DashboardPreferenceUpdatePayload; response: { preferences: DashboardPreference } }

  'dashboard.preferences.reset': { payload: DashboardPreferencePayload; response: { reset: boolean; deleted?: boolean } }

  // Group commands

  'group.add': {
    payload: { name: string; description?: string; linux_gid?: number }
    response: { name: string; group: GroupRecord }
  }

  'group.remove': { payload: { id: number }; response: { id: number } }

  // A patch: name, description and linux_gid are each optional.
  'group.update': {
    payload: { id: number; name?: string; description?: string; linux_gid?: number }
    response: { id: number; name: string; group: GroupRecord }
  }

  'group.get': { payload: { id: number }; response: { group: GroupRecord } }

  // Every group for group viewers; otherwise only the caller's own groups.
  'groups.list': { payload: null; response: { groups: GroupRecord[] } }

  'group.member.add': {
    payload: { group_id: number; user_id: number }
    response: { group: GroupRecord; group_id: number; user_id: number }
  }

  'group.member.remove': {
    payload: { group_id: number; user_id: number }
    response: { group: GroupRecord; group_id: number; user_id: number }
  }

  'group.get.byName': { payload: { name: string }; response: { group: GroupRecord } }

  'groups.list.byUser': { payload: { user_id: number }; response: { groups: GroupRecord[] } }


  // FS commands

  'fs.dir.create': { payload: { vault_id: number; path: string }; response: { path: string } }

  'fs.dir.list': {
    payload: { vault_id: number; path?: string | undefined }
    response: { vault: string; path: string; entry?: Directory; files: (File | Directory)[] }
  }

  'fs.search': WsContract['fs.search']

  'fs.metadata': {
    payload: { vault_id?: number | null; path?: string }
    response: { vault?: string; path: string; entry: File | Directory | ShareMetadataResponse['entry'] }
  }

  'fs.list': {
    payload: { vault_id?: number | null; path?: string }
    response: { vault?: string; path: string; entry?: File | Directory | ShareMetadataResponse['entry']; files: (File | Directory | ShareMetadataResponse['entry'])[] }
  }

  'fs.download.start': { payload: { path?: string; vault_id?: number | null }; response: ShareDownloadStartResponse }

  'fs.download.chunk': {
    payload: { transfer_id: string; offset: number; length?: number }
    response: ShareDownloadChunkResponse
  }

  'fs.download.cancel': { payload: { transfer_id: string }; response: ShareDownloadCancelResponse }

  // Native ws transfers (the console uploads over HTTP); console and share-session forms.
  'fs.upload.start': WsContract['fs.upload.start']

  'fs.upload.finish': WsContract['fs.upload.finish']

  'fs.upload.cancel': WsContract['fs.upload.cancel']

  'fs.entry.delete': { payload: { vault_id: number; path: string }; response: { path: string } }

  'fs.entry.move': { payload: { vault_id: number; from: string; to: string }; response: { from: string; to: string } }

  'fs.entry.copy': { payload: { vault_id: number; from: string; to: string }; response: { from: string; to: string } }
  'fs.entry.duplicate.check': WsContract['fs.entry.duplicate.check']
  // Before an upload: which names are taken, and what is known of both contents (models/replace.ts).
  'fs.replace.check': WsContract['fs.replace.check']
  'fs.replace.ask.get': WsContract['fs.replace.ask.get']
  'fs.replace.ask.set': WsContract['fs.replace.ask.set']

  'fs.entry.rename': { payload: { vault_id: number; from: string; to: string }; response: { from: string; to: string } }

  // A vault's trash: ops::trash (models/trash.ts). The codes trash_empty and trash_keep_less ask for `confirm`.
  'trash.list': WsContract['trash.list']
  'trash.restore': WsContract['trash.restore']
  'trash.empty': WsContract['trash.empty']
  'trash.keep.get': WsContract['trash.keep.get']
  'trash.keep.set': WsContract['trash.keep.set']
  'trash.check': WsContract['trash.check']
  'trash.server.get': WsContract['trash.server.get']
  'trash.server.set': WsContract['trash.server.set']

  // What stays on the server's disk (S3 vaults).
  'fs.keep.set': WsContract['fs.keep.set']
  'fs.keep.clear': WsContract['fs.keep.clear']
  'fs.keep.show': WsContract['fs.keep.show']
  'fs.store.set': WsContract['fs.store.set']
  'fs.free': WsContract['fs.free']
  'fs.local.status': WsContract['fs.local.status']
  'fs.local.job.get': WsContract['fs.local.job.get']
  'fs.local.job.stop': WsContract['fs.local.job.stop']

  // The change journal (sync clients; the console doesn't follow it yet).
  'fs.changes.list': WsContract['fs.changes.list']

  // Push: the server then sends unsolicited { command: 'fs.changed', data: { vault_id, revision, subscribed? } }.
  'fs.changes.subscribe': WsContract['fs.changes.subscribe']

  'fs.changes.unsubscribe': WsContract['fs.changes.unsubscribe']

  // Share management commands

  'share.link.create': { payload: ShareLinkCreatePayload; response: ShareLinkCreateResponse }

  'share.link.get': { payload: { id: string }; response: ShareLinkResponse }

  'share.link.list': {
    payload: { vault_id?: number | null; limit?: number; offset?: number; page?: number; sort?: string; direction?: 'asc' | 'desc' }
    response: ShareLinkListResponse
  }

  'share.link.update': { payload: ShareLinkUpdatePayload; response: ShareLinkUpdateResponse }

  'share.link.revoke': { payload: { id: string }; response: { revoked: boolean } }

  'share.link.rotate_token': { payload: { id: string }; response: ShareLinkTokenResponse }

  // Public/share session commands

  'share.session.open': { payload: { public_token: string; session_token?: string; via?: string }; response: ShareSessionOpenResponse }

  // Packages (design/sharing/packages.md; features/packages). The public three are the recipient's page, on `/ws/share`.
  'share.address.check': WsContract['share.address.check']
  'share.address.suggestions': WsContract['share.address.suggestions']
  'share.through.options': WsContract['share.through.options']
  'share.through.room': WsContract['share.through.room']
  'share.transfer.list': WsContract['share.transfer.list']
  'share.transfer.notices': WsContract['share.transfer.notices']
  'package.options': WsContract['package.options']
  'package.list': WsContract['package.list']
  'package.get': WsContract['package.get']
  'package.create': WsContract['package.create']
  'package.update': WsContract['package.update']
  'package.pause': WsContract['package.pause']
  'package.resume': WsContract['package.resume']
  'package.end': WsContract['package.end']
  'package.delete': WsContract['package.delete']
  'package.link': WsContract['package.link']
  'package.link.replace': WsContract['package.link.replace']
  'package.public.open': WsContract['package.public.open']
  'package.public.code': WsContract['package.public.code']
  'package.public.confirm': WsContract['package.public.confirm']

  // Lockbox (design/core/lockbox.md). The public pair is all a `/ws/lockbox` session may run (features/lockbox); the
  // management commands run in console and device sessions.
  'lockbox.public.open': WsContract['lockbox.public.open']
  'lockbox.public.submit': WsContract['lockbox.public.submit']

  'lockbox.create': WsContract['lockbox.create']

  'lockbox.list': WsContract['lockbox.list']

  'lockbox.get': WsContract['lockbox.get']

  'lockbox.collect': WsContract['lockbox.collect']

  'lockbox.purge': WsContract['lockbox.purge']

  'lockbox.revoke': WsContract['lockbox.revoke']

  'lockbox.delete': WsContract['lockbox.delete']

  'share.email.challenge.start': {
    payload: { email: string; public_token?: string; session_token?: string; via?: string }
    response: ShareEmailChallengeStartResponse
  }

  'share.email.challenge.confirm': {
    payload: { challenge_id: string; code: string; session_id?: string; session_token?: string; public_token?: string; via?: string }
    response: ShareEmailChallengeConfirmResponse
  }

  // Ready share-mode filesystem and transfer commands

  'share.fs.metadata': { payload: { path?: string }; response: ShareMetadataResponse }

  'share.fs.list': { payload: { path?: string }; response: ShareListResponse }

  'share.download.start': { payload: { path?: string }; response: ShareDownloadStartResponse }

  'share.download.chunk': {
    payload: { transfer_id: string; offset: number; length?: number }
    response: ShareDownloadChunkResponse
  }

  'share.download.cancel': { payload: { transfer_id: string }; response: ShareDownloadCancelResponse }

  'share.preview.get': { payload: { path?: string; size?: number }; response: SharePreviewResponse }

  'share.upload.start': {
    payload: { path?: string; filename: string; size_bytes: number; mime_type?: string | null; duplicate_policy?: 'reject' }
    response: ShareUploadStartResponse
  }

  'share.upload.finish': { payload: { upload_id: string }; response: ShareUploadFinishResponse }

  'share.upload.cancel': { payload: { upload_id: string }; response: ShareUploadCancelResponse }

  // stats
  'stats.vault': { payload: { vault_id: number }; response: { stats: VaultStats } }

  'stats.vault.sync': { payload: { vault_id: number }; response: { stats: VaultSyncHealth } }
  'stats.vault.sync.runs': WsContract['stats.vault.sync.runs']

  'stats.vault.activity': { payload: { vault_id: number }; response: { stats: VaultActivity } }

  'stats.vault.shares': { payload: { vault_id: number }; response: { stats: VaultShareStats } }

  'stats.vault.recovery': { payload: { vault_id: number }; response: { stats: VaultRecovery } }

  'stats.vault.operations': { payload: { vault_id: number }; response: { stats: OperationStats } }

  'stats.vault.security': { payload: { vault_id: number }; response: { stats: VaultSecurity } }

  'stats.vault.storage': { payload: { vault_id: number }; response: { stats: StorageBackendStats } }

  'stats.vault.retention': { payload: { vault_id: number }; response: { stats: RetentionStats } }

  'stats.vault.trends': { payload: { vault_id: number; window_hours?: number }; response: { stats: StatsTrends } }

  'stats.vault.pricing': { payload: { vault_id: number }; response: { stats: PricingBudgetStats } }

  'stats.dashboard.overview': { payload: DashboardOverviewRequest; response: { stats: DashboardOverview } }

  // Cheap admin-only rollup of the default overview cards (no cards, sections or series). Daemons before 1.9 answer
  // "Unknown command".
  'stats.dashboard.severity': {
    payload: null
    response: {
      stats: {
        overall_status: DashboardSeverity
        error_count: number
        warning_count: number
        // Without acknowledged and silenced findings (design/health/findings.md §3): what the top bar badge counts.
        unattended_error_count?: number
        unattended_warning_count?: number
        checked_at: number | string | null
      }
    }
  }

  'stats.pricing.budget': { payload: { vault_id?: number | null }; response: { stats: PricingBudgetStats } }

  'stats.system.health': { payload: null; response: { stats: SystemHealth } }

  'stats.system.threadpools': { payload: null; response: { stats: ThreadPoolManagerStats } }

  'stats.system.fuse': { payload: null; response: { stats: FuseStats } }

  'stats.system.db': { payload: null; response: { stats: DbStats } }

  'stats.system.operations': { payload: null; response: { stats: OperationStats } }

  'stats.system.connections': { payload: null; response: { stats: ConnectionStats } }

  'stats.system.storage': { payload: null; response: { stats: StorageBackendStats } }

  'stats.system.retention': { payload: null; response: { stats: RetentionStats } }

  'stats.system.trends': { payload: { window_hours?: number }; response: { stats: StatsTrends } }

  'stats.system.pricing': { payload: null; response: { stats: PricingBudgetStats } }

  'stats.fs.cache': { payload: null; response: { stats: CacheStats } }

  'stats.http.cache': { payload: null; response: { stats: CacheStats } }

  // Paired devices (Vaulthalla Desktop). The device's own side (device.pair.*, device.identity.rotate,
  // device.server.identity, device.endpoints) only answers on the device listener (mutual TLS, port 36972); the console never sends it,
  // but every registered command is typed here.
  'device.pair.request': WsContract['device.pair.request']
  'device.pair.confirm': WsContract['device.pair.confirm']
  'device.pair.status': WsContract['device.pair.status']
  'device.identity.rotate': WsContract['device.identity.rotate']
  'device.server.identity': WsContract['device.server.identity']
  'device.endpoints': WsContract['device.endpoints']
  // Linked servers (design/peers/link.md): the Linked servers page (features/peers). peer.pair.* and the wire set
  // (peer.hello ... peer.unlinked) only pass between two servers; the console never sends them.
  'peer.pairing.open': WsContract['peer.pairing.open']
  'peer.pairing.close': WsContract['peer.pairing.close']
  'peer.pairing.pending': WsContract['peer.pairing.pending']
  'peer.pairing.approve': WsContract['peer.pairing.approve']
  'peer.pairing.deny': WsContract['peer.pairing.deny']
  'peer.link.start': WsContract['peer.link.start']
  'peer.link.status': WsContract['peer.link.status']
  'peer.link.cancel': WsContract['peer.link.cancel']
  'peer.list': WsContract['peer.list']
  'peer.get': WsContract['peer.get']
  'peer.introduction.set': WsContract['peer.introduction.set']
  'peer.proxy.set': WsContract['peer.proxy.set']
  'peer.proxy.list': WsContract['peer.proxy.list']
  'peer.proxy.stop': WsContract['peer.proxy.stop']
  'peer.rename': WsContract['peer.rename']
  'peer.unlink': WsContract['peer.unlink']
  // A linked server's default vault role here (migration 162; no console page yet).
  'peer.policy.get': WsContract['peer.policy.get']
  'peer.policy.set': WsContract['peer.policy.set']
  'peer.policy.account.set': WsContract['peer.policy.account.set']
  'peer.pair.request': WsContract['peer.pair.request']
  'peer.pair.confirm': WsContract['peer.pair.confirm']
  'peer.pair.status': WsContract['peer.pair.status']
  'peer.hello': WsContract['peer.hello']
  'peer.ping': WsContract['peer.ping']
  'peer.prices.artifact': WsContract['peer.prices.artifact']
  'peer.endpoints': WsContract['peer.endpoints']
  'peer.identity.rotate': WsContract['peer.identity.rotate']
  'peer.proxy.offer': WsContract['peer.proxy.offer']
  'peer.proxy.visit': WsContract['peer.proxy.visit']
  'peer.proxy.fetch': WsContract['peer.proxy.fetch']
  'peer.proxy.links': WsContract['peer.proxy.links']
  'peer.proxy.refused': WsContract['peer.proxy.refused']
  'peer.proxy.room': WsContract['peer.proxy.room']
  'peer.unlinked': WsContract['peer.unlinked']
  'mirror.add': WsContract['mirror.add']
  'mirror.pending': WsContract['mirror.pending']
  'mirror.accept': WsContract['mirror.accept']
  'mirror.decline': WsContract['mirror.decline']
  'mirror.cancel': WsContract['mirror.cancel']
  'mirror.list': WsContract['mirror.list']
  'mirror.get': WsContract['mirror.get']
  'mirror.accept_all.set': WsContract['mirror.accept_all.set']
  'mirror.keep_removed.set': WsContract['mirror.keep_removed.set']
  // How long an orphaned mirror is kept (#554 retention): per mirror, and per linked server (CLI-first).
  'mirror.retain': WsContract['mirror.retain']
  'mirror.retain_default': WsContract['mirror.retain_default']
  'mirror.retain_default.set': WsContract['mirror.retain_default.set']
  // On the core: offer every vault (new ones included) to a linked server (super admins; keys step-up to turn on).
  'mirror.mirror_all.set': WsContract['mirror.mirror_all.set']
  // Changes made here that the core refused: held changes and conflict copies (super admins).
  'mirror.held.list': WsContract['mirror.held.list']
  'mirror.held.discard': WsContract['mirror.held.discard']
  'mirror.held.retry': WsContract['mirror.held.retry']
  // A copy that stopped starts over from its core's tree (super admins).
  'mirror.resync': WsContract['mirror.resync']
  // A planned switch of the core role, asked on either server (super admins); answers its outcome.
  'mirror.switch': WsContract['mirror.switch']
  // A mirror whose core is gone takes over as the vault's core (super admins; the vault's name typed).
  'mirror.takeover': WsContract['mirror.takeover']
  // Relink a vault both servers hold since their mirror ended: compare, plan, apply (super admins; keys step-up).
  'mirror.relink.compare': WsContract['mirror.relink.compare']
  'mirror.relink.get': WsContract['mirror.relink.get']
  'mirror.relink.entries': WsContract['mirror.relink.entries']
  'mirror.relink.plan': WsContract['mirror.relink.plan']
  'mirror.relink.apply': WsContract['mirror.relink.apply']
  // The other side: a linked server's relink of a vault here waits for a super admin (accept, decline, approve).
  'mirror.relink.pending': WsContract['mirror.relink.pending']
  'mirror.relink.accept': WsContract['mirror.relink.accept']
  'mirror.relink.decline': WsContract['mirror.relink.decline']
  'mirror.relink.approve': WsContract['mirror.relink.approve']
  // Opaque copies (#554; features/mirrors/opaque): a vault offered to a linked server as ciphertext only, and published
  // to it (sync). Offering is CLI-first; the console lists and answers offers and syncs accepted copies.
  'mirror.opaque.offer': WsContract['mirror.opaque.offer']
  'mirror.opaque.cancel': WsContract['mirror.opaque.cancel']
  'mirror.opaque.get': WsContract['mirror.opaque.get']
  'mirror.opaque.list': WsContract['mirror.opaque.list']
  'mirror.opaque.pending': WsContract['mirror.opaque.pending']
  'mirror.opaque.accept': WsContract['mirror.opaque.accept']
  'mirror.opaque.decline': WsContract['mirror.opaque.decline']
  'mirror.opaque.sync': WsContract['mirror.opaque.sync']
  // Ending a copy (#554 slice G1): the key owner ends it (remove_copy), the server that holds it removes it.
  'mirror.opaque.end': WsContract['mirror.opaque.end']
  'mirror.opaque.remove': WsContract['mirror.opaque.remove']
  // The orphaned copies a linked server holds and shows this server (#554): claimed with vault.recover (CLI).
  'mirror.opaque.orphans': WsContract['mirror.opaque.orphans']
  // How long a copy whose link has ended is kept (#554 retention): per copy, and per linked server (CLI-first).
  'mirror.opaque.retain': WsContract['mirror.opaque.retain']
  'mirror.opaque.retain_default': WsContract['mirror.opaque.retain_default']
  'mirror.opaque.retain_default.set': WsContract['mirror.opaque.retain_default.set']
  // Between two servers only (mirror/opaque/Wire.hpp's allowlist).
  'peer.opaque.offer': WsContract['peer.opaque.offer']
  'peer.opaque.answer': WsContract['peer.opaque.answer']
  'peer.opaque.cancel': WsContract['peer.opaque.cancel']
  'peer.opaque.objects': WsContract['peer.opaque.objects']
  'peer.opaque.generations': WsContract['peer.opaque.generations']
  'peer.opaque.delete': WsContract['peer.opaque.delete']
  'peer.opaque.retention': WsContract['peer.opaque.retention']
  'peer.opaque.end': WsContract['peer.opaque.end']
  'peer.opaque.removed': WsContract['peer.opaque.removed']
  // Claiming an orphaned copy over the link (#554).
  'peer.opaque.verifier': WsContract['peer.opaque.verifier']
  'peer.opaque.orphans': WsContract['peer.opaque.orphans']
  'peer.opaque.claim': WsContract['peer.opaque.claim']
  'peer.opaque.claim.end': WsContract['peer.opaque.claim.end']
  // A recovery kit alone claims (#554): the copy's claim envelopes, released before any proof.
  'peer.opaque.claim.envelopes': WsContract['peer.opaque.claim.envelopes']
  // Keeping the holder as the claimant's opaque copy (#554): the claim's second presentation and its settlement.
  'peer.opaque.rebind': WsContract['peer.opaque.rebind']
  'peer.opaque.rebind.state': WsContract['peer.opaque.rebind.state']
  'peer.mirror.offer': WsContract['peer.mirror.offer']
  'peer.mirror.answer': WsContract['peer.mirror.answer']
  'peer.mirror.keys': WsContract['peer.mirror.keys']
  // A key rotation on the core delivers its new version first (between two servers only).
  'peer.mirror.key': WsContract['peer.mirror.key']
  'peer.mirror.begin': WsContract['peer.mirror.begin']
  'peer.mirror.grant': WsContract['peer.mirror.grant']
  'peer.mirror.cancel': WsContract['peer.mirror.cancel']
  // The server mirror's data plane (design/peers/mirror.md "As built: following the core"): between two servers only.
  'peer.mirror.tree': WsContract['peer.mirror.tree']
  'peer.mirror.log': WsContract['peer.mirror.log']
  'peer.mirror.ack': WsContract['peer.mirror.ack']
  'peer.mirror.notify': WsContract['peer.mirror.notify']
  // A change made on the mirror, submitted to the core (design/peers/mirror.md "As built: a change made on the mirror").
  'peer.mirror.submit': WsContract['peer.mirror.submit']
  'peer.mirror.submit-linked': WsContract['peer.mirror.submit-linked']
  'peer.mirror.account-roles': WsContract['peer.mirror.account-roles']
  // Leaving a mirror (design/peers/mirror.md "As built: leaving a mirror"): detach a held copy here; the core is told.
  'mirror.detach.preview': WsContract['mirror.detach.preview']
  'mirror.detach': WsContract['mirror.detach']
  // Detach a copy: a new vault written from the held copy in the background (its progress, a cancel).
  'mirror.detach.copy': WsContract['mirror.detach.copy']
  'mirror.detach.copy.get': WsContract['mirror.detach.copy.get']
  'mirror.detach.copy.cancel': WsContract['mirror.detach.copy.cancel']
  // Versions the mirror keeps of what its core replaces or deletes; a held change's bytes (the person's version).
  'mirror.versions.set': WsContract['mirror.versions.set']
  'mirror.held.get': WsContract['mirror.held.get']
  'peer.mirror.detached': WsContract['peer.mirror.detached']
  'peer.mirror.deleting': WsContract['peer.mirror.deleting']
  'peer.mirror.resync': WsContract['peer.mirror.resync']
  // Relink: the other server's side (the handshake first: request, answer, propose, cancel).
  'peer.mirror.relink.request': WsContract['peer.mirror.relink.request']
  'peer.mirror.relink.answer': WsContract['peer.mirror.relink.answer']
  'peer.mirror.relink.propose': WsContract['peer.mirror.relink.propose']
  'peer.mirror.relink.cancel': WsContract['peer.mirror.relink.cancel']
  'peer.mirror.relink.state': WsContract['peer.mirror.relink.state']
  'peer.mirror.relink.tree': WsContract['peer.mirror.relink.tree']
  'peer.mirror.relink.prepare': WsContract['peer.mirror.relink.prepare']
  'peer.mirror.relink.go': WsContract['peer.mirror.relink.go']
  'peer.mirror.relink.abort': WsContract['peer.mirror.relink.abort']
  // The planned switch between the two linked servers (design/peers/mirror.md "As built: the planned switch").
  'peer.mirror.switch.request': WsContract['peer.mirror.switch.request']
  'peer.mirror.switch.prepare': WsContract['peer.mirror.switch.prepare']
  'peer.mirror.switch.commit': WsContract['peer.mirror.switch.commit']
  // The new core tells its old core it took over.
  'peer.mirror.promoted': WsContract['peer.mirror.promoted']
  // Any signed-in user pairs devices to their own account: open a 10-minute window, then approve a request by picking
  // the one of its three code_choices the device shows (a wrong pick denies the request).
  'device.pairing.open': WsContract['device.pairing.open']
  'device.pairing.close': WsContract['device.pairing.close']
  'device.pairing.pending': WsContract['device.pairing.pending']
  'device.pairing.approve': { payload: WsContract['device.pairing.approve']['payload']; response: { device: Device } }
  'device.pairing.deny': WsContract['device.pairing.deny']
  // `all` (every user's devices) is for super admins.
  'device.list': { payload: WsContract['device.list']['payload']; response: { devices: Device[] } }
  'device.rename': { payload: WsContract['device.rename']['payload']; response: { device: Device } }
  // Scoped devices: change what a device may do (the console doesn't send it yet; Desktop will).
  'device.scope.set': { payload: WsContract['device.scope.set']['payload']; response: { device: Device } }
  'device.revoke': { payload: WsContract['device.revoke']['payload']; response: { device: Device } }
  // Super admins: whether devices on other hosts may connect (the listener is loopback-only otherwise).
  'device.remote.status': WsContract['device.remote.status']
  'device.remote.enable': WsContract['device.remote.enable']
  'device.remote.disable': WsContract['device.remote.disable']
  // Device approvals (#361): the device's side, on its own session only (its approval key, or a console approval).
  'device.approval.challenge': WsContract['device.approval.challenge']
  'device.approval.submit': WsContract['device.approval.submit']
  'device.approval.request': WsContract['device.approval.request']
  'device.approval.status': WsContract['device.approval.status']
  'device.approval.key.register': WsContract['device.approval.key.register']
  'device.approval.key.replace': WsContract['device.approval.key.replace']
  // Key-backup grants (#362): a device's no-prompt key backup for the vaults it names. create, extend and confirm need a
  // device.trust step-up (the Step-up dialog); revoke needs none. A console session names the device by device_id.
  'device.backup.grant.list': WsContract['device.backup.grant.list']
  'device.backup.grant.create': WsContract['device.backup.grant.create']
  'device.backup.grant.extend': WsContract['device.backup.grant.extend']
  'device.backup.grant.confirm': WsContract['device.backup.grant.confirm']
  'device.backup.grant.revoke': WsContract['device.backup.grant.revoke']

  // Vault key backup (Vaulthalla Desktop). Status is key_checks only, never key bytes. Export, its confirmation and
  // import answer only a paired device's session (data.code export_requires_device / import_requires_device anywhere
  // else): the console never sends or receives key material, so vault keys never pass through the browser. Typed here
  // because every command is.
  // A vault's identity check and its S3 gateway / share link allowances (features/vaults/identity).
  'vault.identity.status': WsContract['vault.identity.status']
  'vault.identity.set': WsContract['vault.identity.set']
  // Opaque vaults hosted here as ciphertext only (#553; features/vaults/opaque): read-outs for super admins. The dump
  // is CLI-only (`vh vault opaque dump`).
  'vault.opaque.list': WsContract['vault.opaque.list']
  'vault.opaque.get': WsContract['vault.opaque.get']
  'vault.keys.status': WsContract['vault.keys.status']
  'vault.keys.export': WsContract['vault.keys.export']
  'vault.keys.export.confirm': WsContract['vault.keys.export.confirm']
  'vault.keys.import': WsContract['vault.keys.import']
  // Recovery recipients (#370): customer-held public keys the vault's key versions are wrapped to. List is public data;
  // add and revoke answer only a paired device's session (recipient_requires_device elsewhere) with a keys step-up.
  'vault.keys.recipients.list': WsContract['vault.keys.recipients.list']
  'vault.keys.recipients.add': WsContract['vault.keys.recipients.add']
  'vault.keys.recipients.revoke': WsContract['vault.keys.recipients.revoke']
  // #371: a vault rebuilt from its bucket and the customer's recovery material. Paired devices only
  // (recover_requires_device elsewhere) with a keys step-up; the console never sends it.
  'vault.recover': WsContract['vault.recover']
  // #373: the bucket layout migration path_v0 -> opaque_v1. migrate asks a keys step-up, a confirmed cleanup a
  // data.destroy step-up; the dry run never asks.
  'vault.layout.status': WsContract['vault.layout.status']
  'vault.layout.migrate': WsContract['vault.layout.migrate']
  'vault.layout.cleanup': WsContract['vault.layout.cleanup']
  // Spec 06 §7: what the vault's bucket supports for writes that must never overwrite (conditional PUT, versions).
  'vault.storage.probe': WsContract['vault.storage.probe']
  // A local vault becomes an S3/R2 vault in place (attach and abort ask a keys step-up); status follows the upload.
  'vault.remote.attach': WsContract['vault.remote.attach']
  // An S3 vault becomes a local vault in place (a keys step-up); the bucket is left as it is.
  'vault.remote.detach': WsContract['vault.remote.detach']
  'vault.remote.status': WsContract['vault.remote.status']
  'vault.remote.abort': WsContract['vault.remote.abort']
  // The further buckets of a vault that has one: add estimates until `start` (a keys step-up).
  'vault.remote.add': WsContract['vault.remote.add']
  'vault.remote.list': WsContract['vault.remote.list']
  'vault.remote.set': WsContract['vault.remote.set']
  // One of them goes; the bucket is left as it is. Only a report until `confirm` (a keys step-up).
  'vault.remote.remove': WsContract['vault.remote.remove']
  // A server restored from an older backup takes in what its buckets hold. Only a report until `confirm` (a keys step-up).
  'vault.remote.catch_up': WsContract['vault.remote.catch_up']
  // The same for every encrypted vault, with one answer (Health → Storage).
  'vault.remote.catch_up_all': WsContract['vault.remote.catch_up_all']
  // The linked account's recovery key (design/cloud/key-manager.md), behind the cloud.account_key capability. Status and
  // link status read the server's database; confirm answers only a paired device's session (cloud_key_requires_device
  // elsewhere) with a keys step-up; refresh asks the server's background check. No console page uses them yet.
  'cloud.key.status': WsContract['cloud.key.status']
  'cloud.key.confirm': WsContract['cloud.key.confirm']
  'cloud.key.policy.confirm': WsContract['cloud.key.policy.confirm']
  'cloud.key.refresh': WsContract['cloud.key.refresh']
  'cloud.link.status': WsContract['cloud.link.status']
  // Managed storage (design/cloud/managed-remotes.md), behind the cloud.storage.managed_remotes capability. Status reads
  // the server's database; the switch, the offer, rotation and the default record intents the server's background
  // service carries out; billing.handoff returns a short-lived billing page address. Turning it on from the console
  // records an enrollment request that `vh` or a paired device approves (request.approve refuses the console); the
  // console can cancel it.
  'cloud.storage.status': WsContract['cloud.storage.status']
  'cloud.storage.switch': WsContract['cloud.storage.switch']
  'cloud.storage.offer.accept': WsContract['cloud.storage.offer.accept']
  'cloud.storage.offer.decline': WsContract['cloud.storage.offer.decline']
  'cloud.storage.rotate': WsContract['cloud.storage.rotate']
  'cloud.storage.ended.confirm': WsContract['cloud.storage.ended.confirm']
  'cloud.storage.new_vaults': WsContract['cloud.storage.new_vaults']
  'cloud.storage.billing.handoff': WsContract['cloud.storage.billing.handoff']
  'cloud.storage.request.approve': WsContract['cloud.storage.request.approve']
  'cloud.storage.request.cancel': WsContract['cloud.storage.request.cancel']
  // The cloud relay's local switch (design/cloud/relay.md); typed from the server's contract.
  'cloud.relay.status': WsContract['cloud.relay.status']
  'cloud.relay.enable': WsContract['cloud.relay.enable']
  'cloud.relay.disable': WsContract['cloud.relay.disable']
  // Remote connectors (design/core/mcp-remote-signin.md); typed from the server's contract. No console page yet.
  'connector.status': WsContract['connector.status']
  'connector.enable': WsContract['connector.enable']
  'connector.disable': WsContract['connector.disable']
  'connector.policy.update': WsContract['connector.policy.update']
  'connector.grants.list': WsContract['connector.grants.list']
  'connector.grants.revoke': WsContract['connector.grants.revoke']
  'connector.clients.list': WsContract['connector.clients.list']
  'connector.clients.add': WsContract['connector.clients.add']
  'connector.clients.remove': WsContract['connector.clients.remove']
}

export type WSCommandPayload<K extends keyof WebSocketCommandMap> = WebSocketCommandMap[K]['payload']
export type WSCommandResponse<K extends keyof WebSocketCommandMap> = WebSocketCommandMap[K]['response']
