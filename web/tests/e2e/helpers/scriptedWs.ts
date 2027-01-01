import { test, type Page } from '@playwright/test'

// Scripted answers on the console socket (page.routeWebSocket), shared by the specs that prove the console's own rules
// against any daemon (devices.spec.ts, cloud.spec.ts). Offline (VAULTHALLA_E2E_OFFLINE=1) no daemon is needed: a dummy
// `refresh` cookie passes the middleware, auth.refresh signs in a scripted user and every command the spec doesn't
// script is refused. Online, unscripted commands reach the real daemon and the session user's role is patched to the
// role a spec names (a super admin, a plain user or a permission list), so "not a super admin" tests don't depend on the
// signed-in account's real role (UI gating only; the daemon still decides). A spec that names no role keeps the
// account's own online.

export const OFFLINE = process.env.VAULTHALLA_E2E_OFFLINE === '1' || process.env.VAULTHALLA_E2E_OFFLINE === 'true'

export type Frame = { command: string; payload: Record<string, unknown> | null; requestId: string }
// `errorData` joins `code` in the refusal's data (a step-up refusal carries its family and methods there).
// `hold`: no answer comes, as from a slow server. `after`: it comes this many milliseconds later.
export type Answer = { hold?: true; after?: number; data?: unknown; error?: string; code?: string; errorData?: Record<string, unknown> }

export const NOW = Math.floor(Date.now() / 1000)
const SUPER_ADMIN_PERMISSIONS = ['admin.identities.admins.delete', 'admin.vaults.admin.remove', 'admin.keys.encryption.rotate']

export const superAdminRole = (role: Record<string, unknown> | undefined) => ({
  ...(role ?? {}),
  id: (role?.id as number | undefined) ?? 1,
  name: 'super_admin',
  permissions: [
    ...(((role?.permissions as { qualified: string }[] | undefined) ?? []).filter(p => !SUPER_ADMIN_PERMISSIONS.includes(p.qualified))),
    ...SUPER_ADMIN_PERMISSIONS.map(qualified => ({ qualified, value: true })),
  ],
})

// What the console asks a role for beside that, as a real super admin holds it.
const ALL_ADMIN = [
  ...['self', 'user', 'admin'].flatMap(who => ['view', 'create', 'edit', 'remove'].flatMap(what => [`admin.vaults.${who}.${what}`, `admin.keys.api.${who}.${what}`])),
  ...['users', 'groups'].flatMap(what => ['view', 'add', 'edit', 'delete'].map(act => `admin.identities.${what}.${act}`)),
  'admin.roles.admin.view', 'admin.roles.admin.add', 'admin.roles.vault.view', 'admin.roles.vault.add', 'admin.stats.view', 'admin.vaults.user.view_stats', 'admin.vaults.admin.view_stats', 'admin.audits.view', 'admin.s3_gateway.view',
  'admin.lockbox.use', 'admin.lockbox.manage_all', 'admin.upstream.view',
]

// `role`: a super admin ('all': one with every permission the console asks for), a plain user, or a user whose admin
// role holds exactly these permission bits.
export type ScriptedRole = boolean | 'all' | string[]

const adminRole = (role: ScriptedRole) =>
  role === 'all' ? superAdminRole({ permissions: ALL_ADMIN.map(qualified => ({ qualified, value: true })) })
  : role === true ? superAdminRole(undefined)
  : role === false ? { id: 2, name: 'user', permissions: [] }
  : { id: 3, name: 'scripted', permissions: role.map(qualified => ({ qualified, value: true })) }

export const offlineUser = (role: ScriptedRole) => ({
  id: 7,
  name: 'e2e-user',
  email: 'e2e@example.invalid',
  permissions: {},
  created_at: new Date((NOW - 86_400 * 30) * 1000).toISOString(),
  last_login: new Date(NOW * 1000).toISOString(),
  is_active: true,
  admin_role: adminRole(role),
  vault_roles: [],
})

export const reply = (frame: Frame, a: Answer) =>
  JSON.stringify(
    a.error ?
      { command: frame.command, requestId: frame.requestId, status: 'ERROR', error: a.error, data: { ...a.errorData, code: a.code } }
    : { command: frame.command, requestId: frame.requestId, status: 'OK', data: a.data },
  )

// Scripts the commands `owns` claims and records every frame of theirs the console sent; an owned command `answer`
// returns nothing for is refused `invalid` ("not scripted"). `onSocket` gets each console socket's way to push an event.
// `down`: while it says so, the server is unreachable: sockets close as soon as they open. `onSocket`'s second argument closes
// the one that is open.
export const scriptWs = async (
  page: Page,
  owns: (command: string) => boolean,
  answer: (frame: Frame) => Answer | undefined,
  {
    superAdmin,
    onSocket,
    down,
  }: { superAdmin?: ScriptedRole; onSocket?: (push: (command: string, data: unknown) => void, close: () => void) => void; down?: () => boolean } = {},
) => {
  const role: ScriptedRole = superAdmin ?? false
  const sent: Frame[] = []
  if (OFFLINE) {
    const base = new URL(test.info().project.use.baseURL ?? 'http://127.0.0.1:3000')
    await page.context().addCookies([{ name: 'refresh', value: 'e2e-offline', url: base.origin }])
  }
  await page.routeWebSocket(
    url => url.pathname === '/ws',
    ws => {
      if (down?.()) {
        void ws.close({ code: 1011 })
        return
      }
      const server = OFFLINE ? null : ws.connectToServer()
      const refreshes = new Set<string>()
      onSocket?.(
        (command, data) => ws.send(JSON.stringify({ command, data })),
        () => void ws.close({ code: 1011 }),
      )
      ws.onMessage(message => {
        let frame: Frame | null = null
        if (typeof message === 'string') {
          try {
            frame = JSON.parse(message)
          } catch {
            frame = null
          }
        }
        const REACH = 'storage.vault.accessible.list'
        if (frame && (owns(frame.command) || (frame.command === REACH && owns('storage.vault.list')))) {
          sent.push(frame)
          const said = (frame.command === REACH ? reached(frame, answer) : answer(frame)) ?? { error: 'not scripted', code: 'invalid' }
          const answered = frame
          if (said.after) setTimeout(() => ws.send(reply(answered, said)), said.after)
          else if (!said.hold) ws.send(reply(frame, said))
          return
        }
        if (!server) {
          if (frame?.command === 'auth.refresh')
            ws.send(JSON.stringify({ ...JSON.parse(reply(frame, { data: { user: offlineUser(role) } })), token: 'e2e-token' }))
          else if (frame) ws.send(reply(frame, { error: 'Unknown command (offline e2e)', code: 'denied' }))
          return
        }
        if (frame?.command === 'auth.refresh' || frame?.command === 'auth.login') refreshes.add(frame.requestId)
        server.send(message)
      })
      server?.onMessage(message => {
        if (superAdmin !== undefined && typeof message === 'string' && refreshes.size) {
          try {
            const frame = JSON.parse(message)
            if (refreshes.has(frame.requestId) && frame.data?.user) {
              refreshes.delete(frame.requestId)
              frame.data.user.admin_role = superAdmin === true || superAdmin === 'all' ? superAdminRole(frame.data.user.admin_role) : adminRole(superAdmin)
              message = JSON.stringify(frame)
            }
          } catch {
            // not JSON: pass through
          }
        }
        ws.send(message)
      })
    },
  )
  return sent
}

// storage.vault.accessible.list: the spec's own rows, or those it scripts for storage.vault.list. What a row leaves out is filled in,
// so a vault can be opened unless the spec says otherwise.
const reached = (frame: Frame, answer: (frame: Frame) => Answer | undefined): Answer | undefined => {
  const rowsOf = (a: Answer | undefined) => (a?.data as { vaults?: Record<string, unknown>[] } | undefined)?.vaults
  const own = answer(frame)
  const said = rowsOf(own) ? own : answer({ ...frame, command: 'storage.vault.list' })
  const rows = rowsOf(said)
  if (!rows) return said
  const unlocked = { required: false, by: null, allow_s3: false, allow_shares: false, verified: false, expires_in: null }
  return { ...said, data: { vaults: rows.map(v => ({ browse: true, manage: true, via: ['admin_policy'], identity_check: unlocked, ...v })) } }
}

export const count = (sent: Frame[], command: string) => sent.filter(f => f.command === command).length
