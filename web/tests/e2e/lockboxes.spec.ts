import { expect, test, type Page, type WebSocketRoute } from '@playwright/test'
import { createHash } from 'node:crypto'
import { parseLockboxHash, base64UrlEncode } from '../../src/features/lockbox/link'
import { seal, toBase64 } from '../../src/features/lockbox/seal'
import { buildPayloadJson, parseTemplate } from '../../src/features/lockbox/template'
import { NOW, OFFLINE, offlineUser, reply, type Answer, type Frame } from './helpers/scriptedWs'

// The console's Lockboxes page and console opener (design/core/lockbox.md, "Openers"), with the console socket scripted
// (page.routeWebSocket) and no daemon: a dummy `refresh` cookie passes the middleware, auth.refresh signs in a user
// whose admin role holds only admin.lockbox.use, and lockbox.* answers come from a small in-memory model. The test
// seals the client's answer itself with the real LBX1 code (seal.ts) to the key it read from the link, and pushes
// lockbox.changed like the daemon does. Offline only (the account's role is scripted):
//   VAULTHALLA_E2E_OFFLINE=1 pnpm exec playwright test tests/e2e/lockboxes.spec.ts                    # pnpm dev:e2e
//   pnpm build && pnpm start -p 3100 &
//   VAULTHALLA_E2E_OFFLINE=1 VAULTHALLA_E2E_NO_WEB_SERVER=1 VAULTHALLA_E2E_BASE_URL=http://127.0.0.1:3100 \
//     pnpm exec playwright test tests/e2e/lockboxes.spec.ts

test.skip(!OFFLINE, 'the lockbox permission and every lockbox.* answer are scripted: run with VAULTHALLA_E2E_OFFLINE=1')

const LOCKBOX_ID = '0f8e2c7a-5d4b-4e1a-9c3f-2b6d8a1e7c40'
const TOKEN = `vhl_7d3c1b2a-4e5f-4a6b-8c7d-9e0f1a2b3c4d_${'abcdefghjkmnpqrstvwxyz0123456789'.repeat(2).slice(0, 52)}`
const PASSPHRASE = 'plum-violin-harbor-42'

type Row = Record<string, unknown> & { id: string; state: string; template: string; opener_wrap: string; title: string }

const hello = {
  server: { name: 'vaulthalla', version: '1.30.0' },
  protocol: { version: 1, min: 1, max: 1 },
  capabilities: ['lockbox.v1'],
  commands: [],
  contract: { contract_version: 3, contract_hash: 'x', ws_hash: 'x', models_hash: 'x' },
}

const metadata = (row: Row, withSecrets = false) => {
  const { template, opener_wrap, ...rest } = row
  return withSecrets ? { ...rest, template, opener_wrap } : rest
}

// The console socket: auth.refresh, meta.hello and lockbox.* scripted; everything else refused as an offline daemon.
const script = async (page: Page, answer: (frame: Frame) => Answer | undefined) => {
  const sent: Frame[] = []
  let socket: WebSocketRoute | null = null
  const base = new URL(test.info().project.use.baseURL ?? 'http://127.0.0.1:3000')
  await page.context().addCookies([{ name: 'refresh', value: 'e2e-offline', url: base.origin }])
  await page.routeWebSocket(
    url => url.pathname === '/ws',
    ws => {
      socket = ws
      ws.onMessage(message => {
        const frame = JSON.parse(String(message)) as Frame
        sent.push(frame)
        if (frame.command === 'auth.refresh') {
          ws.send(
            JSON.stringify({
              ...JSON.parse(reply(frame, { data: { user: offlineUser(['admin.lockbox.use']) } })),
              token: 'e2e-token',
            }),
          )
          return
        }
        if (frame.command === 'meta.hello') return void ws.send(reply(frame, { data: hello }))
        ws.send(reply(frame, answer(frame) ?? { error: 'Unknown command (offline e2e)', code: 'denied' }))
      })
    },
  )
  const push = (data: Record<string, unknown>) => socket?.send(JSON.stringify({ command: 'lockbox.changed', data }))
  return { sent, push }
}

test('create with a passphrase, show the link once, then open the sealed answer and delete it from the server', async ({
  page,
}) => {
  let row: Row | null = null
  let envelope = ''
  const { sent, push } = await script(page, frame => {
    const payload = (frame.payload ?? {}) as Record<string, unknown>
    switch (frame.command) {
      case 'lockbox.list':
        return { data: { lockboxes: row ? [metadata(row)] : [] } }
      case 'auth.mfa.status':
        return { data: { factors: [] } }
      case 'device.list':
        return { data: { devices: [] } }
      case 'lockbox.create': {
        const opener = payload.opener as { key_sha256: string; wrap: string }
        row = {
          id: LOCKBOX_ID,
          owner_id: 7,
          title: parseTemplate(String(payload.template)).title,
          template: String(payload.template),
          template_sha256: createHash('sha256').update(String(payload.template)).digest('hex'),
          state: 'open',
          opener_kind: 'console',
          opener_device_id: null,
          opener_wrap: opener.wrap,
          opener_key_sha256: opener.key_sha256,
          created_at: NOW,
          expires_at: NOW + Number(payload.expires_in_seconds),
          sealed_at: null,
          sealed_until: null,
          closed_at: null,
          submitter_address: null,
          submitter_user_agent: null,
        }
        return { data: { lockbox: metadata(row, true), public_token: TOKEN, public_url_path: `/lockbox#${TOKEN}` } }
      }
      case 'lockbox.get':
        return row ? { data: { lockbox: metadata(row, true) } } : { error: 'No such lockbox', code: 'not_found' }
      case 'lockbox.collect':
        return row?.state === 'sealed' ?
            { data: { lockbox: metadata(row), envelope } }
          : { error: 'Not sealed', code: 'conflict' }
      case 'lockbox.purge':
        if (!row) return { error: 'No such lockbox', code: 'not_found' }
        row = { ...row, state: 'collected', closed_at: NOW }
        return { data: { lockbox: metadata(row) } }
      default:
        return undefined
    }
  })

  await page.goto('/lockboxes')
  await expect(page.getByRole('heading', { name: 'Lockboxes' })).toBeVisible()
  await expect(page.getByTestId('lockboxes-empty')).toBeVisible()
  await expect(page.getByRole('link', { name: 'Lockboxes' }).first()).toBeVisible()

  // Compose: title, a preset, the defaults for the rest.
  await page.getByRole('button', { name: 'New lockbox' }).first().click()
  const dialog = page.getByRole('dialog', { name: 'New lockbox' })
  await expect(dialog.getByLabel('From')).toHaveValue('e2e-user')
  await dialog.getByRole('button', { name: 'Website login' }).click()
  await expect(dialog.getByLabel('Title')).toHaveValue('Website login')
  await dialog.getByLabel('Title').fill('Staging admin login')
  await expect(dialog.getByRole('listitem')).toHaveCount(3)
  await dialog.getByRole('button', { name: 'Move Password up' }).click()
  await dialog.getByRole('button', { name: 'Next' }).click()

  // Protect: no passkey on this account, so a passphrase; short ones and an unacknowledged one are refused.
  await expect(dialog.getByRole('radio', { name: /Your passkey/ })).toHaveCount(0)
  await dialog.getByLabel('Passphrase', { exact: true }).fill('too short')
  await dialog.getByRole('button', { name: 'Create link' }).click()
  await expect(dialog.getByText('Use at least 12 characters.')).toBeVisible()
  await dialog.getByLabel('Passphrase', { exact: true }).fill(PASSPHRASE)
  await dialog.getByLabel('Type it again').fill(PASSPHRASE)
  await dialog.getByLabel('I’ve saved it somewhere safe').check()
  expect(sent.filter(f => f.command === 'lockbox.create')).toHaveLength(0)
  await dialog.getByRole('button', { name: 'Create link' }).click()

  // The link, once: origin, the server's path, and the key the browser made.
  const linkText = (await page.getByTestId('lockbox-link').textContent()) ?? ''
  const url = new URL(linkText)
  expect(url.origin).toBe(new URL(page.url()).origin)
  const link = parseLockboxHash(url.hash)
  expect(link?.token).toBe(TOKEN)
  const recipientKey = link!.recipientKey

  // What reached the server: the template, the key's hash and the wrapped key; never the key itself or the passphrase.
  const create = sent.find(f => f.command === 'lockbox.create')!
  const opener = (create.payload as { opener: { kind: string; key_sha256: string; wrap: string } }).opener
  expect(opener.kind).toBe('console')
  expect(opener.key_sha256).toBe(createHash('sha256').update(recipientKey).digest('hex'))
  expect(JSON.parse(opener.wrap)).toMatchObject({ v: 1, kind: 'passphrase', kdf: 'pbkdf2-sha256', iterations: 600000 })
  const template = String((create.payload as { template: string }).template)
  expect(parseTemplate(template).fields.map(f => f.label)).toEqual(['Website', 'Password', 'Username'])
  expect((create.payload as { expires_in_seconds: number }).expires_in_seconds).toBe(7 * 86_400)
  const everything = JSON.stringify(sent)
  expect(everything).not.toContain(PASSPHRASE)
  expect(everything).not.toContain(base64UrlEncode(recipientKey))
  await expect(page.getByLabel('A message you can send with it')).toHaveValue(
    new RegExp(
      `e2e-user would like you to send "Staging admin login"[\\s\\S]*${linkText.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}`,
    ),
  )

  await page.getByRole('button', { name: 'Done' }).click()
  await expect(page.getByRole('dialog')).toHaveCount(0)
  await expect(page.getByText(linkText)).toHaveCount(0)
  await expect(page.getByRole('cell', { name: 'Staging admin login', exact: true })).toBeVisible()
  await expect(page.getByText('Waiting', { exact: true })).toBeVisible()

  // The client answers: sealed to the link's key with the real LBX1 code; the daemon pushes the change.
  const payload = buildPayloadJson(parseTemplate(template), {
    fields: { f1: 'https://staging.example.com', f2: 'hunter2 ✓', f3: 'admin' },
    extra: [],
    note: 'Rotate it after the launch',
  })
  envelope = toBase64(await seal({ recipientKey, lockboxId: LOCKBOX_ID, template, payload }))
  row = { ...row!, state: 'sealed', sealed_at: NOW + 60, sealed_until: NOW + 7 * 86_400 }
  push({ lockbox_id: LOCKBOX_ID, state: 'sealed' })
  await expect(page.getByText('Ready to open', { exact: true })).toBeVisible()

  // Open: a wrong passphrase collects nothing; the right one shows each answer under its label.
  await page.getByRole('button', { name: 'Open', exact: true }).click()
  const openDialog = page.getByRole('dialog', { name: 'Open “Staging admin login”' })
  await openDialog.getByLabel('Passphrase', { exact: true }).fill('not the passphrase')
  await openDialog.getByRole('button', { name: 'Open', exact: true }).click()
  await expect(openDialog.getByText('That passphrase does not open this lockbox. Try again.')).toBeVisible()
  expect(sent.filter(f => f.command === 'lockbox.collect')).toHaveLength(0)
  await openDialog.getByLabel('Passphrase', { exact: true }).fill(PASSPHRASE)
  await openDialog.getByRole('button', { name: 'Open', exact: true }).click()
  await expect(openDialog.getByTestId('lockbox-opened')).toBeVisible()
  expect(sent.filter(f => f.command === 'lockbox.collect')).toHaveLength(1)
  await expect(openDialog.getByText('admin', { exact: true })).toBeVisible()
  await expect(openDialog.getByText('https://staging.example.com')).toBeVisible()
  await expect(openDialog.getByText('hunter2 ✓')).toHaveCount(0)
  await openDialog.getByRole('button', { name: 'Show Password' }).click()
  await expect(openDialog.getByText('hunter2 ✓')).toBeVisible()
  await expect(openDialog.getByText('Rotate it after the launch')).toBeVisible()

  // Nothing decrypted is kept in browser storage.
  const stored = await page.evaluate(() =>
    JSON.stringify({ local: { ...localStorage }, session: { ...sessionStorage } }),
  )
  expect(stored).not.toContain('hunter2')
  expect(stored).not.toContain(PASSPHRASE)

  await openDialog.getByRole('button', { name: 'I’ve saved these: delete from the server' }).click()
  await expect(page.getByRole('dialog')).toHaveCount(0)
  expect(sent.filter(f => f.command === 'lockbox.purge')).toHaveLength(1)
  push({ lockbox_id: LOCKBOX_ID, state: 'collected' })
  await expect(page.getByText('Opened', { exact: true })).toBeVisible()
  await expect(page.getByText('hunter2 ✓')).toHaveCount(0)
})
