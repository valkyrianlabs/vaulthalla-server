import { expect, test, type Page } from '@playwright/test'
import { webcrypto } from 'node:crypto'
import { base64UrlEncode } from '../../src/features/lockbox/link'
import { open } from '../../src/features/lockbox/seal'

// The public Lockbox page (design/core/lockbox.md, "Web") with `/ws/lockbox` scripted (page.routeWebSocket): no daemon,
// no account. Each test makes its own opener key, so a submitted envelope is opened here with the real LBX1 code and
// compared with what was typed. It also fails on any Content-Security-Policy violation, so run it against a
// production build to prove the route's policy (dev adds 'unsafe-eval' and inline styles):
//   VAULTHALLA_E2E_OFFLINE=1 pnpm exec playwright test tests/e2e/lockbox.spec.ts                      # pnpm dev:e2e
//   pnpm build && pnpm start -p 3100 &
//   VAULTHALLA_E2E_OFFLINE=1 VAULTHALLA_E2E_NO_WEB_SERVER=1 VAULTHALLA_E2E_BASE_URL=http://127.0.0.1:3100 \
//     pnpm exec playwright test tests/e2e/lockbox.spec.ts

const LOCKBOX_ID = '0f8e2c7a-5d4b-4e1a-9c3f-2b6d8a1e7c40'
const TOKEN = `vhl_7d3c1b2a-4e5f-4a6b-8c7d-9e0f1a2b3c4d_${'abcdefghjkmnpqrstvwxyz0123456789'.repeat(2).slice(0, 52)}`
const TEMPLATE = JSON.stringify({
  v: 1,
  title: 'Staging admin login',
  from: 'Ops at Example Co',
  message: 'Please send the admin login.\nThanks!',
  fields: [
    { id: 'user', label: 'Username', kind: 'username', required: true },
    { id: 'pass', label: 'Password', kind: 'password', hint: 'Case sensitive', required: true },
  ],
  allow_extra: true,
  allow_note: true,
})

type Frame = { command: string; payload: Record<string, unknown>; requestId: string }
type Answer = { data?: unknown; error?: string; code?: string }

const opener = async () => {
  const pair = (await webcrypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, false, ['deriveBits'])) as CryptoKeyPair
  const raw = new Uint8Array(await webcrypto.subtle.exportKey('raw', pair.publicKey))
  return { privateKey: pair.privateKey, raw, hash: `#${TOKEN}.${base64UrlEncode(raw)}` }
}

const script = async (page: Page, answer: (frame: Frame) => Answer) => {
  const sent: Frame[] = []
  await page.routeWebSocket(
    url => url.pathname === '/ws/lockbox',
    ws => {
      ws.onMessage(message => {
        const frame = JSON.parse(String(message)) as Frame
        sent.push(frame)
        const a = answer(frame)
        ws.send(
          JSON.stringify(
            a.error ?
              { command: `${frame.command}.response`, requestId: frame.requestId, status: 'ERROR', error: a.error, data: a.code ? { code: a.code } : undefined }
            : { command: `${frame.command}.response`, requestId: frame.requestId, status: 'OK', data: a.data },
          ),
        )
      })
    },
  )
  return sent
}

const openAnswer = (state = 'open') => ({
  data: { lockbox_id: LOCKBOX_ID, state, expires_at: new Date(Date.now() + 86_400_000).toISOString(), ...(state === 'open' ? { template: TEMPLATE } : {}) },
})

const watchCsp = (page: Page) => {
  const violations: string[] = []
  page.on('console', message => {
    if (/Content Security Policy|Content-Security-Policy/i.test(message.text())) violations.push(message.text())
  })
  return violations
}

test('the client sees who asks, fills the form, and the opener can open exactly what was typed', async ({ page }) => {
  const key = await opener()
  const violations = watchCsp(page)
  let envelope = ''
  const sent = await script(page, frame => {
    if (frame.command === 'lockbox.public.open') return openAnswer()
    envelope = String(frame.payload.envelope)
    return { data: { sealed_at: new Date().toISOString() } }
  })

  const response = await page.goto(`/lockbox${key.hash}`)
  const headers = response!.headers()
  expect(headers['content-security-policy']).toMatch(/default-src 'none'.*script-src 'self' 'nonce-[A-Za-z0-9+/=]+'/)
  expect(headers['content-security-policy']).toContain("form-action 'none'")
  expect(headers['cache-control']).toContain('no-store')
  expect(headers['x-robots-tag']).toContain('noindex')
  expect(headers['referrer-policy']).toContain('no-referrer')

  await expect(page.getByText('Ops at Example Co')).toBeVisible()
  await expect(page.getByRole('heading', { name: 'Staging admin login' })).toBeVisible()
  expect(sent[0]).toMatchObject({ command: 'lockbox.public.open', payload: { token: TOKEN } })

  // No password-type input anywhere: the browser has no login form to offer saving.
  expect(await page.locator('input[type=password]').count()).toBe(0)
  const password = page.getByLabel('Password', { exact: false }).first()
  await page.getByLabel('Username').fill('admin')
  await password.fill('hunter2 ✓')
  await expect(password).toHaveAttribute('autocomplete', 'off')
  await expect(password).toHaveAttribute('spellcheck', 'false')
  await page.getByRole('button', { name: 'Show Password' }).click()
  await expect(page.getByRole('button', { name: 'Show Password' })).toHaveAttribute('aria-pressed', 'true')

  await page.getByRole('button', { name: 'Add another field' }).click()
  const extra = page.getByRole('group', { name: 'Extra field 1' })
  await extra.getByLabel('Name', { exact: true }).fill('PIN')
  await extra.getByLabel('Value', { exact: true }).fill('1234')
  await page.getByLabel('Note').fill('Valid until Friday')

  await page.getByRole('button', { name: 'Seal and send' }).click()
  await expect(page.getByRole('heading', { name: 'Sealed and sent' })).toBeFocused()
  await expect(page.locator('input, textarea')).toHaveCount(0)

  const text = await open({
    envelope: new Uint8Array(Buffer.from(envelope, 'base64')),
    privateKey: key.privateKey,
    recipientKey: key.raw,
    lockboxId: LOCKBOX_ID,
    template: TEMPLATE,
  })
  expect(JSON.parse(text)).toEqual({
    v: 1,
    fields: { user: 'admin', pass: 'hunter2 ✓' },
    extra: [{ label: 'PIN', value: '1234' }],
    note: 'Valid until Friday',
  })
  expect(violations).toEqual([])
})

test('required fields are checked before anything is sealed', async ({ page }) => {
  const key = await opener()
  const sent = await script(page, () => openAnswer())
  await page.goto(`/lockbox${key.hash}`)
  await page.getByRole('button', { name: 'Seal and send' }).click()
  await expect(page.getByText('Fill this in to send.')).toHaveCount(2)
  await expect(page.getByLabel('Username')).toBeFocused()
  expect(sent.filter(f => f.command === 'lockbox.public.submit')).toHaveLength(0)
})

test('a rate-limited submit keeps what was typed; a closed one says so', async ({ page }) => {
  const key = await opener()
  let submits = 0
  let opens = 0
  await script(page, frame => {
    if (frame.command === 'lockbox.public.open') return openAnswer(++opens === 1 ? 'open' : 'sealed')
    return ++submits === 1 ? { error: 'Rate limit exceeded. Try again in 30s.' } : { error: 'This lockbox is sealed', code: 'lockbox_closed' }
  })
  await page.goto(`/lockbox${key.hash}`)
  await page.getByLabel('Username').fill('admin')
  await page.getByLabel('Password', { exact: false }).first().fill('pw')
  await page.getByRole('button', { name: 'Seal and send' }).click()
  await expect(page.getByText('Wait 30 seconds', { exact: false })).toBeVisible()
  await expect(page.getByLabel('Username')).toHaveValue('admin')

  await page.getByRole('button', { name: 'Seal and send' }).click()
  await expect(page.getByRole('heading', { name: 'This request was already answered' })).toBeVisible()
  await expect(page.getByText('If you just sent it, it arrived safely.')).toBeVisible()
})

test('closed, unknown and malformed links show their state and no fields', async ({ context }) => {
  const key = await opener()
  const cases: [string, Answer, string][] = [
    ['revoked', openAnswer('revoked'), 'This request was withdrawn'],
    ['expired', openAnswer('expired'), 'This link has expired'],
    ['not found', { error: 'No such lockbox', code: 'not_found' }, 'This link can’t be opened'],
  ]
  for (const [, answer, heading] of cases) {
    const page = await context.newPage()
    await script(page, () => answer)
    await page.goto(`/lockbox${key.hash}`)
    await expect(page.getByRole('heading', { name: heading })).toBeVisible()
    await expect(page.locator('input, textarea')).toHaveCount(0)
    await page.close()
  }

  const page = await context.newPage()
  const sent = await script(page, () => openAnswer())
  await page.goto(`/lockbox#${TOKEN}.not-a-key`)
  await expect(page.getByRole('heading', { name: 'This link can’t be opened' })).toBeVisible()
  expect(sent).toHaveLength(0)
})
