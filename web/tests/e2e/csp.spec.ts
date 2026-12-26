import { expect, test, type Page, type Response } from '@playwright/test'
import { authenticateAndSaveState, authStatePath, explicitSkipRequested } from './helpers/auth'
import { OFFLINE, scriptWs } from './helpers/scriptedWs'

// The console's content security policy (src/lib/csp.ts, applied per request by middleware.ts): every page arrives
// with a fresh script nonce, every script Next.js renders carries it, the pages run without a single policy violation,
// and a script added to a page's HTML without the nonce (inline, with a guessed nonce, an event attribute, a javascript:
// link, a string compiled as code) does not run. The public Lockbox page has its own policy and its own spec (lockbox.spec.ts).
//
// It needs a production build served the way the package serves it (`node server.js` from the standalone output), so
// it skips itself when Playwright would start `pnpm dev:e2e`: the dev server's policy adds 'unsafe-eval' (React's dev
// build needs it).
// - against a reverse-proxied install like console.spec.ts (signs in with the provisioned account):
//     VAULTHALLA_E2E_BASE_URL=https://localhost VAULTHALLA_E2E_NO_WEB_SERVER=1 pnpm exec playwright test tests/e2e/csp.spec.ts
// - offline, with no daemon (a dummy session; every command is refused, which is fine: only the policy is checked):
//     pnpm build && (lay out .next/standalone as debian/rules does) && PORT=3100 node server.js &
//     VAULTHALLA_E2E_OFFLINE=1 VAULTHALLA_E2E_NO_WEB_SERVER=1 VAULTHALLA_E2E_BASE_URL=http://127.0.0.1:3100 \
//       pnpm exec playwright test tests/e2e/csp.spec.ts

const ROUTES = [
  '/health',
  '/health/runtime',
  '/health/activity',
  '/files',
  '/shares',
  '/vaults',
  '/users',
  '/groups',
  '/roles',
  '/credentials',
  '/devices',
  '/lockboxes',
  '/linked-servers',
  '/managed-storage',
  '/s3-gateway',
  '/cost',
  '/audit',
  '/notifications',
  '/settings',
  '/account',
  '/sync',
  '/sync-conflicts',
  '/no-such-page',
]
const PUBLIC_ROUTES = ['/login', '/share']

const base = new URL(process.env.VAULTHALLA_E2E_BASE_URL ?? 'http://127.0.0.1:3000')
const DEV_SERVER = ['localhost', '127.0.0.1', '::1'].includes(base.hostname) && !process.env.VAULTHALLA_E2E_NO_WEB_SERVER

test.skip(explicitSkipRequested(), 'VAULTHALLA_E2E_SKIP set')
test.skip(DEV_SERVER, 'needs a production build: set VAULTHALLA_E2E_NO_WEB_SERVER=1 and VAULTHALLA_E2E_BASE_URL (see the header)')
test.use({ ignoreHTTPSErrors: true })

test.beforeAll(async ({ browser }) => {
  if (!OFFLINE) await authenticateAndSaveState(browser)
})

type Violation = { directive: string; blocked: string; sample: string }

// Records every violation the page reports, from before its first script (init scripts are outside the page's policy),
// plus the console's own "Refused to ..." lines.
const watchPolicy = async (page: Page) => {
  const refused: string[] = []
  page.on('console', message => {
    if (/Content Security Policy/i.test(message.text())) refused.push(message.text().slice(0, 300))
  })
  await page.addInitScript(() => {
    const seen: Violation[] = []
    ;(window as unknown as { __cspViolations: Violation[] }).__cspViolations = seen
    document.addEventListener('securitypolicyviolation', event =>
      seen.push({ directive: event.effectiveDirective, blocked: event.blockedURI, sample: event.sample }),
    )
  })
  return {
    refused,
    violations: () => page.evaluate(() => (window as unknown as { __cspViolations: Violation[] }).__cspViolations),
  }
}

const directives = (csp: string) => new Map(csp.split(';').map(d => d.trim().split(/\s+/)).map(([name, ...values]) => [name, values]))

// The page's policy from Next.js (a proxy may add a second header, e.g. nginx's frame-ancestors, or a report-uri).
const policyOf = (response: Response) => {
  const header = response.headers()['content-security-policy'] ?? ''
  const policy = header.split(',').find(p => p.includes('script-src'))
  expect(policy, `no script-src policy on ${response.url()}: ${header}`).toBeTruthy()
  return directives(policy!)
}

// React hydrated the document, which only the page's nonced scripts can do.
const hydrated = (page: Page) => page.evaluate(() => Object.keys(document.body).some(key => key.startsWith('__reactFiber')))

const checkPage = async (page: Page, path: string) => {
  const watch = await watchPolicy(page)
  const response = await page.goto(path)
  expect(response, path).not.toBeNull()
  const csp = policyOf(response!)
  const scripts = csp.get('script-src') ?? []
  const nonce = scripts.find(v => v.startsWith("'nonce-"))?.slice(7, -1)
  expect(nonce, `${path}: no nonce in ${scripts.join(' ')}`).toBeTruthy()
  expect(scripts).toContain("'strict-dynamic'")
  expect(scripts).not.toContain("'unsafe-inline'")
  expect(scripts).not.toContain("'unsafe-eval'")
  expect(csp.get('object-src')).toEqual(["'none'"])
  expect(csp.get('base-uri')).toEqual(["'self'"])
  expect(csp.get('frame-ancestors')).toEqual(["'none'"])

  // Every script element Next.js rendered into the HTML carries this response's nonce.
  const html = await response!.text()
  const tags = html.match(/<script\b[^>]*>/g) ?? []
  expect(tags.length, path).toBeGreaterThan(0)
  for (const tag of tags) expect(tag, `${path}: script without the nonce`).toContain(`nonce="${nonce}"`)

  await page.waitForLoadState('networkidle')
  expect(await hydrated(page), `${path}: not hydrated`).toBe(true)
  expect(await watch.violations(), `${path}: policy violations`).toEqual([])
  expect(watch.refused, `${path}: refused by the policy`).toEqual([])
}

test('every console page runs under the nonce policy with no violation', async ({ browser }) => {
  test.setTimeout(180_000)
  const context = await browser.newContext({ ignoreHTTPSErrors: true, ...(OFFLINE ? {} : { storageState: authStatePath }) })
  const page = await context.newPage()
  if (OFFLINE) await scriptWs(page, () => false, () => undefined, { superAdmin: true })
  for (const path of ROUTES) await checkPage(page, path)
  await context.close()
})

test('public pages run under the same policy', async ({ browser }) => {
  const context = await browser.newContext({ ignoreHTTPSErrors: true })
  const page = await context.newPage()
  for (const path of PUBLIC_ROUTES) await checkPage(page, path)
  await context.close()
})

test('a script added to the page without the nonce does not run', async ({ browser }) => {
  const context = await browser.newContext({ ignoreHTTPSErrors: true })
  const page = await context.newPage()
  const watch = await watchPolicy(page)
  // As if the HTML had been altered on its way out: an inline script, one with a guessed nonce, an event attribute
  // and a javascript: link, all added to the real response with its real policy.
  await page.route(
    url => url.pathname === '/login',
    async route => {
      const response = await route.fetch()
      const injected =
        '<script>window.__injected = "inline"</script>' +
        '<script nonce="AAAAAAAAAAAAAAAAAAAAAAAA">window.__injected = "guessed nonce"</script>' +
        '<img src="data:," onerror="window.__injected = \'attribute\'" onload="window.__injected = \'attribute\'">' +
        '<a id="injected-link" href="javascript:window.__injected=\'link\'">x</a>'
      const body = (await response.text()).replace('<head>', `<head>${injected}`)
      await route.fulfill({ response, body })
    },
  )
  await page.goto('/login')
  await page.waitForLoadState('networkidle')
  await page.locator('#injected-link').click()
  // The page's own nonced scripts still ran (the sign-in form is interactive), and none of the added ones did.
  expect(await hydrated(page)).toBe(true)
  await expect(page.locator('input').first()).toBeVisible()
  expect(await page.evaluate(() => (window as unknown as { __injected?: string }).__injected)).toBeUndefined()
  // Two script elements and the javascript: link (script-src-elem), the event attribute (script-src-attr).
  const blocked = (await watch.violations()).map(v => v.directive).sort()
  expect(blocked).toEqual(['script-src-attr', 'script-src-elem', 'script-src-elem', 'script-src-elem'])
  // No 'unsafe-eval': code compiled from a string is refused too. (A string timer, because the test's own evaluate
  // runs outside the page's policy; the timer compiles the string in the page's own task.)
  await page.evaluate(() => setTimeout('window.__injected = "eval"' as unknown as TimerHandler, 0))
  await expect.poll(async () => (await watch.violations()).filter(v => v.blocked === 'eval').length).toBe(1)
  expect(await page.evaluate(() => (window as unknown as { __injected?: string }).__injected)).toBeUndefined()
  await context.close()
})
