import { expect, test, type BrowserContext, type Page } from '@playwright/test'
import { e2eCredentials, explicitSkipRequested, signIn } from './helpers/auth'
import { OFFLINE } from './helpers/scriptedWs'

// Signing out ends the sign-in in every open tab of that browser, and the server is what ends it: another tab's socket
// is closed and its next request refused, the cookie stops working for downloads, and the console in that tab shows the
// sign-in page by itself. Another browser of the same account stays signed in.
//
// It needs a real daemon behind the console, run like console.spec.ts (a reverse proxy in front of both):
//   VAULTHALLA_E2E_BASE_URL=https://localhost VAULTHALLA_E2E_NO_WEB_SERVER=1 pnpm exec playwright test tests/e2e/sign-out.spec.ts

test.skip(explicitSkipRequested() || OFFLINE, 'needs a real daemon')

type BareWindow = Window & { bareSocket: WebSocket; bareToken: string }

// The status of the server's answer to `command` on the bare tab's socket, or 'closed' when the socket is gone.
const ask = (tab: Page, command: string) =>
  tab.evaluate(
    name =>
      new Promise<string>(resolve => {
        const w = window as unknown as BareWindow
        if (w.bareSocket.readyState !== WebSocket.OPEN) return resolve('closed')
        const requestId = `e2e-${Math.random()}`
        w.bareSocket.addEventListener('close', () => resolve('closed'))
        w.bareSocket.addEventListener('message', event => {
          const frame = JSON.parse(String(event.data)) as { requestId?: string; status?: string; token?: string }
          if (frame.token) w.bareToken = frame.token
          if (frame.requestId === requestId) resolve(frame.status ?? '')
        })
        w.bareSocket.send(JSON.stringify({ command: name, payload: null, requestId, token: w.bareToken }))
      }),
    command,
  )

// A signed-in tab without the console's code: a socket on the browser's cookie and nothing that reacts to a sign-out,
// so what it may still do is the server's decision alone.
const bareTab = async (context: BrowserContext) => {
  const tab = await context.newPage()
  await tab.goto('/vaulthalla-logo.png')
  await tab.evaluate(
    () =>
      new Promise<void>((resolve, reject) => {
        const w = window as unknown as BareWindow
        w.bareToken = ''
        w.bareSocket = new WebSocket(`${location.origin.replace(/^http/, 'ws')}/ws`)
        w.bareSocket.addEventListener('open', () => resolve())
        w.bareSocket.addEventListener('error', () => reject(new Error('no console socket')))
      }),
  )
  expect(await ask(tab, 'auth.refresh')).toBe('OK')
  expect(await ask(tab, 'storage.vault.accessible.list')).toBe('OK')
  return tab
}

const accountMenu = (tab: Page) => tab.getByRole('button', { name: /^account menu/i })

const consoleTab = async (context: BrowserContext) => {
  const tab = await context.newPage()
  await tab.goto('/account')
  await expect(accountMenu(tab)).toBeVisible()
  return tab
}

test('signing out in one tab ends every tab of that browser, and no other browser', async ({ browser }) => {
  const { user, password } = e2eCredentials()
  const laptop = await browser.newContext({ ignoreHTTPSErrors: true })
  const phone = await browser.newContext({ ignoreHTTPSErrors: true })
  // The answer to a download request without a file: 401 once the cookie is refused, before anything else is looked at.
  const download = async (context: BrowserContext) => (await context.request.get('/download/content')).status()
  try {
    const first = await laptop.newPage()
    await signIn(first, user, password)
    const second = await consoleTab(laptop)
    const bare = await bareTab(laptop)
    await signIn(await phone.newPage(), user, password)
    const elsewhere = await consoleTab(phone)
    const elsewhereBare = await bareTab(phone)
    expect(await download(laptop)).not.toBe(401)

    const { cookies } = await laptop.storageState()
    await accountMenu(first).click()
    await first.getByRole('menuitem', { name: 'Log out' }).click()
    await expect(first).toHaveURL(/\/login/)

    await test.step('another tab’s next request is refused and its socket closes', async () => {
      expect(await ask(bare, 'storage.vault.accessible.list')).not.toBe('OK')
      await expect.poll(() => ask(bare, 'auth.isAuthenticated')).toBe('closed')
    })
    await test.step('its console shows the sign-in page by itself', async () => {
      await expect(second).toHaveURL(/\/login/)
      await expect(second.getByRole('heading', { name: /sign in to vaulthalla/i })).toBeVisible()
    })
    await test.step('the cookie the tabs shared opens nothing', async () => {
      const replay = await browser.newContext({ ignoreHTTPSErrors: true, storageState: { cookies, origins: [] } })
      try {
        expect(await download(replay)).toBe(401)
        const tab = await replay.newPage()
        await tab.goto('/account')
        await expect(tab).toHaveURL(/\/login/)
      } finally {
        await replay.close()
      }
    })
    await test.step('the account’s other browser stays signed in', async () => {
      expect(await ask(elsewhereBare, 'storage.vault.accessible.list')).toBe('OK')
      expect(await download(phone)).not.toBe(401)
      await elsewhere.reload()
      await expect(accountMenu(elsewhere)).toBeVisible()
    })
  } finally {
    await laptop.close()
    await phone.close()
  }
})
