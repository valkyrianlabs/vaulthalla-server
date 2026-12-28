import { expect, test, type Page } from '@playwright/test'
import { reply, type Answer, type Frame } from './helpers/scriptedWs'

// The recipient's page of a "Download only" share link (#669), with /ws/share and /download scripted. Needs no daemon
// (VAULTHALLA_E2E_OFFLINE=1).

const TOKEN = 'vhs_5a1f3c62-8f4b-4b1d-9f27-0c6f2b7a9d10_abcdefghjkmnpqrstvwxyz'
const share = (over: Record<string, unknown> = {}) => ({
  id: 's-1', vault_id: 4, root_entry_id: 10, target_type: 'directory', link_type: 'download', access_mode: 'public',
  allowed_ops: ['metadata', 'list', 'download'], public_label: 'Oma & Opa: Tapes 100% #1', root_path: '/Tapes', expires_at: null, ...over,
})
const ready = (over?: Record<string, unknown>): Answer => ({ data: { status: 'ready', session_id: 'a', session_token: 'b', share: share(over) } })

// A visitor without any session. `known` is what the server knows of them: the session's /download answers 401 once it is
// false, and `ended` makes the link's own address answer 404. Only the question before a download (HEAD) is seen here: the
// browser fetches the download itself past page.route.
const visitor = async (page: Page, open: () => Answer, server = { known: true, ended: false }) => {
  const sent: string[] = [], asked: string[] = []
  await page.context().clearCookies()
  await page.routeWebSocket(url => url.pathname === '/ws/share', ws => {
    ws.onMessage(message => {
      const frame = JSON.parse(String(message)) as Frame
      sent.push(frame.command)
      if (frame.command !== 'share.session.open') return ws.send(reply(frame, { error: 'not scripted', code: 'invalid' }))
      const answer = open()
      server.known = (answer.data as { status?: string } | undefined)?.status === 'ready'
      ws.send(reply(frame, answer))
    })
  })
  await page.route(url => url.pathname.startsWith('/download'), route => {
    const url = new URL(route.request().url())
    const status = url.pathname === '/download/link' ? (server.ended ? 404 : 200) : server.known ? 200 : 401
    asked.push(`${status} ${url.pathname}${url.search}`)
    return route.fulfill({ status, headers: { 'content-type': 'application/zip' }, body: '' })
  })
  return { sent, asked, server }
}
const button = (page: Page) => page.locator('main').getByRole('button')
const press = async (page: Page) => {
  const [download] = await Promise.all([page.waitForEvent('download'), button(page).click()])
  const url = new URL(download.url())
  return url.pathname + url.search
}

test('one name and one button, whatever stands after the token', async ({ page }) => {
  const { sent } = await visitor(page, ready)
  for (const tail of ['', '/Summer', '/Summer/film.mkv']) {
    await page.goto('about:blank')
    await page.goto(`/share#${TOKEN}${tail}`)
    await expect(page.getByRole('heading', { level: 1 })).toHaveText('Oma & Opa: Tapes 100% #1')
    await expect(button(page)).toHaveCount(1)
    expect(await press(page)).toBe(`/download/link?t=${TOKEN}`)
  }
  await page.goto('about:blank')
  await page.goto(`/share#${TOKEN}/%2e%2e`)
  await expect(page.getByText('This link can’t be opened')).toBeVisible()
  expect(new Set(sent)).toEqual(new Set(['share.session.open']))  // the folder is never listed
})

test('a public link downloads although the server has forgotten the visitor', async ({ page }) => {
  const { asked, server } = await visitor(page, ready)
  await page.goto(`/share#${TOKEN}`)
  await expect(button(page)).toBeEnabled()
  server.known = false
  expect(await press(page)).toBe(`/download/link?t=${TOKEN}`)
  expect(asked).toEqual([`200 /download/link?t=${TOKEN}`])
  await expect(button(page)).toHaveText('Download again')
})

test('a link that ended while its page was open says so', async ({ page }) => {
  let ended = false
  const { server } = await visitor(page, () => (ended ? { error: 'Share link is revoked', code: 'denied' } : ready()))
  await page.goto(`/share#${TOKEN}`)
  await expect(button(page)).toBeEnabled()
  server.ended = ended = true
  await button(page).click()
  await expect(page.getByText('This link was revoked')).toBeVisible()
})

test('an email-checked link downloads in its session, and asks for the code again once that is gone', async ({ page }) => {
  const email = { access_mode: 'email_validated' }
  let confirmed = true
  const { asked, server } = await visitor(page, () =>
    confirmed ? ready(email) : { data: { status: 'email_required', session_id: 'a', session_token: 'b', share: share(email) } })
  await page.goto(`/share#${TOKEN}`)
  await expect(button(page)).toBeEnabled()
  expect(await press(page)).toBe('/download?share=1&path=%2F')
  // Forgotten, but the link opens again by itself (a reconnect the server still recognises).
  server.known = false
  expect(await press(page)).toBe('/download?share=1&path=%2F')
  expect(asked).toEqual(['200 /download?share=1&path=%2F', '401 /download?share=1&path=%2F', '200 /download?share=1&path=%2F'])
  server.known = confirmed = false
  await button(page).click()
  await expect(page.getByRole('heading', { name: 'Confirm your email' })).toBeVisible()
  await expect(page.getByText(/sign in again/i)).toHaveCount(0)
})
