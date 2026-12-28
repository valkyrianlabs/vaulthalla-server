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

// A visitor without any session. `known` is what the server knows of them: /download answers 401 once it is false.
// Only the question before a download (HEAD) is seen here: the browser fetches the download itself past page.route.
const visitor = async (page: Page, open: () => Answer, server = { known: true }) => {
  const sent: string[] = []
  await page.context().clearCookies()
  await page.routeWebSocket(url => url.pathname === '/ws/share', ws => {
    ws.onMessage(message => {
      const frame = JSON.parse(String(message)) as Frame
      sent.push(frame.command)
      if (frame.command === 'share.session.open') {
        const answer = open()
        server.known = (answer.data as { status?: string })?.status === 'ready'
        return ws.send(reply(frame, answer))
      }
      ws.send(reply(frame, { error: 'not scripted', code: 'invalid' }))
    })
  })
  const asked: string[] = []
  await page.route(url => url.pathname === '/download', route => {
    const { method, url } = { method: route.request().method(), url: new URL(route.request().url()) }
    asked.push(`${method} ${server.known ? 200 : 401} ${url.searchParams.get('path')}`)
    if (!server.known) return route.fulfill({ status: 401 })
    return route.fulfill({ status: 200, headers: { 'content-type': 'application/zip', 'content-disposition': 'attachment; filename="t.zip"' }, body: method === 'HEAD' ? '' : 'PK' })
  })
  return { sent, asked, server }
}
const button = (page: Page) => page.locator('main').getByRole('button')

test('one name and one button, whatever stands after the token', async ({ page }) => {
  const { sent, asked } = await visitor(page, ready)
  for (const tail of ['', '/Summer', '/Summer/film.mkv', '/%2e%2e']) {
    await page.goto('about:blank')
    await page.goto(`/share#${TOKEN}${tail}`)
    if (tail === '/%2e%2e') {
      await expect(page.getByText('This link can’t be opened')).toBeVisible()
      continue
    }
    await expect(page.getByRole('heading', { level: 1 })).toHaveText('Oma & Opa: Tapes 100% #1')
    await expect(button(page)).toHaveCount(1)
    const [download] = await Promise.all([page.waitForEvent('download'), button(page).click()])
    expect(new URL(download.url()).search).toBe('?share=1&path=%2F')
  }
  expect(new Set(sent)).toEqual(new Set(['share.session.open']))  // the folder is never listed
  expect(new Set(asked)).toEqual(new Set(['HEAD 200 /']))  // its root, never a path from the address
})

test('the button still works when the server has forgotten the visitor', async ({ page }) => {
  const { asked, server } = await visitor(page, ready)
  await page.goto(`/share#${TOKEN}`)
  await expect(button(page)).toBeEnabled()
  server.known = false
  const [download] = await Promise.all([page.waitForEvent('download'), button(page).click()])
  expect(new URL(download.url()).search).toBe('?share=1&path=%2F')
  expect(asked).toEqual(['HEAD 401 /', 'HEAD 200 /'])
  await expect(button(page)).toHaveText('Download again')
})

test('a forgotten visitor of an email-checked link confirms again', async ({ page }) => {
  let confirmed = true
  const { server } = await visitor(page, () =>
    confirmed ? ready({ access_mode: 'email_validated' })
    : { data: { status: 'email_required', session_id: 'a', session_token: 'b', share: share({ access_mode: 'email_validated' }) } })
  await page.goto(`/share#${TOKEN}`)
  await expect(button(page)).toBeEnabled()
  server.known = confirmed = false
  await button(page).click()
  await expect(page.getByRole('heading', { name: 'Confirm your email' })).toBeVisible()
  await expect(page.getByText(/sign in again/i)).toHaveCount(0)
})
