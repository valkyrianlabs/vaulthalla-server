import { expect, test, type Page } from '@playwright/test'
import { reply, type Answer, type Frame } from './helpers/scriptedWs'

// The recipient's page of a "Download only" share link (#669), with /ws/share and /download scripted. Needs no daemon
// (VAULTHALLA_E2E_OFFLINE=1).

const TOKEN = 'vhs_5a1f3c62-8f4b-4b1d-9f27-0c6f2b7a9d10_abcdefghjkmnpqrstvwxyz'
const SESSION = 'vhss_7b3f3c62-8f4b-4b1d-9f27-0c6f2b7a9d10_abcdefghjkmnpqrstvwxyz'
const share = (over: Record<string, unknown> = {}) => ({
  id: 's-1', vault_id: 4, root_entry_id: 10, target_type: 'directory', link_type: 'download', access_mode: 'public',
  allowed_ops: ['metadata', 'list', 'download'], public_label: 'Oma & Opa: Tapes 100% #1', root_path: '/Tapes', expires_at: null, ...over,
})
const ready = (over?: Record<string, unknown>): Answer => ({ data: { status: 'ready', session_id: 'a', session_token: 'b', share: share(over) } })

// A visitor without any session. `known` is what the server knows of them: the session's /download answers 401 once it is
// false, and `ended` makes the link's own address answer 404. Only the question before a download (HEAD) is seen here: the
// browser fetches the download itself past page.route, from whatever serves the page. On a server that is the daemon, in front of
// the console; here it is Next, whose answer depends on the build (404, or a redirect to the login). So the address is taken from
// the link the page clicks, and not from where the download ended up.
const visitor = async (page: Page, open: (frame: Frame) => Answer, server = { known: true, ended: false }) => {
  const sent: string[] = [], asked: string[] = [], frames: Frame[] = []
  await page.context().clearCookies()
  await page.addInitScript(() => {
    const click = HTMLAnchorElement.prototype.click
    HTMLAnchorElement.prototype.click = function () {
      if (this.hasAttribute('download')) (window as unknown as { fetched?: string }).fetched = this.href
      return click.call(this)
    }
  })
  await page.routeWebSocket(url => url.pathname === '/ws/share', ws => {
    ws.onMessage(message => {
      const frame = JSON.parse(String(message)) as Frame
      sent.push(frame.command)
      frames.push(frame)
      if (frame.command === 'share.email.challenge.start')
        return ws.send(reply(frame, { data: { status: 'challenge_created', challenge_id: 'c', session_id: 'a', session_token: SESSION, share: share({ access_mode: 'email_validated' }) } }))
      if (frame.command === 'share.email.challenge.confirm') return ws.send(reply(frame, { data: { status: 'ready', verified: true, session_id: 'a' } }))
      if (frame.command !== 'share.session.open') return ws.send(reply(frame, { error: 'not scripted', code: 'invalid' }))
      const answer = open(frame)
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
  return { sent, asked, frames, server }
}
const button = (page: Page) => page.locator('main').getByRole('button')
const fetched = async (page: Page, start: () => Promise<void>) => {
  await Promise.all([page.waitForEvent('download'), start()])
  const url = new URL((await page.evaluate(() => (window as unknown as { fetched?: string }).fetched))!)
  return url.pathname + url.search
}
const press = (page: Page) => fetched(page, () => button(page).click())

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

test('named people confirm their address, and the download starts by itself', async ({ page }) => {
  const email = { access_mode: 'email_validated' }
  // As the server does it: a visit that was confirmed is known by its session, and by nothing else.
  let ended = false
  const { asked, server } = await visitor(page, frame =>
    !ended && frame.payload?.session_token === SESSION ? { data: { status: 'ready', session_id: 'a', session_token: SESSION, share: share(email) } }
    : { data: { status: 'email_required', session_id: 'a', session_token: 'vhss_new', share: share(email) } })
  await page.goto(`/share#${TOKEN}`)
  await page.getByLabel('Email').fill('alex@example.com')
  await page.getByRole('button', { name: 'Send me a code' }).click()
  await page.getByLabel('Code').fill('123456')
  expect(await fetched(page, () => page.getByRole('button', { name: 'Confirm and download' }).click())).toBe(`/download/link?t=${SESSION}`)
  await expect(button(page)).toHaveText('Download again')
  await expect(page.getByText('continue it from your browser’s downloads')).toBeVisible()

  // The page's own connection plays no part in it, and a reload asks for no second code and starts nothing by itself.
  server.known = false
  await page.reload()
  await expect(button(page)).toHaveText('Download')
  expect(await press(page)).toBe(`/download/link?t=${SESSION}`)
  expect(asked).toEqual([`200 /download/link?t=${SESSION}`, `200 /download/link?t=${SESSION}`])

  // Taken off the list meanwhile.
  server.ended = ended = true
  await button(page).click()
  await expect(page.getByRole('heading', { name: 'Confirm your email' })).toBeVisible()
  await expect(page.getByText(/sign in again/i)).toHaveCount(0)
})

// The files are on a linked server of the one with this page (Proxy Mirror): the same page, and everything it asks says so.
test('a link at a linked server confirms an address there and starts the download', async ({ page }) => {
  const HOME = 'a0b1c2d3-home'
  const email = { access_mode: 'email_validated' }
  const { asked, frames } = await visitor(page, frame =>
    frame.payload?.session_token === SESSION ? { data: { status: 'ready', session_id: 'a', session_token: SESSION, share: share(email) } }
    : { data: { status: 'email_required', session_id: 'a', session_token: 'vhss_new', share: share({ ...email, root_path: '/', public_label: null }) } })
  await page.goto(`/share#${TOKEN}.${HOME}`)
  await expect(page.getByRole('heading', { name: 'Confirm your email' })).toBeVisible()
  await expect(page.getByText('Tapes')).toHaveCount(0)
  await page.getByLabel('Email').fill('alex@example.com')
  await page.getByRole('button', { name: 'Send me a code' }).click()
  await page.getByLabel('Code').fill('123456')
  expect(await fetched(page, () => page.getByRole('button', { name: 'Confirm and download' }).click())).toBe(`/download/link?t=${SESSION}&via=${HOME}`)
  await expect(page.getByRole('heading', { level: 1 })).toHaveText('Oma & Opa: Tapes 100% #1')
  expect(new Set(asked)).toEqual(new Set([`200 /download/link?t=${SESSION}&via=${HOME}`]))
  for (const frame of frames) expect(frame.payload).toMatchObject({ public_token: TOKEN, via: HOME })
})
