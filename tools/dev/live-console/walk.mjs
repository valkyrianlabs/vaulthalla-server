#!/usr/bin/env node
// Signs in to the console of a live instance and takes a picture of each whole page, with its text beside it, printing how
// long it took to settle and what the browser complains about.
//
//   node walk.mjs <tree> <scratch> [path ...]
//     BASE: the console (default http://localhost:3391)      SIZES: windows, "1280x900,390x844" by default
//     SHOTS: where the pictures go (default <scratch>/shots)
//
// The account comes from <scratch>/cred.env (README.md). The session is kept in <scratch>/state.json.
import { createHmac } from 'node:crypto'
import fs from 'node:fs'
import path from 'node:path'
import { pathToFileURL } from 'node:url'

const [tree, scratch, ...asked] = process.argv.slice(2)
if (!tree || !scratch) {
  console.error('usage: walk.mjs <tree> <scratch> [path ...]')
  process.exit(64)
}
const BASE = process.env.BASE ?? 'http://localhost:3391'
const OUT = process.env.SHOTS ?? path.join(scratch, 'shots')
const SIZES = (process.env.SIZES ?? '1280x900,390x844').split(',').map(size => size.split('x').map(Number))
if (SIZES.some(size => size.length !== 2 || size.some(n => !(n > 0)))) {
  console.error('walk.mjs: SIZES is a list such as 1440x900,1024x768')
  process.exit(64)
}
const STATE = path.join(scratch, 'state.json')
const PATHS = ['/health', '/health/runtime', '/health/filesystem', '/health/storage', '/health/database', '/health/activity', '/health?trend=operations_failed&range=1h', '/sync', '/vaults']
const paths = asked.length ? asked : PATHS
fs.mkdirSync(OUT, { recursive: true })

const { chromium } = await import(pathToFileURL(path.resolve(tree, 'web/node_modules/@playwright/test/index.mjs')).href)

// `export KEY=value` lines as bash's printf %q writes them.
const env = Object.fromEntries(
  fs
    .readFileSync(path.join(scratch, 'cred.env'), 'utf8')
    .split('\n')
    .filter(line => line.startsWith('export '))
    .map(line => {
      const [key, ...value] = line.slice(7).split('=')
      return [key, value.join('=').replace(/^'|'$/g, '').replace(/\\(.)/g, '$1')]
    }),
)

const BASE32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'
const decoded = text => {
  let [bits, value] = [0, 0]
  const bytes = []
  for (const c of text.replace(/[\s=]/g, '').toUpperCase()) {
    value = (value << 5) | BASE32.indexOf(c)
    bits += 5
    if (bits >= 8) {
      bits -= 8
      bytes.push((value >>> bits) & 255)
    }
  }
  return Buffer.from(bytes)
}
const codeAt = (secret, step) => {
  const counter = Buffer.alloc(8)
  counter.writeBigUInt64BE(BigInt(step))
  const mac = createHmac('sha1', decoded(secret)).update(counter).digest()
  const at = mac[19] & 15
  return String((mac.readUInt32BE(at) & 0x7fffffff) % 1e6).padStart(6, '0')
}
// A code is good once: the step that was used last is kept beside the secret (tools/e2e/enroll_totp.py).
const nextCode = async () => {
  const file = env.VAULTHALLA_E2E_TOTP_FILE
  const kept = JSON.parse(fs.readFileSync(file, 'utf8'))
  const now = () => Math.floor(Date.now() / 30_000)
  while (now() <= kept.last_step) await new Promise(done => setTimeout(done, 500))
  kept.last_step = now()
  fs.writeFileSync(file, JSON.stringify(kept), { mode: 0o600 })
  return codeAt(kept.secret_base32, kept.last_step)
}

const login = async page => {
  await page.goto('/health')
  await page.waitForTimeout(2_500)
  if (!page.url().includes('/login')) return
  await page.locator('input').first().fill(env.VAULTHALLA_E2E_USER)
  await page.locator('input[type=password]').fill(env.VAULTHALLA_E2E_PASSWORD)
  await page.keyboard.press('Enter')
  await page.getByTestId('mfa-step').waitFor()
  await page.getByTestId('mfa-code').fill(await nextCode())
  // The form may have sent itself with the last digit.
  await page.getByTestId('mfa-submit-code').click().catch(() => {})
  await page.waitForURL(url => !url.pathname.endsWith('/login'), { timeout: 20_000 })
  fs.writeFileSync(STATE, JSON.stringify(await page.context().storageState()), { mode: 0o600 })
}

const browser = await chromium.launch()
try {
  for (const [width, height] of SIZES) {
    const context = await browser.newContext({ baseURL: BASE, viewport: { width, height }, deviceScaleFactor: width < 500 ? 2 : 1, storageState: fs.existsSync(STATE) ? STATE : undefined })
    const page = await context.newPage()
    page.on('console', message => message.type() === 'error' && console.log('CONSOLE', message.text().slice(0, 300)))
    page.on('pageerror', error => console.log('PAGEERROR', String(error).slice(0, 400)))
    await login(page)
    for (const at of paths) {
      const began = Date.now()
      await page.goto(at)
      // Settled: nothing stands in for what still loads. A page that never gets there is worth a picture, too.
      const settled = await page
        .waitForFunction(() => document.querySelector('main') && !document.querySelector('main .skeleton, main [aria-busy=true]'), null, { timeout: 15_000 })
        .then(() => `${Date.now() - began} ms`, () => 'still loading after 15 s')
      await page.waitForTimeout(1_500)
      const file = path.join(OUT, `${at.replace(/[^a-z0-9]+/gi, '-').replace(/^-|-$/g, '') || 'home'}-${width}`)
      // The whole page is a taller window, in which entry animations run again: without this the sidebar's entries are missing.
      await page.screenshot({ path: `${file}.png`, fullPage: true, animations: 'disabled' })
      // A dialog lies outside of main.
      fs.writeFileSync(`${file}.txt`, (await page.locator('main, [role=dialog]').allInnerTexts()).join('\n\n'))
      console.log(at, `${file}.png`, settled)
    }
    // The refresh cookie may have been replaced on the way.
    fs.writeFileSync(STATE, JSON.stringify(await context.storageState()), { mode: 0o600 })
    await context.close()
  }
} finally {
  await browser.close()
}
