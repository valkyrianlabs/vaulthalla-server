import { test } from 'node:test'
import assert from 'node:assert/strict'
import { LOCKBOX_HEADERS, isLockboxPath, lockboxCsp, makeNonce } from './csp.ts'

const directives = (csp: string) => new Map(csp.split('; ').map(d => [d.split(' ')[0], d.split(' ').slice(1)]))

test('the production policy is strict', () => {
  const csp = directives(lockboxCsp({ nonce: 'abc123+/=', host: 'vault.example.com', secure: true }))
  assert.deepEqual(csp.get('default-src'), ["'none'"])
  assert.deepEqual(csp.get('script-src'), ["'self'", "'nonce-abc123+/='"])
  assert.deepEqual(csp.get('style-src'), ["'self'"])
  assert.deepEqual(csp.get('img-src'), ["'self'"])
  assert.deepEqual(csp.get('font-src'), ["'self'"])
  assert.deepEqual(csp.get('connect-src'), ["'self'", 'wss://vault.example.com'])
  assert.deepEqual(csp.get('base-uri'), ["'none'"])
  assert.deepEqual(csp.get('form-action'), ["'none'"])
  assert.deepEqual(csp.get('frame-ancestors'), ["'none'"])
  assert.ok(![...csp.values()].flat().some(v => /unsafe|\*|https?:$|data:/.test(v)))
})

test('plain http on localhost connects with ws, and a configured socket origin is added', () => {
  const csp = directives(lockboxCsp({ nonce: 'n', host: '127.0.0.1:3000', secure: false, wsOrigin: 'ws://127.0.0.1:36969/' }))
  assert.deepEqual(csp.get('connect-src'), ["'self'", 'ws://127.0.0.1:3000', 'ws://127.0.0.1:36969'])
  assert.deepEqual(directives(lockboxCsp({ nonce: 'n', host: '[::1]:3000', secure: true })).get('connect-src'), ["'self'", 'wss://[::1]:3000'])
})

test('development adds only what the dev server needs', () => {
  const csp = directives(lockboxCsp({ nonce: 'n', host: 'localhost:3000', secure: false, dev: true }))
  assert.deepEqual(csp.get('script-src'), ["'self'", "'nonce-n'", "'unsafe-eval'"])
  assert.deepEqual(csp.get('style-src'), ["'self'", "'unsafe-inline'"])
})

test('a hostile Host header or socket origin cannot add directives', () => {
  for (const host of ['evil.com; script-src *', 'a b', 'x.com/path', "x.com'", '']) {
    const csp = lockboxCsp({ nonce: 'n', host, secure: true })
    assert.equal(directives(csp).get('connect-src')?.join(' '), "'self'", host)
    assert.ok(!csp.includes('evil'))
  }
  assert.equal(directives(lockboxCsp({ nonce: 'n', host: null, secure: true, wsOrigin: 'https://other.example' })).get('connect-src')?.join(' '), "'self'")
  assert.equal(directives(lockboxCsp({ nonce: 'n', host: null, secure: true, wsOrigin: 'not a url' })).get('connect-src')?.join(' '), "'self'")
  assert.throws(() => lockboxCsp({ nonce: "n'; script-src *", host: null, secure: true }))
})

test('nonces are fresh base64', () => {
  const a = makeNonce()
  assert.match(a, /^[A-Za-z0-9+/]{24}$/)
  assert.notEqual(a, makeNonce())
})

test('only /lockbox is matched, not the console page /lockboxes', () => {
  assert.ok(isLockboxPath('/lockbox'))
  assert.ok(isLockboxPath('/lockbox/'))
  assert.ok(!isLockboxPath('/lockboxes'))
  assert.ok(!isLockboxPath('/lockbox/x'))
  assert.equal(LOCKBOX_HEADERS['Cache-Control'].split(',')[0], 'no-store')
  assert.equal(LOCKBOX_HEADERS['Referrer-Policy'], 'no-referrer')
  assert.match(LOCKBOX_HEADERS['X-Robots-Tag'], /noindex/)
})
