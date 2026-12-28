import { test } from 'node:test'
import assert from 'node:assert/strict'
import { addressOf, isLocalHost, serversFor, startsAt, type LinkOptions, type LinkServer } from './linkAddress.ts'

const vps: LinkServer = { node_id: 'n1', name: 'vps', url: 'https://files.example.com' }
const off: LinkServer = { node_id: 'n2', name: 'old', url: null }
const options = (over: Partial<LinkOptions> = {}): LinkOptions => ({ origin: null, servers: [vps], server_vaults: [7], ...over })

test('a host that only works inside the network is told from a public one', () => {
  for (const host of ['localhost:3000', 'vaulthalla', 'nas.local', 'nas.home.arpa:8443', '10.0.0.4', '192.168.1.9:443', '172.31.0.1', '100.100.1.1', '127.0.0.1', '[::1]:3000', '[fd00::5]', '[fe80::1]'])
    assert.equal(isLocalHost(host), true, host)
  for (const host of ['files.example.com', 'files.example.com:8443', '203.0.113.7', '172.32.0.1', '100.128.0.1', '[2001:db8::1]:443', 'local.example.com'])
    assert.equal(isLocalHost(host), false, host)
})

test('linked servers are offered to who may send files of the vault that way, and the one a link has stays', () => {
  assert.deepEqual(serversFor(options(), 7), [vps])
  assert.deepEqual(serversFor(options(), 8), [])
  assert.deepEqual(serversFor(undefined, 7), [])
  assert.deepEqual(serversFor(options(), 8, off), [off])
  assert.deepEqual(serversFor(options(), 7, vps), [vps])
})

test('a new link starts at an address people can reach', () => {
  assert.equal(startsAt(options(), [vps], null), 'n1')
  assert.equal(startsAt(options({ origin: 'https://home.example.com' }), [vps], null), '')
  assert.equal(startsAt(options(), [off, vps], null), 'n1')
  assert.equal(startsAt(options(), [], null), '')
  // What somebody chose last wins, as long as it is there.
  assert.equal(startsAt(options(), [vps], ''), '')
  assert.equal(startsAt(options({ origin: 'https://home.example.com' }), [vps], 'n1'), 'n1')
  assert.equal(startsAt(options(), [vps], 'gone'), 'n1')
  assert.equal(startsAt(options({ origin: 'https://home.example.com' }), [off], 'n2'), '')
})

test('the address to copy is where the server says the link opens', () => {
  const page = globalThis as { window?: unknown }
  page.window = { location: { origin: 'https://10.0.0.4' } }
  assert.equal(addressOf({ origin: 'https://files.example.com', url_path: '/download/link?t=a&via=b' }), 'https://files.example.com/download/link?t=a&via=b')
  assert.equal(addressOf({ origin: null, url_path: '/share#a' }), 'https://10.0.0.4/share#a')
  delete page.window
})
