import { test } from 'node:test'
import assert from 'node:assert/strict'
import { addressOf, groupsOf, isChoice, isLocalHost, startsAt, type Standing, type ThroughServer } from './linkAddress.ts'

const server = (over: Partial<ThroughServer> = {}): ThroughServer => ({ node_id: null, peer: null, name: 'home', addresses: [], problem: null, message: null, fix: null, ...over })
const home = server()
const reachable = server({ addresses: ['https://home.example.com'] })
const vps = server({ node_id: 'n1', peer: 1, name: 'vps', addresses: ['https://files.example.com', 'https://files.example.org'] })
const away = server({ node_id: 'n2', peer: 2, name: 'attic', addresses: ['https://attic.example.com'], problem: 'away', message: 'attic isn’t connected' })
const asked = server({ node_id: 'n3', peer: 3, name: 'office', problem: 'asked', message: 'Nobody has answered' })
const labels = (servers: ThroughServer[], host = 'nas.local', current?: Standing) =>
  groupsOf(servers, host, current).map(g => [g.label, ...g.entries.map(e => (e.disabled ? `-${e.label}` : e.label))])

test('a host that only works inside the network is told from a public one', () => {
  for (const host of ['localhost:3000', 'vaulthalla', 'nas.local', 'nas.home.arpa:8443', '10.0.0.4', '192.168.1.9:443', '172.31.0.1', '100.100.1.1', '127.0.0.1', '[::1]:3000', '[fd00::5]', '[fe80::1]'])
    assert.equal(isLocalHost(host), true, host)
  for (const host of ['files.example.com', 'files.example.com:8443', '203.0.113.7', '172.32.0.1', '100.128.0.1', '[2001:db8::1]:443', 'local.example.com'])
    assert.equal(isLocalHost(host), false, host)
})

test('the menu has a group for each server, and says why one can’t be picked', () => {
  assert.deepEqual(labels([home, vps, away, asked]), [
    ['This server (home)', 'Only in your network'],
    ['vps', 'files.example.com', 'files.example.org'],
    ['attic', '-attic.example.com (not connected right now)'],
    ['office', '-Waiting for an answer there'],
  ])
  assert.deepEqual(labels([home], 'nas.example.com')[0], ['This server (home)', 'nas.example.com, which you use now'])
  assert.equal(isChoice(groupsOf([reachable], 'nas.local')), false)
  assert.equal(isChoice(groupsOf([server({ addresses: ['https://a.example.com', 'https://b.example.com'] })], 'nas.local')), true)
  assert.equal(isChoice(groupsOf([home, asked], 'nas.local')), true)
})

test('what a link has now stays in the menu, whatever became of it', () => {
  const at = (over: Partial<Standing>): Standing => ({ node_id: 'n1', address: 'https://old.example.com', name: 'vps', problem: 'address_gone', message: 'gone', ...over })
  assert.deepEqual(labels([home, vps], 'nas.local', at({}))[1], ['vps', 'files.example.com', 'files.example.org', 'old.example.com (not its address any more)'])
  assert.deepEqual(labels([home], 'nas.local', at({ node_id: 'n9', name: 'gone', address: null, problem: 'unlinked' }))[1], ['gone', 'gone (not linked any more)'])
  assert.deepEqual(labels([home, away], 'nas.local', at({ node_id: 'n2', name: 'attic', address: 'https://attic.example.com', problem: 'away' }))[1], ['attic', 'attic.example.com (not connected right now)'])
})

test('a new link starts at an address people can reach', () => {
  const start = (servers: ThroughServer[], last: string | null = null) => startsAt(groupsOf(servers, 'nas.local'), last)?.key
  assert.equal(start([home, vps]), 'n1 https://files.example.com')
  assert.equal(start([reachable, vps]), ' https://home.example.com')
  assert.equal(start([home, away, vps]), 'n1 https://files.example.com')
  assert.equal(start([home, away]), ' ')
  assert.equal(start([]), undefined)
  // What somebody chose last wins, as long as it can still be had.
  assert.equal(start([reachable, vps], 'n1 https://files.example.org'), 'n1 https://files.example.org')
  assert.equal(start([home, vps], ' '), ' ')
  assert.equal(start([home, vps], 'n1 https://gone.example.com'), 'n1 https://files.example.com')
  assert.equal(start([reachable, away], 'n2 https://attic.example.com'), ' https://home.example.com')
})

test('the address to copy is where the server says the link opens', () => {
  const page = globalThis as { window?: unknown }
  page.window = { location: { origin: 'https://10.0.0.4' } }
  assert.equal(addressOf({ origin: 'https://files.example.com', url_path: '/download/link?t=a&via=b' }), 'https://files.example.com/download/link?t=a&via=b')
  assert.equal(addressOf({ origin: null, url_path: '/share#a' }), 'https://10.0.0.4/share#a')
  delete page.window
})
