import assert from 'node:assert/strict'
import test from 'node:test'
import { cameFrom, sameVault } from './pageSide.ts'

const at = (path: string, index: number) => ({ path, menu: { list: 'a,b,c', index } })

test('a page comes from the side it lies on in the sidebar', () => {
  assert.equal(cameFrom(at('/files', 0), at('/vaults', 2)), '0 12px')
  assert.equal(cameFrom(at('/vaults', 2), at('/files', 0)), '0 -12px')
})

test('within one entry, deeper comes from the right and back from the left', () => {
  assert.equal(cameFrom(at('/vaults', 1), at('/vaults/4', 1)), '14px 0')
  assert.equal(cameFrom(at('/vaults/4/sync', 1), at('/vaults', 1)), '-14px 0')
})

test('without an order it just rises', () => {
  assert.equal(cameFrom(at('/vaults', 1), at('/account', -1)), '0 8px')
  assert.equal(cameFrom(at('/vaults/4', 1), at('/vaults/5', 1)), '0 8px')
  assert.equal(cameFrom({ path: '/a', menu: null }, { path: '/b', menu: null }), '0 8px')
})

test('folders of one vault are one page', () => {
  assert.equal(sameVault('/files/2', '/files/2/Weddings'), true)
  assert.equal(sameVault('/files/2/a', '/files/3/a'), false)
  assert.equal(sameVault('/files', '/files/2'), false)
  assert.equal(sameVault('/vaults/2', '/vaults/2/access'), false)
})
