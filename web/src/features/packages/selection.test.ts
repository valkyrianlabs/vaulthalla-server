import assert from 'node:assert/strict'
import { test } from 'node:test'
import { checkOf, groupsOf, setEntry, toggleEntry, totals, type Picked, type Selection } from './selection.ts'

const dir = (id: number, path: string, size: number, files: number): Picked => ({ id, path, name: path.split('/').at(-1)!, kind: 'dir', size, files })
const file = (id: number, path: string, size: number): Picked => ({ id, path, name: path.split('/').at(-1)!, kind: 'file', size, files: 1 })

const photos = dir(1, '/Photos', 100, 10)
const lake = dir(2, '/Photos/2003 Lake house', 40, 4)
const boat = file(3, '/Photos/2003 Lake house/boat.jpg', 5)
const tent = file(4, '/Photos/2003 Lake house/tent.jpg', 6)
const other = dir(5, '/Photos 2', 7, 1)

test('a folder brings everything in it', () => {
  const s = toggleEntry([], photos)
  assert.equal(checkOf(s, photos), 'all')
  assert.equal(checkOf(s, boat), 'all')
  assert.equal(checkOf(s, other), 'none') // a name that only starts the same
  assert.deepEqual(totals(s), { size: 100, files: 10 })
})

test('something in a picked folder can be left out, and something in that picked again', () => {
  let s: Selection = toggleEntry([], photos)
  s = toggleEntry(s, lake)
  assert.equal(checkOf(s, photos), 'some')
  assert.equal(checkOf(s, tent), 'none')
  assert.deepEqual(totals(s), { size: 60, files: 6 })
  s = toggleEntry(s, boat)
  assert.equal(checkOf(s, lake), 'some')
  assert.equal(checkOf(s, boat), 'all')
  assert.deepEqual(totals(s), { size: 65, files: 7 })
  assert.deepEqual(groupsOf(s).map(g => [g.root.name, g.exceptions.map(e => [e.name, e.include])]), [
    ['Photos', [['2003 Lake house', false], ['boat.jpg', true]]],
  ])
  // Ticking the half-ticked folder takes it whole again: no rule is left below it.
  assert.deepEqual(toggleEntry(s, photos).map(r => r.name), ['Photos'])
})

test('picking a folder takes in what was picked below it, and putting an exception back leaves no rule', () => {
  let s = toggleEntry(toggleEntry([], boat), tent)
  assert.equal(checkOf(s, photos), 'some')
  assert.equal(checkOf(s, lake), 'some')
  s = toggleEntry(s, photos)
  assert.equal(s.length, 1)
  s = setEntry(setEntry(s, lake, false), lake, true)
  assert.equal(s.length, 1)
  assert.deepEqual(toggleEntry(s, photos), [])
})

test('an unknown size stays unknown', () => {
  assert.deepEqual(totals([{ ...photos, size: null, include: true }, { ...boat, include: true }]), { size: null, files: 11 })
})
