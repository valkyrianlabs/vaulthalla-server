import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readAddresses, withAddresses } from './addresses.ts'

test('reads several addresses at once, however they are separated', () => {
  const both = ['alex@example.com', 'sam@example.com']
  for (const text of ['alex@example.com, sam@example.com', 'Alex@Example.com\nsam@example.com\n', ' alex@example.com;sam@example.com;alex@example.com ', 'alex@example.com sam@example.com'])
    assert.deepEqual(readAddresses(text), { emails: both, rest: [] })
})

test('takes them out of what a mail program copies', () => {
  assert.deepEqual(readAddresses('Alex Smith <alex@example.com>, "Doe, Sam" <sam@example.com>').emails, ['alex@example.com', 'sam@example.com'])
  assert.deepEqual(readAddresses('Alex Smith <alex@example.com>').rest, [])
})

test('gives back what is no address, so nobody is left out without a word', () => {
  assert.deepEqual(readAddresses('alex@example.com, sam'), { emails: ['alex@example.com'], rest: ['sam'] })
  assert.deepEqual(readAddresses('@example.com alex@'), { emails: [], rest: ['@example.com', 'alex@'] })
  assert.deepEqual(readAddresses('  '), { emails: [], rest: [] })
})

test('nobody is listed twice', () => {
  assert.deepEqual(withAddresses(['a@example.com'], ['b@example.com', 'a@example.com']), ['a@example.com', 'b@example.com'])
})
