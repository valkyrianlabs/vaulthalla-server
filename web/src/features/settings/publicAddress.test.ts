import { test } from 'node:test'
import assert from 'node:assert/strict'
import { addressFrom, suggestionsFor } from './publicAddress.ts'

test('an address is https and a host, however it was typed', () => {
  for (const text of ['files.example.com', ' https://files.example.com ', 'https://Files.Example.com/', 'https://files.example.com:443'])
    assert.equal(addressFrom(text), 'https://files.example.com', text)
  assert.equal(addressFrom('files.example.com:8443'), 'https://files.example.com:8443')
  for (const text of ['', 'http://files.example.com', 'https://files.example.com/vault', 'files.example.com?x', 'files.example.com#a', 'files', 'https://a b', 'https://me@files.example.com'])
    assert.equal(addressFrom(text), null, text)
})

test('what the server knows and the address in use are suggested, and nothing people outside can’t reach', () => {
  const at = (origin: string) => ({ origin, host: new URL(origin).host, protocol: new URL(origin).protocol })
  assert.deepEqual(suggestionsFor([], ['https://a.example.com'], at('https://b.example.com')), ['https://b.example.com', 'https://a.example.com'])
  assert.deepEqual(suggestionsFor(['https://a.example.com'], ['https://a.example.com'], at('https://a.example.com')), [])
  for (const here of ['http://b.example.com', 'https://10.0.0.4', 'https://nas.local']) assert.deepEqual(suggestionsFor([], [], at(here)), [], here)
})
