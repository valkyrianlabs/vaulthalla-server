import assert from 'node:assert/strict'
import test from 'node:test'
import { Blake2b256, fileDigest } from './blake2b.ts'

// Bytes (i * 7 + 3) mod 256; the digests are Python's hashlib.blake2b(digest_size=32).
const bytes = (n: number) => Uint8Array.from({ length: n }, (_, i) => (i * 7 + 3) & 255)
const known: [number, string][] = [
  [0, '0e5751c026e543b2e8ab2eb06099daa1d1e5df47778f7787faab45cdf12fe3a8'],
  [1, 'e88bd757ad5b9bedf372d8d3f0cf6c962a469db61a265f6418e1ffed86da29ec'],
  [3, '9facd640130c81e7f318a8d5c660bc1b0f5d03861ffbd4cc1358e0e904593c28'],
  [127, 'c9ae3859964b35f04c54b36d33cf299d7290ee621005d28e51598a943560aaaa'],
  [128, 'f0501d06597880592bc49234eef100ec1ff349058d0e9d9b753504e24af86dd6'],
  [129, 'a34a4e1e03c541dfbf3099c4b6c143c022ced65c28bd7e8a10e0a098461aecf0'],
  [255, 'f2d64a40e9412a3414161ff6250075225418fd7c271c1123e162e1bca0de9f93'],
  [256, 'd93ebb9c802f5630ab22516fd82b6c21bc8bd551d531349b715f046ed11ed871'],
  [257, '4ce481b24d387422d2bc2baa03d1afd55a1327939ff537c71eb9b38709268649'],
  [1000, 'd62b6c768ce1afc8367e0498ab2f8e3f7c178c35b1429f14c4604b545d200f52'],
  [70000, '84ddd1abf364a7ab88f8796b515b4d30c9bbb721a90231c84ee011c85d908926'],
  [1048581, '21c29d3bdf4ba987a8e03347e576c2268fa9c8b8d826dc21bc18d7b2d66a8107'],
]

test('BLAKE2b-256 of every length around a block, in one piece and in many', () => {
  assert.equal(new Blake2b256().update(new TextEncoder().encode('abc')).hex(), 'bddd813c634239723171ef3fee98579b94964e3bb1cb3e427262c8c068d52319')
  for (const [n, digest] of known) {
    const data = bytes(n)
    assert.equal(new Blake2b256().update(data).hex(), digest, `${n} bytes`)
    for (const step of [1, 7, 64, 128, 129, 1000]) {
      if (n / step > 20_000) continue
      const hash = new Blake2b256()
      for (let at = 0; at < n; at += step) hash.update(data.subarray(at, at + step))
      assert.equal(hash.hex(), digest, `${n} bytes, ${step} at a time`)
    }
  }
})

test('a file is read in slices, and no further once nobody wants to know', async () => {
  const [n, digest] = known[known.length - 1]
  assert.equal(await fileDigest(new Blob([bytes(n)]), new AbortController().signal), digest)
  const stop = new AbortController()
  stop.abort()
  await assert.rejects(fileDigest(new Blob([bytes(n)]), stop.signal), { name: 'AbortError' })
})
